#![cfg(test)]
#![deny(unsafe_code)]

use fips204::{
    ml_dsa_65,
    traits::{KeyGen, SerDes},
};
use remzar::{
    blockchain::{
        block_001_metadata::BlockMetadata, block_002_blocks::Block,
        blockchain_001_builder::BlockchainBuilder, mempool::MemPool,
        transaction_001_tx::Transaction, transaction_005_tx_account_tree::AccountModelTree,
        transaction_005_tx_batch::TransactionBatch,
    },
    consensus::{
        por_000_ephemeral_registration::RegistryData,
        por_005_time_management::{TimeConfig, TimeManager},
        por_007_leader_schedule::LeaderSchedule,
    },
    runtime::p2p_006_sync_runtime::NodeOpts,
    storage::rocksdb_005_manager::RockDBManager,
    utility::{
        alpha_001_global_configuration::GlobalConfiguration as Config,
        alpha_003_detection_system::DetectionSystem, helper::derive_wallet_id_from_pubkey_bytes,
    },
};
use std::{
    path::PathBuf,
    sync::{Arc, OnceLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

type TestResult<T = ()> = Result<T, String>;
type Hash = [u8; 64];
const GENESIS: u64 = 1_700_000_000;

fn fmt_err<E: std::fmt::Debug>(err: E) -> String {
    format!("{err:?}")
}

fn identity(seed: u8) -> (String, Arc<ml_dsa_65::PrivateKey>) {
    let (public, private) = ml_dsa_65::KG::keygen_from_seed(&[seed; 32]);
    (
        derive_wallet_id_from_pubkey_bytes(&public.into_bytes()),
        Arc::new(private),
    )
}

struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn genesis() -> TestResult<Block> {
    let meta = BlockMetadata::new(
        0,
        GENESIS,
        [0; 64],
        [9; 64],
        [0; ml_dsa_65::SIG_LEN],
        None,
        Config::MIN_BLOCK_SIZE,
    );
    Block::new(meta, None, identity(1).0, 0).map_err(fmt_err)
}

struct Node {
    db: Arc<RockDBManager>,
    pool: Arc<MemPool>,
    builder: BlockchainBuilder,
    chain: AccountModelTree,
    clock: Arc<TimeManager>,
    wallet: String,
    dir: TempDir,
}

impl Node {
    fn new(seed: u8) -> TestResult<Self> {
        let dir =
            TempDir(std::env::temp_dir().join(format!("remzar_e2e_{}", uuid::Uuid::new_v4())));
        std::fs::create_dir_all(&dir.0).map_err(fmt_err)?;
        let (wallet, key) = identity(seed);
        let opts = NodeOpts {
            data_dir: dir.0.display().to_string(),
            identity_file: dir.0.join("id.key").display().to_string(),
            wallet_address: wallet.clone(),
            ..NodeOpts::default()
        };
        let path = dir.0.join(Config::BLOCKCHAIN_DATABASE_DIR);
        let db = Arc::new(
            RockDBManager::new_blockchain(&opts, &path.display().to_string()).map_err(fmt_err)?,
        );
        let root = genesis()?;
        let bytes = root.serialize_for_storage().map_err(fmt_err)?;
        db.store_latest_block(&bytes, 0).map_err(fmt_err)?;
        db.index_block_by_hash(&root.block_hash, &bytes)
            .map_err(fmt_err)?;
        db.set_latest_block_index(0).map_err(fmt_err)?;
        db.set_tip_height(0).map_err(fmt_err)?;
        db.set_addr_index_height(0).map_err(fmt_err)?;
        let index = remzar::reorganization::reorg_001_block_index::ReorgBlockIndex::new(db.clone());
        let view = remzar::reorganization::reorg_002_chain_view::ReorgChainView::new(db.clone());
        index
            .put_block_and_meta(
                &root,
                &remzar::storage::rocksdb_006_manager_ext::ForkBlockMeta {
                    height: 0,
                    parent_hash: root.metadata.previous_hash,
                    cumulative_score: 0,
                    status: remzar::storage::rocksdb_006_manager_ext::ForkBlockStatus::Canonical,
                    received_at_unix_secs: root.metadata.timestamp,
                },
            )
            .map_err(fmt_err)?;
        view.set_hash_at_height(0, &root.block_hash)
            .map_err(fmt_err)?;
        view.set_tip(&root.block_hash, 0).map_err(fmt_err)?;
        let mut chain = AccountModelTree::with_manager((*db).clone());
        chain.add_block(root.clone()).map_err(fmt_err)?;
        chain.commit().map_err(fmt_err)?;
        let clock = Arc::new(TimeManager::new(TimeConfig::from_genesis_ts(GENESIS)));
        let pool = Arc::new(MemPool::new(db.clone(), Arc::new(DetectionSystem::new())));
        let mut builder =
            BlockchainBuilder::new(db.clone(), pool.clone(), wallet.clone(), clock.clone(), key)
                .map_err(fmt_err)?;
        builder
            .validator_state_mut()
            .rebuild_from_chain(None)
            .map_err(fmt_err)?;
        let mut registry = RegistryData::new();
        registry
            .register_wallet_strict(&wallet, 0)
            .map_err(fmt_err)?;
        builder.set_registry(registry);
        builder
            .consensus_mut()
            .reset_runtime_proposal_safety_state(0, root.block_hash);
        Ok(Self {
            db,
            pool,
            builder,
            chain,
            clock,
            wallet,
            dir,
        })
    }

    fn tip(&self) -> TestResult<Hash> {
        self.db.get_latest_block_hash().map_err(fmt_err)
    }
}

#[derive(Clone)]
struct Packet {
    block: Block,
    batch: TransactionBatch,
}

fn schedule(node: &Node, height: u64, parent: Hash, time: u64) -> TestResult<String> {
    LeaderSchedule::trace_for_timestamp(
        node.builder.validator_state(),
        node.builder.consensus().committee_eligibility(),
        &node.clock,
        parent,
        height,
        time,
    )
    .map(|trace| trace.decision.leader)
    .map_err(fmt_err)
}

// Wait for a usable real-clock window. A failure after admission is reported.
fn mint(node: &mut Node, second_window: bool) -> TestResult<Packet> {
    let height = node.db.get_tip_height().map_err(fmt_err)? + 1;
    let parent = node.tip()?;
    let started = Instant::now();
    loop {
        if started.elapsed() > Duration::from_secs(125) {
            return Err(format!("no admitted window for height {height}"));
        }
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(fmt_err)?;
        let now = wall.as_secs();
        let offset = (now - GENESIS) % 20;
        let opening = if second_window { 9 } else { 0 };
        if wall.subsec_millis() < 180
            && offset == opening
            && node
                .clock
                .local_proposal_budget(height, now)
                .map_err(fmt_err)?
                .is_some()
            && schedule(node, height, parent, now)? == node.wallet
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let block = node.builder.create_new_block(true).map_err(fmt_err)?;
    let raw = node
        .db
        .get_batch_bytes_by_index(height)
        .map_err(fmt_err)?
        .ok_or("mint omitted batch")?;
    let batch = TransactionBatch::deserialize(&raw).map_err(fmt_err)?;
    node.chain.add_block(block.clone()).map_err(fmt_err)?;
    node.chain.apply_batch(&batch).map_err(fmt_err)?;
    node.chain.commit().map_err(fmt_err)?;
    node.db.set_addr_index_height(height).map_err(fmt_err)?;
    node.builder
        .validator_state_mut()
        .rebuild_from_chain(None)
        .map_err(fmt_err)?;
    node.builder
        .consensus_mut()
        .reset_runtime_proposal_safety_state(height, block.block_hash);
    Ok(Packet { block, batch })
}

struct History {
    opening: Packet,
    payment: Packet,
    receiver: String,
}

fn build_history() -> TestResult<History> {
    let mut producer = Node::new(1)?;
    let opening = mint(&mut producer, false)?;
    let (sender, key) = identity(1);
    let receiver = identity(7).0;
    let tx = Transaction::new(sender.clone(), receiver.clone(), 73, 0, &key).map_err(fmt_err)?;
    producer.pool.add_transaction(&tx).map_err(fmt_err)?;
    let payment = mint(&mut producer, false)?;
    assert_eq!(
        producer.chain.get_balance(&receiver),
        73,
        "fixture must contain the funded transfer"
    );
    Ok(History {
        opening,
        payment,
        receiver,
    })
}

// Cache only immutable signed inputs. Every receiver has its own database.
fn history() -> TestResult<&'static History> {
    static HISTORY: OnceLock<TestResult<History>> = OnceLock::new();
    HISTORY
        .get_or_init(build_history)
        .as_ref()
        .map_err(Clone::clone)
}

use futures::StreamExt;
use libp2p::{Swarm, identity as p2p_identity, request_response, swarm::SwarmEvent};
use remzar::{
    network::{
        p2p_003_behaviour::{OutEvent, RemzarBehaviour},
        p2p_006_reqresp::{BlockTxRequest, BlockTxResponse},
        p2p_011_peerbook::PeerBook,
    },
    reorganization::reorg_006_manager::ReorgManager,
    runtime::p2p_001_sync_builders::P2pSync,
};
use std::sync::Mutex;

fn swarm() -> TestResult<Swarm<RemzarBehaviour>> {
    Ok(
        libp2p::SwarmBuilder::with_existing_identity(p2p_identity::Keypair::generate_ed25519())
            .with_tokio()
            .with_tcp(
                libp2p::tcp::Config::default(),
                libp2p::noise::Config::new,
                libp2p::yamux::Config::default,
            )
            .map_err(fmt_err)?
            .with_behaviour(|key| RemzarBehaviour::new(key.clone()).expect("build test behaviour"))
            .map_err(fmt_err)?
            .with_swarm_config(|cfg| cfg.with_idle_connection_timeout(Duration::from_secs(150)))
            .build(),
    )
}

async fn connect(
    source: &mut Swarm<RemzarBehaviour>,
    receiver: &mut Swarm<RemzarBehaviour>,
) -> TestResult {
    let listener = source
        .listen_on("/ip4/127.0.0.1/tcp/0".parse().map_err(fmt_err)?)
        .map_err(fmt_err)?;
    let address = loop {
        if let SwarmEvent::NewListenAddr {
            listener_id,
            address,
            ..
        } = source.select_next_some().await
            && listener_id == listener
        {
            break address;
        }
    };
    receiver.dial(address).map_err(fmt_err)?;
    while !receiver.is_connected(source.local_peer_id())
        || !source.is_connected(receiver.local_peer_id())
    {
        tokio::select! { _ = source.select_next_some() => {}, _ = receiver.select_next_some() => {} }
    }
    Ok(())
}

// Feed actual request-response frames to the public sync dispatcher. The
// serving peer exposes just the blocks and batches in the requested history.
async fn sync_from(node: &mut Node, packets: &[&Packet]) -> TestResult<(bool, bool)> {
    let last = packets.last().ok_or("empty history")?;
    let mut source = swarm()?;
    let mut receiver = swarm()?;
    let mut sync = P2pSync::new(
        node.chain.clone(),
        node.db.clone(),
        node.pool.clone(),
        Arc::new(Mutex::new(PeerBook::default())),
        node.dir.0.join(Config::PEER_LIST_DIR),
        Some(genesis()?.hash_hex()),
        ReorgManager::mainnet_default(node.db.clone()),
    );
    tokio::time::timeout(Duration::from_secs(45), async {
        connect(&mut source, &mut receiver).await?;
        let peer = *source.local_peer_id();
        sync.mark_pq_ready(peer);
        sync.begin_sync_to_target(&mut receiver, peer, last.block.metadata.index);
        let prior = node.tip()?;
        let prior_height = node.db.get_tip_height().map_err(fmt_err)?;
        assert!(sync.is_syncing() && !sync.has_synced(), "peer target must exceed the local tip");
        let denied = node.builder.create_new_block(sync.has_synced()).is_err();
        let unchanged = prior == node.tip()? && prior_height == node.db.get_tip_height().map_err(fmt_err)?;

        while node.db.get_addr_index_height().map_err(fmt_err)? < last.block.metadata.index {
            tokio::select! {
                event = receiver.select_next_some() => {
                    if matches!(&event, SwarmEvent::Behaviour(OutEvent::BlockTx(_))) {
                        sync.on_swarm_event(event, &mut receiver, Some(&mut node.builder));
                    }
                },
                event = source.select_next_some() => {
                    if let SwarmEvent::Behaviour(OutEvent::BlockTx(event)) = event
                        && let request_response::Event::Message { message: request_response::Message::Request {
                            request, channel, .. }, .. } = *event {
                        let response = match request {
                            BlockTxRequest::GetBlockByIndex { index } => packets.iter()
                                .find(|p| p.block.metadata.index == index)
                                .map(|p| BlockTxResponse::BlockData(Box::new(p.block.clone()))),
                            BlockTxRequest::GetBatchByIndex { index } => packets.iter().find(|p| p.batch.index == index)
                                .map(|p| p.batch.serialize().map(BlockTxResponse::BatchData)).transpose().map_err(fmt_err)?,
                            _ => None,
                        }.unwrap_or(BlockTxResponse::NotFound);
                        source.behaviour_mut().blocktx.send_response(channel, response).map_err(|_| "closed response channel")?;
                    }
                }
            }
        }
        assert_eq!(sync.last_synced_hash(), Some(last.block.block_hash));
        assert_eq!(node.tip()?, last.block.block_hash);
        Ok::<_, String>((denied, unchanged))
    }).await.map_err(|_| "loopback sync timed out".to_owned())?
}

async fn window(offset: u64) -> TestResult {
    tokio::time::timeout(Duration::from_secs(42), async {
        loop {
            let wall = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(fmt_err)?;
            if (wall.as_secs() - GENESIS) % 20 == offset && wall.subsec_millis() < 150 {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(12)).await;
        }
    })
    .await
    .map_err(fmt_err)?
}
use remzar::{
    blockchain::blockchain_003_orchestration_engine::{
        OrchestrationEngine, OrchestrationEngineArgs,
    },
    commandline::s_04_view_blockchain_console::ConsoleBus,
    consensus::por_000_ephemeral_registration::NodeEphemeral,
};

async fn mint_tick(mut node: Node, offset: u64) -> TestResult<Node> {
    let mut sw = swarm()?;
    let mut witness = swarm()?;
    tokio::time::timeout(Duration::from_secs(20), connect(&mut witness, &mut sw))
        .await
        .map_err(fmt_err)??;
    let sync = P2pSync::new(
        node.chain.clone(),
        node.db.clone(),
        node.pool.clone(),
        Arc::new(Mutex::new(PeerBook::default())),
        node.dir.0.join(Config::PEER_LIST_DIR),
        Some(genesis()?.hash_hex()),
        ReorgManager::mainnet_default(node.db.clone()),
    );
    let live = NodeEphemeral::new();
    live.register_wallet_strict(&node.wallet, 0)
        .map_err(fmt_err)?;
    let witness_wallet = identity(8).0;
    live.register_wallet_strict(&witness_wallet, 0)
        .map_err(fmt_err)?;
    live.map_peer_identity(&witness.local_peer_id().to_base58(), &witness_wallet)
        .map_err(fmt_err)?;
    let engine = OrchestrationEngine::new(OrchestrationEngineArgs {
        db: node.db.clone(),
        node_ephemeral: live,
        mempool: node.pool.clone(),
        sync_engine: Arc::new(tokio::sync::Mutex::new(sync)),
        signing_key: identity(1).1,
        tm: node.clock.clone(),
        reorg_manager: ReorgManager::mainnet_default(node.db.clone()),
        local_wallet: node.wallet.clone(),
        console_bus: ConsoleBus::new(),
    });
    let mut logged = node.db.get_tip_height().map_err(fmt_err)?;
    let mut last = None;
    let mut ticks = 0;
    let mut builder = Some(node.builder);
    window(offset).await?;
    if offset == 0 {
        engine
            .handle_mint_tick(
                &mut node.chain,
                &mut sw,
                &mut builder,
                &mut logged,
                &mut last,
                &mut ticks,
                false,
            )
            .await;
    } else {
        engine
            .handle_failover_retry_tick(
                &mut node.chain,
                &mut sw,
                &mut builder,
                &mut logged,
                &mut last,
                &mut ticks,
                false,
            )
            .await;
    }
    node.builder = builder.ok_or("mint tick lost builder")?;
    Ok(node)
}
struct Observation {
    behind: u64,
    recovered: u64,
    gated: bool,
    unchanged: bool,
    before_hash: Hash,
    source: Block,
    child: Block,
    eligibility: Vec<String>,
    tip: Hash,
    payment_balance: u64,
    expected_balance: u64,
    source_batch_matches: bool,
}
async fn exercise(case: usize) -> TestResult<Observation> {
    let h = history()?;
    let mut node = Node::new(1)?;
    let target = if case == 0 || case == 1 {
        &h.opening
    } else {
        &h.payment
    };
    if case == 3 {
        sync_from(&mut node, &[&h.opening]).await?;
    }
    let behind = node.db.get_tip_height().map_err(fmt_err)?;
    let (gated, unchanged) = if target.block.metadata.index == 1 || behind == 1 {
        sync_from(&mut node, &[target]).await?
    } else {
        sync_from(&mut node, &[&h.opening, target]).await?
    };
    let recovered = node.db.get_tip_height().map_err(fmt_err)?;
    let before_hash = node.tip()?;
    let source_batch_matches = node
        .db
        .get_batch_bytes_by_index(recovered)
        .map_err(fmt_err)?
        == Some(target.batch.serialize().map_err(fmt_err)?);
    node.builder
        .validator_state_mut()
        .rebuild_from_chain(None)
        .map_err(fmt_err)?;
    let eligibility = node
        .builder
        .validator_state()
        .proposable_at(recovered + 1, node.clock.proposer_delay_blocks());
    let payment_balance = node.chain.get_balance(&h.receiver);
    let expected_balance = if target.block.metadata.index == 2 {
        73
    } else {
        0
    };
    let node = mint_tick(node, if case == 1 || case == 4 { 9 } else { 0 }).await?;
    let child = node
        .db
        .get_block_by_index(recovered + 1)
        .map_err(fmt_err)?
        .ok_or("no first mint after catch-up")?;
    let tip = node.tip()?;
    Ok(Observation {
        behind,
        recovered,
        gated,
        unchanged,
        before_hash,
        source: target.block.clone(),
        child,
        eligibility,
        tip,
        payment_balance,
        expected_balance,
        source_batch_matches,
    })
}

// Share only completed observations. Each delivery schedule uses a separate
// temporary chain and runtime; filtering to one named test runs its schedule.
fn observe(case: usize) -> TestResult<&'static Observation> {
    static RESULTS: [OnceLock<TestResult<Observation>>; 5] = [const { OnceLock::new() }; 5];
    RESULTS[case]
        .get_or_init(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(fmt_err)?
                .block_on(exercise(case))
        })
        .as_ref()
        .map_err(Clone::clone)
}

#[test]
fn e2e_01_one_block_primary_behind_before_sync() -> TestResult {
    let run = observe(0)?;
    assert!(run.behind < run.source.metadata.index);
    Ok(())
}

#[test]
fn e2e_02_one_block_primary_unsynced_builder_declines() -> TestResult {
    let run = observe(0)?;
    assert!(run.gated);
    Ok(())
}

#[test]
fn e2e_03_one_block_primary_denied_mint_keeps_tip() -> TestResult {
    let run = observe(0)?;
    assert!(run.unchanged);
    Ok(())
}

#[test]
fn e2e_04_one_block_primary_recovered_exact_tip() -> TestResult {
    let run = observe(0)?;
    assert_eq!(
        (run.recovered, run.before_hash),
        (run.source.metadata.index, run.source.block_hash)
    );
    Ok(())
}

#[test]
fn e2e_05_one_block_primary_recovered_canonical_batch() -> TestResult {
    let run = observe(0)?;
    assert!(run.source_batch_matches);
    Ok(())
}

#[test]
fn e2e_06_one_block_primary_replayed_payment_before_first_proposal() -> TestResult {
    let run = observe(0)?;
    assert_eq!(run.payment_balance, run.expected_balance);
    Ok(())
}

#[test]
fn e2e_07_one_block_primary_fresh_view_contains_proposer() -> TestResult {
    let run = observe(0)?;
    assert!(run.eligibility.contains(&run.child.miner));
    Ok(())
}

#[test]
fn e2e_08_one_block_primary_child_extends_recovered_parent() -> TestResult {
    let run = observe(0)?;
    run.child
        .validate_with_parent(&run.source)
        .map_err(fmt_err)?;
    Ok(())
}

#[test]
fn e2e_09_one_block_primary_child_proof_uses_recovered_parent() -> TestResult {
    let run = observe(0)?;
    assert_eq!(
        run.child
            .metadata
            .puzzle_proof
            .as_ref()
            .ok_or("missing proof")?
            .prev_block_hash,
        run.before_hash
    );
    Ok(())
}

#[test]
fn e2e_10_one_block_primary_first_mint_persists_as_tip() -> TestResult {
    let run = observe(0)?;
    assert_eq!(
        (run.tip, run.child.metadata.index),
        (run.child.block_hash, run.recovered + 1)
    );
    Ok(())
}

#[test]
fn e2e_11_one_block_backup_behind_before_sync() -> TestResult {
    let run = observe(1)?;
    assert!(run.behind < run.source.metadata.index);
    Ok(())
}

#[test]
fn e2e_12_one_block_backup_unsynced_builder_declines() -> TestResult {
    let run = observe(1)?;
    assert!(run.gated);
    Ok(())
}

#[test]
fn e2e_13_one_block_backup_denied_mint_keeps_tip() -> TestResult {
    let run = observe(1)?;
    assert!(run.unchanged);
    Ok(())
}

#[test]
fn e2e_14_one_block_backup_recovered_exact_tip() -> TestResult {
    let run = observe(1)?;
    assert_eq!(
        (run.recovered, run.before_hash),
        (run.source.metadata.index, run.source.block_hash)
    );
    Ok(())
}

#[test]
fn e2e_15_one_block_backup_recovered_canonical_batch() -> TestResult {
    let run = observe(1)?;
    assert!(run.source_batch_matches);
    Ok(())
}

#[test]
fn e2e_16_one_block_backup_replayed_payment_before_first_proposal() -> TestResult {
    let run = observe(1)?;
    assert_eq!(run.payment_balance, run.expected_balance);
    Ok(())
}

#[test]
fn e2e_17_one_block_backup_fresh_view_contains_proposer() -> TestResult {
    let run = observe(1)?;
    assert!(run.eligibility.contains(&run.child.miner));
    Ok(())
}

#[test]
fn e2e_18_one_block_backup_child_extends_recovered_parent() -> TestResult {
    let run = observe(1)?;
    run.child
        .validate_with_parent(&run.source)
        .map_err(fmt_err)?;
    Ok(())
}

#[test]
fn e2e_19_one_block_backup_child_proof_uses_recovered_parent() -> TestResult {
    let run = observe(1)?;
    assert_eq!(
        run.child
            .metadata
            .puzzle_proof
            .as_ref()
            .ok_or("missing proof")?
            .prev_block_hash,
        run.before_hash
    );
    Ok(())
}

#[test]
fn e2e_20_one_block_backup_first_mint_persists_as_tip() -> TestResult {
    let run = observe(1)?;
    assert_eq!(
        (run.tip, run.child.metadata.index),
        (run.child.block_hash, run.recovered + 1)
    );
    Ok(())
}

#[test]
fn e2e_21_two_block_catchup_behind_before_sync() -> TestResult {
    let run = observe(2)?;
    assert!(run.behind < run.source.metadata.index);
    Ok(())
}

#[test]
fn e2e_22_two_block_catchup_unsynced_builder_declines() -> TestResult {
    let run = observe(2)?;
    assert!(run.gated);
    Ok(())
}

#[test]
fn e2e_23_two_block_catchup_denied_mint_keeps_tip() -> TestResult {
    let run = observe(2)?;
    assert!(run.unchanged);
    Ok(())
}

#[test]
fn e2e_24_two_block_catchup_recovered_exact_tip() -> TestResult {
    let run = observe(2)?;
    assert_eq!(
        (run.recovered, run.before_hash),
        (run.source.metadata.index, run.source.block_hash)
    );
    Ok(())
}

#[test]
fn e2e_25_two_block_catchup_recovered_canonical_batch() -> TestResult {
    let run = observe(2)?;
    assert!(run.source_batch_matches);
    Ok(())
}

#[test]
fn e2e_26_two_block_catchup_replayed_payment_before_first_proposal() -> TestResult {
    let run = observe(2)?;
    assert_eq!(run.payment_balance, run.expected_balance);
    Ok(())
}

#[test]
fn e2e_27_two_block_catchup_fresh_view_contains_proposer() -> TestResult {
    let run = observe(2)?;
    assert!(run.eligibility.contains(&run.child.miner));
    Ok(())
}

#[test]
fn e2e_28_two_block_catchup_child_extends_recovered_parent() -> TestResult {
    let run = observe(2)?;
    run.child
        .validate_with_parent(&run.source)
        .map_err(fmt_err)?;
    Ok(())
}

#[test]
fn e2e_29_two_block_catchup_child_proof_uses_recovered_parent() -> TestResult {
    let run = observe(2)?;
    assert_eq!(
        run.child
            .metadata
            .puzzle_proof
            .as_ref()
            .ok_or("missing proof")?
            .prev_block_hash,
        run.before_hash
    );
    Ok(())
}

#[test]
fn e2e_30_two_block_catchup_first_mint_persists_as_tip() -> TestResult {
    let run = observe(2)?;
    assert_eq!(
        (run.tip, run.child.metadata.index),
        (run.child.block_hash, run.recovered + 1)
    );
    Ok(())
}

#[test]
fn e2e_31_resume_from_one_behind_before_sync() -> TestResult {
    let run = observe(3)?;
    assert!(run.behind < run.source.metadata.index);
    Ok(())
}

#[test]
fn e2e_32_resume_from_one_unsynced_builder_declines() -> TestResult {
    let run = observe(3)?;
    assert!(run.gated);
    Ok(())
}

#[test]
fn e2e_33_resume_from_one_denied_mint_keeps_tip() -> TestResult {
    let run = observe(3)?;
    assert!(run.unchanged);
    Ok(())
}

#[test]
fn e2e_34_resume_from_one_recovered_exact_tip() -> TestResult {
    let run = observe(3)?;
    assert_eq!(
        (run.recovered, run.before_hash),
        (run.source.metadata.index, run.source.block_hash)
    );
    Ok(())
}

#[test]
fn e2e_35_resume_from_one_recovered_canonical_batch() -> TestResult {
    let run = observe(3)?;
    assert!(run.source_batch_matches);
    Ok(())
}

#[test]
fn e2e_36_resume_from_one_replayed_payment_before_first_proposal() -> TestResult {
    let run = observe(3)?;
    assert_eq!(run.payment_balance, run.expected_balance);
    Ok(())
}

#[test]
fn e2e_37_resume_from_one_fresh_view_contains_proposer() -> TestResult {
    let run = observe(3)?;
    assert!(run.eligibility.contains(&run.child.miner));
    Ok(())
}

#[test]
fn e2e_38_resume_from_one_child_extends_recovered_parent() -> TestResult {
    let run = observe(3)?;
    run.child
        .validate_with_parent(&run.source)
        .map_err(fmt_err)?;
    Ok(())
}

#[test]
fn e2e_39_resume_from_one_child_proof_uses_recovered_parent() -> TestResult {
    let run = observe(3)?;
    assert_eq!(
        run.child
            .metadata
            .puzzle_proof
            .as_ref()
            .ok_or("missing proof")?
            .prev_block_hash,
        run.before_hash
    );
    Ok(())
}

#[test]
fn e2e_40_resume_from_one_first_mint_persists_as_tip() -> TestResult {
    let run = observe(3)?;
    assert_eq!(
        (run.tip, run.child.metadata.index),
        (run.child.block_hash, run.recovered + 1)
    );
    Ok(())
}

#[test]
fn e2e_41_two_blocks_backup_behind_before_sync() -> TestResult {
    let run = observe(4)?;
    assert!(run.behind < run.source.metadata.index);
    Ok(())
}

#[test]
fn e2e_42_two_blocks_backup_unsynced_builder_declines() -> TestResult {
    let run = observe(4)?;
    assert!(run.gated);
    Ok(())
}

#[test]
fn e2e_43_two_blocks_backup_denied_mint_keeps_tip() -> TestResult {
    let run = observe(4)?;
    assert!(run.unchanged);
    Ok(())
}

#[test]
fn e2e_44_two_blocks_backup_recovered_exact_tip() -> TestResult {
    let run = observe(4)?;
    assert_eq!(
        (run.recovered, run.before_hash),
        (run.source.metadata.index, run.source.block_hash)
    );
    Ok(())
}

#[test]
fn e2e_45_two_blocks_backup_recovered_canonical_batch() -> TestResult {
    let run = observe(4)?;
    assert!(run.source_batch_matches);
    Ok(())
}

#[test]
fn e2e_46_two_blocks_backup_replayed_payment_before_first_proposal() -> TestResult {
    let run = observe(4)?;
    assert_eq!(run.payment_balance, run.expected_balance);
    Ok(())
}

#[test]
fn e2e_47_two_blocks_backup_fresh_view_contains_proposer() -> TestResult {
    let run = observe(4)?;
    assert!(run.eligibility.contains(&run.child.miner));
    Ok(())
}

#[test]
fn e2e_48_two_blocks_backup_child_extends_recovered_parent() -> TestResult {
    let run = observe(4)?;
    run.child
        .validate_with_parent(&run.source)
        .map_err(fmt_err)?;
    Ok(())
}

#[test]
fn e2e_49_two_blocks_backup_child_proof_uses_recovered_parent() -> TestResult {
    let run = observe(4)?;
    assert_eq!(
        run.child
            .metadata
            .puzzle_proof
            .as_ref()
            .ok_or("missing proof")?
            .prev_block_hash,
        run.before_hash
    );
    Ok(())
}

#[test]
fn e2e_50_two_blocks_backup_first_mint_persists_as_tip() -> TestResult {
    let run = observe(4)?;
    assert_eq!(
        (run.tip, run.child.metadata.index),
        (run.child.block_hash, run.recovered + 1)
    );
    Ok(())
}
