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

use remzar::reorganization::reorg_002_chain_view::ReorgChainView;

#[derive(Debug, PartialEq, Eq)]
struct State {
    hash: Hash,
    height: u64,
    path: Vec<Hash>,
    batches: Vec<Vec<u8>>,
    balances: std::collections::HashMap<String, u64>,
    sequences: Vec<u64>,
    issued: u64,
    rewards: u64,
    disk_balances: std::collections::HashMap<String, u64>,
    disk_sequences: Vec<u64>,
}

fn snapshot(n: &Node, wallets: &[String]) -> TestResult<State> {
    let height = n.db.get_tip_height().map_err(fmt_err)?;
    let view = ReorgChainView::new(n.db.clone());
    let mut path = Vec::new();
    let mut batches = Vec::new();
    for h in 0..=height {
        let hash = view
            .get_hash_at_height(h)
            .map_err(fmt_err)?
            .ok_or("missing canonical mapping")?;
        let b =
            n.db.get_block_by_index(h)
                .map_err(fmt_err)?
                .ok_or("missing height projection")?;
        assert_eq!(b.block_hash, hash, "canonical indexes disagree at {h}");
        path.push(hash);
        if h != 0 {
            let bytes =
                n.db.get_batch_bytes_by_index(h)
                    .map_err(fmt_err)?
                    .ok_or("missing canonical batch")?;
            assert_eq!(
                TransactionBatch::deserialize(&bytes)
                    .map_err(fmt_err)?
                    .compute_merkle_root()
                    .map_err(fmt_err)?,
                b.metadata.merkle_root
            );
            batches.push(bytes);
        }
    }
    let disk = n.db.load_state().map_err(fmt_err)?;
    assert_eq!(disk.total_issued_micro(), n.chain.total_issued_micro());
    assert_eq!(disk.rewards_issued_micro(), n.chain.rewards_issued_micro());
    assert_eq!(disk.latest_block_height_u64(), height);
    assert_eq!(n.chain.latest_block_height_u64(), height);
    Ok(State {
        hash: n.tip()?,
        height,
        path,
        batches,
        balances: n.chain.get_balances(),
        sequences: wallets.iter().map(|w| n.chain.get_sequence(w)).collect(),
        issued: n.chain.total_issued_micro(),
        rewards: n.chain.rewards_issued_micro(),
        disk_balances: disk.get_balances(),
        disk_sequences: wallets.iter().map(|w| disk.get_sequence(w)).collect(),
    })
}

struct Comparison {
    actual: State,
    reference: State,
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

// Transfer ownership of the temporary directory while dropping every live
// handle. Reopen the existing DB without running genesis initialization.
fn restart(n: Node, seed: u8) -> TestResult<Node> {
    let raw = n.db.open_db_blockchain().map_err(fmt_err)?;
    let weak = Arc::downgrade(&raw);
    drop(raw);
    let Node {
        db,
        chain,
        builder,
        pool,
        clock,
        wallet: old_wallet,
        dir,
    } = n;
    drop((chain, builder, pool, clock, db));
    assert!(
        weak.upgrade().is_none(),
        "a live RocksDB handle survived shutdown"
    );
    let (wallet, key) = identity(seed);
    assert_eq!(old_wallet, wallet);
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
    let chain = db.load_state().map_err(fmt_err)?;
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
    builder.consensus_mut().reset_runtime_proposal_safety_state(
        db.get_tip_height().map_err(fmt_err)?,
        db.get_latest_block_hash().map_err(fmt_err)?,
    );
    Ok(Node {
        db,
        chain,
        builder,
        pool,
        clock,
        wallet,
        dir,
    })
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

struct Session {
    n: Node,
    sync: P2pSync,
    server: Swarm<RemzarBehaviour>,
    receiver: Swarm<RemzarBehaviour>,
}

impl Session {
    async fn open(n: Node) -> TestResult<Self> {
        let (mut server, mut receiver) = (swarm()?, swarm()?);
        tokio::time::timeout(Duration::from_secs(20), connect(&mut server, &mut receiver))
            .await
            .map_err(fmt_err)??;
        let mut sync = P2pSync::new(
            n.chain.clone(),
            n.db.clone(),
            n.pool.clone(),
            Arc::new(Mutex::new(PeerBook::default())),
            n.dir.0.join(Config::PEER_LIST_DIR),
            Some(genesis()?.hash_hex()),
            ReorgManager::mainnet_default(n.db.clone()),
        );
        sync.mark_pq_ready(*server.local_peer_id());
        Ok(Self {
            n,
            sync,
            server,
            receiver,
        })
    }

    async fn reopen(self) -> TestResult<Self> {
        let Self {
            n,
            sync,
            server,
            receiver,
        } = self;
        drop((sync, server, receiver));
        Self::open(restart(n, 1)?).await
    }

    async fn accept(&mut self, p: &Packet) -> TestResult {
        let height = p.block.metadata.index;
        assert_eq!(self.n.tip()?, p.block.metadata.previous_hash);
        assert_eq!(
            self.n.db.get_addr_index_height().map_err(fmt_err)? + 1,
            height
        );
        let peer = *self.server.local_peer_id();
        self.sync
            .begin_sync_to_target(&mut self.receiver, peer, height);
        let (mut header, mut body) = (false, false);
        tokio::time::timeout(Duration::from_secs(40), async {
            while self.n.db.get_addr_index_height().map_err(fmt_err)? < height {
                tokio::select! {
                    e = self.receiver.select_next_some() => {
                        if matches!(&e, SwarmEvent::Behaviour(OutEvent::BlockTx(_))) {
                            self.sync.on_swarm_event(e, &mut self.receiver, Some(&mut self.n.builder));
                        }
                    }
                    e = self.server.select_next_some() => {
                        if let SwarmEvent::Behaviour(OutEvent::BlockTx(ev)) = e
                            && let request_response::Event::Message { message: request_response::Message::Request { request, channel, .. }, .. } = *ev {
                            let response = match request {
                                BlockTxRequest::GetBlockByIndex { index } if index == height => {
                                    header = true;
                                    BlockTxResponse::BlockData(Box::new(p.block.clone()))
                                }
                                BlockTxRequest::GetBatchByIndex { index } if index == height => {
                                    body = true;
                                    BlockTxResponse::BatchData(p.batch.serialize().map_err(fmt_err)?)
                                }
                                _ => BlockTxResponse::NotFound,
                            };
                            self.server.behaviour_mut().blocktx.send_response(channel, response).map_err(|_| "closed sync response")?;
                        }
                    }
                }
            }
            Ok::<(), String>(())
        }).await.map_err(|_| format!("commit stalled at height {height}"))??;
        assert!(header && body);
        assert_eq!(self.sync.last_synced_hash(), Some(p.block.block_hash));
        assert_eq!(self.n.tip()?, p.block.block_hash);
        Ok(())
    }
}

fn history() -> TestResult<&'static Vec<Packet>> {
    static HISTORY: OnceLock<TestResult<Vec<Packet>>> = OnceLock::new();
    HISTORY
        .get_or_init(|| {
            let mut miner = Node::new(1)?;
            let (sender, key) = identity(1);
            let mut packets = Vec::new();
            for h in 1..=5 {
                if h == 2 || h == 4 {
                    let seq = if h == 2 { 0 } else { 1 };
                    let dest = identity(if h == 2 { 7 } else { 8 }).0;
                    let tx = Transaction::new(sender.clone(), dest, 11 * h, seq, &key)
                        .map_err(fmt_err)?;
                    miner.pool.add_transaction(&tx).map_err(fmt_err)?;
                }
                packets.push(mint(&mut miner, false)?);
            }
            Ok(packets)
        })
        .as_ref()
        .map_err(Clone::clone)
}

async fn exercise(case: usize) -> TestResult<Comparison> {
    let packets = history()?;
    let wallets = [identity(1).0, identity(7).0, identity(8).0];
    let mut continuous = Session::open(Node::new(1)?).await?;
    let mut reopened = Session::open(Node::new(1)?).await?;
    let start = snapshot(&continuous.n, &wallets)?;
    reopened = reopened.reopen().await?;
    assert_eq!(snapshot(&reopened.n, &wallets)?, start);
    let mut issued = 0;
    for (i, p) in packets.iter().take(case + 1).enumerate() {
        // Both receivers get precisely the same signed packet; the control
        // retains its sync engine and DB handles across every commit.
        continuous.accept(p).await?;
        reopened.accept(p).await?;
        let expected = snapshot(&continuous.n, &wallets)?;
        assert_eq!(snapshot(&reopened.n, &wallets)?, expected);
        let height = i as u64 + 1;
        issued += p.block.reward;
        let paid_a = if height >= 2 { 22 } else { 0 };
        let paid_b = if height >= 4 { 44 } else { 0 };
        assert_eq!(expected.issued, issued);
        assert_eq!(
            continuous.n.chain.get_balance(&wallets[0]),
            issued - paid_a - paid_b
        );
        assert_eq!(continuous.n.chain.get_balance(&wallets[1]), paid_a);
        assert_eq!(continuous.n.chain.get_balance(&wallets[2]), paid_b);
        assert_eq!(
            expected.sequences[0],
            u64::from(height >= 2) + u64::from(height >= 4)
        );
        reopened = reopened.reopen().await?;
        assert_eq!(
            snapshot(&reopened.n, &wallets)?,
            expected,
            "reopen changed height {height}"
        );
        assert_eq!(reopened.sync.last_synced_hash(), Some(p.block.block_hash));
        assert_eq!(
            reopened.n.db.get_addr_index_height().map_err(fmt_err)?,
            height
        );
    }
    Ok(Comparison {
        actual: snapshot(&reopened.n, &wallets)?,
        reference: snapshot(&continuous.n, &wallets)?,
    })
}

fn observe(case: usize) -> TestResult<&'static Comparison> {
    static RUNS: [OnceLock<TestResult<Comparison>>; 5] = [const { OnceLock::new() }; 5];
    RUNS[case]
        .get_or_init(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(fmt_err)?
                .block_on(async {
                    tokio::time::timeout(Duration::from_secs(300), exercise(case))
                        .await
                        .map_err(|_| format!("schedule {case} timed out"))?
                })
        })
        .as_ref()
        .map_err(Clone::clone)
}

#[test]
fn e2e_01_one_commit_hash() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.hash, result.reference.hash);
    Ok(())
}

#[test]
fn e2e_02_one_commit_height() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.height, result.reference.height);
    Ok(())
}

#[test]
fn e2e_03_one_commit_path() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.path, result.reference.path);
    Ok(())
}

#[test]
fn e2e_04_one_commit_batches() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.batches, result.reference.batches);
    Ok(())
}

#[test]
fn e2e_05_one_commit_balances() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.balances, result.reference.balances);
    Ok(())
}

#[test]
fn e2e_06_one_commit_sequences() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.sequences, result.reference.sequences);
    Ok(())
}

#[test]
fn e2e_07_one_commit_issued() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.issued, result.reference.issued);
    Ok(())
}

#[test]
fn e2e_08_one_commit_rewards() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.rewards, result.reference.rewards);
    Ok(())
}

#[test]
fn e2e_09_one_commit_disk_balances() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.disk_balances, result.reference.disk_balances);
    Ok(())
}

#[test]
fn e2e_10_one_commit_disk_sequences() -> TestResult {
    let result = observe(0)?;
    assert_eq!(
        result.actual.disk_sequences,
        result.reference.disk_sequences
    );
    Ok(())
}

#[test]
fn e2e_11_first_transfer_hash() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.hash, result.reference.hash);
    Ok(())
}

#[test]
fn e2e_12_first_transfer_height() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.height, result.reference.height);
    Ok(())
}

#[test]
fn e2e_13_first_transfer_path() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.path, result.reference.path);
    Ok(())
}

#[test]
fn e2e_14_first_transfer_batches() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.batches, result.reference.batches);
    Ok(())
}

#[test]
fn e2e_15_first_transfer_balances() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.balances, result.reference.balances);
    Ok(())
}

#[test]
fn e2e_16_first_transfer_sequences() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.sequences, result.reference.sequences);
    Ok(())
}

#[test]
fn e2e_17_first_transfer_issued() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.issued, result.reference.issued);
    Ok(())
}

#[test]
fn e2e_18_first_transfer_rewards() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.rewards, result.reference.rewards);
    Ok(())
}

#[test]
fn e2e_19_first_transfer_disk_balances() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.disk_balances, result.reference.disk_balances);
    Ok(())
}

#[test]
fn e2e_20_first_transfer_disk_sequences() -> TestResult {
    let result = observe(1)?;
    assert_eq!(
        result.actual.disk_sequences,
        result.reference.disk_sequences
    );
    Ok(())
}

#[test]
fn e2e_21_reward_after_transfer_hash() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.hash, result.reference.hash);
    Ok(())
}

#[test]
fn e2e_22_reward_after_transfer_height() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.height, result.reference.height);
    Ok(())
}

#[test]
fn e2e_23_reward_after_transfer_path() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.path, result.reference.path);
    Ok(())
}

#[test]
fn e2e_24_reward_after_transfer_batches() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.batches, result.reference.batches);
    Ok(())
}

#[test]
fn e2e_25_reward_after_transfer_balances() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.balances, result.reference.balances);
    Ok(())
}

#[test]
fn e2e_26_reward_after_transfer_sequences() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.sequences, result.reference.sequences);
    Ok(())
}

#[test]
fn e2e_27_reward_after_transfer_issued() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.issued, result.reference.issued);
    Ok(())
}

#[test]
fn e2e_28_reward_after_transfer_rewards() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.rewards, result.reference.rewards);
    Ok(())
}

#[test]
fn e2e_29_reward_after_transfer_disk_balances() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.disk_balances, result.reference.disk_balances);
    Ok(())
}

#[test]
fn e2e_30_reward_after_transfer_disk_sequences() -> TestResult {
    let result = observe(2)?;
    assert_eq!(
        result.actual.disk_sequences,
        result.reference.disk_sequences
    );
    Ok(())
}

#[test]
fn e2e_31_second_transfer_hash() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.hash, result.reference.hash);
    Ok(())
}

#[test]
fn e2e_32_second_transfer_height() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.height, result.reference.height);
    Ok(())
}

#[test]
fn e2e_33_second_transfer_path() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.path, result.reference.path);
    Ok(())
}

#[test]
fn e2e_34_second_transfer_batches() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.batches, result.reference.batches);
    Ok(())
}

#[test]
fn e2e_35_second_transfer_balances() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.balances, result.reference.balances);
    Ok(())
}

#[test]
fn e2e_36_second_transfer_sequences() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.sequences, result.reference.sequences);
    Ok(())
}

#[test]
fn e2e_37_second_transfer_issued() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.issued, result.reference.issued);
    Ok(())
}

#[test]
fn e2e_38_second_transfer_rewards() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.rewards, result.reference.rewards);
    Ok(())
}

#[test]
fn e2e_39_second_transfer_disk_balances() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.disk_balances, result.reference.disk_balances);
    Ok(())
}

#[test]
fn e2e_40_second_transfer_disk_sequences() -> TestResult {
    let result = observe(3)?;
    assert_eq!(
        result.actual.disk_sequences,
        result.reference.disk_sequences
    );
    Ok(())
}

#[test]
fn e2e_41_five_commits_hash() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.hash, result.reference.hash);
    Ok(())
}

#[test]
fn e2e_42_five_commits_height() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.height, result.reference.height);
    Ok(())
}

#[test]
fn e2e_43_five_commits_path() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.path, result.reference.path);
    Ok(())
}

#[test]
fn e2e_44_five_commits_batches() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.batches, result.reference.batches);
    Ok(())
}

#[test]
fn e2e_45_five_commits_balances() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.balances, result.reference.balances);
    Ok(())
}

#[test]
fn e2e_46_five_commits_sequences() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.sequences, result.reference.sequences);
    Ok(())
}

#[test]
fn e2e_47_five_commits_issued() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.issued, result.reference.issued);
    Ok(())
}

#[test]
fn e2e_48_five_commits_rewards() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.rewards, result.reference.rewards);
    Ok(())
}

#[test]
fn e2e_49_five_commits_disk_balances() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.disk_balances, result.reference.disk_balances);
    Ok(())
}

#[test]
fn e2e_50_five_commits_disk_sequences() -> TestResult {
    let result = observe(4)?;
    assert_eq!(
        result.actual.disk_sequences,
        result.reference.disk_sequences
    );
    Ok(())
}
