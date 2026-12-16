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

use remzar::{
    blockchain::{
        halving_schedule::RewardHalving, transaction_003_tx_reward::RewardTx,
        transaction_004_tx_kind::TxKind,
    },
    reorganization::{
        reorg_001_block_index::ReorgBlockIndex, reorg_002_chain_view::ReorgChainView,
        reorg_004_batch_index::ReorgBatchIndex,
    },
    storage::rocksdb_006_manager_ext::ForkBlockStatus,
};

// Signed branch fixtures enter at the reorg manager's validated-block boundary.
fn packet(parent: &Block, miner: u8, offset: u64, mut txs: Vec<TxKind>) -> TestResult<Packet> {
    let h = parent.metadata.index + 1;
    let latest_transfer = txs
        .iter()
        .filter_map(|kind| match kind {
            TxKind::Transfer(tx) => Some(tx.timestamp),
            _ => None,
        })
        .max()
        .unwrap_or(0);
    let time = (parent.metadata.timestamp + 1 + offset).max(latest_transfer);
    let (wallet, key) = identity(miner);
    let reward = RewardHalving::get_block_reward(h);
    if reward > 0 {
        txs.insert(
            0,
            TxKind::Reward(
                RewardTx::new_with_timestamp(wallet.clone(), reward, h, time).map_err(fmt_err)?,
            ),
        );
    }
    let mut batch = TransactionBatch::new(h, time, txs).map_err(fmt_err)?;
    let meta = batch
        .finalize_block(&key, parent.block_hash)
        .map_err(fmt_err)?;
    let block =
        Block::new(meta, Some(format!("tx_batch_{h:010}")), wallet, reward).map_err(fmt_err)?;
    block.validate_with_parent(parent).map_err(fmt_err)?;
    Ok(Packet { block, batch })
}

fn stage(n: &Node, p: &Packet, status: ForkBlockStatus, include_batch: bool) -> TestResult {
    let index = ReorgBlockIndex::new(n.db.clone());
    let bytes = if include_batch {
        Some(p.batch.serialize().map_err(fmt_err)?)
    } else {
        None
    };
    let meta = index.make_height_meta(&p.block, status);
    index
        .ingest_validated_block(&p.block, meta, bytes.as_deref())
        .map_err(fmt_err)
}

// Straight-line reference replay uses the live account-tree apply path. It
// never invokes the reorg manager or imports state from the node under test.
fn append(n: &mut Node, p: &Packet) -> TestResult {
    let h = p.block.metadata.index;
    assert_eq!(n.tip()?, p.block.metadata.previous_hash);
    n.chain.add_block(p.block.clone()).map_err(fmt_err)?;
    n.chain.apply_batch(&p.batch).map_err(fmt_err)?;
    n.chain.commit().map_err(fmt_err)?;
    stage(n, p, ForkBlockStatus::Canonical, true)?;
    n.db.store_latest_block(&p.block.serialize_for_storage().map_err(fmt_err)?, h)
        .map_err(fmt_err)?;
    let bytes = p.batch.serialize().map_err(fmt_err)?;
    ReorgBatchIndex::new(n.db.clone())
        .ingest_canonical_batch(&p.block.block_hash, h, &bytes)
        .map_err(fmt_err)?;
    let view = ReorgChainView::new(n.db.clone());
    view.set_hash_at_height(h, &p.block.block_hash)
        .map_err(fmt_err)?;
    view.set_tip(&p.block.block_hash, h).map_err(fmt_err)?;
    n.db.set_addr_index_height(h).map_err(fmt_err)?;
    Ok(())
}

fn replay(seed: u8, history: &[Packet]) -> TestResult<Node> {
    let mut n = Node::new(seed)?;
    for p in history {
        append(&mut n, p)?;
    }
    Ok(n)
}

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

// Feed actual request-response frames to the public sync dispatcher. The
// serving peer exposes just the blocks and batches in the requested history.
async fn sync_from(node: &mut Node, packets: &[&Packet]) -> TestResult {
    let mut source = swarm()?;
    let mut receiver = swarm()?;
    tokio::time::timeout(Duration::from_secs(20), connect(&mut source, &mut receiver))
        .await
        .map_err(fmt_err)??;
    sync_connected(node, packets, &mut source, &mut receiver).await
}

async fn sync_connected(
    node: &mut Node,
    packets: &[&Packet],
    source: &mut Swarm<RemzarBehaviour>,
    receiver: &mut Swarm<RemzarBehaviour>,
) -> TestResult {
    let last = packets.last().ok_or("empty history")?;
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
        let peer = *source.local_peer_id();
        sync.mark_pq_ready(peer);
        sync.begin_sync_to_target(receiver, peer, last.block.metadata.index);
        while node.db.get_addr_index_height().map_err(fmt_err)? < last.block.metadata.index {
            tokio::select! {
                event = receiver.select_next_some() => {
                    if matches!(&event, SwarmEvent::Behaviour(OutEvent::BlockTx(_))) {
                        sync.on_swarm_event(event, receiver, Some(&mut node.builder));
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
        Ok::<(), String>(())
    }).await.map_err(|_| "loopback sync timed out".to_owned())?
}

fn spend(receiver: &str, amount: u64, sequence: u64) -> TestResult<TxKind> {
    let (sender, key) = identity(1);
    Ok(TxKind::Transfer(
        Transaction::new(sender, receiver.to_owned(), amount, sequence, &key).map_err(fmt_err)?,
    ))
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

use remzar::blockchain::transaction_005_tx_account_tree::ChainLogic;

async fn exercise(case: usize) -> TestResult<Comparison> {
    let sender = identity(1).0;
    let a = identity(3).0;
    let b = identity(4).0;
    let wallets = [sender.clone(), a.clone(), b.clone()];
    let opening = packet(&genesis()?, 1, 0, vec![])?;
    let mut history = vec![opening];
    if case == 4 {
        let warmup = packet(&history[0].block, 1, 0, vec![spend(&a, 2, 0)?])?;
        history.push(warmup);
    }
    let parent = &history.last().ok_or("no funded parent")?.block;
    let mut n = replay(1, &history)?;
    let before = snapshot(&n, &wallets)?;
    let accounts_on_disk = |n: &Node| -> TestResult<Vec<Option<Vec<u8>>>> {
        wallets
            .iter()
            .map(|address| {
                n.db.read(Config::ACCOUNT_COLUMN_NAME, address.as_bytes())
                    .map_err(fmt_err)
            })
            .collect()
    };
    let persisted_accounts = accounts_on_disk(&n)?;
    let applied = n.db.get_addr_index_height().map_err(fmt_err)?;
    let first = n.chain.get_sequence(&sender);
    let count = if case == 2 { 3u64 } else { 1 };
    let mut prefix = Vec::new();
    for j in 0..count {
        prefix.push(spend(if case == 3 { &b } else { &a }, 3 + j, first + j)?);
    }
    let expected_seq = first + count;
    let wrong_seq = if case == 1 {
        expected_seq + 1
    } else {
        expected_seq - 1
    };
    let mut bad_txs = prefix.clone();
    bad_txs.push(spend(&b, 11, wrong_seq)?);
    let bad = packet(parent, 1, 1, bad_txs)?;
    prefix.push(spend(&b, 11, expected_seq)?);

    // ChainLogic loads the candidate batch from its staging key and performs
    // the block-and-batch dry run before committing any account effects.
    n.db.store_batch_bytes(bad.batch.index, &bad.batch.serialize().map_err(fmt_err)?)
        .map_err(fmt_err)?;
    let error =
        ChainLogic::apply_block(&mut n.chain, &bad.block).expect_err("bad final sequence accepted");
    assert!(
        error.contains(&format!("expected {expected_seq}, got {wrong_seq}")),
        "unexpected rejection: {error}"
    );
    assert_eq!(snapshot(&n, &wallets)?, before);
    assert_eq!(n.db.get_addr_index_height().map_err(fmt_err)?, applied);
    assert_eq!(accounts_on_disk(&n)?, persisted_accounts);
    assert_eq!(
        n.chain
            .get_block_by_height(before.height)
            .map_err(fmt_err)?
            .block_hash,
        parent.block_hash
    );
    assert!(
        n.db.get_block_by_index(bad.block.metadata.index)
            .map_err(fmt_err)?
            .is_none()
    );
    // Mine a sibling with the same valid prefix and a corrected last spend.
    // Mempool storage orders entries by millisecond and a random suffix.
    let mut producer = replay(1, &history)?;
    for kind in &prefix {
        producer.pool.add_tx_kind(kind).map_err(fmt_err)?;
        tokio::time::sleep(Duration::from_millis(3)).await;
    }
    producer
        .builder
        .validator_state_mut()
        .rebuild_from_chain(None)
        .map_err(fmt_err)?;
    producer
        .builder
        .consensus_mut()
        .reset_runtime_proposal_safety_state(parent.metadata.index, parent.block_hash);
    let good = mint(&mut producer, false)?;
    let mined_spends: Vec<_> = good
        .batch
        .transactions
        .iter()
        .filter(|k| matches!(k, TxKind::Transfer(_)))
        .collect();
    assert_eq!(mined_spends, prefix.iter().collect::<Vec<_>>());
    assert_eq!(
        bad.block.metadata.previous_hash,
        good.block.metadata.previous_hash
    );
    assert_ne!(bad.block.block_hash, good.block.block_hash);
    // Deliver the independently minted sibling over normal block/batch sync.
    sync_from(&mut n, &[&good]).await?;
    assert_eq!(n.tip()?, good.block.block_hash);
    assert_eq!(n.chain.get_sequence(&sender), expected_seq + 1);
    history.push(good);
    let clean = replay(1, &history)?;
    Ok(Comparison {
        actual: snapshot(&n, &wallets)?,
        reference: snapshot(&clean, &wallets)?,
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
fn e2e_01_stale_last_sequence_hash() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.hash, result.reference.hash);
    Ok(())
}

#[test]
fn e2e_02_stale_last_sequence_height() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.height, result.reference.height);
    Ok(())
}

#[test]
fn e2e_03_stale_last_sequence_path() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.path, result.reference.path);
    Ok(())
}

#[test]
fn e2e_04_stale_last_sequence_batches() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.batches, result.reference.batches);
    Ok(())
}

#[test]
fn e2e_05_stale_last_sequence_balances() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.balances, result.reference.balances);
    Ok(())
}

#[test]
fn e2e_06_stale_last_sequence_sequences() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.sequences, result.reference.sequences);
    Ok(())
}

#[test]
fn e2e_07_stale_last_sequence_issued() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.issued, result.reference.issued);
    Ok(())
}

#[test]
fn e2e_08_stale_last_sequence_rewards() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.rewards, result.reference.rewards);
    Ok(())
}

#[test]
fn e2e_09_stale_last_sequence_disk_balances() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.disk_balances, result.reference.disk_balances);
    Ok(())
}

#[test]
fn e2e_10_stale_last_sequence_disk_sequences() -> TestResult {
    let result = observe(0)?;
    assert_eq!(
        result.actual.disk_sequences,
        result.reference.disk_sequences
    );
    Ok(())
}

#[test]
fn e2e_11_skipped_last_sequence_hash() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.hash, result.reference.hash);
    Ok(())
}

#[test]
fn e2e_12_skipped_last_sequence_height() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.height, result.reference.height);
    Ok(())
}

#[test]
fn e2e_13_skipped_last_sequence_path() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.path, result.reference.path);
    Ok(())
}

#[test]
fn e2e_14_skipped_last_sequence_batches() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.batches, result.reference.batches);
    Ok(())
}

#[test]
fn e2e_15_skipped_last_sequence_balances() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.balances, result.reference.balances);
    Ok(())
}

#[test]
fn e2e_16_skipped_last_sequence_sequences() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.sequences, result.reference.sequences);
    Ok(())
}

#[test]
fn e2e_17_skipped_last_sequence_issued() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.issued, result.reference.issued);
    Ok(())
}

#[test]
fn e2e_18_skipped_last_sequence_rewards() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.rewards, result.reference.rewards);
    Ok(())
}

#[test]
fn e2e_19_skipped_last_sequence_disk_balances() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.disk_balances, result.reference.disk_balances);
    Ok(())
}

#[test]
fn e2e_20_skipped_last_sequence_disk_sequences() -> TestResult {
    let result = observe(1)?;
    assert_eq!(
        result.actual.disk_sequences,
        result.reference.disk_sequences
    );
    Ok(())
}

#[test]
fn e2e_21_multiple_valid_spends_hash() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.hash, result.reference.hash);
    Ok(())
}

#[test]
fn e2e_22_multiple_valid_spends_height() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.height, result.reference.height);
    Ok(())
}

#[test]
fn e2e_23_multiple_valid_spends_path() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.path, result.reference.path);
    Ok(())
}

#[test]
fn e2e_24_multiple_valid_spends_batches() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.batches, result.reference.batches);
    Ok(())
}

#[test]
fn e2e_25_multiple_valid_spends_balances() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.balances, result.reference.balances);
    Ok(())
}

#[test]
fn e2e_26_multiple_valid_spends_sequences() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.sequences, result.reference.sequences);
    Ok(())
}

#[test]
fn e2e_27_multiple_valid_spends_issued() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.issued, result.reference.issued);
    Ok(())
}

#[test]
fn e2e_28_multiple_valid_spends_rewards() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.rewards, result.reference.rewards);
    Ok(())
}

#[test]
fn e2e_29_multiple_valid_spends_disk_balances() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.disk_balances, result.reference.disk_balances);
    Ok(())
}

#[test]
fn e2e_30_multiple_valid_spends_disk_sequences() -> TestResult {
    let result = observe(2)?;
    assert_eq!(
        result.actual.disk_sequences,
        result.reference.disk_sequences
    );
    Ok(())
}

#[test]
fn e2e_31_different_payees_hash() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.hash, result.reference.hash);
    Ok(())
}

#[test]
fn e2e_32_different_payees_height() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.height, result.reference.height);
    Ok(())
}

#[test]
fn e2e_33_different_payees_path() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.path, result.reference.path);
    Ok(())
}

#[test]
fn e2e_34_different_payees_batches() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.batches, result.reference.batches);
    Ok(())
}

#[test]
fn e2e_35_different_payees_balances() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.balances, result.reference.balances);
    Ok(())
}

#[test]
fn e2e_36_different_payees_sequences() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.sequences, result.reference.sequences);
    Ok(())
}

#[test]
fn e2e_37_different_payees_issued() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.issued, result.reference.issued);
    Ok(())
}

#[test]
fn e2e_38_different_payees_rewards() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.rewards, result.reference.rewards);
    Ok(())
}

#[test]
fn e2e_39_different_payees_disk_balances() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.disk_balances, result.reference.disk_balances);
    Ok(())
}

#[test]
fn e2e_40_different_payees_disk_sequences() -> TestResult {
    let result = observe(3)?;
    assert_eq!(
        result.actual.disk_sequences,
        result.reference.disk_sequences
    );
    Ok(())
}

#[test]
fn e2e_41_nonzero_starting_sequence_hash() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.hash, result.reference.hash);
    Ok(())
}

#[test]
fn e2e_42_nonzero_starting_sequence_height() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.height, result.reference.height);
    Ok(())
}

#[test]
fn e2e_43_nonzero_starting_sequence_path() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.path, result.reference.path);
    Ok(())
}

#[test]
fn e2e_44_nonzero_starting_sequence_batches() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.batches, result.reference.batches);
    Ok(())
}

#[test]
fn e2e_45_nonzero_starting_sequence_balances() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.balances, result.reference.balances);
    Ok(())
}

#[test]
fn e2e_46_nonzero_starting_sequence_sequences() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.sequences, result.reference.sequences);
    Ok(())
}

#[test]
fn e2e_47_nonzero_starting_sequence_issued() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.issued, result.reference.issued);
    Ok(())
}

#[test]
fn e2e_48_nonzero_starting_sequence_rewards() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.rewards, result.reference.rewards);
    Ok(())
}

#[test]
fn e2e_49_nonzero_starting_sequence_disk_balances() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.disk_balances, result.reference.disk_balances);
    Ok(())
}

#[test]
fn e2e_50_nonzero_starting_sequence_disk_sequences() -> TestResult {
    let result = observe(4)?;
    assert_eq!(
        result.actual.disk_sequences,
        result.reference.disk_sequences
    );
    Ok(())
}
