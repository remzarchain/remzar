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

use remzar::blockchain::transaction_004_tx_kind::TxKind;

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
    sender: String,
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
        sender,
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

#[derive(Debug)]
struct Ledger {
    tip: Hash,
    parent: Hash,
    height: u64,
    sender: u64,
    recipient: u64,
    third_wallet: u64,
    sender_sequence: u64,
    recipient_sequence: u64,
    supply: u64,
    rewards: u64,
}
struct Comparison {
    actual: Ledger,
    reference: Ledger,
}

async fn exercise(case: usize) -> TestResult<Comparison> {
    let h = history()?;
    let txs: Vec<_> = h
        .payment
        .batch
        .transactions
        .iter()
        .filter_map(|k| match k {
            TxKind::Transfer(tx) => Some(tx.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(txs.len(), 1);
    let original = &txs[0];
    let original_kind = TxKind::Transfer(original.clone());
    let hash = remzar::utility::hash_system_remzarhash::RemzarHash::compute_bytes_hash(
        &original_kind.serialize().map_err(fmt_err)?,
    );
    let mut n = Node::new(1)?;
    sync_from(&mut n, &[&h.opening]).await?;
    n.pool.add_transaction(original).map_err(fmt_err)?;
    assert_eq!(
        n.pool.get_transaction(&hash).map_err(fmt_err)?.as_ref(),
        Some(original)
    );
    let third = identity(9).0;
    let next = match case {
        1 | 2 => Some(
            Transaction::new(h.sender.clone(), third.clone(), 5, 1, &identity(1).1)
                .map_err(fmt_err)?,
        ),
        3 => Some(
            Transaction::new(h.receiver.clone(), third.clone(), 5, 0, &identity(7).1)
                .map_err(fmt_err)?,
        ),
        _ => None,
    };
    if case == 2 {
        n.pool
            .add_transaction(next.as_ref().ok_or("missing queued successor")?)
            .map_err(fmt_err)?;
    }
    sync_from(&mut n, &[&h.payment]).await?;
    assert_eq!(n.chain.get_sequence(&h.sender), 1);
    assert_eq!(n.chain.get_balance(&h.receiver), original.amount);
    assert!(n.pool.get_transaction(&hash).map_err(fmt_err)?.is_none());
    assert!(
        n.pool
            .fetch_transactions_for_block()
            .map_err(fmt_err)?
            .iter()
            .all(|(_, k)| k != &original_kind)
    );
    if case == 4 {
        assert!(n.pool.add_transaction(original).is_err());
    }
    if case == 1 || case == 3 {
        n.pool
            .add_transaction(next.as_ref().ok_or("missing next transfer")?)
            .map_err(fmt_err)?;
    }
    n.builder
        .validator_state_mut()
        .rebuild_from_chain(None)
        .map_err(fmt_err)?;
    n.builder
        .consensus_mut()
        .reset_runtime_proposal_safety_state(2, h.payment.block.block_hash);
    let local = mint(&mut n, case == 4)?;
    let included: Vec<_> = local
        .batch
        .transactions
        .iter()
        .filter_map(|k| match k {
            TxKind::Transfer(tx) => Some(tx),
            _ => None,
        })
        .collect();
    assert_eq!(included, next.iter().collect::<Vec<_>>());
    local
        .block
        .validate_with_parent(&h.payment.block)
        .map_err(fmt_err)?;
    let disk = n.db.load_state().map_err(fmt_err)?;
    assert_eq!(n.chain.get_balances(), disk.get_balances());
    assert_eq!(
        n.chain.get_sequence(&h.sender),
        disk.get_sequence(&h.sender)
    );
    assert_eq!(
        n.chain.get_sequence(&h.receiver),
        disk.get_sequence(&h.receiver)
    );
    assert_eq!(n.chain.total_issued_micro(), disk.total_issued_micro());
    // A fresh peer must also accept the locally built child and reach the
    // same balances and consumed sequences through request-response sync.
    let mut observer = Node::new(8)?;
    sync_from(&mut observer, &[&h.opening, &h.payment, &local]).await?;
    assert_eq!(observer.tip()?, local.block.block_hash);
    assert_eq!(observer.chain.get_balances(), disk.get_balances());
    assert_eq!(
        observer.chain.get_sequence(&h.sender),
        disk.get_sequence(&h.sender)
    );
    assert_eq!(
        observer.chain.get_sequence(&h.receiver),
        disk.get_sequence(&h.receiver)
    );
    let total = h.opening.block.reward + h.payment.block.reward + local.block.reward;
    let sender_paid = if matches!(case, 1 | 2) { 5 } else { 0 };
    let receiver_paid = if case == 3 { 5 } else { 0 };
    let actual = Ledger {
        tip: n.tip()?,
        parent: local.block.metadata.previous_hash,
        height: disk.latest_block_height_u64(),
        sender: disk.get_balance(&h.sender),
        recipient: disk.get_balance(&h.receiver),
        third_wallet: disk.get_balance(&third),
        sender_sequence: disk.get_sequence(&h.sender),
        recipient_sequence: disk.get_sequence(&h.receiver),
        supply: disk.total_issued_micro(),
        rewards: disk.rewards_issued_micro(),
    };
    let reference = Ledger {
        tip: local.block.block_hash,
        parent: h.payment.block.block_hash,
        height: 3,
        sender: total - original.amount - sender_paid,
        recipient: original.amount - receiver_paid,
        third_wallet: sender_paid + receiver_paid,
        sender_sequence: 1 + u64::from(sender_paid > 0),
        recipient_sequence: u64::from(receiver_paid > 0),
        supply: total,
        rewards: total,
    };
    Ok(Comparison { actual, reference })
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
fn e2e_01_reward_only_child_tip() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.tip, result.reference.tip);
    Ok(())
}

#[test]
fn e2e_02_reward_only_child_parent() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.parent, result.reference.parent);
    Ok(())
}

#[test]
fn e2e_03_reward_only_child_height() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.height, result.reference.height);
    Ok(())
}

#[test]
fn e2e_04_reward_only_child_sender() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.sender, result.reference.sender);
    Ok(())
}

#[test]
fn e2e_05_reward_only_child_recipient() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.recipient, result.reference.recipient);
    Ok(())
}

#[test]
fn e2e_06_reward_only_child_third_wallet() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.third_wallet, result.reference.third_wallet);
    Ok(())
}

#[test]
fn e2e_07_reward_only_child_sender_sequence() -> TestResult {
    let result = observe(0)?;
    assert_eq!(
        result.actual.sender_sequence,
        result.reference.sender_sequence
    );
    Ok(())
}

#[test]
fn e2e_08_reward_only_child_recipient_sequence() -> TestResult {
    let result = observe(0)?;
    assert_eq!(
        result.actual.recipient_sequence,
        result.reference.recipient_sequence
    );
    Ok(())
}

#[test]
fn e2e_09_reward_only_child_supply() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.supply, result.reference.supply);
    Ok(())
}

#[test]
fn e2e_10_reward_only_child_rewards() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.rewards, result.reference.rewards);
    Ok(())
}

#[test]
fn e2e_11_queue_next_after_sync_tip() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.tip, result.reference.tip);
    Ok(())
}

#[test]
fn e2e_12_queue_next_after_sync_parent() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.parent, result.reference.parent);
    Ok(())
}

#[test]
fn e2e_13_queue_next_after_sync_height() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.height, result.reference.height);
    Ok(())
}

#[test]
fn e2e_14_queue_next_after_sync_sender() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.sender, result.reference.sender);
    Ok(())
}

#[test]
fn e2e_15_queue_next_after_sync_recipient() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.recipient, result.reference.recipient);
    Ok(())
}

#[test]
fn e2e_16_queue_next_after_sync_third_wallet() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.third_wallet, result.reference.third_wallet);
    Ok(())
}

#[test]
fn e2e_17_queue_next_after_sync_sender_sequence() -> TestResult {
    let result = observe(1)?;
    assert_eq!(
        result.actual.sender_sequence,
        result.reference.sender_sequence
    );
    Ok(())
}

#[test]
fn e2e_18_queue_next_after_sync_recipient_sequence() -> TestResult {
    let result = observe(1)?;
    assert_eq!(
        result.actual.recipient_sequence,
        result.reference.recipient_sequence
    );
    Ok(())
}

#[test]
fn e2e_19_queue_next_after_sync_supply() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.supply, result.reference.supply);
    Ok(())
}

#[test]
fn e2e_20_queue_next_after_sync_rewards() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.rewards, result.reference.rewards);
    Ok(())
}

#[test]
fn e2e_21_queue_next_before_sync_tip() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.tip, result.reference.tip);
    Ok(())
}

#[test]
fn e2e_22_queue_next_before_sync_parent() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.parent, result.reference.parent);
    Ok(())
}

#[test]
fn e2e_23_queue_next_before_sync_height() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.height, result.reference.height);
    Ok(())
}

#[test]
fn e2e_24_queue_next_before_sync_sender() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.sender, result.reference.sender);
    Ok(())
}

#[test]
fn e2e_25_queue_next_before_sync_recipient() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.recipient, result.reference.recipient);
    Ok(())
}

#[test]
fn e2e_26_queue_next_before_sync_third_wallet() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.third_wallet, result.reference.third_wallet);
    Ok(())
}

#[test]
fn e2e_27_queue_next_before_sync_sender_sequence() -> TestResult {
    let result = observe(2)?;
    assert_eq!(
        result.actual.sender_sequence,
        result.reference.sender_sequence
    );
    Ok(())
}

#[test]
fn e2e_28_queue_next_before_sync_recipient_sequence() -> TestResult {
    let result = observe(2)?;
    assert_eq!(
        result.actual.recipient_sequence,
        result.reference.recipient_sequence
    );
    Ok(())
}

#[test]
fn e2e_29_queue_next_before_sync_supply() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.supply, result.reference.supply);
    Ok(())
}

#[test]
fn e2e_30_queue_next_before_sync_rewards() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.rewards, result.reference.rewards);
    Ok(())
}

#[test]
fn e2e_31_recipient_spends_next_tip() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.tip, result.reference.tip);
    Ok(())
}

#[test]
fn e2e_32_recipient_spends_next_parent() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.parent, result.reference.parent);
    Ok(())
}

#[test]
fn e2e_33_recipient_spends_next_height() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.height, result.reference.height);
    Ok(())
}

#[test]
fn e2e_34_recipient_spends_next_sender() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.sender, result.reference.sender);
    Ok(())
}

#[test]
fn e2e_35_recipient_spends_next_recipient() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.recipient, result.reference.recipient);
    Ok(())
}

#[test]
fn e2e_36_recipient_spends_next_third_wallet() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.third_wallet, result.reference.third_wallet);
    Ok(())
}

#[test]
fn e2e_37_recipient_spends_next_sender_sequence() -> TestResult {
    let result = observe(3)?;
    assert_eq!(
        result.actual.sender_sequence,
        result.reference.sender_sequence
    );
    Ok(())
}

#[test]
fn e2e_38_recipient_spends_next_recipient_sequence() -> TestResult {
    let result = observe(3)?;
    assert_eq!(
        result.actual.recipient_sequence,
        result.reference.recipient_sequence
    );
    Ok(())
}

#[test]
fn e2e_39_recipient_spends_next_supply() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.supply, result.reference.supply);
    Ok(())
}

#[test]
fn e2e_40_recipient_spends_next_rewards() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.rewards, result.reference.rewards);
    Ok(())
}

#[test]
fn e2e_41_reject_resubmission_tip() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.tip, result.reference.tip);
    Ok(())
}

#[test]
fn e2e_42_reject_resubmission_parent() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.parent, result.reference.parent);
    Ok(())
}

#[test]
fn e2e_43_reject_resubmission_height() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.height, result.reference.height);
    Ok(())
}

#[test]
fn e2e_44_reject_resubmission_sender() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.sender, result.reference.sender);
    Ok(())
}

#[test]
fn e2e_45_reject_resubmission_recipient() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.recipient, result.reference.recipient);
    Ok(())
}

#[test]
fn e2e_46_reject_resubmission_third_wallet() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.third_wallet, result.reference.third_wallet);
    Ok(())
}

#[test]
fn e2e_47_reject_resubmission_sender_sequence() -> TestResult {
    let result = observe(4)?;
    assert_eq!(
        result.actual.sender_sequence,
        result.reference.sender_sequence
    );
    Ok(())
}

#[test]
fn e2e_48_reject_resubmission_recipient_sequence() -> TestResult {
    let result = observe(4)?;
    assert_eq!(
        result.actual.recipient_sequence,
        result.reference.recipient_sequence
    );
    Ok(())
}

#[test]
fn e2e_49_reject_resubmission_supply() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.supply, result.reference.supply);
    Ok(())
}

#[test]
fn e2e_50_reject_resubmission_rewards() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.rewards, result.reference.rewards);
    Ok(())
}
