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
        Ok::<(), String>(())
    }).await.map_err(|_| "loopback sync timed out".to_owned())?
}

use remzar::blockchain::transaction_004_tx_kind::TxKind;

async fn receiver_at(h: &History, height: u64) -> TestResult<Node> {
    let mut receiver = Node::new(8)?;
    let packets = [&h.opening, &h.payment];
    sync_from(&mut receiver, &packets[..height as usize]).await?;
    Ok(receiver)
}

fn transfer(batch: &TransactionBatch) -> TestResult<&Transaction> {
    batch
        .transactions
        .iter()
        .find_map(|kind| match kind {
            TxKind::Transfer(tx) => Some(tx),
            _ => None,
        })
        .ok_or_else(|| "missing signed transfer".to_owned())
}

#[tokio::test]
async fn e2e_01_funding_sync_tip_height() -> TestResult {
    let h = history()?;
    let remote = receiver_at(h, 1).await?;
    assert_eq!(remote.db.get_tip_height().map_err(fmt_err)?, 1);

    Ok(())
}

#[tokio::test]
async fn e2e_02_funding_sync_tip_hash() -> TestResult {
    let h = history()?;
    let remote = receiver_at(h, 1).await?;
    assert_eq!(remote.tip()?, h.opening.block.block_hash);

    Ok(())
}

#[tokio::test]
async fn e2e_03_funding_sync_applied_height() -> TestResult {
    let h = history()?;
    let remote = receiver_at(h, 1).await?;
    assert_eq!(remote.db.get_addr_index_height().map_err(fmt_err)?, 1);

    Ok(())
}

#[tokio::test]
async fn e2e_04_funding_sync_recipient_balance() -> TestResult {
    let h = history()?;
    let remote = receiver_at(h, 1).await?;
    assert_eq!(remote.chain.get_balance(&h.receiver), 0);

    Ok(())
}

#[tokio::test]
async fn e2e_05_funding_sync_sender_balance() -> TestResult {
    let h = history()?;
    let remote = receiver_at(h, 1).await?;
    assert_eq!(remote.chain.get_balance(&h.sender), h.opening.block.reward);

    Ok(())
}

#[tokio::test]
async fn e2e_06_funding_sync_sender_next_sequence() -> TestResult {
    let h = history()?;
    let remote = receiver_at(h, 1).await?;
    assert_eq!(remote.chain.get_sequence(&h.sender), 0);

    Ok(())
}

#[tokio::test]
async fn e2e_07_funding_sync_issued_supply() -> TestResult {
    let h = history()?;
    let remote = receiver_at(h, 1).await?;
    assert_eq!(remote.chain.total_issued_micro(), h.opening.block.reward);

    Ok(())
}

#[tokio::test]
async fn e2e_08_funding_sync_reward_accounting() -> TestResult {
    let h = history()?;
    let remote = receiver_at(h, 1).await?;
    assert_eq!(remote.chain.rewards_issued_micro(), h.opening.block.reward);

    Ok(())
}

#[tokio::test]
async fn e2e_09_funding_sync_durable_block_by_hash() -> TestResult {
    let h = history()?;
    let remote = receiver_at(h, 1).await?;
    let block = remote
        .db
        .get_block_by_hash(&h.opening.block.block_hash)
        .ok_or("hash index missing")?;
    assert_eq!(block.metadata.index, 1);
    assert_eq!(
        block.serialize_for_storage().map_err(fmt_err)?,
        h.opening.block.serialize_for_storage().map_err(fmt_err)?
    );

    Ok(())
}

#[tokio::test]
async fn e2e_10_funding_sync_durable_batch_bytes() -> TestResult {
    let h = history()?;
    let remote = receiver_at(h, 1).await?;
    let bytes = remote
        .db
        .get_batch_bytes_by_index(1)
        .map_err(fmt_err)?
        .ok_or("batch missing")?;
    assert_eq!(bytes, h.opening.batch.serialize().map_err(fmt_err)?);

    Ok(())
}

#[tokio::test]
async fn e2e_11_funding_sync_no_unrequested_child() -> TestResult {
    let h = history()?;
    let remote = receiver_at(h, 1).await?;
    assert!(remote.db.get_block_by_index(2).map_err(fmt_err)?.is_none());

    Ok(())
}

#[tokio::test]
async fn e2e_12_funding_sync_persisted_ledger() -> TestResult {
    let h = history()?;
    let remote = receiver_at(h, 1).await?;
    let stored = remote.db.load_state().map_err(fmt_err)?;
    assert_eq!(stored.get_balances(), remote.chain.get_balances());
    assert_eq!(
        stored.get_sequence(&h.sender),
        remote.chain.get_sequence(&h.sender)
    );

    Ok(())
}

#[tokio::test]
async fn e2e_13_funding_sync_merkle_commitment() -> TestResult {
    let h = history()?;
    let remote = receiver_at(h, 1).await?;
    let bytes = remote
        .db
        .get_batch_bytes_by_index(1)
        .map_err(fmt_err)?
        .ok_or("batch missing")?;
    let batch = TransactionBatch::deserialize(&bytes).map_err(fmt_err)?;
    assert_eq!(
        batch.compute_merkle_root().map_err(fmt_err)?,
        h.opening.block.metadata.merkle_root
    );

    Ok(())
}

#[tokio::test]
async fn e2e_14_funding_sync_parent_link() -> TestResult {
    let h = history()?;
    let remote = receiver_at(h, 1).await?;
    let block = remote
        .db
        .get_block_by_index(1)
        .map_err(fmt_err)?
        .ok_or("child missing")?;
    let parent = remote
        .db
        .get_block_by_index(0)
        .map_err(fmt_err)?
        .ok_or("parent missing")?;
    block.validate_with_parent(&parent).map_err(fmt_err)?;

    Ok(())
}

#[tokio::test]
async fn e2e_15_funding_sync_supply_equals_sum_of_balances() -> TestResult {
    let h = history()?;
    let remote = receiver_at(h, 1).await?;
    assert_eq!(
        remote.chain.get_balances().values().copied().sum::<u64>(),
        remote.chain.total_issued_micro()
    );

    Ok(())
}

#[tokio::test]
async fn e2e_16_spend_sync_tip_height() -> TestResult {
    let h = history()?;
    let remote = receiver_at(h, 2).await?;
    assert_eq!(remote.db.get_tip_height().map_err(fmt_err)?, 2);

    Ok(())
}

#[tokio::test]
async fn e2e_17_spend_sync_tip_hash() -> TestResult {
    let h = history()?;
    let remote = receiver_at(h, 2).await?;
    assert_eq!(remote.tip()?, h.payment.block.block_hash);

    Ok(())
}

#[tokio::test]
async fn e2e_18_spend_sync_applied_height() -> TestResult {
    let h = history()?;
    let remote = receiver_at(h, 2).await?;
    assert_eq!(remote.db.get_addr_index_height().map_err(fmt_err)?, 2);

    Ok(())
}

#[tokio::test]
async fn e2e_19_spend_sync_recipient_balance() -> TestResult {
    let h = history()?;
    let remote = receiver_at(h, 2).await?;
    assert_eq!(remote.chain.get_balance(&h.receiver), 73);

    Ok(())
}

#[tokio::test]
async fn e2e_20_spend_sync_sender_balance() -> TestResult {
    let h = history()?;
    let remote = receiver_at(h, 2).await?;
    assert_eq!(
        remote.chain.get_balance(&h.sender),
        h.opening.block.reward + h.payment.block.reward - 73
    );

    Ok(())
}

#[tokio::test]
async fn e2e_21_spend_sync_sender_next_sequence() -> TestResult {
    let h = history()?;
    let remote = receiver_at(h, 2).await?;
    assert_eq!(remote.chain.get_sequence(&h.sender), 1);

    Ok(())
}

#[tokio::test]
async fn e2e_22_spend_sync_issued_supply() -> TestResult {
    let h = history()?;
    let remote = receiver_at(h, 2).await?;
    assert_eq!(
        remote.chain.total_issued_micro(),
        h.opening.block.reward + h.payment.block.reward
    );

    Ok(())
}

#[tokio::test]
async fn e2e_23_spend_sync_reward_accounting() -> TestResult {
    let h = history()?;
    let remote = receiver_at(h, 2).await?;
    assert_eq!(
        remote.chain.rewards_issued_micro(),
        h.opening.block.reward + h.payment.block.reward
    );

    Ok(())
}

#[tokio::test]
async fn e2e_24_spend_sync_durable_block_by_hash() -> TestResult {
    let h = history()?;
    let remote = receiver_at(h, 2).await?;
    let block = remote
        .db
        .get_block_by_hash(&h.payment.block.block_hash)
        .ok_or("hash index missing")?;
    assert_eq!(block.metadata.index, 2);
    assert_eq!(
        block.serialize_for_storage().map_err(fmt_err)?,
        h.payment.block.serialize_for_storage().map_err(fmt_err)?
    );

    Ok(())
}

#[tokio::test]
async fn e2e_25_spend_sync_durable_batch_bytes() -> TestResult {
    let h = history()?;
    let remote = receiver_at(h, 2).await?;
    let bytes = remote
        .db
        .get_batch_bytes_by_index(2)
        .map_err(fmt_err)?
        .ok_or("batch missing")?;
    assert_eq!(bytes, h.payment.batch.serialize().map_err(fmt_err)?);

    Ok(())
}

#[tokio::test]
async fn e2e_26_spend_sync_no_unrequested_child() -> TestResult {
    let h = history()?;
    let remote = receiver_at(h, 2).await?;
    assert!(remote.db.get_block_by_index(3).map_err(fmt_err)?.is_none());

    Ok(())
}

#[tokio::test]
async fn e2e_27_spend_sync_persisted_ledger() -> TestResult {
    let h = history()?;
    let remote = receiver_at(h, 2).await?;
    let stored = remote.db.load_state().map_err(fmt_err)?;
    assert_eq!(stored.get_balances(), remote.chain.get_balances());
    assert_eq!(
        stored.get_sequence(&h.sender),
        remote.chain.get_sequence(&h.sender)
    );

    Ok(())
}

#[tokio::test]
async fn e2e_28_spend_sync_merkle_commitment() -> TestResult {
    let h = history()?;
    let remote = receiver_at(h, 2).await?;
    let bytes = remote
        .db
        .get_batch_bytes_by_index(2)
        .map_err(fmt_err)?
        .ok_or("batch missing")?;
    let batch = TransactionBatch::deserialize(&bytes).map_err(fmt_err)?;
    assert_eq!(
        batch.compute_merkle_root().map_err(fmt_err)?,
        h.payment.block.metadata.merkle_root
    );

    Ok(())
}

#[tokio::test]
async fn e2e_29_spend_sync_parent_link() -> TestResult {
    let h = history()?;
    let remote = receiver_at(h, 2).await?;
    let block = remote
        .db
        .get_block_by_index(2)
        .map_err(fmt_err)?
        .ok_or("child missing")?;
    let parent = remote
        .db
        .get_block_by_index(1)
        .map_err(fmt_err)?
        .ok_or("parent missing")?;
    block.validate_with_parent(&parent).map_err(fmt_err)?;

    Ok(())
}

#[tokio::test]
async fn e2e_30_spend_sync_supply_equals_sum_of_balances() -> TestResult {
    let h = history()?;
    let remote = receiver_at(h, 2).await?;
    assert_eq!(
        remote.chain.get_balances().values().copied().sum::<u64>(),
        remote.chain.total_issued_micro()
    );

    Ok(())
}

#[test]
fn e2e_31_transfer_signature_verifies() -> TestResult {
    let h = history()?;
    let tx = transfer(&h.payment.batch)?;
    tx.validate().map_err(fmt_err)?;

    Ok(())
}

#[test]
fn e2e_32_signed_sender_matches_funded_wallet() -> TestResult {
    let h = history()?;
    let tx = transfer(&h.payment.batch)?;
    assert_eq!(tx.sender.as_slice(), h.sender.as_bytes());

    Ok(())
}

#[test]
fn e2e_33_signed_receiver_matches_credited_wallet() -> TestResult {
    let h = history()?;
    let tx = transfer(&h.payment.batch)?;
    assert_eq!(tx.receiver.as_slice(), h.receiver.as_bytes());

    Ok(())
}

#[test]
fn e2e_34_first_spend_uses_sequence_zero() -> TestResult {
    let h = history()?;
    let tx = transfer(&h.payment.batch)?;
    assert_eq!(tx.sequence, 0);

    Ok(())
}

#[test]
fn e2e_35_signed_amount_matches_credit() -> TestResult {
    let h = history()?;
    let tx = transfer(&h.payment.batch)?;
    assert_eq!(tx.amount, 73);

    Ok(())
}

#[test]
fn e2e_36_wire_round_trip_preserves_transfer_id() -> TestResult {
    let h = history()?;
    let tx = transfer(&h.payment.batch)?;
    let raw = tx.serialize().map_err(fmt_err)?;
    let decoded = Transaction::deserialize(&raw).map_err(fmt_err)?;
    assert_eq!(decoded.id().map_err(fmt_err)?, tx.id().map_err(fmt_err)?);

    Ok(())
}

#[test]
fn e2e_37_changing_amount_invalidates_signature() -> TestResult {
    let h = history()?;
    let tx = transfer(&h.payment.batch)?;
    let mut altered = tx.clone();
    altered.amount += 1;
    assert!(altered.validate().is_err());

    Ok(())
}

#[test]
fn e2e_38_changing_sequence_invalidates_signature() -> TestResult {
    let h = history()?;
    let tx = transfer(&h.payment.batch)?;
    let mut altered = tx.clone();
    altered.sequence += 1;
    assert!(altered.validate().is_err());

    Ok(())
}

#[test]
fn e2e_39_reward_block_precedes_transfer() -> TestResult {
    let h = history()?;
    assert!(h.opening.block.metadata.timestamp < h.payment.block.metadata.timestamp);

    Ok(())
}

#[test]
fn e2e_40_reward_is_sufficient_before_spending() -> TestResult {
    let h = history()?;
    let tx = transfer(&h.payment.batch)?;
    assert!(h.opening.block.reward >= tx.amount);

    Ok(())
}

#[test]
fn e2e_41_puzzle_commits_to_funded_parent() -> TestResult {
    let h = history()?;
    let proof = h
        .payment
        .block
        .metadata
        .puzzle_proof
        .as_ref()
        .ok_or("proof missing")?;
    assert_eq!(proof.prev_block_hash, h.opening.block.block_hash);

    Ok(())
}

#[test]
fn e2e_42_reward_and_payment_share_mint_height() -> TestResult {
    let h = history()?;
    assert_eq!(h.payment.batch.index, h.payment.block.metadata.index);

    Ok(())
}

#[test]
fn e2e_43_batch_timestamp_matches_block() -> TestResult {
    let h = history()?;
    assert_eq!(
        h.payment.batch.timestamp,
        h.payment.block.metadata.timestamp
    );

    Ok(())
}

#[test]
fn e2e_44_payment_batch_contains_one_spend() -> TestResult {
    let h = history()?;
    assert_eq!(
        h.payment
            .batch
            .transactions
            .iter()
            .filter(|t| matches!(t, TxKind::Transfer(_)))
            .count(),
        1
    );

    Ok(())
}

#[test]
fn e2e_45_opening_batch_has_no_spend() -> TestResult {
    let h = history()?;
    assert!(transfer(&h.opening.batch).is_err());

    Ok(())
}

#[tokio::test]
async fn e2e_46_restart_preserves_transfer_sequence() -> TestResult {
    let h = history()?;
    let remote = receiver_at(h, 2).await?;
    let mut replayed = AccountModelTree::with_manager((*remote.db).clone());
    replayed.reload_from_db_to_height(2).map_err(fmt_err)?;
    assert_eq!(replayed.get_sequence(&h.sender), 1);

    Ok(())
}

#[tokio::test]
async fn e2e_47_restart_preserves_both_balances() -> TestResult {
    let h = history()?;
    let remote = receiver_at(h, 2).await?;
    let mut replayed = AccountModelTree::with_manager((*remote.db).clone());
    replayed.reload_from_db_to_height(2).map_err(fmt_err)?;
    assert_eq!(replayed.get_balance(&h.receiver), 73);
    assert_eq!(
        replayed.get_balance(&h.sender),
        remote.chain.get_balance(&h.sender)
    );

    Ok(())
}

#[tokio::test]
async fn e2e_48_restart_preserves_issuance() -> TestResult {
    let h = history()?;
    let remote = receiver_at(h, 2).await?;
    let mut replayed = AccountModelTree::with_manager((*remote.db).clone());
    replayed.reload_from_db_to_height(2).map_err(fmt_err)?;
    assert_eq!(
        replayed.total_issued_micro(),
        h.opening.block.reward + h.payment.block.reward
    );

    Ok(())
}

#[tokio::test]
async fn e2e_49_two_receivers_converge_on_identical_committed_state() -> TestResult {
    let h = history()?;
    let a = receiver_at(h, 2).await?;
    let b = receiver_at(h, 2).await?;
    assert_eq!(a.tip()?, b.tip()?);
    assert_eq!(a.chain.get_balances(), b.chain.get_balances());
    assert_eq!(
        a.chain.get_sequence(&h.sender),
        b.chain.get_sequence(&h.sender)
    );

    Ok(())
}

#[tokio::test]
async fn e2e_50_catchup_resumes_from_funding_checkpoint() -> TestResult {
    let h = history()?;
    let mut remote = receiver_at(h, 1).await?;
    assert_eq!(remote.chain.get_sequence(&h.sender), 0);
    sync_from(&mut remote, &[&h.payment]).await?;
    assert_eq!(remote.chain.get_balance(&h.receiver), 73);
    assert_eq!(remote.chain.get_sequence(&h.sender), 1);

    Ok(())
}
