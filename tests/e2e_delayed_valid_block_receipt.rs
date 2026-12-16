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

use remzar::blockchain::validation::{BlockchainValidation, FullBlockValidationContext};

fn verify_history(block: &Block, parent: &Block) -> TestResult {
    block.validate_with_parent(parent).map_err(fmt_err)?;
    let tm = TimeManager::new(TimeConfig::from_genesis_ts(GENESIS));
    BlockchainValidation::validate_block_timestamp_deterministic(
        &block.metadata,
        Some(parent.metadata.timestamp),
        &tm,
    )
    .map_err(fmt_err)
}

#[test]
fn e2e_01_opening_receipt_immediate() -> TestResult {
    let h = history()?;
    let block = &h.opening.block;
    let receipt = block.metadata.timestamp + 0;
    block.validate_against_now(receipt).map_err(fmt_err)?;
    verify_history(block, &genesis()?)?;

    Ok(())
}

#[test]
fn e2e_02_opening_receipt_within_primary_window() -> TestResult {
    let h = history()?;
    let block = &h.opening.block;
    let receipt = block.metadata.timestamp + 3;
    block.validate_against_now(receipt).map_err(fmt_err)?;
    verify_history(block, &genesis()?)?;

    Ok(())
}

#[test]
fn e2e_03_opening_receipt_one_window_later() -> TestResult {
    let h = history()?;
    let block = &h.opening.block;
    let receipt = block.metadata.timestamp + 9;
    block.validate_against_now(receipt).map_err(fmt_err)?;
    verify_history(block, &genesis()?)?;

    Ok(())
}

#[test]
fn e2e_04_opening_receipt_in_next_slot() -> TestResult {
    let h = history()?;
    let block = &h.opening.block;
    let receipt = block.metadata.timestamp + 20;
    block.validate_against_now(receipt).map_err(fmt_err)?;
    verify_history(block, &genesis()?)?;

    Ok(())
}

#[test]
fn e2e_05_opening_receipt_several_slots_later() -> TestResult {
    let h = history()?;
    let block = &h.opening.block;
    let receipt = block.metadata.timestamp + 101;
    block.validate_against_now(receipt).map_err(fmt_err)?;
    verify_history(block, &genesis()?)?;

    Ok(())
}

#[test]
fn e2e_06_opening_receipt_one_day_later() -> TestResult {
    let h = history()?;
    let block = &h.opening.block;
    let receipt = block.metadata.timestamp + 86400;
    block.validate_against_now(receipt).map_err(fmt_err)?;
    verify_history(block, &genesis()?)?;

    Ok(())
}

#[test]
fn e2e_07_opening_receipt_does_not_retimestamp_header() -> TestResult {
    let h = history()?;
    let block = &h.opening.block;
    let original = block.metadata.timestamp;
    block
        .validate_against_now(original + 3600)
        .map_err(fmt_err)?;
    assert_eq!(block.metadata.timestamp, original);

    Ok(())
}

#[test]
fn e2e_08_opening_receipt_does_not_change_hash() -> TestResult {
    let h = history()?;
    let block = &h.opening.block;
    let before = block.block_hash;
    block
        .validate_against_now(block.metadata.timestamp + 3600)
        .map_err(fmt_err)?;
    assert_eq!(block.hash_hex(), hex::encode(before));

    Ok(())
}

#[test]
fn e2e_09_opening_historical_round_is_derived_from_stored_timestamp() -> TestResult {
    let h = history()?;
    let block = &h.opening.block;
    let tm = TimeManager::new(TimeConfig::from_genesis_ts(GENESIS));
    let stored = block.metadata.timestamp;
    let round = tm
        .round_for_height_from_block_timestamp(block.metadata.index, stored)
        .map_err(fmt_err)?
        .0;
    assert!(tm.round_for_height_at_time(block.metadata.index, stored + 40) > round);
    verify_history(block, &genesis()?)?;

    Ok(())
}

#[test]
fn e2e_10_opening_missing_parent_timestamp_is_rejected() -> TestResult {
    let h = history()?;
    let block = &h.opening.block;
    let tm = TimeManager::new(TimeConfig::from_genesis_ts(GENESIS));
    assert!(
        BlockchainValidation::validate_block_timestamp_deterministic(&block.metadata, None, &tm)
            .is_err()
    );

    Ok(())
}

#[test]
fn e2e_11_opening_equal_parent_timestamp_is_rejected() -> TestResult {
    let h = history()?;
    let block = &h.opening.block;
    assert!(
        block
            .validate_with_parent_timestamp(block.metadata.timestamp)
            .is_err()
    );

    Ok(())
}

#[test]
fn e2e_12_opening_later_parent_timestamp_is_rejected() -> TestResult {
    let h = history()?;
    let block = &h.opening.block;
    assert!(
        block
            .validate_with_parent_timestamp(block.metadata.timestamp + 1)
            .is_err()
    );

    Ok(())
}

#[test]
fn e2e_13_opening_one_second_parent_gap_is_allowed() -> TestResult {
    let h = history()?;
    let block = &h.opening.block;
    block
        .validate_with_parent_timestamp(block.metadata.timestamp - 1)
        .map_err(fmt_err)?;

    Ok(())
}

#[test]
fn e2e_14_opening_wire_roundtrip_preserves_historical_decision() -> TestResult {
    let h = history()?;
    let block = &h.opening.block;
    let wire = block.serialize_for_storage().map_err(fmt_err)?;
    let decoded = Block::deserialize_from_storage(&wire).map_err(fmt_err)?;
    verify_history(&decoded, &genesis()?)?;
    assert_eq!(decoded.block_hash, block.block_hash);

    Ok(())
}

#[test]
fn e2e_15_opening_future_skew_boundary_is_inclusive() -> TestResult {
    let h = history()?;
    let block = &h.opening.block;
    let earliest = block.metadata.timestamp - Config::MAX_FUTURE_DRIFT_SECS;
    block.validate_against_now(earliest).map_err(fmt_err)?;

    Ok(())
}

#[test]
fn e2e_16_opening_future_skew_one_second_over_is_rejected() -> TestResult {
    let h = history()?;
    let block = &h.opening.block;
    let too_early = block.metadata.timestamp - Config::MAX_FUTURE_DRIFT_SECS - 1;
    assert!(block.validate_against_now(too_early).is_err());

    Ok(())
}

#[test]
fn e2e_17_opening_invalid_receipt_clock_is_reported() -> TestResult {
    let h = history()?;
    let block = &h.opening.block;
    assert!(block.validate_against_now(0).is_err());

    Ok(())
}

#[test]
fn e2e_18_payment_receipt_immediate() -> TestResult {
    let h = history()?;
    let block = &h.payment.block;
    let receipt = block.metadata.timestamp + 0;
    block.validate_against_now(receipt).map_err(fmt_err)?;
    verify_history(block, &h.opening.block)?;

    Ok(())
}

#[test]
fn e2e_19_payment_receipt_within_primary_window() -> TestResult {
    let h = history()?;
    let block = &h.payment.block;
    let receipt = block.metadata.timestamp + 3;
    block.validate_against_now(receipt).map_err(fmt_err)?;
    verify_history(block, &h.opening.block)?;

    Ok(())
}

#[test]
fn e2e_20_payment_receipt_one_window_later() -> TestResult {
    let h = history()?;
    let block = &h.payment.block;
    let receipt = block.metadata.timestamp + 9;
    block.validate_against_now(receipt).map_err(fmt_err)?;
    verify_history(block, &h.opening.block)?;

    Ok(())
}

#[test]
fn e2e_21_payment_receipt_in_next_slot() -> TestResult {
    let h = history()?;
    let block = &h.payment.block;
    let receipt = block.metadata.timestamp + 20;
    block.validate_against_now(receipt).map_err(fmt_err)?;
    verify_history(block, &h.opening.block)?;

    Ok(())
}

#[test]
fn e2e_22_payment_receipt_several_slots_later() -> TestResult {
    let h = history()?;
    let block = &h.payment.block;
    let receipt = block.metadata.timestamp + 101;
    block.validate_against_now(receipt).map_err(fmt_err)?;
    verify_history(block, &h.opening.block)?;

    Ok(())
}

#[test]
fn e2e_23_payment_receipt_one_day_later() -> TestResult {
    let h = history()?;
    let block = &h.payment.block;
    let receipt = block.metadata.timestamp + 86400;
    block.validate_against_now(receipt).map_err(fmt_err)?;
    verify_history(block, &h.opening.block)?;

    Ok(())
}

#[test]
fn e2e_24_payment_receipt_does_not_retimestamp_header() -> TestResult {
    let h = history()?;
    let block = &h.payment.block;
    let original = block.metadata.timestamp;
    block
        .validate_against_now(original + 3600)
        .map_err(fmt_err)?;
    assert_eq!(block.metadata.timestamp, original);

    Ok(())
}

#[test]
fn e2e_25_payment_receipt_does_not_change_hash() -> TestResult {
    let h = history()?;
    let block = &h.payment.block;
    let before = block.block_hash;
    block
        .validate_against_now(block.metadata.timestamp + 3600)
        .map_err(fmt_err)?;
    assert_eq!(block.hash_hex(), hex::encode(before));

    Ok(())
}

#[test]
fn e2e_26_payment_historical_round_is_derived_from_stored_timestamp() -> TestResult {
    let h = history()?;
    let block = &h.payment.block;
    let tm = TimeManager::new(TimeConfig::from_genesis_ts(GENESIS));
    let stored = block.metadata.timestamp;
    let round = tm
        .round_for_height_from_block_timestamp(block.metadata.index, stored)
        .map_err(fmt_err)?
        .0;
    assert!(tm.round_for_height_at_time(block.metadata.index, stored + 40) > round);
    verify_history(block, &h.opening.block)?;

    Ok(())
}

#[test]
fn e2e_27_payment_missing_parent_timestamp_is_rejected() -> TestResult {
    let h = history()?;
    let block = &h.payment.block;
    let tm = TimeManager::new(TimeConfig::from_genesis_ts(GENESIS));
    assert!(
        BlockchainValidation::validate_block_timestamp_deterministic(&block.metadata, None, &tm)
            .is_err()
    );

    Ok(())
}

#[test]
fn e2e_28_payment_equal_parent_timestamp_is_rejected() -> TestResult {
    let h = history()?;
    let block = &h.payment.block;
    assert!(
        block
            .validate_with_parent_timestamp(block.metadata.timestamp)
            .is_err()
    );

    Ok(())
}

#[test]
fn e2e_29_payment_later_parent_timestamp_is_rejected() -> TestResult {
    let h = history()?;
    let block = &h.payment.block;
    assert!(
        block
            .validate_with_parent_timestamp(block.metadata.timestamp + 1)
            .is_err()
    );

    Ok(())
}

#[test]
fn e2e_30_payment_one_second_parent_gap_is_allowed() -> TestResult {
    let h = history()?;
    let block = &h.payment.block;
    block
        .validate_with_parent_timestamp(block.metadata.timestamp - 1)
        .map_err(fmt_err)?;

    Ok(())
}

#[test]
fn e2e_31_payment_wire_roundtrip_preserves_historical_decision() -> TestResult {
    let h = history()?;
    let block = &h.payment.block;
    let wire = block.serialize_for_storage().map_err(fmt_err)?;
    let decoded = Block::deserialize_from_storage(&wire).map_err(fmt_err)?;
    verify_history(&decoded, &h.opening.block)?;
    assert_eq!(decoded.block_hash, block.block_hash);

    Ok(())
}

#[test]
fn e2e_32_payment_future_skew_boundary_is_inclusive() -> TestResult {
    let h = history()?;
    let block = &h.payment.block;
    let earliest = block.metadata.timestamp - Config::MAX_FUTURE_DRIFT_SECS;
    block.validate_against_now(earliest).map_err(fmt_err)?;

    Ok(())
}

#[test]
fn e2e_33_payment_future_skew_one_second_over_is_rejected() -> TestResult {
    let h = history()?;
    let block = &h.payment.block;
    let too_early = block.metadata.timestamp - Config::MAX_FUTURE_DRIFT_SECS - 1;
    assert!(block.validate_against_now(too_early).is_err());

    Ok(())
}

#[test]
fn e2e_34_payment_invalid_receipt_clock_is_reported() -> TestResult {
    let h = history()?;
    let block = &h.payment.block;
    assert!(block.validate_against_now(0).is_err());

    Ok(())
}

#[test]
fn e2e_35_wrong_branch_rejected_even_after_day() -> TestResult {
    let h = history()?;
    let mut wrong = h.opening.block.clone();
    wrong.block_hash = [11; 64];
    assert!(h.payment.block.validate_with_parent(&wrong).is_err());

    Ok(())
}

#[test]
fn e2e_36_grandparent_cannot_replace_parent() -> TestResult {
    let h = history()?;
    assert!(h.payment.block.validate_with_parent(&genesis()?).is_err());

    Ok(())
}

#[test]
fn e2e_37_child_cannot_validate_as_own_parent() -> TestResult {
    let h = history()?;
    assert!(
        h.payment
            .block
            .validate_with_parent(&h.payment.block)
            .is_err()
    );

    Ok(())
}

#[test]
fn e2e_38_genesis_uses_dedicated_parent_rule() -> TestResult {
    let h = history()?;
    assert!(genesis()?.validate_with_parent(&h.opening.block).is_err());

    Ok(())
}

#[test]
fn e2e_39_stale_stored_hash_rejected_before_parent_acceptance() -> TestResult {
    let h = history()?;
    let mut invalid = h.payment.block.clone();
    invalid.block_hash[0] ^= 1;
    let raw = postcard::to_allocvec(&invalid).map_err(fmt_err)?;
    let validate_stored = |bytes: &[u8]| {
        Block::deserialize_from_storage(bytes)?.validate_with_parent(&h.opening.block)
    };
    let original = h.payment.block.serialize_for_storage().map_err(fmt_err)?;
    validate_stored(&original).map_err(fmt_err)?;
    assert!(!invalid.verify_block_hash().map_err(fmt_err)?);
    assert!(
        validate_stored(&raw).is_err(),
        "stale hash survived parent validation"
    );

    Ok(())
}

#[test]
fn e2e_40_historical_proposer_independent_of_local_liveness() -> TestResult {
    let h = history()?;
    let mut node = Node::new(8)?;
    node.builder.set_registry(RegistryData::new());
    let block = &h.payment.block;
    let leader = schedule(
        &node,
        block.metadata.index,
        block.metadata.previous_hash,
        block.metadata.timestamp,
    )?;
    assert_eq!(leader, block.miner);

    Ok(())
}

#[test]
fn e2e_41_genesis_height_has_no_historical_proposer_round() -> TestResult {
    let h = history()?;
    let tm = TimeManager::new(TimeConfig::from_genesis_ts(GENESIS));
    assert!(
        tm.round_for_height_from_block_timestamp(0, h.opening.block.metadata.timestamp)
            .is_err()
    );

    Ok(())
}

#[test]
fn e2e_42_payment_proof_survives_delayed_storage_decode() -> TestResult {
    let h = history()?;
    let decoded =
        Block::deserialize_from_storage(&h.payment.block.serialize_for_storage().map_err(fmt_err)?)
            .map_err(fmt_err)?;
    assert_eq!(
        decoded
            .metadata
            .puzzle_commitment_bytes()
            .map_err(fmt_err)?,
        h.payment
            .block
            .metadata
            .puzzle_commitment_bytes()
            .map_err(fmt_err)?
    );

    Ok(())
}

#[test]
fn e2e_43_builder_guardian_signature_authenticates_payment_batch() -> TestResult {
    use remzar::cryptography::ml_dsa_65_004_guardian_signature::GuardianSignature;
    use remzar::utility::alpha_002_error_detection_system::ErrorDetection;

    let payment = &history()?.payment;
    let bytes = payment.batch.serialize().map_err(fmt_err)?;
    let received = TransactionBatch::deserialize(&bytes).map_err(fmt_err)?;
    let encoded = received
        .transactions
        .iter()
        .map(postcard::to_allocvec)
        .collect::<Result<Vec<_>, _>>()
        .map_err(fmt_err)?;
    let messages: Vec<&[u8]> = encoded.iter().map(Vec::as_slice).collect();
    let signature = &payment.block.metadata.guardian_signature;
    let (miner_key, _) = ml_dsa_65::KG::keygen_from_seed(&[1; 32]);
    let (other_key, _) = ml_dsa_65::KG::keygen_from_seed(&[7; 32]);

    GuardianSignature::verify_batch(&miner_key, &messages, signature).map_err(fmt_err)?;
    let wrong_signer = GuardianSignature::verify_batch(&other_key, &messages, signature);
    assert!(
        matches!(
            wrong_signer,
            Err(ErrorDetection::SignatureVerificationFailed { .. })
        ),
        "the received batch must authenticate only under the signing wallet's key"
    );
    Ok(())
}

#[test]
fn e2e_44_delayed_payment_rejects_substituted_transactions_at_merkle_check() -> TestResult {
    use remzar::utility::alpha_002_error_detection_system::ErrorDetection;

    let h = history()?;
    let payment = &h.payment.block;
    let node = Node::new(8)?;
    let (verify_key, _) = ml_dsa_65::KG::keygen_from_seed(&[1; 32]);
    let detection = DetectionSystem::new();
    payment
        .validate_against_now(payment.metadata.timestamp + 86_400)
        .map_err(fmt_err)?;
    verify_history(payment, &h.opening.block)?;
    assert_eq!(
        h.payment.batch.compute_merkle_root().map_err(fmt_err)?,
        payment.metadata.merkle_root
    );

    // Keep the payment header and batch envelope. Substitute only the transaction list.
    let mut substituted = h.payment.batch.clone();
    substituted
        .transactions
        .clone_from(&h.opening.batch.transactions);
    assert_ne!(
        substituted.compute_merkle_root().map_err(fmt_err)?,
        payment.metadata.merkle_root
    );
    let context = FullBlockValidationContext {
        verifying_key: &verify_key,
        previous_timestamp: Some(h.opening.block.metadata.timestamp),
        detection: &detection,
        validator_state: node.builder.validator_state(),
        committee_eligibility: node.builder.consensus().committee_eligibility(),
        tm: &node.clock,
    };
    match BlockchainValidation::validate_full_block(payment, &substituted, &context) {
        Err(ErrorDetection::ValidationError { message, .. })
            if message == "Merkle root mismatch for block batch" =>
        {
            Ok(())
        }
        other => Err(format!(
            "expected substituted batch to fail its Merkle check, got {other:?}"
        )),
    }
}

#[tokio::test]
async fn e2e_45_both_receivers_agree_on_tip() -> TestResult {
    let h = history()?;
    let mut a = Node::new(7)?;
    let mut b = Node::new(8)?;
    sync_from(&mut a, &[&h.opening, &h.payment]).await?;
    sync_from(&mut b, &[&h.opening, &h.payment]).await?;
    assert_eq!(a.tip()?, b.tip()?);

    Ok(())
}

#[tokio::test]
async fn e2e_46_both_receivers_agree_on_balances() -> TestResult {
    let h = history()?;
    let mut a = Node::new(7)?;
    let mut b = Node::new(8)?;
    sync_from(&mut a, &[&h.opening, &h.payment]).await?;
    sync_from(&mut b, &[&h.opening, &h.payment]).await?;
    assert_eq!(a.chain.get_balances(), b.chain.get_balances());
    assert_eq!(b.chain.get_balance(&h.receiver), 73);

    Ok(())
}

#[tokio::test]
async fn e2e_47_both_receivers_agree_on_sequence() -> TestResult {
    let h = history()?;
    let mut a = Node::new(7)?;
    let mut b = Node::new(8)?;
    sync_from(&mut a, &[&h.opening, &h.payment]).await?;
    sync_from(&mut b, &[&h.opening, &h.payment]).await?;
    assert_eq!(a.chain.get_sequence(&h.sender), 1);
    assert_eq!(b.chain.get_sequence(&h.sender), 1);

    Ok(())
}

#[tokio::test]
async fn e2e_48_both_receivers_agree_on_issued_supply() -> TestResult {
    let h = history()?;
    let mut a = Node::new(7)?;
    let mut b = Node::new(8)?;
    sync_from(&mut a, &[&h.opening, &h.payment]).await?;
    sync_from(&mut b, &[&h.opening, &h.payment]).await?;
    assert_eq!(a.chain.total_issued_micro(), b.chain.total_issued_micro());
    assert_eq!(
        b.chain.total_issued_micro(),
        h.opening.block.reward + h.payment.block.reward
    );

    Ok(())
}

#[tokio::test]
async fn e2e_49_both_receivers_persist_identical_batch() -> TestResult {
    let h = history()?;
    let mut a = Node::new(7)?;
    let mut b = Node::new(8)?;
    sync_from(&mut a, &[&h.opening, &h.payment]).await?;
    sync_from(&mut b, &[&h.opening, &h.payment]).await?;
    assert_eq!(
        a.db.get_batch_bytes_by_index(2).map_err(fmt_err)?,
        b.db.get_batch_bytes_by_index(2).map_err(fmt_err)?
    );

    Ok(())
}

#[tokio::test]
async fn e2e_50_one_receiver_before_slot_close_and_one_after() -> TestResult {
    let mut producer = Node::new(1)?;
    let mut early = Node::new(7)?;
    let mut late = Node::new(8)?;
    let p = mint(&mut producer, false)?;
    let slot = producer.clock.current_slot(p.block.metadata.timestamp);
    let close = producer
        .clock
        .slot_start_unix_checked(slot + 1)
        .map_err(fmt_err)?;
    sync_from(&mut early, &[&p]).await?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(fmt_err)?;
    assert!(
        now.as_secs() < close,
        "prompt receiver missed its control window"
    );
    tokio::time::sleep(Duration::from_secs(close + 1).saturating_sub(now)).await;
    assert!(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(fmt_err)?
            .as_secs()
            >= close
    );
    sync_from(&mut late, &[&p]).await?;
    assert_eq!(early.tip()?, late.tip()?);
    assert_eq!(
        early.chain.total_issued_micro(),
        late.chain.total_issued_micro()
    );

    Ok(())
}
