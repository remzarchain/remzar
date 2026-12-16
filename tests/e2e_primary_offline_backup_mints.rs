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
        transaction_005_tx_account_tree::AccountModelTree,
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
    sync::Arc,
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
            .with_swarm_config(|cfg| cfg.with_idle_connection_timeout(Duration::from_secs(120)))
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

use remzar::consensus::por_007_leader_schedule::{CommitteeSnapshot, LeaderTrace};

fn committee(size: u8) -> TestResult<Node> {
    let mut node = Node::new(1)?;
    for seed in 2..=size {
        node.builder
            .validator_state_mut()
            .seed_genesis_founder(&identity(seed).0, GENESIS)
            .map_err(fmt_err)?;
    }
    Ok(node)
}

fn view(node: &Node) -> TestResult<CommitteeSnapshot> {
    LeaderSchedule::committee_snapshot(
        node.builder.validator_state(),
        node.builder.consensus().committee_eligibility(),
        &node.clock,
        node.tip()?,
        1,
    )
    .map_err(fmt_err)
}

fn trace(node: &Node, time: u64) -> TestResult<LeaderTrace> {
    LeaderSchedule::trace_for_timestamp(
        node.builder.validator_state(),
        node.builder.consensus().committee_eligibility(),
        &node.clock,
        node.tip()?,
        1,
        time,
    )
    .map_err(fmt_err)
}

fn authorize(node: &Node, round: u64, proposer: &str) -> bool {
    LeaderSchedule::validate_proposer_for_round(
        node.builder.validator_state(),
        node.builder.consensus().committee_eligibility(),
        &node.clock,
        node.tip().expect("fixture parent"),
        1,
        round,
        proposer,
    )
    .is_ok()
}

#[test]
fn e2e_01_primary_and_first_backup_are_distinct_with_2_validators() -> TestResult {
    let node = committee(2)?;
    let snapshot = view(&node)?;
    let order = LeaderSchedule::ordered_validators_for_round(&snapshot, 0).map_err(fmt_err)?;
    assert_ne!(order[0], order[1]);

    Ok(())
}

#[test]
fn e2e_02_every_validator_gets_one_turn_before_repeat_with_2_validators() -> TestResult {
    let node = committee(2)?;
    let snapshot = view(&node)?;
    let mut turns = std::collections::BTreeSet::new();
    for round in 0..snapshot.len() as u64 {
        let decision = LeaderSchedule::leader_for_round(&snapshot, round).map_err(fmt_err)?;
        assert!(turns.insert(decision.leader));
    }
    assert_eq!(turns.into_iter().collect::<Vec<_>>(), snapshot.validators);

    Ok(())
}

#[test]
fn e2e_03_backup_cannot_publish_in_primary_window_with_2_validators() -> TestResult {
    let node = committee(2)?;
    let snapshot = view(&node)?;
    let order = LeaderSchedule::ordered_validators_for_round(&snapshot, 0).map_err(fmt_err)?;
    assert!(!authorize(&node, 0, &order[1]));
    assert!(authorize(&node, 1, &order[1]));

    Ok(())
}

#[test]
fn e2e_04_offline_primary_cannot_claim_backup_turn_with_2_validators() -> TestResult {
    let node = committee(2)?;
    let snapshot = view(&node)?;
    let order = LeaderSchedule::ordered_validators_for_round(&snapshot, 0).map_err(fmt_err)?;
    assert!(authorize(&node, 0, &order[0]));
    assert!(!authorize(&node, 1, &order[0]));

    Ok(())
}

#[test]
fn e2e_05_cyclic_order_returns_after_full_committee_with_2_validators() -> TestResult {
    let node = committee(2)?;
    let snapshot = view(&node)?;
    let order = LeaderSchedule::ordered_validators_for_round(&snapshot, 0).map_err(fmt_err)?;
    assert_eq!(
        LeaderSchedule::ordered_validators_for_round(&snapshot, snapshot.len() as u64)
            .map_err(fmt_err)?,
        order
    );

    Ok(())
}

#[test]
fn e2e_06_primary_and_first_backup_are_distinct_with_3_validators() -> TestResult {
    let node = committee(3)?;
    let snapshot = view(&node)?;
    let order = LeaderSchedule::ordered_validators_for_round(&snapshot, 0).map_err(fmt_err)?;
    assert_ne!(order[0], order[1]);

    Ok(())
}

#[test]
fn e2e_07_every_validator_gets_one_turn_before_repeat_with_3_validators() -> TestResult {
    let node = committee(3)?;
    let snapshot = view(&node)?;
    let mut turns = std::collections::BTreeSet::new();
    for round in 0..snapshot.len() as u64 {
        let decision = LeaderSchedule::leader_for_round(&snapshot, round).map_err(fmt_err)?;
        assert!(turns.insert(decision.leader));
    }
    assert_eq!(turns.into_iter().collect::<Vec<_>>(), snapshot.validators);

    Ok(())
}

#[test]
fn e2e_08_backup_cannot_publish_in_primary_window_with_3_validators() -> TestResult {
    let node = committee(3)?;
    let snapshot = view(&node)?;
    let order = LeaderSchedule::ordered_validators_for_round(&snapshot, 0).map_err(fmt_err)?;
    assert!(!authorize(&node, 0, &order[1]));
    assert!(authorize(&node, 1, &order[1]));

    Ok(())
}

#[test]
fn e2e_09_offline_primary_cannot_claim_backup_turn_with_3_validators() -> TestResult {
    let node = committee(3)?;
    let snapshot = view(&node)?;
    let order = LeaderSchedule::ordered_validators_for_round(&snapshot, 0).map_err(fmt_err)?;
    assert!(authorize(&node, 0, &order[0]));
    assert!(!authorize(&node, 1, &order[0]));

    Ok(())
}

#[test]
fn e2e_10_cyclic_order_returns_after_full_committee_with_3_validators() -> TestResult {
    let node = committee(3)?;
    let snapshot = view(&node)?;
    let order = LeaderSchedule::ordered_validators_for_round(&snapshot, 0).map_err(fmt_err)?;
    assert_eq!(
        LeaderSchedule::ordered_validators_for_round(&snapshot, snapshot.len() as u64)
            .map_err(fmt_err)?,
        order
    );

    Ok(())
}

#[test]
fn e2e_11_primary_and_first_backup_are_distinct_with_4_validators() -> TestResult {
    let node = committee(4)?;
    let snapshot = view(&node)?;
    let order = LeaderSchedule::ordered_validators_for_round(&snapshot, 0).map_err(fmt_err)?;
    assert_ne!(order[0], order[1]);

    Ok(())
}

#[test]
fn e2e_12_every_validator_gets_one_turn_before_repeat_with_4_validators() -> TestResult {
    let node = committee(4)?;
    let snapshot = view(&node)?;
    let mut turns = std::collections::BTreeSet::new();
    for round in 0..snapshot.len() as u64 {
        let decision = LeaderSchedule::leader_for_round(&snapshot, round).map_err(fmt_err)?;
        assert!(turns.insert(decision.leader));
    }
    assert_eq!(turns.into_iter().collect::<Vec<_>>(), snapshot.validators);

    Ok(())
}

#[test]
fn e2e_13_backup_cannot_publish_in_primary_window_with_4_validators() -> TestResult {
    let node = committee(4)?;
    let snapshot = view(&node)?;
    let order = LeaderSchedule::ordered_validators_for_round(&snapshot, 0).map_err(fmt_err)?;
    assert!(!authorize(&node, 0, &order[1]));
    assert!(authorize(&node, 1, &order[1]));

    Ok(())
}

#[test]
fn e2e_14_offline_primary_cannot_claim_backup_turn_with_4_validators() -> TestResult {
    let node = committee(4)?;
    let snapshot = view(&node)?;
    let order = LeaderSchedule::ordered_validators_for_round(&snapshot, 0).map_err(fmt_err)?;
    assert!(authorize(&node, 0, &order[0]));
    assert!(!authorize(&node, 1, &order[0]));

    Ok(())
}

#[test]
fn e2e_15_cyclic_order_returns_after_full_committee_with_4_validators() -> TestResult {
    let node = committee(4)?;
    let snapshot = view(&node)?;
    let order = LeaderSchedule::ordered_validators_for_round(&snapshot, 0).map_err(fmt_err)?;
    assert_eq!(
        LeaderSchedule::ordered_validators_for_round(&snapshot, snapshot.len() as u64)
            .map_err(fmt_err)?,
        order
    );

    Ok(())
}

#[test]
fn e2e_16_primary_and_first_backup_are_distinct_with_5_validators() -> TestResult {
    let node = committee(5)?;
    let snapshot = view(&node)?;
    let order = LeaderSchedule::ordered_validators_for_round(&snapshot, 0).map_err(fmt_err)?;
    assert_ne!(order[0], order[1]);

    Ok(())
}

#[test]
fn e2e_17_every_validator_gets_one_turn_before_repeat_with_5_validators() -> TestResult {
    let node = committee(5)?;
    let snapshot = view(&node)?;
    let mut turns = std::collections::BTreeSet::new();
    for round in 0..snapshot.len() as u64 {
        let decision = LeaderSchedule::leader_for_round(&snapshot, round).map_err(fmt_err)?;
        assert!(turns.insert(decision.leader));
    }
    assert_eq!(turns.into_iter().collect::<Vec<_>>(), snapshot.validators);

    Ok(())
}

#[test]
fn e2e_18_backup_cannot_publish_in_primary_window_with_5_validators() -> TestResult {
    let node = committee(5)?;
    let snapshot = view(&node)?;
    let order = LeaderSchedule::ordered_validators_for_round(&snapshot, 0).map_err(fmt_err)?;
    assert!(!authorize(&node, 0, &order[1]));
    assert!(authorize(&node, 1, &order[1]));

    Ok(())
}

#[test]
fn e2e_19_offline_primary_cannot_claim_backup_turn_with_5_validators() -> TestResult {
    let node = committee(5)?;
    let snapshot = view(&node)?;
    let order = LeaderSchedule::ordered_validators_for_round(&snapshot, 0).map_err(fmt_err)?;
    assert!(authorize(&node, 0, &order[0]));
    assert!(!authorize(&node, 1, &order[0]));

    Ok(())
}

#[test]
fn e2e_20_cyclic_order_returns_after_full_committee_with_5_validators() -> TestResult {
    let node = committee(5)?;
    let snapshot = view(&node)?;
    let order = LeaderSchedule::ordered_validators_for_round(&snapshot, 0).map_err(fmt_err)?;
    assert_eq!(
        LeaderSchedule::ordered_validators_for_round(&snapshot, snapshot.len() as u64)
            .map_err(fmt_err)?,
        order
    );

    Ok(())
}

#[test]
fn e2e_21_height_start_resolves_canonical_turn() -> TestResult {
    let node = committee(3)?;
    let observed = trace(&node, GENESIS + 0)?;
    let expected = LeaderSchedule::leader_for_round(&view(&node)?, 0).map_err(fmt_err)?;
    assert_eq!(observed.decision.round, 0);
    assert_eq!(observed.decision.leader, expected.leader);

    Ok(())
}

#[test]
fn e2e_22_last_primary_second_resolves_canonical_turn() -> TestResult {
    let node = committee(3)?;
    let observed = trace(&node, GENESIS + 8)?;
    let expected = LeaderSchedule::leader_for_round(&view(&node)?, 0).map_err(fmt_err)?;
    assert_eq!(observed.decision.round, 0);
    assert_eq!(observed.decision.leader, expected.leader);

    Ok(())
}

#[test]
fn e2e_23_first_backup_second_resolves_canonical_turn() -> TestResult {
    let node = committee(3)?;
    let observed = trace(&node, GENESIS + 9)?;
    let expected = LeaderSchedule::leader_for_round(&view(&node)?, 1).map_err(fmt_err)?;
    assert_eq!(observed.decision.round, 1);
    assert_eq!(observed.decision.leader, expected.leader);

    Ok(())
}

#[test]
fn e2e_24_last_publishable_backup_second_resolves_canonical_turn() -> TestResult {
    let node = committee(3)?;
    let observed = trace(&node, GENESIS + 17)?;
    let expected = LeaderSchedule::leader_for_round(&view(&node)?, 1).map_err(fmt_err)?;
    assert_eq!(observed.decision.round, 1);
    assert_eq!(observed.decision.leader, expected.leader);

    Ok(())
}

#[test]
fn e2e_25_tail_open_resolves_canonical_turn() -> TestResult {
    let node = committee(3)?;
    let observed = trace(&node, GENESIS + 18)?;
    let expected = LeaderSchedule::leader_for_round(&view(&node)?, 1).map_err(fmt_err)?;
    assert_eq!(observed.decision.round, 1);
    assert_eq!(observed.decision.leader, expected.leader);

    Ok(())
}

#[test]
fn e2e_26_tail_end_resolves_canonical_turn() -> TestResult {
    let node = committee(3)?;
    let observed = trace(&node, GENESIS + 19)?;
    let expected = LeaderSchedule::leader_for_round(&view(&node)?, 1).map_err(fmt_err)?;
    assert_eq!(observed.decision.round, 1);
    assert_eq!(observed.decision.leader, expected.leader);

    Ok(())
}

#[test]
fn e2e_27_missed_slot_resolves_canonical_turn() -> TestResult {
    let node = committee(3)?;
    let observed = trace(&node, GENESIS + 20)?;
    let expected = LeaderSchedule::leader_for_round(&view(&node)?, 2).map_err(fmt_err)?;
    assert_eq!(observed.decision.round, 2);
    assert_eq!(observed.decision.leader, expected.leader);

    Ok(())
}

#[test]
fn e2e_28_second_slot_failover_resolves_canonical_turn() -> TestResult {
    let node = committee(3)?;
    let observed = trace(&node, GENESIS + 29)?;
    let expected = LeaderSchedule::leader_for_round(&view(&node)?, 3).map_err(fmt_err)?;
    assert_eq!(observed.decision.round, 3);
    assert_eq!(observed.decision.leader, expected.leader);

    Ok(())
}

#[test]
fn e2e_29_committee_commits_to_actual_parent() -> TestResult {
    let node = committee(3)?;
    let snapshot = view(&node)?;
    assert_eq!(snapshot.parent_hash, node.tip()?);

    Ok(())
}

#[test]
fn e2e_30_decision_records_height() -> TestResult {
    let node = committee(3)?;
    let snapshot = view(&node)?;
    assert_eq!(
        LeaderSchedule::leader_for_round(&snapshot, 1)
            .map_err(fmt_err)?
            .height,
        1
    );

    Ok(())
}

#[test]
fn e2e_31_decision_records_committee_size() -> TestResult {
    let node = committee(3)?;
    let snapshot = view(&node)?;
    assert_eq!(
        LeaderSchedule::leader_for_round(&snapshot, 1)
            .map_err(fmt_err)?
            .committee_len,
        3
    );

    Ok(())
}

#[test]
fn e2e_32_backup_index_resolves_its_wallet() -> TestResult {
    let node = committee(3)?;
    let snapshot = view(&node)?;
    let d = LeaderSchedule::leader_for_round(&snapshot, 1).map_err(fmt_err)?;
    assert_eq!(snapshot.validators[d.leader_index_in_snapshot], d.leader);

    Ok(())
}

#[test]
fn e2e_33_backup_and_primary_share_committee_commitment() -> TestResult {
    let node = committee(3)?;
    let snapshot = view(&node)?;
    let a = LeaderSchedule::leader_for_round(&snapshot, 0).map_err(fmt_err)?;
    let b = LeaderSchedule::leader_for_round(&snapshot, 1).map_err(fmt_err)?;
    assert_eq!(a.committee_hash, b.committee_hash);

    Ok(())
}

#[test]
fn e2e_34_outsider_excluded_even_after_all_turns() -> TestResult {
    let node = committee(3)?;
    for r in 0..6 {
        assert!(!authorize(&node, r, &identity(99).0));
    }

    Ok(())
}

#[test]
fn e2e_35_wallets_are_in_canonical_order() -> TestResult {
    let node = committee(3)?;
    let snapshot = view(&node)?;
    assert!(snapshot.validators.windows(2).all(|w| w[0] < w[1]));

    Ok(())
}

#[test]
fn e2e_36_committee_rejects_unknown_wallet() -> TestResult {
    let node = committee(3)?;
    let snapshot = view(&node)?;
    assert!(!snapshot.contains_wallet(&identity(90).0));

    Ok(())
}

#[test]
fn e2e_37_canonical_membership_survives_loss_of_live_peer() -> TestResult {
    let mut node = committee(3)?;
    let snapshot = view(&node)?;
    node.builder
        .consensus_mut()
        .committee_eligibility_mut()
        .mark_wallet_live(&identity(1).0, false)
        .map_err(fmt_err)?;
    assert_eq!(view(&node)?.validators, snapshot.validators);

    Ok(())
}

#[test]
fn e2e_38_new_parent_changes_committee_commitment() -> TestResult {
    let node = committee(3)?;
    let snapshot = view(&node)?;
    let other = LeaderSchedule::compute_committee_hash(
        [8; 64],
        1,
        snapshot.activation_delay_blocks,
        &snapshot.validators,
    );
    assert_ne!(other, snapshot.committee_hash);

    Ok(())
}

#[test]
fn e2e_39_distinct_height_changes_committee_commitment() -> TestResult {
    let node = committee(3)?;
    let snapshot = view(&node)?;
    let other = LeaderSchedule::compute_committee_hash(
        snapshot.parent_hash,
        2,
        snapshot.activation_delay_blocks,
        &snapshot.validators,
    );
    assert_ne!(other, snapshot.committee_hash);

    Ok(())
}

#[test]
fn e2e_40_permutation_survives_remote_peer_disappearance() -> TestResult {
    let mut node = committee(3)?;
    let snapshot = view(&node)?;
    let before = LeaderSchedule::ordered_validators_for_round(&snapshot, 1).map_err(fmt_err)?;
    node.builder.set_registry(RegistryData::new());
    assert_eq!(
        LeaderSchedule::ordered_validators_for_round(&view(&node)?, 1).map_err(fmt_err)?,
        before
    );

    Ok(())
}

#[test]
fn e2e_41_height_zero_has_no_backup() -> TestResult {
    let node = committee(3)?;
    assert!(
        LeaderSchedule::canonical_validators_for_height(
            node.builder.validator_state(),
            &node.clock,
            0
        )
        .is_err()
    );

    Ok(())
}

#[test]
fn e2e_42_before_height_start_has_no_eligible_turn() -> TestResult {
    let node = committee(3)?;
    assert!(trace(&node, GENESIS - 1).is_err());

    Ok(())
}

#[test]
fn e2e_43_backup_round_start_is_nine_seconds_after_primary() -> TestResult {
    let node = committee(3)?;
    assert_eq!(trace(&node, GENESIS + 14)?.round_start_unix, GENESIS + 9);

    Ok(())
}

#[test]
fn e2e_44_tail_does_not_create_third_turn() -> TestResult {
    let node = committee(3)?;
    assert_eq!(trace(&node, GENESIS + 19)?.round_start_unix, GENESIS + 9);

    Ok(())
}

#[test]
fn e2e_45_missed_slot_begins_new_turn() -> TestResult {
    let node = committee(3)?;
    assert_eq!(trace(&node, GENESIS + 20)?.in_round_secs, 0);

    Ok(())
}

#[test]
fn e2e_46_tail_refuses_new_puzzle() -> TestResult {
    let node = committee(3)?;
    assert!(
        node.clock
            .local_proposal_budget(1, GENESIS + 18)
            .map_err(fmt_err)?
            .is_none()
    );

    Ok(())
}

#[test]
fn e2e_47_backup_open_has_time_for_puzzle() -> TestResult {
    let node = committee(3)?;
    assert_eq!(
        node.clock
            .local_proposal_budget(1, GENESIS + 9)
            .map_err(fmt_err)?
            .ok_or("backup window missing")?
            .round,
        1
    );

    Ok(())
}

#[test]
fn e2e_48_one_validator_can_recover_in_following_window() -> TestResult {
    let solo = committee(1)?;
    assert_eq!(
        trace(&solo, GENESIS)?.decision.leader,
        trace(&solo, GENESIS + 9)?.decision.leader
    );

    Ok(())
}

#[test]
fn e2e_49_independent_nodes_choose_same_backup() -> TestResult {
    let node = committee(3)?;
    let remote = committee(3)?;
    assert_eq!(
        trace(&node, GENESIS + 9)?.decision.leader,
        trace(&remote, GENESIS + 9)?.decision.leader
    );

    Ok(())
}

#[tokio::test]
async fn e2e_50_primary_disconnect_backup_mints_receiver_accepts_and_extends() -> TestResult {
    use remzar::{
        blockchain::blockchain_003_orchestration_engine::{
            OrchestrationEngine, OrchestrationEngineArgs,
        },
        commandline::s_04_view_blockchain_console::ConsoleBus,
        consensus::por_000_ephemeral_registration::NodeEphemeral,
    };

    let mut founder = Node::new(1)?;
    let mut registry = RegistryData::new();
    for seed in 1..=3 {
        registry
            .register_wallet_strict(&identity(seed).0, 0)
            .map_err(fmt_err)?;
    }
    founder.builder.set_registry(registry);
    let mut history = vec![mint(&mut founder, false)?, mint(&mut founder, false)?];
    let mut expected: Vec<_> = (1..=3).map(|seed| identity(seed).0).collect();
    expected.sort();
    let mut target_height = 3;
    for wallet in &expected {
        let joined = founder
            .builder
            .validator_state()
            .join_height(wallet)
            .ok_or_else(|| format!("no canonical registration for {wallet}"))?;
        if joined > 0 {
            target_height = target_height.max(joined + founder.clock.proposer_delay_blocks());
        }
    }
    let parent_height = target_height - 1;
    while founder.db.get_tip_height().map_err(fmt_err)? < parent_height {
        history.push(mint(&mut founder, false)?);
    }
    let parent = founder.tip()?;
    let packets: Vec<&Packet> = history.iter().collect();
    let mut validators = Vec::new();
    for seed in 1..=3 {
        let mut node = Node::new(seed)?;
        sync_from(&mut node, &packets).await?;
        node.builder
            .validator_state_mut()
            .rebuild_from_chain(None)
            .map_err(fmt_err)?;
        let restored = LeaderSchedule::committee_snapshot(
            node.builder.validator_state(),
            node.builder.consensus().committee_eligibility(),
            &node.clock,
            parent,
            target_height,
        )
        .map_err(fmt_err)?;
        assert_eq!(
            restored.validators, expected,
            "synced committee at failover height"
        );
        node.builder
            .consensus_mut()
            .reset_runtime_proposal_safety_state(parent_height, parent);
        validators.push((seed, node));
    }
    let tm = founder.clock.clone();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(fmt_err)?
        .as_secs();
    let slot = tm
        .slot_start_unix_checked(tm.current_slot(now) + 2)
        .map_err(fmt_err)?;
    let lead = schedule(&founder, target_height, parent, slot)?;
    let next = schedule(&founder, target_height, parent, slot + 9)?;
    assert_ne!(lead, next);
    let primary_idx = validators
        .iter()
        .position(|(_, n)| n.wallet == lead)
        .ok_or("primary absent")?;
    let (_, primary) = validators.swap_remove(primary_idx);
    let backup_idx = validators
        .iter()
        .position(|(_, n)| n.wallet == next)
        .ok_or("backup absent")?;
    let (backup_seed, backup) = validators.swap_remove(backup_idx);
    let (_, mut receiver) = validators.pop().ok_or("observer absent")?;

    let mut primary_swarm = swarm()?;
    let mut backup_swarm = swarm()?;
    let mut receiver_swarm = swarm()?;
    tokio::time::timeout(Duration::from_secs(20), async {
        connect(&mut primary_swarm, &mut backup_swarm).await?;
        connect(&mut backup_swarm, &mut receiver_swarm).await?;
        let primary_peer = *primary_swarm.local_peer_id();
        backup_swarm.disconnect_peer_id(primary_peer).map_err(|_| "primary never connected")?;
        while backup_swarm.is_connected(&primary_peer) || primary_swarm.is_connected(backup_swarm.local_peer_id()) {
            tokio::select! { _ = primary_swarm.select_next_some() => {}, _ = backup_swarm.select_next_some() => {} }
        }
        Ok::<(), String>(())
    }).await.map_err(fmt_err)??;
    assert!(backup_swarm.is_connected(receiver_swarm.local_peer_id()));

    let live = NodeEphemeral::new();
    for (wallet, peer) in [
        (&primary.wallet, primary_swarm.local_peer_id()),
        (&backup.wallet, backup_swarm.local_peer_id()),
        (&receiver.wallet, receiver_swarm.local_peer_id()),
    ] {
        live.register_wallet_strict(wallet, 0).map_err(fmt_err)?;
        live.map_peer_identity(&peer.to_base58(), wallet)
            .map_err(fmt_err)?;
    }
    let sync = P2pSync::new(
        backup.chain.clone(),
        backup.db.clone(),
        backup.pool.clone(),
        Arc::new(Mutex::new(PeerBook::default())),
        backup.dir.0.join(Config::PEER_LIST_DIR),
        Some(genesis()?.hash_hex()),
        ReorgManager::mainnet_default(backup.db.clone()),
    );
    assert!(sync.has_synced());
    let engine = OrchestrationEngine::new(OrchestrationEngineArgs {
        db: backup.db.clone(),
        node_ephemeral: live,
        mempool: backup.pool.clone(),
        sync_engine: Arc::new(tokio::sync::Mutex::new(sync)),
        signing_key: identity(backup_seed).1,
        tm,
        reorg_manager: ReorgManager::mainnet_default(backup.db.clone()),
        local_wallet: backup.wallet.clone(),
        console_bus: ConsoleBus::new(),
    });
    let mut builder = Some(backup.builder);
    let mut chain = backup.chain;
    let mut logged = parent_height;
    let mut last = None;
    let mut ticks = 0;
    for (time, retry) in [(slot, false), (slot + 9, true)] {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(fmt_err)?;
        tokio::time::sleep(Duration::from_secs(time).saturating_sub(now)).await;
        if retry {
            engine
                .handle_failover_retry_tick(
                    &mut chain,
                    &mut backup_swarm,
                    &mut builder,
                    &mut logged,
                    &mut last,
                    &mut ticks,
                    false,
                )
                .await;
        } else {
            engine
                .handle_mint_tick(
                    &mut chain,
                    &mut backup_swarm,
                    &mut builder,
                    &mut logged,
                    &mut last,
                    &mut ticks,
                    false,
                )
                .await;
            assert_eq!(backup.db.get_tip_height().map_err(fmt_err)?, parent_height);
        }
    }
    let block = backup
        .db
        .get_block_by_index(target_height)
        .map_err(fmt_err)?
        .ok_or("backup failed to mint")?;
    assert_eq!(block.miner, next);
    assert!((slot + 9..slot + 18).contains(&block.metadata.timestamp));
    let bytes = backup
        .db
        .get_batch_bytes_by_index(target_height)
        .map_err(fmt_err)?
        .ok_or("backup omitted batch")?;
    let proposal = Packet {
        block,
        batch: TransactionBatch::deserialize(&bytes).map_err(fmt_err)?,
    };
    sync_from(&mut receiver, &[&proposal]).await?;
    receiver
        .builder
        .validator_state_mut()
        .rebuild_from_chain(None)
        .map_err(fmt_err)?;
    receiver
        .builder
        .consensus_mut()
        .reset_runtime_proposal_safety_state(target_height, proposal.block.block_hash);
    let child = mint(&mut receiver, false)?;
    assert_eq!(
        child.block.metadata.previous_hash,
        proposal.block.block_hash
    );
    assert_eq!(primary.db.get_tip_height().map_err(fmt_err)?, parent_height);
    Ok(())
}
