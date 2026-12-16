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

use futures::StreamExt;
use libp2p::{Swarm, identity as p2p_identity, swarm::SwarmEvent};
use remzar::{
    network::{
        p2p_003_behaviour::{OutEvent, RemzarBehaviour},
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
use libp2p::gossipsub;
use remzar::{
    consensus::por_004_puzzle_proof::PorPuzzleProof,
    network::{
        p2p_002_protocal::RemzarMessage,
        p2p_008_broadcast::{Broadcaster, POR_PUZZLE_PROOF_TOPIC_STR},
    },
};

struct Observation {
    wanted_failures: usize,
    failures: usize,
    retained: bool,
    drained: bool,
    delivered: PorPuzzleProof,
    outbound: PorPuzzleProof,
    parent: Hash,
    height: u64,
    block: Block,
}

async fn exercise(case: usize) -> TestResult<Observation> {
    let mut node = Node::new(1)?;
    if case >= 2 {
        mint(&mut node, false)?;
    }
    let parent = node.tip()?;
    let height = node.db.get_tip_height().map_err(fmt_err)? + 1;
    let mut sender = swarm()?;
    let mut receiver = swarm()?;
    window(if case == 1 || case == 4 { 9 } else { 0 }).await?;
    node.builder
        .consensus_mut()
        .authorize_build_timestamp(height, parent, false)
        .map_err(fmt_err)?;
    let outbound = node
        .builder
        .take_pending_puzzle_proof()
        .ok_or("no outbound proof")?;
    let drained = node.builder.take_pending_puzzle_proof().is_none();
    let wanted_failures = [1, 2, 1, 3, 2][case];
    let mut failures = 0;
    for _ in 0..wanted_failures {
        if Broadcaster::new(&mut sender)
            .send_por_puzzle_proof(&outbound)
            .is_err()
        {
            failures += 1;
        }
    }
    let retained = node.builder.pending_puzzle_proof().is_some_and(|p| {
        (p.height, p.prev_block_hash, &p.validator, p.output)
            == (
                outbound.height,
                outbound.prev_block_hash,
                &outbound.validator,
                outbound.output,
            )
    });
    let topic = gossipsub::IdentTopic::new(POR_PUZZLE_PROOF_TOPIC_STR);
    receiver
        .behaviour_mut()
        .gossipsub
        .subscribe(&topic)
        .map_err(fmt_err)?;
    sender
        .behaviour_mut()
        .gossipsub
        .add_explicit_peer(receiver.local_peer_id());
    let delivered = tokio::time::timeout(Duration::from_secs(30), async {
        connect(&mut sender, &mut receiver).await?;
        while !sender.behaviour().gossipsub.all_peers().any(|(p, topics)|
            p == receiver.local_peer_id() && topics.iter().any(|t| **t == topic.hash())) {
            tokio::select! { _ = sender.select_next_some() => {}, _ = receiver.select_next_some() => {} }
        }
        Broadcaster::new(&mut sender).send_por_puzzle_proof(&outbound).map_err(fmt_err)?;
        loop {
            tokio::select! { _ = sender.select_next_some() => {},
                event = receiver.select_next_some() => {
                    if let SwarmEvent::Behaviour(OutEvent::Gossip(e)) = event
                        && let gossipsub::Event::Message { message, .. } = *e
                        && message.topic == topic.hash()
                        && let RemzarMessage::PorPuzzleProof(proof) =
                            RemzarMessage::decode_from_wire(&message.data).map_err(fmt_err)? {
                        return Ok::<_, String>(proof);
                    }
                }
            }
        }
    }).await.map_err(fmt_err)??;
    let packet = mint(&mut node, case == 1 || case == 4)?;
    assert_eq!(
        packet.batch.compute_merkle_root().map_err(fmt_err)?,
        packet.block.metadata.merkle_root
    );
    let block = packet.block;
    Ok(Observation {
        wanted_failures,
        failures,
        retained,
        drained,
        delivered,
        outbound,
        parent,
        height,
        block,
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
fn e2e_01_genesis_primary_publication_fails_before_subscription() -> TestResult {
    let run = observe(0)?;
    assert_eq!(run.failures, run.wanted_failures);
    Ok(())
}

#[test]
fn e2e_02_genesis_primary_outbound_copy_consumed_once() -> TestResult {
    let run = observe(0)?;
    assert!(run.drained);
    Ok(())
}

#[test]
fn e2e_03_genesis_primary_assembly_copy_survives_failed_send() -> TestResult {
    let run = observe(0)?;
    assert!(run.retained);
    Ok(())
}

#[test]
fn e2e_04_genesis_primary_receiver_gets_right_height() -> TestResult {
    let run = observe(0)?;
    assert_eq!(run.delivered.height, run.height);
    Ok(())
}

#[test]
fn e2e_05_genesis_primary_receiver_gets_current_parent() -> TestResult {
    let run = observe(0)?;
    assert_eq!(run.delivered.prev_block_hash, run.parent);
    Ok(())
}

#[test]
fn e2e_06_genesis_primary_receiver_gets_signer() -> TestResult {
    let run = observe(0)?;
    assert_eq!(run.delivered.validator, run.block.miner);
    Ok(())
}

#[test]
fn e2e_07_genesis_primary_retry_preserves_output() -> TestResult {
    let run = observe(0)?;
    assert_eq!(run.delivered.output, run.outbound.output);
    Ok(())
}

#[test]
fn e2e_08_genesis_primary_mint_extends_original_parent() -> TestResult {
    let run = observe(0)?;
    assert_eq!(
        (run.block.metadata.index, run.block.metadata.previous_hash),
        (run.height, run.parent)
    );
    Ok(())
}

#[test]
fn e2e_09_genesis_primary_mint_commits_delivered_proof() -> TestResult {
    let run = observe(0)?;
    let proof = run
        .block
        .metadata
        .puzzle_proof
        .as_ref()
        .ok_or("mint omitted proof")?;
    assert_eq!(
        (
            proof.output,
            &proof.validator,
            proof.height,
            proof.prev_block_hash
        ),
        (
            run.delivered.output,
            &run.delivered.validator,
            run.height,
            run.parent
        )
    );
    Ok(())
}

#[test]
fn e2e_10_genesis_primary_minted_hash_verifies() -> TestResult {
    let run = observe(0)?;
    assert!(run.block.verify_block_hash().map_err(fmt_err)?);
    Ok(())
}

#[test]
fn e2e_11_genesis_backup_two_failures_publication_fails_before_subscription() -> TestResult {
    let run = observe(1)?;
    assert_eq!(run.failures, run.wanted_failures);
    Ok(())
}

#[test]
fn e2e_12_genesis_backup_two_failures_outbound_copy_consumed_once() -> TestResult {
    let run = observe(1)?;
    assert!(run.drained);
    Ok(())
}

#[test]
fn e2e_13_genesis_backup_two_failures_assembly_copy_survives_failed_send() -> TestResult {
    let run = observe(1)?;
    assert!(run.retained);
    Ok(())
}

#[test]
fn e2e_14_genesis_backup_two_failures_receiver_gets_right_height() -> TestResult {
    let run = observe(1)?;
    assert_eq!(run.delivered.height, run.height);
    Ok(())
}

#[test]
fn e2e_15_genesis_backup_two_failures_receiver_gets_current_parent() -> TestResult {
    let run = observe(1)?;
    assert_eq!(run.delivered.prev_block_hash, run.parent);
    Ok(())
}

#[test]
fn e2e_16_genesis_backup_two_failures_receiver_gets_signer() -> TestResult {
    let run = observe(1)?;
    assert_eq!(run.delivered.validator, run.block.miner);
    Ok(())
}

#[test]
fn e2e_17_genesis_backup_two_failures_retry_preserves_output() -> TestResult {
    let run = observe(1)?;
    assert_eq!(run.delivered.output, run.outbound.output);
    Ok(())
}

#[test]
fn e2e_18_genesis_backup_two_failures_mint_extends_original_parent() -> TestResult {
    let run = observe(1)?;
    assert_eq!(
        (run.block.metadata.index, run.block.metadata.previous_hash),
        (run.height, run.parent)
    );
    Ok(())
}

#[test]
fn e2e_19_genesis_backup_two_failures_mint_commits_delivered_proof() -> TestResult {
    let run = observe(1)?;
    let proof = run
        .block
        .metadata
        .puzzle_proof
        .as_ref()
        .ok_or("mint omitted proof")?;
    assert_eq!(
        (
            proof.output,
            &proof.validator,
            proof.height,
            proof.prev_block_hash
        ),
        (
            run.delivered.output,
            &run.delivered.validator,
            run.height,
            run.parent
        )
    );
    Ok(())
}

#[test]
fn e2e_20_genesis_backup_two_failures_minted_hash_verifies() -> TestResult {
    let run = observe(1)?;
    assert!(run.block.verify_block_hash().map_err(fmt_err)?);
    Ok(())
}

#[test]
fn e2e_21_child_primary_publication_fails_before_subscription() -> TestResult {
    let run = observe(2)?;
    assert_eq!(run.failures, run.wanted_failures);
    Ok(())
}

#[test]
fn e2e_22_child_primary_outbound_copy_consumed_once() -> TestResult {
    let run = observe(2)?;
    assert!(run.drained);
    Ok(())
}

#[test]
fn e2e_23_child_primary_assembly_copy_survives_failed_send() -> TestResult {
    let run = observe(2)?;
    assert!(run.retained);
    Ok(())
}

#[test]
fn e2e_24_child_primary_receiver_gets_right_height() -> TestResult {
    let run = observe(2)?;
    assert_eq!(run.delivered.height, run.height);
    Ok(())
}

#[test]
fn e2e_25_child_primary_receiver_gets_current_parent() -> TestResult {
    let run = observe(2)?;
    assert_eq!(run.delivered.prev_block_hash, run.parent);
    Ok(())
}

#[test]
fn e2e_26_child_primary_receiver_gets_signer() -> TestResult {
    let run = observe(2)?;
    assert_eq!(run.delivered.validator, run.block.miner);
    Ok(())
}

#[test]
fn e2e_27_child_primary_retry_preserves_output() -> TestResult {
    let run = observe(2)?;
    assert_eq!(run.delivered.output, run.outbound.output);
    Ok(())
}

#[test]
fn e2e_28_child_primary_mint_extends_original_parent() -> TestResult {
    let run = observe(2)?;
    assert_eq!(
        (run.block.metadata.index, run.block.metadata.previous_hash),
        (run.height, run.parent)
    );
    Ok(())
}

#[test]
fn e2e_29_child_primary_mint_commits_delivered_proof() -> TestResult {
    let run = observe(2)?;
    let proof = run
        .block
        .metadata
        .puzzle_proof
        .as_ref()
        .ok_or("mint omitted proof")?;
    assert_eq!(
        (
            proof.output,
            &proof.validator,
            proof.height,
            proof.prev_block_hash
        ),
        (
            run.delivered.output,
            &run.delivered.validator,
            run.height,
            run.parent
        )
    );
    Ok(())
}

#[test]
fn e2e_30_child_primary_minted_hash_verifies() -> TestResult {
    let run = observe(2)?;
    assert!(run.block.verify_block_hash().map_err(fmt_err)?);
    Ok(())
}

#[test]
fn e2e_31_child_repeated_failures_publication_fails_before_subscription() -> TestResult {
    let run = observe(3)?;
    assert_eq!(run.failures, run.wanted_failures);
    Ok(())
}

#[test]
fn e2e_32_child_repeated_failures_outbound_copy_consumed_once() -> TestResult {
    let run = observe(3)?;
    assert!(run.drained);
    Ok(())
}

#[test]
fn e2e_33_child_repeated_failures_assembly_copy_survives_failed_send() -> TestResult {
    let run = observe(3)?;
    assert!(run.retained);
    Ok(())
}

#[test]
fn e2e_34_child_repeated_failures_receiver_gets_right_height() -> TestResult {
    let run = observe(3)?;
    assert_eq!(run.delivered.height, run.height);
    Ok(())
}

#[test]
fn e2e_35_child_repeated_failures_receiver_gets_current_parent() -> TestResult {
    let run = observe(3)?;
    assert_eq!(run.delivered.prev_block_hash, run.parent);
    Ok(())
}

#[test]
fn e2e_36_child_repeated_failures_receiver_gets_signer() -> TestResult {
    let run = observe(3)?;
    assert_eq!(run.delivered.validator, run.block.miner);
    Ok(())
}

#[test]
fn e2e_37_child_repeated_failures_retry_preserves_output() -> TestResult {
    let run = observe(3)?;
    assert_eq!(run.delivered.output, run.outbound.output);
    Ok(())
}

#[test]
fn e2e_38_child_repeated_failures_mint_extends_original_parent() -> TestResult {
    let run = observe(3)?;
    assert_eq!(
        (run.block.metadata.index, run.block.metadata.previous_hash),
        (run.height, run.parent)
    );
    Ok(())
}

#[test]
fn e2e_39_child_repeated_failures_mint_commits_delivered_proof() -> TestResult {
    let run = observe(3)?;
    let proof = run
        .block
        .metadata
        .puzzle_proof
        .as_ref()
        .ok_or("mint omitted proof")?;
    assert_eq!(
        (
            proof.output,
            &proof.validator,
            proof.height,
            proof.prev_block_hash
        ),
        (
            run.delivered.output,
            &run.delivered.validator,
            run.height,
            run.parent
        )
    );
    Ok(())
}

#[test]
fn e2e_40_child_repeated_failures_minted_hash_verifies() -> TestResult {
    let run = observe(3)?;
    assert!(run.block.verify_block_hash().map_err(fmt_err)?);
    Ok(())
}

#[test]
fn e2e_41_child_backup_retry_publication_fails_before_subscription() -> TestResult {
    let run = observe(4)?;
    assert_eq!(run.failures, run.wanted_failures);
    Ok(())
}

#[test]
fn e2e_42_child_backup_retry_outbound_copy_consumed_once() -> TestResult {
    let run = observe(4)?;
    assert!(run.drained);
    Ok(())
}

#[test]
fn e2e_43_child_backup_retry_assembly_copy_survives_failed_send() -> TestResult {
    let run = observe(4)?;
    assert!(run.retained);
    Ok(())
}

#[test]
fn e2e_44_child_backup_retry_receiver_gets_right_height() -> TestResult {
    let run = observe(4)?;
    assert_eq!(run.delivered.height, run.height);
    Ok(())
}

#[test]
fn e2e_45_child_backup_retry_receiver_gets_current_parent() -> TestResult {
    let run = observe(4)?;
    assert_eq!(run.delivered.prev_block_hash, run.parent);
    Ok(())
}

#[test]
fn e2e_46_child_backup_retry_receiver_gets_signer() -> TestResult {
    let run = observe(4)?;
    assert_eq!(run.delivered.validator, run.block.miner);
    Ok(())
}

#[test]
fn e2e_47_child_backup_retry_retry_preserves_output() -> TestResult {
    let run = observe(4)?;
    assert_eq!(run.delivered.output, run.outbound.output);
    Ok(())
}

#[test]
fn e2e_48_child_backup_retry_mint_extends_original_parent() -> TestResult {
    let run = observe(4)?;
    assert_eq!(
        (run.block.metadata.index, run.block.metadata.previous_hash),
        (run.height, run.parent)
    );
    Ok(())
}

#[test]
fn e2e_49_child_backup_retry_mint_commits_delivered_proof() -> TestResult {
    let run = observe(4)?;
    let proof = run
        .block
        .metadata
        .puzzle_proof
        .as_ref()
        .ok_or("mint omitted proof")?;
    assert_eq!(
        (
            proof.output,
            &proof.validator,
            proof.height,
            proof.prev_block_hash
        ),
        (
            run.delivered.output,
            &run.delivered.validator,
            run.height,
            run.parent
        )
    );
    Ok(())
}

#[test]
fn e2e_50_engine_requeues_failed_publish_and_retry_preserves_assembly() -> TestResult {
    const CHILD: &str = "REMZAR_E2E_PROOF_REQUEUE_CHILD";
    if std::env::var_os(CHILD).is_some() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(fmt_err)?
            .block_on(observe_engine_retry())?;
        println!("engine retry observed");
        return Ok(());
    }
    let result = std::process::Command::new(std::env::current_exe().map_err(fmt_err)?)
        .args([
            "--exact",
            "e2e_50_engine_requeues_failed_publish_and_retry_preserves_assembly",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .env("REMZAR_FAIL_GUARDIAN_SIGN_PRE", "1")
        .output()
        .map_err(fmt_err)?;
    assert!(
        result.status.success()
            && String::from_utf8_lossy(&result.stdout).contains("engine retry observed"),
        "isolated retry check failed:\n{}\n{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    let run = observe(4)?;
    assert!(run.block.verify_block_hash().map_err(fmt_err)?);
    Ok(())
}
// Keep fault injection local to a subprocess. The signing failure holds the
// canonical parent fixed while two real orchestration ticks publish the proof.
async fn observe_engine_retry() -> TestResult {
    use remzar::{
        blockchain::blockchain_003_orchestration_engine::{
            OrchestrationEngine, OrchestrationEngineArgs,
        },
        commandline::s_04_view_blockchain_console::ConsoleBus,
        consensus::por_000_ephemeral_registration::NodeEphemeral,
        network::p2p_008_broadcast::BLOCK_TOPIC_STR,
    };
    let node = Node::new(1)?;
    let parent = node.tip()?;
    let mut producer = swarm()?;
    let mut listener = swarm()?;
    let other = gossipsub::IdentTopic::new(BLOCK_TOPIC_STR);
    let proof_topic = gossipsub::IdentTopic::new(POR_PUZZLE_PROOF_TOPIC_STR);
    listener
        .behaviour_mut()
        .gossipsub
        .subscribe(&other)
        .map_err(fmt_err)?;
    producer
        .behaviour_mut()
        .gossipsub
        .add_explicit_peer(listener.local_peer_id());
    tokio::time::timeout(
        Duration::from_secs(20),
        connect(&mut producer, &mut listener),
    )
    .await
    .map_err(fmt_err)??;
    async fn subscribed(
        sender: &mut Swarm<RemzarBehaviour>,
        receiver: &mut Swarm<RemzarBehaviour>,
        topic: &gossipsub::IdentTopic,
    ) -> TestResult {
        tokio::time::timeout(Duration::from_secs(20), async {
            while !sender.behaviour().gossipsub.all_peers().any(|(id, ts)|
                id == receiver.local_peer_id() && ts.iter().any(|t| **t == topic.hash())) {
                tokio::select! { _ = sender.select_next_some() => {}, _ = receiver.select_next_some() => {} }
            }
        }).await.map_err(fmt_err)
    }
    subscribed(&mut producer, &mut listener, &other).await?;
    assert!(
        !producer
            .behaviour()
            .gossipsub
            .all_peers()
            .any(|(_, ts)| ts.iter().any(|t| **t == proof_topic.hash()))
    );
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
    let mut builder = Some(node.builder);
    let mut chain = node.chain;
    let (mut logged, mut last, mut ticks) = (0, None, 0);
    window(0).await?;
    engine
        .handle_mint_tick(
            &mut chain,
            &mut producer,
            &mut builder,
            &mut logged,
            &mut last,
            &mut ticks,
            true,
        )
        .await;
    assert_eq!(node.db.get_latest_block_hash().map_err(fmt_err)?, parent);
    let staged = builder
        .as_ref()
        .and_then(|b| b.pending_puzzle_proof())
        .ok_or("no staged proof after failed publication")?
        .clone();
    listener
        .behaviour_mut()
        .gossipsub
        .subscribe(&proof_topic)
        .map_err(fmt_err)?;
    subscribed(&mut producer, &mut listener, &proof_topic).await?;
    window(9).await?;
    engine
        .handle_failover_retry_tick(
            &mut chain,
            &mut producer,
            &mut builder,
            &mut logged,
            &mut last,
            &mut ticks,
            true,
        )
        .await;
    let received = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            tokio::select! { _ = producer.select_next_some() => {},
                event = listener.select_next_some() => {
                    if let SwarmEvent::Behaviour(OutEvent::Gossip(e)) = event
                        && let gossipsub::Event::Message { message, .. } = *e
                        && message.topic == proof_topic.hash()
                        && let RemzarMessage::PorPuzzleProof(p) = RemzarMessage::decode_from_wire(&message.data).map_err(fmt_err)? {
                        return Ok::<_,String>(p);
                    }
                }
            }
        }
    }).await.map_err(fmt_err)??;
    assert_eq!(
        (
            received.prev_block_hash,
            received.height,
            received.output,
            received.validator
        ),
        (parent, 1, staged.output, staged.validator)
    );
    let b = builder.as_mut().ok_or("builder lost")?;
    assert!(b.take_pending_puzzle_proof().is_none());
    assert_eq!(
        b.pending_puzzle_proof().ok_or("assembly copy lost")?.output,
        staged.output
    );
    Ok(())
}
