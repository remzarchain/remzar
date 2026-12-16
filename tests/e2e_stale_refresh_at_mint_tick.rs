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

fn opening() -> TestResult<&'static Packet> {
    static OPENING: OnceLock<TestResult<Packet>> = OnceLock::new();
    OPENING
        .get_or_init(|| mint(&mut Node::new(1)?, false))
        .as_ref()
        .map_err(Clone::clone)
}

use futures::StreamExt;
use libp2p::{Swarm, identity as p2p_identity, swarm::SwarmEvent};
use remzar::{
    network::{p2p_003_behaviour::RemzarBehaviour, p2p_011_peerbook::PeerBook},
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

use remzar::{
    reorganization::{
        reorg_001_block_index::ReorgBlockIndex,
        reorg_002_chain_view::ReorgChainView,
        reorg_004_batch_index::ReorgBatchIndex,
        reorg_005_fork_choice::{ReorgPlan, ReorgStep},
    },
    storage::rocksdb_006_manager_ext::{ForkBlockMeta, ForkBlockStatus},
};

fn sibling() -> TestResult<&'static Packet> {
    static SIBLING: OnceLock<TestResult<Packet>> = OnceLock::new();
    SIBLING
        .get_or_init(|| mint(&mut Node::new(1)?, true))
        .as_ref()
        .map_err(Clone::clone)
}

fn staged_branch() -> TestResult<Node> {
    let old = opening()?;
    let replacement = sibling()?;
    assert_ne!(old.block.block_hash, replacement.block.block_hash);
    let mut node = Node::new(1)?;
    let index = ReorgBlockIndex::new(node.db.clone());
    let view = ReorgChainView::new(node.db.clone());
    let batches = ReorgBatchIndex::new(node.db.clone());
    let root = genesis()?;
    for (block, status) in [
        (&root, ForkBlockStatus::Canonical),
        (&old.block, ForkBlockStatus::Canonical),
        (&replacement.block, ForkBlockStatus::SideBranch),
    ] {
        index
            .put_block_and_meta(
                block,
                &ForkBlockMeta {
                    height: block.metadata.index,
                    parent_hash: block.metadata.previous_hash,
                    cumulative_score: u128::from(block.metadata.index),
                    status,
                    received_at_unix_secs: block.metadata.timestamp,
                },
            )
            .map_err(fmt_err)?;
    }
    view.set_hash_at_height(0, &root.block_hash)
        .map_err(fmt_err)?;
    view.set_hash_at_height(1, &old.block.block_hash)
        .map_err(fmt_err)?;
    view.set_tip(&old.block.block_hash, 1).map_err(fmt_err)?;
    batches
        .ingest_canonical_batch(
            &old.block.block_hash,
            1,
            &old.batch.serialize().map_err(fmt_err)?,
        )
        .map_err(fmt_err)?;
    batches
        .put_batch_by_block_hash(
            &replacement.block.block_hash,
            &replacement.batch.serialize().map_err(fmt_err)?,
        )
        .map_err(fmt_err)?;
    node.db
        .store_latest_block(&old.block.serialize_for_storage().map_err(fmt_err)?, 1)
        .map_err(fmt_err)?;
    node.db.set_latest_block_index(1).map_err(fmt_err)?;
    node.db.set_tip_height(1).map_err(fmt_err)?;
    node.db.set_addr_index_height(1).map_err(fmt_err)?;
    node.chain.add_block(old.block.clone()).map_err(fmt_err)?;
    node.chain.apply_batch(&old.batch).map_err(fmt_err)?;
    node.chain.commit().map_err(fmt_err)?;
    node.builder
        .validator_state_mut()
        .rebuild_from_chain(None)
        .map_err(fmt_err)?;
    node.builder
        .consensus_mut()
        .reset_runtime_proposal_safety_state(1, old.block.block_hash);
    Ok(node)
}

fn switch(node: &mut Node) -> TestResult {
    let old = opening()?.block.block_hash;
    let new = sibling()?.block.block_hash;
    let plan = ReorgPlan {
        old_tip_height: 1,
        old_tip_hash: old,
        new_tip_height: 1,
        new_tip_hash: new,
        common_ancestor_height: 0,
        common_ancestor_hash: genesis()?.block_hash,
        detach: vec![ReorgStep {
            height: 1,
            hash: old,
        }],
        attach: vec![ReorgStep {
            height: 1,
            hash: new,
        }],
    };
    ReorgManager::mainnet_default(node.db.clone())
        .apply_reorg_plan(&plan, &mut node.chain, Some(&mut node.builder))
        .map_err(fmt_err)?;
    node.builder
        .consensus_mut()
        .reset_runtime_proposal_safety_state(1, new);
    assert_eq!(node.tip()?, new);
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
    old: Hash,
    replacement: Block,
    before: u64,
    denied: u64,
    denied_tip: Hash,
    empty_height: bool,
    no_proof: bool,
    disk_tip: Hash,
    child: Block,
    tip: Hash,
}
async fn exercise(case: usize) -> TestResult<Observation> {
    let mut node = staged_branch()?;
    let old = node.tip()?;
    let before = node.db.get_tip_height().map_err(fmt_err)?;
    // Hold the completed old checkpoint until the sibling is canonical.
    let mut old_state = node.builder.validator_state().clone();
    let (tx, rx) = std::sync::mpsc::channel();
    let (ready, completed) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        old_state.rebuild_from_chain(None).map_err(fmt_err)?;
        ready.send(()).map_err(fmt_err)?;
        rx.recv().map_err(fmt_err)?;
        Ok::<_, String>(old_state)
    });
    completed
        .recv_timeout(Duration::from_secs(30))
        .map_err(fmt_err)?;
    switch(&mut node)?;
    let replacement = sibling()?.block.clone();
    if case == 2 {
        node.builder
            .validator_state_mut()
            .rebuild_from_chain(None)
            .map_err(fmt_err)?;
    }
    tx.send(()).map_err(fmt_err)?;
    *node.builder.validator_state_mut() =
        worker.join().map_err(|_| "checkpoint worker panicked")??;
    let offset = if case == 1 || case == 4 { 9 } else { 0 };
    node = mint_tick(node, offset).await?;
    if case == 3 || case == 4 {
        node = mint_tick(node, 9 - offset).await?;
    }
    let denied = node.db.get_tip_height().map_err(fmt_err)?;
    let denied_tip = node.tip()?;
    let empty_height = node
        .db
        .get_block_by_index(before + 1)
        .map_err(fmt_err)?
        .is_none();
    let no_proof = node.builder.pending_puzzle_proof().is_none();
    let disk_tip = node
        .db
        .get_block_by_index(before)
        .map_err(fmt_err)?
        .ok_or("lost replacement")?
        .block_hash;
    node.builder
        .validator_state_mut()
        .rebuild_from_chain(None)
        .map_err(fmt_err)?;
    node = mint_tick(node, offset).await?;
    let child = node
        .db
        .get_block_by_index(before + 1)
        .map_err(fmt_err)?
        .ok_or("fresh control tick failed to mint")?;
    Ok(Observation {
        old,
        replacement,
        before,
        denied,
        denied_tip,
        empty_height,
        no_proof,
        disk_tip,
        child,
        tip: node.tip()?,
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
fn e2e_01_primary_tick_sibling_hash_is_distinct() -> TestResult {
    let run = observe(0)?;
    assert_ne!(run.old, run.replacement.block_hash);
    Ok(())
}

#[test]
fn e2e_02_primary_tick_height_stays_constant_through_switch() -> TestResult {
    let run = observe(0)?;
    assert_eq!(run.before, run.replacement.metadata.index);
    Ok(())
}

#[test]
fn e2e_03_primary_tick_stale_tick_cannot_advance_height() -> TestResult {
    let run = observe(0)?;
    assert_eq!(run.denied, run.before);
    Ok(())
}

#[test]
fn e2e_04_primary_tick_stale_tick_preserves_canonical_hash() -> TestResult {
    let run = observe(0)?;
    assert_eq!(run.denied_tip, run.replacement.block_hash);
    Ok(())
}

#[test]
fn e2e_05_primary_tick_no_speculative_child_written() -> TestResult {
    let run = observe(0)?;
    assert!(run.empty_height);
    Ok(())
}

#[test]
fn e2e_06_primary_tick_no_stale_proof_left_for_assembly() -> TestResult {
    let run = observe(0)?;
    assert!(run.no_proof);
    Ok(())
}

#[test]
fn e2e_07_primary_tick_disk_keeps_replacement() -> TestResult {
    let run = observe(0)?;
    assert_eq!(run.disk_tip, run.replacement.block_hash);
    Ok(())
}

#[test]
fn e2e_08_primary_tick_fresh_tick_extends_replacement() -> TestResult {
    let run = observe(0)?;
    run.child
        .validate_with_parent(&run.replacement)
        .map_err(fmt_err)?;
    Ok(())
}

#[test]
fn e2e_09_primary_tick_fresh_tick_proof_binds_replacement() -> TestResult {
    let run = observe(0)?;
    assert_eq!(
        run.child
            .metadata
            .puzzle_proof
            .as_ref()
            .ok_or("missing proof")?
            .prev_block_hash,
        run.replacement.block_hash
    );
    Ok(())
}

#[test]
fn e2e_10_primary_tick_fresh_tick_advances_canonical_tip() -> TestResult {
    let run = observe(0)?;
    assert_eq!(
        (run.tip, run.child.metadata.index),
        (run.child.block_hash, run.before + 1)
    );
    Ok(())
}

#[test]
fn e2e_11_backup_tick_sibling_hash_is_distinct() -> TestResult {
    let run = observe(1)?;
    assert_ne!(run.old, run.replacement.block_hash);
    Ok(())
}

#[test]
fn e2e_12_backup_tick_height_stays_constant_through_switch() -> TestResult {
    let run = observe(1)?;
    assert_eq!(run.before, run.replacement.metadata.index);
    Ok(())
}

#[test]
fn e2e_13_backup_tick_stale_tick_cannot_advance_height() -> TestResult {
    let run = observe(1)?;
    assert_eq!(run.denied, run.before);
    Ok(())
}

#[test]
fn e2e_14_backup_tick_stale_tick_preserves_canonical_hash() -> TestResult {
    let run = observe(1)?;
    assert_eq!(run.denied_tip, run.replacement.block_hash);
    Ok(())
}

#[test]
fn e2e_15_backup_tick_no_speculative_child_written() -> TestResult {
    let run = observe(1)?;
    assert!(run.empty_height);
    Ok(())
}

#[test]
fn e2e_16_backup_tick_no_stale_proof_left_for_assembly() -> TestResult {
    let run = observe(1)?;
    assert!(run.no_proof);
    Ok(())
}

#[test]
fn e2e_17_backup_tick_disk_keeps_replacement() -> TestResult {
    let run = observe(1)?;
    assert_eq!(run.disk_tip, run.replacement.block_hash);
    Ok(())
}

#[test]
fn e2e_18_backup_tick_fresh_tick_extends_replacement() -> TestResult {
    let run = observe(1)?;
    run.child
        .validate_with_parent(&run.replacement)
        .map_err(fmt_err)?;
    Ok(())
}

#[test]
fn e2e_19_backup_tick_fresh_tick_proof_binds_replacement() -> TestResult {
    let run = observe(1)?;
    assert_eq!(
        run.child
            .metadata
            .puzzle_proof
            .as_ref()
            .ok_or("missing proof")?
            .prev_block_hash,
        run.replacement.block_hash
    );
    Ok(())
}

#[test]
fn e2e_20_backup_tick_fresh_tick_advances_canonical_tip() -> TestResult {
    let run = observe(1)?;
    assert_eq!(
        (run.tip, run.child.metadata.index),
        (run.child.block_hash, run.before + 1)
    );
    Ok(())
}

#[test]
fn e2e_21_late_worker_after_fresh_refresh_sibling_hash_is_distinct() -> TestResult {
    let run = observe(2)?;
    assert_ne!(run.old, run.replacement.block_hash);
    Ok(())
}

#[test]
fn e2e_22_late_worker_after_fresh_refresh_height_stays_constant_through_switch() -> TestResult {
    let run = observe(2)?;
    assert_eq!(run.before, run.replacement.metadata.index);
    Ok(())
}

#[test]
fn e2e_23_late_worker_after_fresh_refresh_stale_tick_cannot_advance_height() -> TestResult {
    let run = observe(2)?;
    assert_eq!(run.denied, run.before);
    Ok(())
}

#[test]
fn e2e_24_late_worker_after_fresh_refresh_stale_tick_preserves_canonical_hash() -> TestResult {
    let run = observe(2)?;
    assert_eq!(run.denied_tip, run.replacement.block_hash);
    Ok(())
}

#[test]
fn e2e_25_late_worker_after_fresh_refresh_no_speculative_child_written() -> TestResult {
    let run = observe(2)?;
    assert!(run.empty_height);
    Ok(())
}

#[test]
fn e2e_26_late_worker_after_fresh_refresh_no_stale_proof_left_for_assembly() -> TestResult {
    let run = observe(2)?;
    assert!(run.no_proof);
    Ok(())
}

#[test]
fn e2e_27_late_worker_after_fresh_refresh_disk_keeps_replacement() -> TestResult {
    let run = observe(2)?;
    assert_eq!(run.disk_tip, run.replacement.block_hash);
    Ok(())
}

#[test]
fn e2e_28_late_worker_after_fresh_refresh_fresh_tick_extends_replacement() -> TestResult {
    let run = observe(2)?;
    run.child
        .validate_with_parent(&run.replacement)
        .map_err(fmt_err)?;
    Ok(())
}

#[test]
fn e2e_29_late_worker_after_fresh_refresh_fresh_tick_proof_binds_replacement() -> TestResult {
    let run = observe(2)?;
    assert_eq!(
        run.child
            .metadata
            .puzzle_proof
            .as_ref()
            .ok_or("missing proof")?
            .prev_block_hash,
        run.replacement.block_hash
    );
    Ok(())
}

#[test]
fn e2e_30_late_worker_after_fresh_refresh_fresh_tick_advances_canonical_tip() -> TestResult {
    let run = observe(2)?;
    assert_eq!(
        (run.tip, run.child.metadata.index),
        (run.child.block_hash, run.before + 1)
    );
    Ok(())
}

#[test]
fn e2e_31_primary_then_backup_sibling_hash_is_distinct() -> TestResult {
    let run = observe(3)?;
    assert_ne!(run.old, run.replacement.block_hash);
    Ok(())
}

#[test]
fn e2e_32_primary_then_backup_height_stays_constant_through_switch() -> TestResult {
    let run = observe(3)?;
    assert_eq!(run.before, run.replacement.metadata.index);
    Ok(())
}

#[test]
fn e2e_33_primary_then_backup_stale_tick_cannot_advance_height() -> TestResult {
    let run = observe(3)?;
    assert_eq!(run.denied, run.before);
    Ok(())
}

#[test]
fn e2e_34_primary_then_backup_stale_tick_preserves_canonical_hash() -> TestResult {
    let run = observe(3)?;
    assert_eq!(run.denied_tip, run.replacement.block_hash);
    Ok(())
}

#[test]
fn e2e_35_primary_then_backup_no_speculative_child_written() -> TestResult {
    let run = observe(3)?;
    assert!(run.empty_height);
    Ok(())
}

#[test]
fn e2e_36_primary_then_backup_no_stale_proof_left_for_assembly() -> TestResult {
    let run = observe(3)?;
    assert!(run.no_proof);
    Ok(())
}

#[test]
fn e2e_37_primary_then_backup_disk_keeps_replacement() -> TestResult {
    let run = observe(3)?;
    assert_eq!(run.disk_tip, run.replacement.block_hash);
    Ok(())
}

#[test]
fn e2e_38_primary_then_backup_fresh_tick_extends_replacement() -> TestResult {
    let run = observe(3)?;
    run.child
        .validate_with_parent(&run.replacement)
        .map_err(fmt_err)?;
    Ok(())
}

#[test]
fn e2e_39_primary_then_backup_fresh_tick_proof_binds_replacement() -> TestResult {
    let run = observe(3)?;
    assert_eq!(
        run.child
            .metadata
            .puzzle_proof
            .as_ref()
            .ok_or("missing proof")?
            .prev_block_hash,
        run.replacement.block_hash
    );
    Ok(())
}

#[test]
fn e2e_40_primary_then_backup_fresh_tick_advances_canonical_tip() -> TestResult {
    let run = observe(3)?;
    assert_eq!(
        (run.tip, run.child.metadata.index),
        (run.child.block_hash, run.before + 1)
    );
    Ok(())
}

#[test]
fn e2e_41_backup_then_primary_sibling_hash_is_distinct() -> TestResult {
    let run = observe(4)?;
    assert_ne!(run.old, run.replacement.block_hash);
    Ok(())
}

#[test]
fn e2e_42_backup_then_primary_height_stays_constant_through_switch() -> TestResult {
    let run = observe(4)?;
    assert_eq!(run.before, run.replacement.metadata.index);
    Ok(())
}

#[test]
fn e2e_43_backup_then_primary_stale_tick_cannot_advance_height() -> TestResult {
    let run = observe(4)?;
    assert_eq!(run.denied, run.before);
    Ok(())
}

#[test]
fn e2e_44_backup_then_primary_stale_tick_preserves_canonical_hash() -> TestResult {
    let run = observe(4)?;
    assert_eq!(run.denied_tip, run.replacement.block_hash);
    Ok(())
}

#[test]
fn e2e_45_backup_then_primary_no_speculative_child_written() -> TestResult {
    let run = observe(4)?;
    assert!(run.empty_height);
    Ok(())
}

#[test]
fn e2e_46_backup_then_primary_no_stale_proof_left_for_assembly() -> TestResult {
    let run = observe(4)?;
    assert!(run.no_proof);
    Ok(())
}

#[test]
fn e2e_47_backup_then_primary_disk_keeps_replacement() -> TestResult {
    let run = observe(4)?;
    assert_eq!(run.disk_tip, run.replacement.block_hash);
    Ok(())
}

#[test]
fn e2e_48_backup_then_primary_fresh_tick_extends_replacement() -> TestResult {
    let run = observe(4)?;
    run.child
        .validate_with_parent(&run.replacement)
        .map_err(fmt_err)?;
    Ok(())
}

#[test]
fn e2e_49_backup_then_primary_fresh_tick_proof_binds_replacement() -> TestResult {
    let run = observe(4)?;
    assert_eq!(
        run.child
            .metadata
            .puzzle_proof
            .as_ref()
            .ok_or("missing proof")?
            .prev_block_hash,
        run.replacement.block_hash
    );
    Ok(())
}

#[test]
fn e2e_50_backup_then_primary_fresh_tick_advances_canonical_tip() -> TestResult {
    let run = observe(4)?;
    assert_eq!(
        (run.tip, run.child.metadata.index),
        (run.child.block_hash, run.before + 1)
    );
    Ok(())
}
