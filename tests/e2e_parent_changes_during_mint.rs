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
    _dir: TempDir,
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
            _dir: dir,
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

use remzar::{
    blockchain::block_003_puzzleproof::BlockPuzzleProof,
    consensus::por_002_puzzle_engine::{PorPuzzleEngine, PorPuzzleSolution},
    reorganization::{
        reorg_001_block_index::ReorgBlockIndex,
        reorg_002_chain_view::ReorgChainView,
        reorg_004_batch_index::ReorgBatchIndex,
        reorg_005_fork_choice::{ReorgPlan, ReorgStep},
        reorg_006_manager::ReorgManager,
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
    let h = history()?;
    let replacement = sibling()?;
    assert_ne!(h.opening.block.block_hash, replacement.block.block_hash);
    let mut node = Node::new(1)?;
    let index = ReorgBlockIndex::new(node.db.clone());
    let view = ReorgChainView::new(node.db.clone());
    let batches = ReorgBatchIndex::new(node.db.clone());
    let root = genesis()?;
    for (block, status) in [
        (&root, ForkBlockStatus::Canonical),
        (&h.opening.block, ForkBlockStatus::Canonical),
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
    let old = &h.opening;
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
    let old = history()?.opening.block.block_hash;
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

fn held_proof() -> TestResult<&'static BlockPuzzleProof> {
    history()?
        .payment
        .block
        .metadata
        .puzzle_proof
        .as_ref()
        .ok_or_else(|| "missing committed proof".to_owned())
}

#[test]
fn e2e_01_same_height_siblings_have_different_identities() -> TestResult {
    let old = &history()?.opening.block;
    let new = &sibling()?.block;
    assert_ne!(old.block_hash, new.block_hash);

    Ok(())
}

#[test]
fn e2e_02_siblings_share_exact_ancestor() -> TestResult {
    let old = &history()?.opening.block;
    let new = &sibling()?.block;
    assert_eq!(old.metadata.previous_hash, new.metadata.previous_hash);

    Ok(())
}

#[test]
fn e2e_03_siblings_share_height() -> TestResult {
    let old = &history()?.opening.block;
    let new = &sibling()?.block;
    assert_eq!((old.metadata.index, new.metadata.index), (1, 1));

    Ok(())
}

#[test]
fn e2e_04_held_child_accepts_original_parent() -> TestResult {
    let old = &history()?.opening.block;
    let child = &history()?.payment.block;
    child.validate_with_parent(old).map_err(fmt_err)?;

    Ok(())
}

#[test]
fn e2e_05_held_child_refuses_replacement_parent() -> TestResult {
    let new = &sibling()?.block;
    let child = &history()?.payment.block;
    assert!(child.validate_with_parent(new).is_err());

    Ok(())
}

#[test]
fn e2e_06_same_height_does_not_substitute_for_parent_hash() -> TestResult {
    let old = &history()?.opening.block;
    let new = &sibling()?.block;
    let child = &history()?.payment.block;
    assert_eq!(old.metadata.index, new.metadata.index);
    assert_ne!(child.metadata.previous_hash, new.block_hash);

    Ok(())
}

#[test]
fn e2e_07_held_proof_names_original_parent() -> TestResult {
    let old = &history()?.opening.block;
    let proof = held_proof()?;
    assert_eq!(proof.prev_block_hash, old.block_hash);

    Ok(())
}

#[test]
fn e2e_08_held_proof_names_child_height() -> TestResult {
    let child = &history()?.payment.block;
    let proof = held_proof()?;
    assert_eq!(proof.height, child.metadata.index);

    Ok(())
}

#[test]
fn e2e_09_held_proof_names_minting_wallet() -> TestResult {
    let child = &history()?.payment.block;
    let proof = held_proof()?;
    assert_eq!(proof.validator, child.miner);

    Ok(())
}

#[test]
fn e2e_10_held_proof_verifies_in_original_context() -> TestResult {
    let proof = held_proof()?;
    assert!(proof.verify_with_engine(&PorPuzzleEngine::from_globals()));

    Ok(())
}

// Development puzzle outputs are not unique context commitments. In particular,
// Fibonacci parameters have only eight jitter values. Check the solution's
// original header against an independently supplied context, not inequality of
// numeric outputs after deriving a new header from a rewritten proof.
#[test]
fn e2e_11_original_solution_rejected_for_replacement_parent() -> TestResult {
    let new = &sibling()?.block;
    let proof = held_proof()?;
    assert_ne!(proof.prev_block_hash, new.block_hash);
    let engine = PorPuzzleEngine::from_globals();
    let solution = PorPuzzleSolution {
        header: engine.derive_puzzle(proof.height, &proof.validator, proof.prev_block_hash),
        output: proof.output,
        solved_in_ms: 0,
    };
    assert!(engine.verify(
        &solution,
        proof.height,
        &proof.validator,
        proof.prev_block_hash
    ));
    assert!(!engine.verify(&solution, proof.height, &proof.validator, new.block_hash));
    let mut rebound = proof.clone();
    rebound.prev_block_hash = new.block_hash;
    assert_ne!(
        proof.commitment_bytes().map_err(fmt_err)?,
        rebound.commitment_bytes().map_err(fmt_err)?
    );
    Ok(())
}

#[test]
fn e2e_12_original_solution_rejected_for_different_height() -> TestResult {
    let proof = held_proof()?;
    let engine = PorPuzzleEngine::from_globals();
    let solution = PorPuzzleSolution {
        header: engine.derive_puzzle(proof.height, &proof.validator, proof.prev_block_hash),
        output: proof.output,
        solved_in_ms: 0,
    };
    assert!(engine.verify(
        &solution,
        proof.height,
        &proof.validator,
        proof.prev_block_hash
    ));
    let other_height = proof.height.checked_add(1).ok_or("height overflow")?;
    assert!(!engine.verify(
        &solution,
        other_height,
        &proof.validator,
        proof.prev_block_hash
    ));
    let mut rebound = proof.clone();
    rebound.height = other_height;
    assert_ne!(
        proof.commitment_bytes().map_err(fmt_err)?,
        rebound.commitment_bytes().map_err(fmt_err)?
    );
    Ok(())
}

#[test]
fn e2e_13_original_solution_rejected_for_different_proposer() -> TestResult {
    let proof = held_proof()?;
    let other_validator = identity(8).0;
    assert_ne!(proof.validator, other_validator);
    let engine = PorPuzzleEngine::from_globals();
    let solution = PorPuzzleSolution {
        header: engine.derive_puzzle(proof.height, &proof.validator, proof.prev_block_hash),
        output: proof.output,
        solved_in_ms: 0,
    };
    assert!(engine.verify(
        &solution,
        proof.height,
        &proof.validator,
        proof.prev_block_hash
    ));
    assert!(!engine.verify(
        &solution,
        proof.height,
        &other_validator,
        proof.prev_block_hash
    ));
    let mut rebound = proof.clone();
    rebound.validator = other_validator;
    assert_ne!(
        proof.commitment_bytes().map_err(fmt_err)?,
        rebound.commitment_bytes().map_err(fmt_err)?
    );
    Ok(())
}

#[test]
fn e2e_14_parent_participates_in_proof_commitment() -> TestResult {
    let new = &sibling()?.block;
    let proof = held_proof()?;
    let mut rebound = proof.clone();
    rebound.prev_block_hash = new.block_hash;
    assert_ne!(
        proof.commitment_bytes().map_err(fmt_err)?,
        rebound.commitment_bytes().map_err(fmt_err)?
    );

    Ok(())
}

#[test]
fn e2e_15_retargeted_header_hash_fails_verification() -> TestResult {
    let new = &sibling()?.block;
    let child = &history()?.payment.block;
    let mut altered = child.clone();
    altered.metadata.previous_hash = new.block_hash;
    assert!(!altered.verify_block_hash().map_err(fmt_err)?);

    Ok(())
}

#[test]
fn e2e_16_storage_round_trip_retains_old_proof_parent() -> TestResult {
    let old = &history()?.opening.block;
    let child = &history()?.payment.block;
    let block = Block::deserialize_from_storage(&child.serialize_for_storage().map_err(fmt_err)?)
        .map_err(fmt_err)?;
    assert_eq!(
        block
            .metadata
            .puzzle_proof
            .ok_or("missing proof")?
            .prev_block_hash,
        old.block_hash
    );

    Ok(())
}

#[test]
fn e2e_17_outbound_copy_keeps_parent_when_reencoded() -> TestResult {
    let old = &history()?.opening.block;
    let proof = held_proof()?;
    let gossip = proof.to_gossip();
    assert_eq!(
        BlockPuzzleProof::from_gossip(&gossip)
            .map_err(fmt_err)?
            .prev_block_hash,
        old.block_hash
    );

    Ok(())
}

#[test]
fn e2e_18_zero_parent_proof_rejected() -> TestResult {
    let proof = held_proof()?;
    let mut invalid = proof.clone();
    invalid.prev_block_hash = [0; 64];
    assert!(invalid.validate_structural().is_err());

    Ok(())
}

#[test]
fn e2e_19_sentinel_parent_proof_rejected() -> TestResult {
    let proof = held_proof()?;
    let mut invalid = proof.clone();
    invalid.prev_block_hash = [255; 64];
    assert!(invalid.validate_structural().is_err());

    Ok(())
}

#[test]
fn e2e_20_child_cannot_extend_its_own_hash() -> TestResult {
    let child = &history()?.payment.block;
    assert!(child.validate_with_parent(child).is_err());

    Ok(())
}

#[test]
fn e2e_21_tip_height_does_not_advance() -> TestResult {
    let mut node = staged_branch()?;
    switch(&mut node)?;
    assert_eq!(node.db.get_tip_height().map_err(fmt_err)?, 1);

    Ok(())
}

#[test]
fn e2e_22_tip_identifies_attached_sibling() -> TestResult {
    let mut node = staged_branch()?;
    switch(&mut node)?;
    assert_eq!(node.tip()?, sibling()?.block.block_hash);

    Ok(())
}

#[test]
fn e2e_23_canonical_height_one_selects_sibling() -> TestResult {
    let mut node = staged_branch()?;
    switch(&mut node)?;
    assert_eq!(
        node.db
            .get_block_by_index(1)
            .map_err(fmt_err)?
            .ok_or("missing height one")?
            .block_hash,
        sibling()?.block.block_hash
    );

    Ok(())
}

#[test]
fn e2e_24_old_block_remains_available_by_hash() -> TestResult {
    let mut node = staged_branch()?;
    switch(&mut node)?;
    assert!(
        node.db
            .get_block_by_hash(&history()?.opening.block.block_hash)
            .is_some()
    );

    Ok(())
}

#[test]
fn e2e_25_new_block_available_by_hash() -> TestResult {
    let mut node = staged_branch()?;
    switch(&mut node)?;
    assert!(
        node.db
            .get_block_by_hash(&sibling()?.block.block_hash)
            .is_some()
    );

    Ok(())
}

#[test]
fn e2e_26_genesis_mapping_survives_switch() -> TestResult {
    let mut node = staged_branch()?;
    switch(&mut node)?;
    assert_eq!(
        ReorgChainView::new(node.db.clone())
            .get_hash_at_height(0)
            .map_err(fmt_err)?,
        Some(genesis()?.block_hash)
    );

    Ok(())
}

#[test]
fn e2e_27_fork_view_selects_attached_height() -> TestResult {
    let mut node = staged_branch()?;
    switch(&mut node)?;
    assert_eq!(
        ReorgChainView::new(node.db.clone())
            .get_hash_at_height(1)
            .map_err(fmt_err)?,
        Some(sibling()?.block.block_hash)
    );

    Ok(())
}

#[test]
fn e2e_28_address_state_has_no_detached_child_spend() -> TestResult {
    let mut node = staged_branch()?;
    switch(&mut node)?;
    assert_eq!(node.chain.get_balance(&history()?.receiver), 0);

    Ok(())
}

#[test]
fn e2e_29_account_sequence_has_no_detached_child_effect() -> TestResult {
    let mut node = staged_branch()?;
    switch(&mut node)?;
    assert_eq!(node.chain.get_sequence(&history()?.sender), 0);

    Ok(())
}

#[test]
fn e2e_30_supply_has_one_canonical_reward() -> TestResult {
    let mut node = staged_branch()?;
    switch(&mut node)?;
    assert_eq!(node.chain.total_issued_micro(), sibling()?.block.reward);

    Ok(())
}

#[test]
fn e2e_31_canonical_batch_replaced() -> TestResult {
    let mut node = staged_branch()?;
    switch(&mut node)?;
    assert_eq!(
        node.db.get_batch_bytes_by_index(1).map_err(fmt_err)?,
        Some(sibling()?.batch.serialize().map_err(fmt_err)?)
    );

    Ok(())
}

#[test]
fn e2e_32_orphaned_batch_preserved_under_old_hash() -> TestResult {
    let mut node = staged_branch()?;
    switch(&mut node)?;
    assert_eq!(
        ReorgBatchIndex::new(node.db.clone())
            .get_batch_by_block_hash(&history()?.opening.block.block_hash)
            .map_err(fmt_err)?,
        Some(history()?.opening.batch.serialize().map_err(fmt_err)?)
    );

    Ok(())
}

#[test]
fn e2e_33_no_child_written_by_branch_switch() -> TestResult {
    let mut node = staged_branch()?;
    switch(&mut node)?;
    assert!(node.db.get_block_by_index(2).map_err(fmt_err)?.is_none());

    Ok(())
}

#[test]
fn e2e_34_no_child_batch_written_by_branch_switch() -> TestResult {
    let mut node = staged_branch()?;
    switch(&mut node)?;
    assert!(
        node.db
            .get_batch_bytes_by_index(2)
            .map_err(fmt_err)?
            .is_none()
    );

    Ok(())
}

#[test]
fn e2e_35_old_parent_preflight_denied() -> TestResult {
    let mut node = staged_branch()?;
    switch(&mut node)?;
    assert!(
        node.builder
            .consensus()
            .local_wallet_can_attempt_mint_at(2, history()?.opening.block.block_hash)
            .is_err()
    );

    Ok(())
}

#[test]
fn e2e_36_new_parent_preflight_admitted() -> TestResult {
    let mut node = staged_branch()?;
    switch(&mut node)?;
    node.builder
        .consensus()
        .local_wallet_can_attempt_mint_at(2, sibling()?.block.block_hash)
        .map_err(fmt_err)?;

    Ok(())
}

#[test]
fn e2e_37_unknown_parent_preflight_denied() -> TestResult {
    let mut node = staged_branch()?;
    switch(&mut node)?;
    assert!(
        node.builder
            .consensus()
            .local_wallet_can_attempt_mint_at(2, [18; 64])
            .is_err()
    );

    Ok(())
}

#[test]
fn e2e_38_skipping_a_height_denied() -> TestResult {
    let mut node = staged_branch()?;
    switch(&mut node)?;
    assert!(
        node.builder
            .consensus()
            .local_wallet_can_attempt_mint_at(3, sibling()?.block.block_hash)
            .is_err()
    );

    Ok(())
}

#[test]
fn e2e_39_zero_parent_preflight_denied() -> TestResult {
    let mut node = staged_branch()?;
    switch(&mut node)?;
    assert!(
        node.builder
            .consensus()
            .local_wallet_can_attempt_mint_at(2, [0; 64])
            .is_err()
    );

    Ok(())
}

#[test]
fn e2e_40_cleared_runtime_tip_requires_realignment() -> TestResult {
    let mut node = staged_branch()?;
    switch(&mut node)?;
    node.builder
        .consensus_mut()
        .clear_runtime_canonical_tip_context();
    assert!(
        node.builder
            .consensus()
            .local_wallet_can_attempt_mint_at(2, sibling()?.block.block_hash)
            .is_err()
    );

    Ok(())
}

#[test]
fn e2e_41_validator_marker_below_parent_denied() -> TestResult {
    let mut node = staged_branch()?;
    switch(&mut node)?;
    node.builder
        .consensus_mut()
        .note_validator_state_rebuilt_to_tip(0);
    assert!(
        node.builder
            .consensus()
            .local_wallet_can_attempt_mint_at(2, sibling()?.block.block_hash)
            .is_err()
    );

    Ok(())
}

#[test]
fn e2e_42_catchup_blocks_authorization() -> TestResult {
    let mut node = staged_branch()?;
    switch(&mut node)?;
    node.builder
        .consensus_mut()
        .set_runtime_rejoin_catchup_gate(true, None);
    assert!(
        node.builder
            .consensus_mut()
            .authorize_build_timestamp(2, sibling()?.block.block_hash, false)
            .is_err()
    );

    Ok(())
}

#[test]
fn e2e_43_branch_hydration_blocks_authorization() -> TestResult {
    let mut node = staged_branch()?;
    switch(&mut node)?;
    node.builder
        .consensus_mut()
        .set_runtime_branch_hydration_active(true);
    assert!(
        node.builder
            .consensus_mut()
            .authorize_build_timestamp(2, sibling()?.block.block_hash, false)
            .is_err()
    );

    Ok(())
}

#[test]
fn e2e_44_old_candidate_denied_against_new_parent() -> TestResult {
    let mut node = staged_branch()?;
    switch(&mut node)?;
    assert!(
        node.builder
            .consensus_mut()
            .validate_local_candidate_before_persistence(
                &history()?.payment.block,
                &sibling()?.block
            )
            .is_err()
    );

    Ok(())
}

#[test]
fn e2e_45_old_candidate_denied_even_if_passed_old_parent() -> TestResult {
    let mut node = staged_branch()?;
    switch(&mut node)?;
    assert!(
        node.builder
            .consensus_mut()
            .validate_local_candidate_before_persistence(
                &history()?.payment.block,
                &history()?.opening.block
            )
            .is_err()
    );

    Ok(())
}

#[test]
fn e2e_46_rejected_old_candidate_keeps_new_tip() -> TestResult {
    let mut node = staged_branch()?;
    switch(&mut node)?;
    let _ = node
        .builder
        .consensus_mut()
        .validate_local_candidate_before_persistence(&history()?.payment.block, &sibling()?.block);
    assert_eq!(node.tip()?, sibling()?.block.block_hash);

    Ok(())
}

#[test]
fn e2e_47_rejected_old_candidate_does_not_apply_spend() -> TestResult {
    let mut node = staged_branch()?;
    switch(&mut node)?;
    assert!(
        node.builder
            .consensus_mut()
            .validate_local_candidate_before_persistence(
                &history()?.payment.block,
                &sibling()?.block
            )
            .is_err()
    );
    assert_eq!(node.chain.get_balance(&history()?.receiver), 0);

    Ok(())
}

#[test]
fn e2e_48_fresh_mint_uses_replacement_as_parent() -> TestResult {
    let mut node = staged_branch()?;
    switch(&mut node)?;
    let child = mint(&mut node, false)?;
    assert_eq!(
        child.block.metadata.previous_hash,
        sibling()?.block.block_hash
    );

    Ok(())
}

#[test]
fn e2e_49_fresh_mint_commits_new_parent_in_proof() -> TestResult {
    let mut node = staged_branch()?;
    switch(&mut node)?;
    let child = mint(&mut node, false)?;
    assert_eq!(
        child
            .block
            .metadata
            .puzzle_proof
            .ok_or("proof missing")?
            .prev_block_hash,
        sibling()?.block.block_hash
    );

    Ok(())
}

#[test]
fn e2e_50_staged_proof_cannot_authorize_old_candidate_after_sibling_switch() -> TestResult {
    let mut node = staged_branch()?;
    let old = history()?.opening.block.block_hash;
    let started = Instant::now();
    loop {
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(fmt_err)?;
        if (wall.as_secs() - GENESIS) % 20 == 0 && wall.subsec_millis() < 180 {
            break;
        }
        assert!(started.elapsed() < Duration::from_secs(45));
        std::thread::sleep(Duration::from_millis(20));
    }
    node.builder
        .consensus_mut()
        .authorize_build_timestamp(2, old, false)
        .map_err(fmt_err)?;
    assert_eq!(
        node.builder
            .pending_puzzle_proof()
            .ok_or("proof was never staged")?
            .prev_block_hash,
        old
    );
    switch(&mut node)?;
    let result = node
        .builder
        .consensus_mut()
        .validate_local_candidate_before_persistence(
            &history()?.payment.block,
            &history()?.opening.block,
        );
    assert!(result.is_err());
    assert_eq!(node.tip()?, sibling()?.block.block_hash);
    assert!(node.db.get_block_by_index(2).map_err(fmt_err)?.is_none());

    Ok(())
}
