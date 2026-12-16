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
    builder: BlockchainBuilder,
    chain: AccountModelTree,
    _dir: TempDir, // Keep the directory alive until database owners drop.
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
            builder,
            chain,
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

use remzar::{
    blockchain::{
        halving_schedule::RewardHalving, transaction_003_tx_reward::RewardTx,
        transaction_004_tx_kind::TxKind,
    },
    reorganization::{
        reorg_001_block_index::ReorgBlockIndex, reorg_002_chain_view::ReorgChainView,
        reorg_004_batch_index::ReorgBatchIndex, reorg_005_fork_choice::ForkAction,
    },
    storage::rocksdb_006_manager_ext::ForkBlockStatus,
};

// Signed branch fixtures enter at the reorg manager's validated-block boundary.
fn packet_at(parent: &Block, miner: u8, time: u64, mut txs: Vec<TxKind>) -> TestResult<Packet> {
    let h = parent.metadata.index + 1;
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
    block.validate_structural().map_err(fmt_err)?;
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
use remzar::reorganization::reorg_006_manager::ReorgManager;

fn exercise(case: usize) -> TestResult<Comparison> {
    let root = genesis()?;
    let (canonical_time, side_time, child_time) = [
        (60, 20, 21),
        (60, 20, 60),
        (20, 60, 60),
        (20, 60, 59),
        (20, 60, 61),
    ][case];
    let canonical = packet_at(&root, 1, GENESIS + canonical_time, vec![])?;
    let side = packet_at(&root, 1, GENESIS + side_time, vec![])?;
    let child = packet_at(&side.block, 1, GENESIS + child_time, vec![])?;
    assert_eq!(canonical.block.metadata.index, side.block.metadata.index);
    assert_ne!(canonical.block.block_hash, side.block.block_hash);
    assert_eq!(child.block.metadata.previous_hash, side.block.block_hash);
    let wallets = [identity(1).0];
    let mut n = replay(1, &[canonical])?;
    let before = snapshot(&n, &wallets)?;
    stage(&n, &side, ForkBlockStatus::SideBranch, true)?;
    stage(&n, &child, ForkBlockStatus::SideBranch, true)?;
    // The production reorg preflight walks the graph while the other
    // height-one block is still canonical. No parent is supplied by the test.
    let mgr = ReorgManager::mainnet_default(n.db.clone());
    let decision = mgr.handle_new_block(&child.block, &mut n.chain, Some(&mut n.builder));
    let accepted = if child_time > side_time {
        assert!(matches!(decision.map_err(fmt_err)?, ForkAction::Reorg(_)));
        child
    } else {
        let error = decision.expect_err("timestamp at or before actual parent was accepted");
        let why = fmt_err(error);
        assert!(
            why.contains("timestamp too early")
                && why.contains(&format!("parent_ts={}", side.block.metadata.timestamp)),
            "unexpected rejection: {why}"
        );
        assert_eq!(snapshot(&n, &wallets)?, before);
        let valid = packet_at(&side.block, 1, GENESIS + side_time + 1, vec![])?;
        stage(&n, &valid, ForkBlockStatus::SideBranch, true)?;
        let action = mgr
            .handle_new_block(&valid.block, &mut n.chain, Some(&mut n.builder))
            .map_err(fmt_err)?;
        assert!(matches!(action, ForkAction::Reorg(_)));
        valid
    };
    assert_eq!(n.tip()?, accepted.block.block_hash);
    let clean = replay(1, &[side, accepted])?;
    Ok(Comparison {
        actual: snapshot(&n, &wallets)?,
        reference: snapshot(&clean, &wallets)?,
    })
}

fn observe(case: usize) -> TestResult<&'static Comparison> {
    static RUNS: [OnceLock<TestResult<Comparison>>; 5] = [const { OnceLock::new() }; 5];
    RUNS[case]
        .get_or_init(|| exercise(case))
        .as_ref()
        .map_err(Clone::clone)
}

#[test]
fn e2e_01_earlier_than_canonical_hash() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.hash, result.reference.hash);
    Ok(())
}

#[test]
fn e2e_02_earlier_than_canonical_height() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.height, result.reference.height);
    Ok(())
}

#[test]
fn e2e_03_earlier_than_canonical_path() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.path, result.reference.path);
    Ok(())
}

#[test]
fn e2e_04_earlier_than_canonical_batches() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.batches, result.reference.batches);
    Ok(())
}

#[test]
fn e2e_05_earlier_than_canonical_balances() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.balances, result.reference.balances);
    Ok(())
}

#[test]
fn e2e_06_earlier_than_canonical_sequences() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.sequences, result.reference.sequences);
    Ok(())
}

#[test]
fn e2e_07_earlier_than_canonical_issued() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.issued, result.reference.issued);
    Ok(())
}

#[test]
fn e2e_08_earlier_than_canonical_rewards() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.rewards, result.reference.rewards);
    Ok(())
}

#[test]
fn e2e_09_earlier_than_canonical_disk_balances() -> TestResult {
    let result = observe(0)?;
    assert_eq!(result.actual.disk_balances, result.reference.disk_balances);
    Ok(())
}

#[test]
fn e2e_10_earlier_than_canonical_disk_sequences() -> TestResult {
    let result = observe(0)?;
    assert_eq!(
        result.actual.disk_sequences,
        result.reference.disk_sequences
    );
    Ok(())
}

#[test]
fn e2e_11_equal_to_canonical_hash() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.hash, result.reference.hash);
    Ok(())
}

#[test]
fn e2e_12_equal_to_canonical_height() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.height, result.reference.height);
    Ok(())
}

#[test]
fn e2e_13_equal_to_canonical_path() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.path, result.reference.path);
    Ok(())
}

#[test]
fn e2e_14_equal_to_canonical_batches() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.batches, result.reference.batches);
    Ok(())
}

#[test]
fn e2e_15_equal_to_canonical_balances() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.balances, result.reference.balances);
    Ok(())
}

#[test]
fn e2e_16_equal_to_canonical_sequences() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.sequences, result.reference.sequences);
    Ok(())
}

#[test]
fn e2e_17_equal_to_canonical_issued() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.issued, result.reference.issued);
    Ok(())
}

#[test]
fn e2e_18_equal_to_canonical_rewards() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.rewards, result.reference.rewards);
    Ok(())
}

#[test]
fn e2e_19_equal_to_canonical_disk_balances() -> TestResult {
    let result = observe(1)?;
    assert_eq!(result.actual.disk_balances, result.reference.disk_balances);
    Ok(())
}

#[test]
fn e2e_20_equal_to_canonical_disk_sequences() -> TestResult {
    let result = observe(1)?;
    assert_eq!(
        result.actual.disk_sequences,
        result.reference.disk_sequences
    );
    Ok(())
}

#[test]
fn e2e_21_equal_to_referenced_hash() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.hash, result.reference.hash);
    Ok(())
}

#[test]
fn e2e_22_equal_to_referenced_height() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.height, result.reference.height);
    Ok(())
}

#[test]
fn e2e_23_equal_to_referenced_path() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.path, result.reference.path);
    Ok(())
}

#[test]
fn e2e_24_equal_to_referenced_batches() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.batches, result.reference.batches);
    Ok(())
}

#[test]
fn e2e_25_equal_to_referenced_balances() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.balances, result.reference.balances);
    Ok(())
}

#[test]
fn e2e_26_equal_to_referenced_sequences() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.sequences, result.reference.sequences);
    Ok(())
}

#[test]
fn e2e_27_equal_to_referenced_issued() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.issued, result.reference.issued);
    Ok(())
}

#[test]
fn e2e_28_equal_to_referenced_rewards() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.rewards, result.reference.rewards);
    Ok(())
}

#[test]
fn e2e_29_equal_to_referenced_disk_balances() -> TestResult {
    let result = observe(2)?;
    assert_eq!(result.actual.disk_balances, result.reference.disk_balances);
    Ok(())
}

#[test]
fn e2e_30_equal_to_referenced_disk_sequences() -> TestResult {
    let result = observe(2)?;
    assert_eq!(
        result.actual.disk_sequences,
        result.reference.disk_sequences
    );
    Ok(())
}

#[test]
fn e2e_31_before_referenced_hash() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.hash, result.reference.hash);
    Ok(())
}

#[test]
fn e2e_32_before_referenced_height() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.height, result.reference.height);
    Ok(())
}

#[test]
fn e2e_33_before_referenced_path() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.path, result.reference.path);
    Ok(())
}

#[test]
fn e2e_34_before_referenced_batches() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.batches, result.reference.batches);
    Ok(())
}

#[test]
fn e2e_35_before_referenced_balances() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.balances, result.reference.balances);
    Ok(())
}

#[test]
fn e2e_36_before_referenced_sequences() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.sequences, result.reference.sequences);
    Ok(())
}

#[test]
fn e2e_37_before_referenced_issued() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.issued, result.reference.issued);
    Ok(())
}

#[test]
fn e2e_38_before_referenced_rewards() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.rewards, result.reference.rewards);
    Ok(())
}

#[test]
fn e2e_39_before_referenced_disk_balances() -> TestResult {
    let result = observe(3)?;
    assert_eq!(result.actual.disk_balances, result.reference.disk_balances);
    Ok(())
}

#[test]
fn e2e_40_before_referenced_disk_sequences() -> TestResult {
    let result = observe(3)?;
    assert_eq!(
        result.actual.disk_sequences,
        result.reference.disk_sequences
    );
    Ok(())
}

#[test]
fn e2e_41_after_both_hash() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.hash, result.reference.hash);
    Ok(())
}

#[test]
fn e2e_42_after_both_height() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.height, result.reference.height);
    Ok(())
}

#[test]
fn e2e_43_after_both_path() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.path, result.reference.path);
    Ok(())
}

#[test]
fn e2e_44_after_both_batches() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.batches, result.reference.batches);
    Ok(())
}

#[test]
fn e2e_45_after_both_balances() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.balances, result.reference.balances);
    Ok(())
}

#[test]
fn e2e_46_after_both_sequences() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.sequences, result.reference.sequences);
    Ok(())
}

#[test]
fn e2e_47_after_both_issued() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.issued, result.reference.issued);
    Ok(())
}

#[test]
fn e2e_48_after_both_rewards() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.rewards, result.reference.rewards);
    Ok(())
}

#[test]
fn e2e_49_after_both_disk_balances() -> TestResult {
    let result = observe(4)?;
    assert_eq!(result.actual.disk_balances, result.reference.disk_balances);
    Ok(())
}

#[test]
fn e2e_50_after_both_disk_sequences() -> TestResult {
    let result = observe(4)?;
    assert_eq!(
        result.actual.disk_sequences,
        result.reference.disk_sequences
    );
    Ok(())
}
