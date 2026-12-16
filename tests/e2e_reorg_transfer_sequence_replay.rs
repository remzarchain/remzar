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
        reorg_001_block_index::ReorgBlockIndex,
        reorg_002_chain_view::ReorgChainView,
        reorg_004_batch_index::ReorgBatchIndex,
        reorg_005_fork_choice::{ForkAction, ReForkConfig},
    },
    storage::rocksdb_006_manager_ext::ForkBlockStatus,
};

// Signed branch fixtures enter at the reorg manager's validated-block boundary.
fn packet(parent: &Block, miner: u8, offset: u64, mut txs: Vec<TxKind>) -> TestResult<Packet> {
    let h = parent.metadata.index + 1;
    let signed_at = txs
        .iter()
        .filter_map(|tx| match tx {
            TxKind::Transfer(transfer) => Some(transfer.timestamp),
            _ => None,
        })
        .max()
        .unwrap_or(0);
    let time = (parent.metadata.timestamp + 20 + offset).max(signed_at);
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

fn switch(n: &mut Node, goal: &Packet, cfg: ReForkConfig) -> TestResult {
    let old = n.tip()?;
    let action = ReorgManager::new(n.db.clone(), cfg)
        .handle_new_block(&goal.block, &mut n.chain, Some(&mut n.builder))
        .map_err(fmt_err)?;
    let ForkAction::Reorg(plan) = action else {
        return Err(format!("expected switch, got {action:?}"));
    };
    assert_eq!(
        (plan.old_tip_hash, plan.new_tip_hash),
        (old, goal.block.block_hash)
    );
    assert!(!plan.detach.is_empty() && !plan.attach.is_empty());
    assert_eq!(n.tip()?, goal.block.block_hash);
    Ok(())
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

fn spend(receiver: &str, amount: u64, sequence: u64) -> TestResult<TxKind> {
    let (sender, key) = identity(1);
    Ok(TxKind::Transfer(
        Transaction::new(sender, receiver.to_owned(), amount, sequence, &key).map_err(fmt_err)?,
    ))
}

fn exercise(case: usize) -> TestResult<Comparison> {
    let sender = identity(1).0;
    let a = identity(3).0;
    let b = identity(4).0;
    let opening = packet(&genesis()?, 1, 0, vec![])?;
    let amount = [3u64, 17, 41, 73, 97][case];
    let losing = packet(&opening.block, 1, 0, vec![spend(&a, amount, 0)?])?;
    let mut payments = vec![spend(&b, amount + 1, 0)?];
    if case == 3 {
        payments.push(spend(&b, 5, 1)?);
    }
    let winning = packet(&opening.block, 1, 1, payments)?;
    let seq = if case == 3 { 2 } else { 1 };
    let second_recipient = if case == 4 { &a } else { &b };
    let child = packet(&winning.block, 1, 0, vec![spend(second_recipient, 7, seq)?])?;
    let wallets = [sender.clone(), a.clone(), b.clone()];
    let mut n = replay(1, &[opening.clone(), losing.clone()])?;
    assert_eq!(n.chain.get_balance(&a), amount);
    assert_eq!(n.chain.get_sequence(&sender), 1);
    for p in if case == 2 {
        [&child, &winning]
    } else {
        [&winning, &child]
    } {
        stage(&n, p, ForkBlockStatus::SideBranch, true)?;
    }
    switch(&mut n, &child, ReForkConfig::default())?;
    let clean = replay(1, &[opening, winning, child])?;
    let total_paid = amount + 1 + if case == 3 { 5 } else { 0 } + 7;
    assert_eq!(n.chain.get_sequence(&sender), seq + 1);
    assert_eq!(
        n.chain.get_balance(&sender),
        clean.chain.total_issued_micro() - total_paid
    );
    assert_eq!(n.chain.get_balance(&a), if case == 4 { 7 } else { 0 });
    assert_eq!(
        n.chain.get_balance(&b),
        total_paid - n.chain.get_balance(&a)
    );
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
fn e2e_01_small_transfer_hash() -> TestResult {
    let o = observe(0)?;
    assert_eq!(o.actual.hash, o.reference.hash);
    Ok(())
}

#[test]
fn e2e_02_small_transfer_height() -> TestResult {
    let o = observe(0)?;
    assert_eq!(o.actual.height, o.reference.height);
    Ok(())
}

#[test]
fn e2e_03_small_transfer_path() -> TestResult {
    let o = observe(0)?;
    assert_eq!(o.actual.path, o.reference.path);
    Ok(())
}

#[test]
fn e2e_04_small_transfer_batches() -> TestResult {
    let o = observe(0)?;
    assert_eq!(o.actual.batches, o.reference.batches);
    Ok(())
}

#[test]
fn e2e_05_small_transfer_balances() -> TestResult {
    let o = observe(0)?;
    assert_eq!(o.actual.balances, o.reference.balances);
    Ok(())
}

#[test]
fn e2e_06_small_transfer_sequences() -> TestResult {
    let o = observe(0)?;
    assert_eq!(o.actual.sequences, o.reference.sequences);
    Ok(())
}

#[test]
fn e2e_07_small_transfer_issued() -> TestResult {
    let o = observe(0)?;
    assert_eq!(o.actual.issued, o.reference.issued);
    Ok(())
}

#[test]
fn e2e_08_small_transfer_rewards() -> TestResult {
    let o = observe(0)?;
    assert_eq!(o.actual.rewards, o.reference.rewards);
    Ok(())
}

#[test]
fn e2e_09_small_transfer_disk_balances() -> TestResult {
    let o = observe(0)?;
    assert_eq!(o.actual.disk_balances, o.reference.disk_balances);
    Ok(())
}

#[test]
fn e2e_10_small_transfer_disk_sequences() -> TestResult {
    let o = observe(0)?;
    assert_eq!(o.actual.disk_sequences, o.reference.disk_sequences);
    Ok(())
}

#[test]
fn e2e_11_different_amount_hash() -> TestResult {
    let o = observe(1)?;
    assert_eq!(o.actual.hash, o.reference.hash);
    Ok(())
}

#[test]
fn e2e_12_different_amount_height() -> TestResult {
    let o = observe(1)?;
    assert_eq!(o.actual.height, o.reference.height);
    Ok(())
}

#[test]
fn e2e_13_different_amount_path() -> TestResult {
    let o = observe(1)?;
    assert_eq!(o.actual.path, o.reference.path);
    Ok(())
}

#[test]
fn e2e_14_different_amount_batches() -> TestResult {
    let o = observe(1)?;
    assert_eq!(o.actual.batches, o.reference.batches);
    Ok(())
}

#[test]
fn e2e_15_different_amount_balances() -> TestResult {
    let o = observe(1)?;
    assert_eq!(o.actual.balances, o.reference.balances);
    Ok(())
}

#[test]
fn e2e_16_different_amount_sequences() -> TestResult {
    let o = observe(1)?;
    assert_eq!(o.actual.sequences, o.reference.sequences);
    Ok(())
}

#[test]
fn e2e_17_different_amount_issued() -> TestResult {
    let o = observe(1)?;
    assert_eq!(o.actual.issued, o.reference.issued);
    Ok(())
}

#[test]
fn e2e_18_different_amount_rewards() -> TestResult {
    let o = observe(1)?;
    assert_eq!(o.actual.rewards, o.reference.rewards);
    Ok(())
}

#[test]
fn e2e_19_different_amount_disk_balances() -> TestResult {
    let o = observe(1)?;
    assert_eq!(o.actual.disk_balances, o.reference.disk_balances);
    Ok(())
}

#[test]
fn e2e_20_different_amount_disk_sequences() -> TestResult {
    let o = observe(1)?;
    assert_eq!(o.actual.disk_sequences, o.reference.disk_sequences);
    Ok(())
}

#[test]
fn e2e_21_child_indexed_first_hash() -> TestResult {
    let o = observe(2)?;
    assert_eq!(o.actual.hash, o.reference.hash);
    Ok(())
}

#[test]
fn e2e_22_child_indexed_first_height() -> TestResult {
    let o = observe(2)?;
    assert_eq!(o.actual.height, o.reference.height);
    Ok(())
}

#[test]
fn e2e_23_child_indexed_first_path() -> TestResult {
    let o = observe(2)?;
    assert_eq!(o.actual.path, o.reference.path);
    Ok(())
}

#[test]
fn e2e_24_child_indexed_first_batches() -> TestResult {
    let o = observe(2)?;
    assert_eq!(o.actual.batches, o.reference.batches);
    Ok(())
}

#[test]
fn e2e_25_child_indexed_first_balances() -> TestResult {
    let o = observe(2)?;
    assert_eq!(o.actual.balances, o.reference.balances);
    Ok(())
}

#[test]
fn e2e_26_child_indexed_first_sequences() -> TestResult {
    let o = observe(2)?;
    assert_eq!(o.actual.sequences, o.reference.sequences);
    Ok(())
}

#[test]
fn e2e_27_child_indexed_first_issued() -> TestResult {
    let o = observe(2)?;
    assert_eq!(o.actual.issued, o.reference.issued);
    Ok(())
}

#[test]
fn e2e_28_child_indexed_first_rewards() -> TestResult {
    let o = observe(2)?;
    assert_eq!(o.actual.rewards, o.reference.rewards);
    Ok(())
}

#[test]
fn e2e_29_child_indexed_first_disk_balances() -> TestResult {
    let o = observe(2)?;
    assert_eq!(o.actual.disk_balances, o.reference.disk_balances);
    Ok(())
}

#[test]
fn e2e_30_child_indexed_first_disk_sequences() -> TestResult {
    let o = observe(2)?;
    assert_eq!(o.actual.disk_sequences, o.reference.disk_sequences);
    Ok(())
}

#[test]
fn e2e_31_two_spends_in_batch_hash() -> TestResult {
    let o = observe(3)?;
    assert_eq!(o.actual.hash, o.reference.hash);
    Ok(())
}

#[test]
fn e2e_32_two_spends_in_batch_height() -> TestResult {
    let o = observe(3)?;
    assert_eq!(o.actual.height, o.reference.height);
    Ok(())
}

#[test]
fn e2e_33_two_spends_in_batch_path() -> TestResult {
    let o = observe(3)?;
    assert_eq!(o.actual.path, o.reference.path);
    Ok(())
}

#[test]
fn e2e_34_two_spends_in_batch_batches() -> TestResult {
    let o = observe(3)?;
    assert_eq!(o.actual.batches, o.reference.batches);
    Ok(())
}

#[test]
fn e2e_35_two_spends_in_batch_balances() -> TestResult {
    let o = observe(3)?;
    assert_eq!(o.actual.balances, o.reference.balances);
    Ok(())
}

#[test]
fn e2e_36_two_spends_in_batch_sequences() -> TestResult {
    let o = observe(3)?;
    assert_eq!(o.actual.sequences, o.reference.sequences);
    Ok(())
}

#[test]
fn e2e_37_two_spends_in_batch_issued() -> TestResult {
    let o = observe(3)?;
    assert_eq!(o.actual.issued, o.reference.issued);
    Ok(())
}

#[test]
fn e2e_38_two_spends_in_batch_rewards() -> TestResult {
    let o = observe(3)?;
    assert_eq!(o.actual.rewards, o.reference.rewards);
    Ok(())
}

#[test]
fn e2e_39_two_spends_in_batch_disk_balances() -> TestResult {
    let o = observe(3)?;
    assert_eq!(o.actual.disk_balances, o.reference.disk_balances);
    Ok(())
}

#[test]
fn e2e_40_two_spends_in_batch_disk_sequences() -> TestResult {
    let o = observe(3)?;
    assert_eq!(o.actual.disk_sequences, o.reference.disk_sequences);
    Ok(())
}

#[test]
fn e2e_41_recipient_on_both_forks_hash() -> TestResult {
    let o = observe(4)?;
    assert_eq!(o.actual.hash, o.reference.hash);
    Ok(())
}

#[test]
fn e2e_42_recipient_on_both_forks_height() -> TestResult {
    let o = observe(4)?;
    assert_eq!(o.actual.height, o.reference.height);
    Ok(())
}

#[test]
fn e2e_43_recipient_on_both_forks_path() -> TestResult {
    let o = observe(4)?;
    assert_eq!(o.actual.path, o.reference.path);
    Ok(())
}

#[test]
fn e2e_44_recipient_on_both_forks_batches() -> TestResult {
    let o = observe(4)?;
    assert_eq!(o.actual.batches, o.reference.batches);
    Ok(())
}

#[test]
fn e2e_45_recipient_on_both_forks_balances() -> TestResult {
    let o = observe(4)?;
    assert_eq!(o.actual.balances, o.reference.balances);
    Ok(())
}

#[test]
fn e2e_46_recipient_on_both_forks_sequences() -> TestResult {
    let o = observe(4)?;
    assert_eq!(o.actual.sequences, o.reference.sequences);
    Ok(())
}

#[test]
fn e2e_47_recipient_on_both_forks_issued() -> TestResult {
    let o = observe(4)?;
    assert_eq!(o.actual.issued, o.reference.issued);
    Ok(())
}

#[test]
fn e2e_48_recipient_on_both_forks_rewards() -> TestResult {
    let o = observe(4)?;
    assert_eq!(o.actual.rewards, o.reference.rewards);
    Ok(())
}

#[test]
fn e2e_49_recipient_on_both_forks_disk_balances() -> TestResult {
    let o = observe(4)?;
    assert_eq!(o.actual.disk_balances, o.reference.disk_balances);
    Ok(())
}

#[test]
fn e2e_50_recipient_on_both_forks_disk_sequences() -> TestResult {
    let o = observe(4)?;
    assert_eq!(o.actual.disk_sequences, o.reference.disk_sequences);
    Ok(())
}
