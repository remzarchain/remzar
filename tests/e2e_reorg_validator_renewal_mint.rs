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
    clock: Arc<TimeManager>,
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
            clock,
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
    let time = parent.metadata.timestamp + 20 + offset;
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
struct ValidatorView {
    tip: Hash,
    next_height: u64,
    join_height: u64,
    last_renew_height: u64,
    last_renew_timestamp: u64,
    committee: Vec<String>,
    committee_hash: Hash,
    renewal_due: bool,
    reward_eligible: bool,
    mint_allowed: bool,
}

struct Comparison {
    actual: ValidatorView,
    reference: ValidatorView,
}

fn validator_view(n: &mut Node, tip: &Block, wallet: &str) -> TestResult<ValidatorView> {
    let next = tip.metadata.index + 1;
    let mint_allowed = mint_decision(n, tip, wallet)?;
    let vs = n.builder.validator_state();
    let meta = vs.meta_for(wallet).ok_or("missing shared validator")?;
    let committee = LeaderSchedule::committee_snapshot(
        vs,
        n.builder.consensus().committee_eligibility(),
        &n.clock,
        tip.block_hash,
        next,
    )
    .map_err(fmt_err)?;
    Ok(ValidatorView {
        tip: n.tip()?,
        next_height: next,
        join_height: meta.join_height,
        last_renew_height: meta.last_renew_height,
        last_renew_timestamp: meta.last_renew_timestamp,
        committee: committee.validators,
        committee_hash: committee.committee_hash,
        renewal_due: vs.registration_due_at(wallet, next).map_err(fmt_err)?,
        reward_eligible: vs.reward_eligible_at(wallet, next),
        mint_allowed,
    })
}

use remzar::reorganization::reorg_006_manager::ReorgManager;

use remzar::blockchain::transaction_002_tx_register::RegisterNodeTx;

fn registration(wallet: &str, timestamp: u64) -> TestResult<TxKind> {
    let mut reg = RegisterNodeTx::new(wallet.to_owned()).map_err(fmt_err)?;
    reg.timestamp = timestamp;
    reg.validate_structural().map_err(fmt_err)?;
    Ok(TxKind::RegisterNode(reg))
}

fn mint_decision(n: &mut Node, parent: &Block, wallet: &str) -> TestResult<bool> {
    let next = parent.metadata.index + 1;
    // Set only the runtime tip checkpoint. Preserve the validator map rebuilt
    // by the reorg manager so a stale detached renewal is observable.
    n.builder
        .consensus_mut()
        .reset_runtime_proposal_safety_state(next - 1, parent.block_hash);
    let committee = LeaderSchedule::committee_snapshot(
        n.builder.validator_state(),
        n.builder.consensus().committee_eligibility(),
        &n.clock,
        parent.block_hash,
        next,
    )
    .map_err(fmt_err)?;
    let member = committee.contains_wallet(wallet);
    let allowed = n
        .builder
        .consensus()
        .local_wallet_can_attempt_mint_at(next, parent.block_hash)
        .is_ok();
    assert_eq!(
        allowed, member,
        "local mint preflight disagreed with canonical membership"
    );
    Ok(allowed)
}

fn exercise(case: usize) -> TestResult<Comparison> {
    let target = identity(2).0;
    let founder = identity(1).0;
    let joined = [1u64, 2, 3, 1, 2][case];
    let lease = Config::CANONICAL_LEASE_BLOCKS;
    let last_eligible = joined + lease;
    // Case 3 checks the inclusive last eligible height. Others cross expiry.
    let winner_height = if case == 3 {
        last_eligible - 1
    } else {
        last_eligible
    };
    let renewal_height = winner_height - 1;
    let mut common = Vec::new();
    let mut parent = genesis()?;
    for h in 1..renewal_height {
        let mut registrations = Vec::new();
        if h == joined {
            registrations.push(registration(&target, parent.metadata.timestamp + 20)?);
        }
        if h == lease / 2 {
            registrations.push(registration(&founder, parent.metadata.timestamp + 20)?);
        }
        let p = packet(&parent, 1, 0, registrations)?;
        parent = p.block.clone();
        common.push(p);
    }
    let old = packet(
        &parent,
        1,
        0,
        vec![registration(&target, parent.metadata.timestamp + 20)?],
    )?;
    let new = packet(&parent, 1, 1, vec![])?;
    let tip = packet(&new.block, 1, 0, vec![])?;
    let mut n = replay(2, &common)?;
    append(&mut n, &old)?;
    n.builder
        .validator_state_mut()
        .rebuild_from_chain(None)
        .map_err(fmt_err)?;
    let prior = n
        .builder
        .validator_state()
        .meta_for(&target)
        .ok_or("missing old validator")?;
    assert_eq!(
        (prior.join_height, prior.last_renew_height),
        (joined, renewal_height)
    );
    assert!(mint_decision(&mut n, &old.block, &target)?);
    assert!(
        n.builder
            .validator_state()
            .proposable_at(winner_height + 1, n.clock.proposer_delay_blocks())
            .contains(&target)
    );
    for p in if case == 4 {
        [&tip, &new]
    } else {
        [&new, &tip]
    } {
        stage(&n, p, ForkBlockStatus::SideBranch, true)?;
    }
    switch(&mut n, &tip, ReForkConfig::default())?;
    common.extend([new, tip.clone()]);
    let mut clean = replay(2, &common)?;
    clean
        .builder
        .validator_state_mut()
        .rebuild_from_chain(None)
        .map_err(fmt_err)?;
    let after = n
        .builder
        .validator_state()
        .meta_for(&target)
        .ok_or("shared registration was lost")?;
    assert_eq!(
        (after.join_height, after.last_renew_height),
        (joined, joined)
    );
    assert_eq!(
        n.builder.validator_state().all(),
        clean.builder.validator_state().all()
    );
    let eligible = mint_decision(&mut n, &tip.block, &target)?;
    assert_eq!(eligible, mint_decision(&mut clean, &tip.block, &target)?);
    assert_eq!(eligible, winner_height + 1 <= last_eligible);
    Ok(Comparison {
        actual: validator_view(&mut n, &tip.block, &target)?,
        reference: validator_view(&mut clean, &tip.block, &target)?,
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
fn e2e_01_expired_join_one_tip() -> TestResult {
    let o = observe(0)?;
    assert_eq!(o.actual.tip, o.reference.tip);
    Ok(())
}

#[test]
fn e2e_02_expired_join_one_next_height() -> TestResult {
    let o = observe(0)?;
    assert_eq!(o.actual.next_height, o.reference.next_height);
    Ok(())
}

#[test]
fn e2e_03_expired_join_one_join_height() -> TestResult {
    let o = observe(0)?;
    assert_eq!(o.actual.join_height, o.reference.join_height);
    Ok(())
}

#[test]
fn e2e_04_expired_join_one_last_renew_height() -> TestResult {
    let o = observe(0)?;
    assert_eq!(o.actual.last_renew_height, o.reference.last_renew_height);
    Ok(())
}

#[test]
fn e2e_05_expired_join_one_last_renew_timestamp() -> TestResult {
    let o = observe(0)?;
    assert_eq!(
        o.actual.last_renew_timestamp,
        o.reference.last_renew_timestamp
    );
    Ok(())
}

#[test]
fn e2e_06_expired_join_one_committee() -> TestResult {
    let o = observe(0)?;
    assert_eq!(o.actual.committee, o.reference.committee);
    Ok(())
}

#[test]
fn e2e_07_expired_join_one_committee_hash() -> TestResult {
    let o = observe(0)?;
    assert_eq!(o.actual.committee_hash, o.reference.committee_hash);
    Ok(())
}

#[test]
fn e2e_08_expired_join_one_renewal_due() -> TestResult {
    let o = observe(0)?;
    assert_eq!(o.actual.renewal_due, o.reference.renewal_due);
    Ok(())
}

#[test]
fn e2e_09_expired_join_one_reward_eligible() -> TestResult {
    let o = observe(0)?;
    assert_eq!(o.actual.reward_eligible, o.reference.reward_eligible);
    Ok(())
}

#[test]
fn e2e_10_expired_join_one_mint_allowed() -> TestResult {
    let o = observe(0)?;
    assert_eq!(o.actual.mint_allowed, o.reference.mint_allowed);
    Ok(())
}

#[test]
fn e2e_11_expired_join_two_tip() -> TestResult {
    let o = observe(1)?;
    assert_eq!(o.actual.tip, o.reference.tip);
    Ok(())
}

#[test]
fn e2e_12_expired_join_two_next_height() -> TestResult {
    let o = observe(1)?;
    assert_eq!(o.actual.next_height, o.reference.next_height);
    Ok(())
}

#[test]
fn e2e_13_expired_join_two_join_height() -> TestResult {
    let o = observe(1)?;
    assert_eq!(o.actual.join_height, o.reference.join_height);
    Ok(())
}

#[test]
fn e2e_14_expired_join_two_last_renew_height() -> TestResult {
    let o = observe(1)?;
    assert_eq!(o.actual.last_renew_height, o.reference.last_renew_height);
    Ok(())
}

#[test]
fn e2e_15_expired_join_two_last_renew_timestamp() -> TestResult {
    let o = observe(1)?;
    assert_eq!(
        o.actual.last_renew_timestamp,
        o.reference.last_renew_timestamp
    );
    Ok(())
}

#[test]
fn e2e_16_expired_join_two_committee() -> TestResult {
    let o = observe(1)?;
    assert_eq!(o.actual.committee, o.reference.committee);
    Ok(())
}

#[test]
fn e2e_17_expired_join_two_committee_hash() -> TestResult {
    let o = observe(1)?;
    assert_eq!(o.actual.committee_hash, o.reference.committee_hash);
    Ok(())
}

#[test]
fn e2e_18_expired_join_two_renewal_due() -> TestResult {
    let o = observe(1)?;
    assert_eq!(o.actual.renewal_due, o.reference.renewal_due);
    Ok(())
}

#[test]
fn e2e_19_expired_join_two_reward_eligible() -> TestResult {
    let o = observe(1)?;
    assert_eq!(o.actual.reward_eligible, o.reference.reward_eligible);
    Ok(())
}

#[test]
fn e2e_20_expired_join_two_mint_allowed() -> TestResult {
    let o = observe(1)?;
    assert_eq!(o.actual.mint_allowed, o.reference.mint_allowed);
    Ok(())
}

#[test]
fn e2e_21_expired_join_three_tip() -> TestResult {
    let o = observe(2)?;
    assert_eq!(o.actual.tip, o.reference.tip);
    Ok(())
}

#[test]
fn e2e_22_expired_join_three_next_height() -> TestResult {
    let o = observe(2)?;
    assert_eq!(o.actual.next_height, o.reference.next_height);
    Ok(())
}

#[test]
fn e2e_23_expired_join_three_join_height() -> TestResult {
    let o = observe(2)?;
    assert_eq!(o.actual.join_height, o.reference.join_height);
    Ok(())
}

#[test]
fn e2e_24_expired_join_three_last_renew_height() -> TestResult {
    let o = observe(2)?;
    assert_eq!(o.actual.last_renew_height, o.reference.last_renew_height);
    Ok(())
}

#[test]
fn e2e_25_expired_join_three_last_renew_timestamp() -> TestResult {
    let o = observe(2)?;
    assert_eq!(
        o.actual.last_renew_timestamp,
        o.reference.last_renew_timestamp
    );
    Ok(())
}

#[test]
fn e2e_26_expired_join_three_committee() -> TestResult {
    let o = observe(2)?;
    assert_eq!(o.actual.committee, o.reference.committee);
    Ok(())
}

#[test]
fn e2e_27_expired_join_three_committee_hash() -> TestResult {
    let o = observe(2)?;
    assert_eq!(o.actual.committee_hash, o.reference.committee_hash);
    Ok(())
}

#[test]
fn e2e_28_expired_join_three_renewal_due() -> TestResult {
    let o = observe(2)?;
    assert_eq!(o.actual.renewal_due, o.reference.renewal_due);
    Ok(())
}

#[test]
fn e2e_29_expired_join_three_reward_eligible() -> TestResult {
    let o = observe(2)?;
    assert_eq!(o.actual.reward_eligible, o.reference.reward_eligible);
    Ok(())
}

#[test]
fn e2e_30_expired_join_three_mint_allowed() -> TestResult {
    let o = observe(2)?;
    assert_eq!(o.actual.mint_allowed, o.reference.mint_allowed);
    Ok(())
}

#[test]
fn e2e_31_lease_boundary_tip() -> TestResult {
    let o = observe(3)?;
    assert_eq!(o.actual.tip, o.reference.tip);
    Ok(())
}

#[test]
fn e2e_32_lease_boundary_next_height() -> TestResult {
    let o = observe(3)?;
    assert_eq!(o.actual.next_height, o.reference.next_height);
    Ok(())
}

#[test]
fn e2e_33_lease_boundary_join_height() -> TestResult {
    let o = observe(3)?;
    assert_eq!(o.actual.join_height, o.reference.join_height);
    Ok(())
}

#[test]
fn e2e_34_lease_boundary_last_renew_height() -> TestResult {
    let o = observe(3)?;
    assert_eq!(o.actual.last_renew_height, o.reference.last_renew_height);
    Ok(())
}

#[test]
fn e2e_35_lease_boundary_last_renew_timestamp() -> TestResult {
    let o = observe(3)?;
    assert_eq!(
        o.actual.last_renew_timestamp,
        o.reference.last_renew_timestamp
    );
    Ok(())
}

#[test]
fn e2e_36_lease_boundary_committee() -> TestResult {
    let o = observe(3)?;
    assert_eq!(o.actual.committee, o.reference.committee);
    Ok(())
}

#[test]
fn e2e_37_lease_boundary_committee_hash() -> TestResult {
    let o = observe(3)?;
    assert_eq!(o.actual.committee_hash, o.reference.committee_hash);
    Ok(())
}

#[test]
fn e2e_38_lease_boundary_renewal_due() -> TestResult {
    let o = observe(3)?;
    assert_eq!(o.actual.renewal_due, o.reference.renewal_due);
    Ok(())
}

#[test]
fn e2e_39_lease_boundary_reward_eligible() -> TestResult {
    let o = observe(3)?;
    assert_eq!(o.actual.reward_eligible, o.reference.reward_eligible);
    Ok(())
}

#[test]
fn e2e_40_lease_boundary_mint_allowed() -> TestResult {
    let o = observe(3)?;
    assert_eq!(o.actual.mint_allowed, o.reference.mint_allowed);
    Ok(())
}

#[test]
fn e2e_41_child_indexed_first_tip() -> TestResult {
    let o = observe(4)?;
    assert_eq!(o.actual.tip, o.reference.tip);
    Ok(())
}

#[test]
fn e2e_42_child_indexed_first_next_height() -> TestResult {
    let o = observe(4)?;
    assert_eq!(o.actual.next_height, o.reference.next_height);
    Ok(())
}

#[test]
fn e2e_43_child_indexed_first_join_height() -> TestResult {
    let o = observe(4)?;
    assert_eq!(o.actual.join_height, o.reference.join_height);
    Ok(())
}

#[test]
fn e2e_44_child_indexed_first_last_renew_height() -> TestResult {
    let o = observe(4)?;
    assert_eq!(o.actual.last_renew_height, o.reference.last_renew_height);
    Ok(())
}

#[test]
fn e2e_45_child_indexed_first_last_renew_timestamp() -> TestResult {
    let o = observe(4)?;
    assert_eq!(
        o.actual.last_renew_timestamp,
        o.reference.last_renew_timestamp
    );
    Ok(())
}

#[test]
fn e2e_46_child_indexed_first_committee() -> TestResult {
    let o = observe(4)?;
    assert_eq!(o.actual.committee, o.reference.committee);
    Ok(())
}

#[test]
fn e2e_47_child_indexed_first_committee_hash() -> TestResult {
    let o = observe(4)?;
    assert_eq!(o.actual.committee_hash, o.reference.committee_hash);
    Ok(())
}

#[test]
fn e2e_48_child_indexed_first_renewal_due() -> TestResult {
    let o = observe(4)?;
    assert_eq!(o.actual.renewal_due, o.reference.renewal_due);
    Ok(())
}

#[test]
fn e2e_49_child_indexed_first_reward_eligible() -> TestResult {
    let o = observe(4)?;
    assert_eq!(o.actual.reward_eligible, o.reference.reward_eligible);
    Ok(())
}

#[test]
fn e2e_50_child_indexed_first_mint_allowed() -> TestResult {
    let o = observe(4)?;
    assert_eq!(o.actual.mint_allowed, o.reference.mint_allowed);
    Ok(())
}
