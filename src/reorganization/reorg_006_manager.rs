//! reorg_006_manager.rs

use std::sync::Arc;
use tracing::{debug, warn};

use crate::blockchain::block_002_blocks::Block;
use crate::blockchain::blockchain_001_builder::BlockchainBuilder;
use crate::blockchain::transaction_005_tx_account_tree::AccountModelTree;
use crate::blockchain::transaction_005_tx_batch::TransactionBatch;
use crate::network::p2p_006_reqresp::Hash;
use crate::reorganization::reorg_001_block_index::ReorgBlockIndex;
use crate::reorganization::reorg_002_chain_view::ReorgChainView;
use crate::reorganization::reorg_004_batch_index::ReorgBatchIndex;
use crate::reorganization::reorg_005_fork_choice::{ForkAction, ReFork, ReForkConfig, ReorgPlan};
use crate::storage::rocksdb_005_manager::RockDBManager;
use crate::utility::alpha_002_error_detection_system::ErrorDetection;

pub const REORG_MISSING_BATCH_CONTEXT: &str = "reorg replacement batch missing";

/// High-level reorg orchestrator.
pub struct ReorgManager {
    db: Arc<RockDBManager>,
    block_index: ReorgBlockIndex,
    chain_view: ReorgChainView,
    batch_index: ReorgBatchIndex,
    fork: ReFork,
}

impl ReorgManager {
    /// Create a new reorg manager with an explicit `ReForkConfig`.
    pub fn new(db: Arc<RockDBManager>, cfg: ReForkConfig) -> Self {
        let fork = ReFork::new(Arc::clone(&db), cfg);
        Self {
            block_index: ReorgBlockIndex::new(Arc::clone(&db)),
            chain_view: ReorgChainView::new(Arc::clone(&db)),
            batch_index: ReorgBatchIndex::new(Arc::clone(&db)),
            db,
            fork,
        }
    }

    /// Convenience constructor for recommended mainnet defaults.
    pub fn mainnet_default(db: Arc<RockDBManager>) -> Self {
        let fork = ReFork::mainnet_default(Arc::clone(&db));
        Self {
            block_index: ReorgBlockIndex::new(Arc::clone(&db)),
            chain_view: ReorgChainView::new(Arc::clone(&db)),
            batch_index: ReorgBatchIndex::new(Arc::clone(&db)),
            db,
            fork,
        }
    }

    /// Expose a read-only reference to the underlying fork-choice engine.
    pub fn fork_engine(&self) -> &ReFork {
        &self.fork
    }

    /// Core entry point for handling a newly learned block.
    ///
    /// Call this only after:
    /// 1. The block has been fully validated.
    /// 2. The block has been stored by hash.
    /// 3. The block metadata has been stored by hash.
    ///
    /// Replacement batches may still be missing. Such a branch is deferred
    /// without canonical changes; the caller must hydrate batches by hash.
    /// Other validation/storage failures remain errors.
    pub fn handle_new_block(
        &self,
        new_block: &Block,
        chain: &mut AccountModelTree,
        builder: Option<&mut BlockchainBuilder>,
    ) -> Result<ForkAction, ErrorDetection> {
        let action = self.fork.on_new_block(new_block).map_err(|error| {
            warn!(
                "[REORG][PLAN_FAILED] candidate_height={} candidate_hash={} error={:?}",
                new_block.metadata.index,
                hex::encode(new_block.block_hash),
                error,
            );
            error
        })?;

        match &action {
            ForkAction::Stay => Ok(ForkAction::Stay),
            ForkAction::Reorg(plan) => {
                let missing = self.missing_reorg_batches(plan).map_err(|error| {
                    warn!(
                        "[REORG][PREVALIDATION_FAILED] old_tip_height={} new_tip_height={} error={:?}",
                        plan.old_tip_height, plan.new_tip_height, error,
                    );
                    error
                })?;
                if let Some((height, hash)) = missing.first() {
                    debug!(
                        "[REORG][DEFERRED] candidate_height={} candidate_hash={} missing_batches={} first_missing_height={} first_missing_block_hash={}",
                        plan.new_tip_height,
                        hex::encode(plan.new_tip_hash),
                        missing.len(),
                        height,
                        hex::encode(hash),
                    );
                    return Ok(ForkAction::NeedMoreData {
                        missing_hash: *hash,
                        context: REORG_MISSING_BATCH_CONTEXT,
                    });
                }

                debug!(
                    "[REORG][EXECUTE] applying reorg: old_tip_height={} new_tip_height={} common_ancestor_height={} old_tip_hash={} new_tip_hash={}",
                    plan.old_tip_height,
                    plan.new_tip_height,
                    plan.common_ancestor_height,
                    hex::encode(plan.old_tip_hash),
                    hex::encode(plan.new_tip_hash),
                );

                self.apply_reorg_plan(plan, chain, builder)
                    .map_err(|error| {
                        warn!(
                            "[REORG][APPLY_FAILED] old_tip_height={} new_tip_height={} error={:?}",
                            plan.old_tip_height, plan.new_tip_height, error,
                        );
                        error
                    })?;

                debug!(
                    "[REORG][SUCCESS] reorg applied successfully: old_tip_height={} new_tip_height={} common_ancestor_height={} old_tip_hash={} new_tip_hash={}",
                    plan.old_tip_height,
                    plan.new_tip_height,
                    plan.common_ancestor_height,
                    hex::encode(plan.old_tip_hash),
                    hex::encode(plan.new_tip_hash),
                );

                Ok(ForkAction::Reorg(plan.clone()))
            }
            ForkAction::NeedMoreData { .. } => Ok(action),
        }
    }

    /// Apply a precomputed `ReorgPlan`.
    ///
    /// This:
    /// 1. Prevalidates the complete branch and matching replacement batches.
    /// 2. Applies canonical DB reorg through `ReFork`, which rechecks the branch.
    /// 3. Remaps verified batches and rebuilds/persists `AccountModelTree`.
    /// 4. Optionally rebuilds `ValidatorState`.
    ///
    /// Errors returned by validation, remapping and rebuilding propagate.
    /// The existing multi-write transition is not atomic:
    /// an error after mutation starts does not imply rollback of earlier writes.
    pub fn apply_reorg_plan(
        &self,
        plan: &ReorgPlan,
        chain: &mut AccountModelTree,
        builder: Option<&mut BlockchainBuilder>,
    ) -> Result<(), ErrorDetection> {
        // Public callers cannot bypass complete branch prevalidation by supplying
        // a precomputed plan. Validate even NOOP plans before returning success.
        self.fork.validate_reorg_plan(plan)?;
        if plan.is_noop() {
            return Ok(());
        }

        // Load and verify every replacement batch before canonical mutation.
        // Replay requires a batch for every non-genesis block, including empty ones.
        let replacement_batches = self.prepare_reorg_batches(plan)?;
        chain.validate_replacement_transfer_state(
            plan.common_ancestor_height,
            &replacement_batches,
        )?;

        // ReFork repeats branch/tip checks and applies its validated block bytes.
        self.fork
            .apply_reorg(plan, |_h, _hash| Ok(()), |_h, _hash| Ok(()))?;

        // Publish the exact verified batches; missing data and write failures
        // must never silently preserve a detached branch's canonical projection.
        for (height, bytes) in &replacement_batches {
            self.batch_index
                .set_canonical_batch_at_height(*height, bytes)?;
        }

        // 3) Rebuild AccountModelTree from canonical chain.
        chain.reload_from_db_to_height(plan.new_tip_height)?;

        chain.commit()?;
        chain.flush_balances()?;

        // Replay has already applied every canonical batch through the new tip.
        // Publish that progress only after the rebuilt account state is persisted,
        // so pending sync responses cannot apply those batches and rewards again.
        // Set the exact height: a reorg may also move the applied tip backwards.
        self.db.set_addr_index_height(plan.new_tip_height)?;

        // 4) Optional validator-state rebuild from canonical chain.
        if let Some(builder) = builder {
            self.rebuild_validator_state(builder, plan.new_tip_height)?;
        }

        Ok(())
    }

    /// Return every missing replacement batch as `(height, block_hash)`.
    ///
    /// This performs complete block/parent prevalidation and checks every batch
    /// already present. Missing bytes are recoverable; corrupt bytes, read errors,
    /// invalid plans and mismatched batches are errors, never missing-data results.
    /// No canonical storage or account state is changed.
    ///
    /// The sync handler can inspect a plan through this method, request all missing
    /// batches by hash, and retain the original competing tip for reconsideration.
    pub fn missing_reorg_batches(
        &self,
        plan: &ReorgPlan,
    ) -> Result<Vec<(u64, Hash)>, ErrorDetection> {
        self.fork.validate_reorg_plan(plan)?;
        let mut missing = Vec::new();
        for step in &plan.attach {
            if self
                .load_verified_reorg_batch(step.height, &step.hash)?
                .is_none()
            {
                missing.push((step.height, step.hash));
            }
        }
        Ok(missing)
    }

    /// Read-only preparation; direct callers cannot bypass batch validation.
    /// Missing data returns an error before detach. Network callers should use
    /// `missing_reorg_batches` to obtain structured hydration requests first.
    fn prepare_reorg_batches(
        &self,
        plan: &ReorgPlan,
    ) -> Result<Vec<(u64, Vec<u8>)>, ErrorDetection> {
        let mut batches = Vec::with_capacity(plan.attach.len());
        for step in &plan.attach {
            let bytes = self
                .load_verified_reorg_batch(step.height, &step.hash)?
                .ok_or_else(|| ErrorDetection::NotFound {
                    resource: format!(
                        "reorg replacement batch at height {} for block {}",
                        step.height,
                        hex::encode(step.hash)
                    ),
                })?;
            batches.push((step.height, bytes));
        }
        Ok(batches)
    }

    /// Only an absent hash-keyed batch is `None`. Never substitute the current
    /// canonical height projection: it may belong to the branch being detached.
    fn load_verified_reorg_batch(
        &self,
        height: u64,
        hash: &Hash,
    ) -> Result<Option<Vec<u8>>, ErrorDetection> {
        let block = self
            .block_index
            .get_block(hash)?
            .ok_or_else(|| ErrorDetection::NotFound {
                resource: format!("reorg replacement block {}", hex::encode(hash)),
            })?;
        if block.metadata.index != height || block.block_hash != *hash {
            return Err(ErrorDetection::ValidationError {
                message: format!(
                    "Reorg replacement identity mismatch at height {} for block {}",
                    height,
                    hex::encode(hash)
                ),
                tx_id: None,
            });
        }
        let Some(bytes) = self.batch_index.get_batch_by_block_hash(hash)? else {
            return Ok(None);
        };
        let batch = TransactionBatch::deserialize(&bytes)?;
        if batch.index != height || batch.compute_merkle_root()? != block.metadata.merkle_root {
            return Err(ErrorDetection::ValidationError {
                message: format!(
                    "Reorg replacement batch does not match its block at height {} for block {}",
                    height,
                    hex::encode(hash)
                ),
                tx_id: None,
            });
        }
        Ok(Some(bytes))
    }

    /// Rebuild the canonical validator registry (`ValidatorState`) after reorg.
    /// - this is true reset-style rebuild from canonical chain data
    /// - it must not replay onto the existing in-memory validator map
    /// - detached-branch registrations must not survive the reorg
    fn rebuild_validator_state(
        &self,
        builder: &mut BlockchainBuilder,
        tip: u64,
    ) -> Result<(), ErrorDetection> {
        // Missing canonical evidence is a rebuild failure, not a diagnostic-only event.
        let canonical_tip_hash =
            self.load_canonical_hash_at_height(tip)?
                .ok_or_else(|| ErrorDetection::NotFound {
                    resource: format!("canonical hash at validator rebuild tip {tip}"),
                })?;
        let block = self
            .block_index
            .get_block(&canonical_tip_hash)?
            .ok_or_else(|| ErrorDetection::NotFound {
                resource: format!("canonical block at validator rebuild tip {tip}"),
            })?;
        if block.metadata.index != tip || block.block_hash != canonical_tip_hash {
            return Err(ErrorDetection::ValidationError {
                message: format!(
                    "Canonical tip identity mismatch during validator rebuild at {tip}"
                ),
                tx_id: None,
            });
        }
        block.validate_structural()?;

        let vs = builder.validator_state_mut();
        vs.rebuild_from_chain(Some(tip))?;

        Ok(())
    }

    /// Load canonical hash for a height from corrected canonical view first,
    /// then fall back to legacy block_{height}.
    fn load_canonical_hash_at_height(&self, height: u64) -> Result<Option<Hash>, ErrorDetection> {
        if let Some(hash) = self.chain_view.get_hash_at_height(height)? {
            return Ok(Some(hash));
        }

        let legacy_block = self.db.get_block_by_index(height)?;
        Ok(legacy_block.map(|b| b.block_hash))
    }
}
