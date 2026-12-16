//! Centralized timing and slot clock for Remzar (PoR era).

use std::time::{Duration, Instant};

use crate::blockchain::genesis_002_file::GenesisFile;
use crate::utility::alpha_001_global_configuration::GlobalConfiguration;
use crate::utility::alpha_002_error_detection_system::ErrorDetection;
use crate::utility::time_policy::{ChainTimePolicyConfig, TimePolicy};

/// Runtime producer policy only. Never used to reinterpret historical blocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalProposalBudget {
    pub round: u64,
    /// Maximum monotonic time for puzzle solving AND its validation.
    pub puzzle_budget_secs: u64,
    /// Earlier of this height's current round end and the current slot's
    /// proposal end. Assembly is tied to the authorized candidate timestamp.
    pub publication_end_unix: u64,
}

/// Local admission distinguishes fresh work from a context-matched cached proof.
/// This is scheduling information, never consensus authorization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalMintStage {
    NeedsPuzzle,
    PuzzleStaged,
}

/// Runtime timing configuration (seconds-first).
#[derive(Clone, Debug)]
pub struct TimeConfig {
    /// Nominal slot cadence in **seconds**, not minimum parent timestamp spacing.
    pub block_interval_secs: u64,

    /// Configured puzzle interval in **seconds**, validated against the round budget.
    pub puzzle_interval_secs: u64,

    /// Minimum warm-up time after registration before a validator may propose.
    pub activation_warmup_secs: u64,

    /// UNIX timestamp (seconds) when slot 0 starts. All nodes align to this.
    pub genesis_time_unix: u64,

    /// Number of blocks to skip before rewards are issued.
    pub reward_delay_blocks: usize,

    /// Number of blocks a (re)joining validator must wait before being eligible
    /// to propose. Mirrors `GlobalConfiguration::QUARANTINE_BLOCKS`.
    pub quarantine_blocks: u64,

    /// Number of heights per epoch if you group slots into epochs.
    pub epoch_slots: u64,

    // ────────────────────────────────
    // ✅ PoR failover rounds settings
    // ────────────────────────────────
    /// τ (tau) = how long we give a leader before moving to the next leader
    /// within the same height.
    ///
    /// Recommended: τ >= puzzle_interval + slack.
    pub failover_window_secs: u64,

    /// Tail buffer inside a nominal slot reserved for propagation.
    /// NOTE: producer policy knob, not a hard consensus reject.
    pub slot_gossip_buffer_secs: u64,

    /// Proposal deadline inside the nominal slot (seconds from height start).
    /// NOTE: producer policy knob, not a hard consensus reject.
    pub failover_proposal_deadline_secs: u64,

    /// Max rounds that fit inside the proposal window (>=1).
    /// NOTE: producer policy knob, not a consensus cap.
    pub failover_max_rounds: u64,

    /// Tight drift allowance for deterministic timestamp gating.
    pub slot_gate_drift_secs: u64,
}

impl TimeConfig {
    /// Local work reserve: puzzle + assembly + clock uncertainty + exclusive
    /// deadline margin. Leader grace defines the round duration; charging the
    /// entire grace again here admitted only the first second of a 9s round.
    /// This reserve controls local admission; the fresh-chain clock below defines round origins.
    pub fn local_start_reserve_secs(&self) -> Result<u64, ErrorDetection> {
        self.puzzle_interval_secs
            .checked_add(GlobalConfiguration::FAILOVER_BUILD_SLACK_SECS)
            .and_then(|v| v.checked_add(GlobalConfiguration::LOCAL_MINT_CLOCK_UNCERTAINTY_SECS))
            .and_then(|v| {
                v.checked_add(GlobalConfiguration::LOCAL_MINT_EXCLUSIVE_DEADLINE_MARGIN_SECS)
            })
            .ok_or_else(|| validation_err("TimeConfig: round budget overflow"))
    }

    /// Read the configured puzzle duration without masking invalid values.
    fn effective_puzzle_secs() -> u64 {
        GlobalConfiguration::PUZZLE_CREATION_INTERVAL_SECS
    }

    /// Derive failover parameters; validate rejects invalid or inconsistent budgets.
    fn effective_failover_params(
        block_interval_secs: u64,
        _puzzle_interval_secs: u64,
    ) -> (u64, u64, u64, u64, u64) {
        let tau = GlobalConfiguration::FAILOVER_WINDOW_SECS;
        let gossip = GlobalConfiguration::SLOT_GOSSIP_BUFFER_SECS;
        let deadline = block_interval_secs.saturating_sub(gossip);
        let rounds = deadline.checked_div(tau).unwrap_or(0);
        (
            tau,
            gossip,
            deadline,
            rounds,
            GlobalConfiguration::SLOT_GATE_DRIFT_SECS,
        )
    }

    /// Build from a known `genesis_time_unix` using seconds-first globals.
    pub fn from_genesis_ts(genesis_time_unix: u64) -> Self {
        let block_interval_secs = GlobalConfiguration::BLOCK_CREATION_INTERVAL_SECS;
        let puzzle_interval_secs = Self::effective_puzzle_secs();

        let (
            failover_window_secs,
            slot_gossip_buffer_secs,
            failover_proposal_deadline_secs,
            failover_max_rounds,
            slot_gate_drift_secs,
        ) = Self::effective_failover_params(block_interval_secs, puzzle_interval_secs);

        Self {
            block_interval_secs,
            puzzle_interval_secs,
            activation_warmup_secs: GlobalConfiguration::ACTIVATION_WARMUP_SECS,
            reward_delay_blocks: GlobalConfiguration::REWARD_DELAY_BLOCKS,
            genesis_time_unix,
            quarantine_blocks: GlobalConfiguration::QUARANTINE_BLOCKS,
            epoch_slots: GlobalConfiguration::EPOCH_SLOTS,

            failover_window_secs,
            slot_gossip_buffer_secs,
            failover_proposal_deadline_secs,
            failover_max_rounds,
            slot_gate_drift_secs,
        }
    }

    /// Load `genesis_block.timestamp` from a `genesis.json` and build config.
    pub fn from_genesis_file(path: &str) -> Result<Self, ErrorDetection> {
        let gf = GenesisFile::from_json_file(path)?;
        let cfg = Self::from_genesis_ts(gf.genesis_block.timestamp);
        cfg.validate()?;
        Ok(cfg)
    }

    /// Deterministic validation for the time configuration.
    pub fn validate(&self) -> Result<(), ErrorDetection> {
        TimePolicy::validate_unix_secs_structural(
            "TimeConfig.genesis_time_unix",
            self.genesis_time_unix,
        )?;

        self.chain_time_policy_config().validate()?;

        if self.puzzle_interval_secs == 0 {
            return Err(validation_err(
                "TimeConfig invalid: puzzle_interval_secs must be >= 1",
            ));
        }

        if self.puzzle_interval_secs > self.block_interval_secs.max(1) {
            return Err(validation_err(format!(
                "TimeConfig invalid: puzzle_interval_secs={} > block_interval_secs={}",
                self.puzzle_interval_secs, self.block_interval_secs
            )));
        }

        if self.failover_window_secs == 0 {
            return Err(validation_err(
                "TimeConfig invalid: failover_window_secs must be >= 1",
            ));
        }

        if self.failover_proposal_deadline_secs == 0 {
            return Err(validation_err(
                "TimeConfig invalid: failover_proposal_deadline_secs must be >= 1",
            ));
        }

        if self.failover_max_rounds == 0 {
            return Err(validation_err(
                "TimeConfig invalid: failover_max_rounds must be >= 1",
            ));
        }

        let minimum_round = self.local_start_reserve_secs()?;
        if self.failover_window_secs < minimum_round {
            return Err(validation_err(
                "TimeConfig: round cannot fit puzzle, build and local deadline margins",
            ));
        }
        let deadline = self
            .block_interval_secs
            .checked_sub(self.slot_gossip_buffer_secs)
            .filter(|v| *v > 0)
            .ok_or_else(|| validation_err("TimeConfig: gossip buffer consumes the slot"))?;
        if self.failover_proposal_deadline_secs != deadline {
            return Err(validation_err(
                "TimeConfig: proposal deadline differs from slot minus gossip",
            ));
        }
        let rounds = deadline
            .checked_div(self.failover_window_secs)
            .ok_or_else(|| validation_err("TimeConfig: failover window must be positive"))?;
        if rounds == 0 || self.failover_max_rounds != rounds {
            return Err(validation_err(
                "TimeConfig: round count does not match proposal budget",
            ));
        }
        if self.epoch_slots == 0 {
            return Err(validation_err("TimeConfig: epoch_slots must be positive"));
        }

        Ok(())
    }

    /// Build the deterministic chain-time validation config used by TimePolicy.
    #[inline]
    pub fn chain_time_policy_config(&self) -> ChainTimePolicyConfig {
        ChainTimePolicyConfig::new(
            self.genesis_time_unix,
            self.block_interval_secs,
            self.slot_gate_drift_secs,
        )
    }

    /// Derived: activation delay in *blocks* = ceil(warmup / block_interval).
    pub fn activation_delay_blocks(&self) -> u64 {
        let b = self.block_interval_secs.max(1);
        self.activation_warmup_secs.div_ceil(b)
    }

    /// SINGLE ELIGIBILITY RULE (ONE SOURCE OF TRUTH)
    #[inline]
    pub fn proposer_delay_blocks(&self) -> u64 {
        self.activation_delay_blocks().max(self.quarantine_blocks)
    }

    #[inline]
    pub fn block_interval(&self) -> Duration {
        Duration::from_secs(self.block_interval_secs.max(1))
    }

    #[inline]
    pub fn puzzle_interval(&self) -> Duration {
        Duration::from_secs(self.puzzle_interval_secs.max(1))
    }

    // ─────────────────────────── Failover accessors ───────────────────────────

    #[inline]
    pub fn failover_window(&self) -> Duration {
        Duration::from_secs(self.failover_window_secs.max(1))
    }

    #[inline]
    pub fn failover_window_secs(&self) -> u64 {
        self.failover_window_secs.max(1)
    }

    #[inline]
    pub fn slot_gossip_buffer_secs(&self) -> u64 {
        self.slot_gossip_buffer_secs
    }

    #[inline]
    pub fn proposal_deadline_secs(&self) -> u64 {
        self.failover_proposal_deadline_secs.max(1)
    }

    #[inline]
    pub fn max_rounds(&self) -> u64 {
        self.failover_max_rounds.max(1)
    }

    #[inline]
    pub fn slot_gate_drift_secs(&self) -> u64 {
        self.slot_gate_drift_secs
    }
}

/// Optional helper container for BFT round timeouts.
#[derive(Clone, Copy, Debug)]
pub struct ConsensusTimeouts {
    pub propose: Duration,
    pub prevote: Duration,
    pub precommit: Duration,
}

/// Derived, strongly-typed manager with helpers for consensus & scheduling.
#[derive(Clone, Debug)]
pub struct TimeManager {
    cfg: TimeConfig,
}

impl TimeManager {
    /// Compatibility constructor; production callers should use `new_checked`.
    pub fn new(cfg: TimeConfig) -> Self {
        if let Err(e) = cfg.validate() {
            tracing::debug!(
                "[STARTUP][WARN] TimeManager config validation failed: {:?}",
                e
            );
        }
        Self { cfg }
    }

    /// Construct from a ready `TimeConfig` and fail fast if invalid.
    pub fn new_checked(cfg: TimeConfig) -> Result<Self, ErrorDetection> {
        cfg.validate()?;
        Ok(Self { cfg })
    }

    /// One-stop helper: load `genesis.json` and construct.
    pub fn new_from_genesis_file(path: &str) -> Result<Self, ErrorDetection> {
        Self::new_checked(TimeConfig::from_genesis_file(path)?)
    }

    // ─────────────────────────── Accessors ───────────────────────────

    #[inline]
    pub fn cfg(&self) -> &TimeConfig {
        &self.cfg
    }

    #[inline]
    pub fn block_interval(&self) -> Duration {
        self.cfg.block_interval()
    }

    #[inline]
    pub fn puzzle_interval(&self) -> Duration {
        self.cfg.puzzle_interval()
    }

    #[inline]
    pub fn block_interval_secs(&self) -> u64 {
        self.cfg.block_interval_secs.max(1)
    }

    #[inline]
    pub fn puzzle_interval_secs(&self) -> u64 {
        self.cfg.puzzle_interval_secs.max(1)
    }

    #[inline]
    pub fn activation_delay_blocks(&self) -> u64 {
        self.cfg.activation_delay_blocks()
    }

    #[inline]
    pub fn quarantine_blocks(&self) -> u64 {
        self.cfg.quarantine_blocks
    }

    /// SINGLE ELIGIBILITY RULE (ONE SOURCE OF TRUTH)
    #[inline]
    pub fn proposer_delay_blocks(&self) -> u64 {
        self.cfg.proposer_delay_blocks()
    }

    #[inline]
    pub fn epoch_slots(&self) -> u64 {
        self.cfg.epoch_slots.max(1)
    }

    // ─────────────────────────── Failover accessors ───────────────────────────

    /// τ (tau) — leader window length inside a height.
    #[inline]
    pub fn failover_window_secs(&self) -> u64 {
        self.cfg.failover_window_secs()
    }

    /// Max rounds per nominal slot (producer policy, >=1).
    #[inline]
    pub fn failover_max_rounds(&self) -> u64 {
        self.cfg.max_rounds()
    }

    /// Proposal deadline inside nominal slot (producer policy).
    #[inline]
    pub fn proposal_deadline_secs(&self) -> u64 {
        self.cfg.proposal_deadline_secs()
    }

    /// Tail buffer reserved for gossip (producer policy).
    #[inline]
    pub fn slot_gossip_buffer_secs(&self) -> u64 {
        self.cfg.slot_gossip_buffer_secs()
    }

    /// Tight drift allowed for deterministic timestamp gating.
    #[inline]
    pub fn slot_gate_drift_secs(&self) -> u64 {
        self.cfg.slot_gate_drift_secs()
    }

    /// Deterministic chain-time validation config used by TimePolicy.
    #[inline]
    pub fn chain_time_policy_config(&self) -> ChainTimePolicyConfig {
        self.cfg.chain_time_policy_config()
    }

    /// Scheduling helper: sync polling should be at least as fast as failover.
    #[inline]
    pub fn sync_poll_interval(&self) -> Duration {
        Duration::from_secs(self.failover_window_secs().max(1))
    }

    /// Scheduling helper: registry heartbeat should not be slower than failover.
    #[inline]
    pub fn registry_heartbeat_interval(&self, configured_secs: Option<u64>) -> Option<Duration> {
        configured_secs.map(|secs| {
            Duration::from_secs(secs.max(1)).min(Duration::from_secs(self.failover_window_secs()))
        })
    }

    /// Scheduling helper: first periodic tasks should align to the next slot.
    #[inline]
    pub fn start_after_next_slot(&self, now_unix: u64) -> Duration {
        if now_unix < self.cfg.genesis_time_unix {
            return Duration::from_secs(self.cfg.genesis_time_unix.saturating_sub(now_unix));
        }
        let next_slot = self.current_slot(now_unix).saturating_add(1);
        let start_unix = self.slot_start_unix(next_slot);
        Duration::from_secs(start_unix.saturating_sub(now_unix))
    }

    /// Timeouts for a single consensus round as fractions of the block time.
    pub fn consensus_timeouts(&self) -> ConsensusTimeouts {
        let bi = self.block_interval();
        let vote_timeout = bi.checked_div(5).unwrap_or(Duration::ZERO);
        ConsensusTimeouts {
            propose: bi.saturating_sub(vote_timeout).saturating_sub(vote_timeout),
            prevote: vote_timeout,
            precommit: vote_timeout,
        }
    }

    // ───────────────────────────── Slot/Height clock ───────────────────────────

    /// Translate remaining publication time into a puzzle budget while
    /// preserving assembly time and the existing whole-second clock margin.
    /// Strict `>` matches PuzzleEngine's exclusive monotonic deadline.
    fn puzzle_budget_from_remaining(&self, remaining: u64) -> Option<u64> {
        remaining
            .checked_sub(GlobalConfiguration::FAILOVER_BUILD_SLACK_SECS)
            .and_then(|v| v.checked_sub(GlobalConfiguration::LOCAL_MINT_CLOCK_UNCERTAINTY_SECS))
            .filter(|v| *v > self.puzzle_interval_secs())
    }

    /// Round-only admission used by the leader guard. An unavailable window
    /// returns None; invalid configuration is an error, never silently ignored.
    pub fn local_round_puzzle_budget_secs(
        &self,
        in_round: u64,
    ) -> Result<Option<u64>, ErrorDetection> {
        self.cfg.validate()?;
        let Some(remaining) = self.failover_window_secs().checked_sub(in_round) else {
            return Ok(None);
        };
        if remaining < self.cfg.local_start_reserve_secs()? {
            return Ok(None);
        }
        Ok(self.puzzle_budget_from_remaining(remaining))
    }

    /// Shared scheduler/engine admission. Reusing a proof only needs assembly
    /// time; it must not be charged another puzzle or full-round start reserve.
    /// The caller must derive stage from the actual height/parent/local wallet
    /// and recheck after preflight, which may invalidate a cached proof.
    pub fn local_attempt_round(
        &self,
        height: u64,
        now: u64,
        stage: LocalMintStage,
    ) -> Result<Option<u64>, ErrorDetection> {
        match stage {
            LocalMintStage::NeedsPuzzle => Ok(self
                .local_proposal_budget(height, now)?
                .map(|budget| budget.round)),
            LocalMintStage::PuzzleStaged => {
                if now < self.height_start_unix_checked(height)? {
                    return Ok(None);
                }
                let available = self.local_assembly_budget_secs(height, now, now)?;
                if available
                    .is_some_and(|secs| secs >= GlobalConfiguration::FAILOVER_BUILD_SLACK_SECS)
                {
                    let (round, _) = self.round_for_height_from_block_timestamp(height, now)?;
                    Ok(Some(round))
                } else {
                    Ok(None)
                }
            }
        }
    }

    /// Single pre-puzzle admission policy used by scheduler, engine and puzzle
    /// preparation. Round origin is the actual height, not the wall-clock slot.
    /// The proposal tail also bounds puzzle work, so a late puzzle cannot spend
    /// the time reserved for assembly. Recompute after awaited preflight work.
    pub fn local_proposal_budget(
        &self,
        height: u64,
        now: u64,
    ) -> Result<Option<LocalProposalBudget>, ErrorDetection> {
        self.cfg.validate()?;
        let height_start = self.height_start_unix_checked(height)?;
        if now < height_start {
            return Ok(None);
        }
        let (round, since_height) = self.round_for_height_from_block_timestamp(height, now)?;
        let in_round = self.in_round_from_height_elapsed(since_height);
        if self.local_round_puzzle_budget_secs(in_round)?.is_none() {
            return Ok(None);
        }
        let publication_end_unix = self.local_publication_end_unix(height, now)?;
        let Some(remaining) = publication_end_unix.checked_sub(now) else {
            return Ok(None);
        };
        Ok(self
            .puzzle_budget_from_remaining(remaining)
            .map(|puzzle_budget_secs| LocalProposalBudget {
                round,
                puzzle_budget_secs,
                publication_end_unix,
            }))
    }

    /// Deadline of an authorized candidate. Unlike admission this does NOT
    /// reserve another puzzle: the puzzle has already completed. Keep the
    /// candidate's original round/slot even if wall time advances afterward.
    pub fn local_publication_end_unix(
        &self,
        height: u64,
        candidate_timestamp: u64,
    ) -> Result<u64, ErrorDetection> {
        self.cfg.validate()?;
        let (_, since_height) =
            self.round_for_height_from_block_timestamp(height, candidate_timestamp)?;
        let in_round = self.in_round_from_height_elapsed(since_height);
        let round_end = candidate_timestamp
            .checked_sub(in_round)
            .and_then(|v| v.checked_add(self.failover_window_secs()))
            .ok_or_else(|| validation_err("Local publication round overflow"))?;
        let slot = self.current_slot_checked(candidate_timestamp)?;
        let proposal_end = self
            .slot_start_unix_checked(slot)?
            .checked_add(self.proposal_deadline_secs())
            .ok_or_else(|| validation_err("Local publication proposal overflow"))?;
        Ok(round_end.min(proposal_end))
    }

    /// Preserve the existing clock deduction for post-puzzle assembly. Reject
    /// wall time before the candidate timestamp; retain its original deadline.
    pub fn local_assembly_budget_secs(
        &self,
        height: u64,
        candidate_timestamp: u64,
        now: u64,
    ) -> Result<Option<u64>, ErrorDetection> {
        let end = self.local_publication_end_unix(height, candidate_timestamp)?;
        if now < candidate_timestamp {
            return Ok(None);
        }
        Ok(end
            .checked_sub(now)
            .and_then(|v| v.checked_sub(GlobalConfiguration::LOCAL_MINT_CLOCK_UNCERTAINTY_SECS))
            .filter(|v| *v > 0))
    }

    /// Runtime wall-clock UNIX seconds.
    #[inline]
    pub fn now_unix() -> u64 {
        Self::now_unix_result().unwrap_or(0)
    }

    /// Runtime wall-clock UNIX seconds with explicit error reporting.
    #[inline]
    pub fn now_unix_result() -> Result<u64, ErrorDetection> {
        TimePolicy::now_unix_secs_runtime()
    }

    /// Deterministic slot number shared by all nodes for a supplied UNIX timestamp.
    #[inline]
    pub fn current_slot(&self, now_unix: u64) -> u64 {
        let elapsed = now_unix.saturating_sub(self.cfg.genesis_time_unix);
        let denom = self.block_interval_secs();
        elapsed.div_euclid(denom)
    }

    /// Checked deterministic slot number for a supplied UNIX timestamp.
    pub fn current_slot_checked(&self, now_unix: u64) -> Result<u64, ErrorDetection> {
        self.cfg.validate()?;
        self.chain_time_policy_config()
            .slot_for_timestamp_checked(now_unix)
    }

    /// UNIX start time of a given slot (deterministic schedule).
    #[inline]
    pub fn slot_start_unix(&self, slot: u64) -> u64 {
        self.cfg
            .genesis_time_unix
            .saturating_add(slot.saturating_mul(self.block_interval_secs()))
    }

    /// Checked UNIX start time of a given slot.
    pub fn slot_start_unix_checked(&self, slot: u64) -> Result<u64, ErrorDetection> {
        self.cfg.validate()?;
        self.chain_time_policy_config()
            .slot_start_unix_checked(slot)
    }

    /// Nominal start of a block height using the existing leader convention.
    ///
    /// Height 1 starts at slot 0; height 2 starts at slot 1. Height 0 returns
    /// the genesis anchor for compatibility, but has no proposer round.
    /// This saturating helper is for scheduling/display; contextual validation
    /// must use the checked variant.
    #[inline]
    pub fn height_start_unix(&self, height: u64) -> u64 {
        self.slot_start_unix(height.saturating_sub(1))
    }

    /// Checked nominal height start, including overflow and timestamp bounds.
    pub fn height_start_unix_checked(&self, height: u64) -> Result<u64, ErrorDetection> {
        self.cfg.validate()?;
        self.chain_time_policy_config()
            .height_start_unix_checked(height)
    }

    /// Seconds since deterministic height start (UNBOUNDED).
    #[inline]
    pub fn secs_since_height_start(&self, height: u64, now_unix: u64) -> u64 {
        let start = self.height_start_unix(height);
        now_unix.saturating_sub(start)
    }

    /// Runtime failover round for a height (UNBOUNDED).
    ///
    /// Times before the nominal start clamp to round zero. This convenience
    /// method does not authorize a block; use the checked timestamp helper
    /// for contextual validation.
    #[inline]
    pub fn round_for_height_at_time(&self, height: u64, now_unix: u64) -> u64 {
        let since = self.secs_since_height_start(height, now_unix);
        self.round_from_height_elapsed(since).unwrap_or(u64::MAX)
    }

    /// Seconds elapsed since the start of `slot` (clamped to <= block interval_secs).
    #[inline]
    pub fn secs_into_slot(&self, slot: u64, now_unix: u64) -> u64 {
        let start = self.slot_start_unix(slot);
        let delta = now_unix.saturating_sub(start);
        delta.min(self.block_interval_secs())
    }

    /// Checked seconds elapsed since the start of `slot`.
    pub fn secs_into_slot_checked(&self, slot: u64, now_unix: u64) -> Result<u64, ErrorDetection> {
        self.cfg.validate()?;
        self.chain_time_policy_config()
            .secs_into_slot_checked(slot, now_unix)
    }

    /// Determine the current failover round within the given slot using wall clock.
    #[inline]
    pub fn round_in_slot(&self, slot: u64, now_unix: u64) -> u64 {
        let tau = self.failover_window_secs().max(1);
        let deadline = self.proposal_deadline_secs().max(1);

        let mut t = self.secs_into_slot(slot, now_unix);
        if t >= deadline {
            t = deadline.saturating_sub(1);
        }

        let r = t.div_euclid(tau);
        r.min(self.failover_max_rounds().saturating_sub(1))
    }

    // Round IDs count only usable windows, excluding the gossip tail.
    // Every slot opens a full round even when height lags far behind wall time.
    fn round_from_height_elapsed(&self, since: u64) -> Result<u64, ErrorDetection> {
        let slot = since.div_euclid(self.block_interval_secs());
        let within = since
            .rem_euclid(self.block_interval_secs())
            .div_euclid(self.failover_window_secs())
            .min(self.failover_max_rounds().saturating_sub(1));
        slot.checked_mul(self.failover_max_rounds())
            .and_then(|base| base.checked_add(within))
            .ok_or_else(|| validation_err("Proposer round overflow"))
    }

    pub(crate) fn in_round_from_height_elapsed(&self, since: u64) -> u64 {
        let into = since.rem_euclid(self.block_interval_secs());
        let within = into
            .div_euclid(self.failover_window_secs())
            .min(self.failover_max_rounds().saturating_sub(1));
        // Tail timestamps remain beyond the last round's end, never a new window.
        // within <= into / window, so this product and subtraction cannot overflow.
        into.saturating_sub(within.saturating_mul(self.failover_window_secs()))
    }

    /// Derive an unbounded proposer round from a non-genesis block timestamp.
    ///
    /// Matches the existing LeaderSchedule boundary: timestamps before the
    /// nominal height start are rejected. Slot drift does not authorize an
    /// earlier proposer round. This validates schedule context only; callers
    /// must separately validate the actual parent and proposer.
    pub fn round_for_height_from_block_timestamp(
        &self,
        height: u64,
        block_ts_unix: u64,
    ) -> Result<(u64, u64), ErrorDetection> {
        self.cfg.validate()?;
        TimePolicy::validate_unix_secs_structural("block.timestamp", block_ts_unix)?;

        if height == 0 {
            return Err(validation_err(
                "Cannot derive a proposer round for genesis height 0",
            ));
        }

        let start = self.height_start_unix_checked(height)?;
        let since = block_ts_unix.checked_sub(start).ok_or_else(|| {
            validation_err(format!(
                "block timestamp {} is earlier than nominal start {} for height {}",
                block_ts_unix, start, height
            ))
        })?;
        let round = self.round_from_height_elapsed(since)?;

        Ok((round, since))
    }

    /// Derive a wall-clock slot and round within that slot.
    ///
    /// This is not a height-based proposer round: after missed slots, derive
    /// that round from the actual block height with
    /// `round_for_height_from_block_timestamp` instead.
    pub fn slot_and_round_from_block_timestamp(
        &self,
        block_ts_unix: u64,
    ) -> Result<(u64, u64, u64), ErrorDetection> {
        self.cfg.validate()?;

        let (slot, into) = TimePolicy::derive_slot_from_block_timestamp(
            self.chain_time_policy_config(),
            block_ts_unix,
        )?;

        let tau = self.failover_window_secs().max(1);
        let round = into
            .div_euclid(tau)
            .min(self.failover_max_rounds().saturating_sub(1));

        Ok((slot, round, into))
    }

    /// Sleep until the *next* wall-clock slot boundary.
    pub fn sleep_until_next_slot(&self) {
        let now = Self::now_unix();
        let slot = self.current_slot(now);
        let next = self.slot_start_unix(slot.saturating_add(1));

        let mut remaining = next.saturating_sub(Self::now_unix());
        let bi = self.block_interval_secs();
        if remaining > bi {
            remaining = bi;
        }

        if remaining == 0 {
            return;
        }

        let _sleep_begin = Instant::now();
        std::thread::sleep(Duration::from_secs(remaining));

        let now2 = Self::now_unix();
        if now2 < next {
            let delta = next.saturating_sub(now2);
            if delta > 0 {
                std::thread::sleep(Duration::from_secs(delta));
            }
        }
    }

    // ───────────────────── Proposal gating helpers ──────────────────────

    /// Whether a validator is past the height-based activation delay *and* health gate.
    pub fn is_eligible_for_proposal(
        &self,
        now_height: u64,
        registration_inclusion_height: u64,
        is_fully_synced: bool,
    ) -> bool {
        now_height >= registration_inclusion_height.saturating_add(self.activation_delay_blocks())
            && is_fully_synced
    }

    /// Guardrail: warn loudly if globals drift from our runtime derivation.
    pub fn assert_activation_delay_consistent(&self) {
        let derived = self.activation_delay_blocks();
        let configured = GlobalConfiguration::VALIDATOR_ACTIVATION_DELAY_BLOCKS;
        if derived != configured {
            tracing::debug!(
                "[STARTUP][WARN] Activation delay mismatch: TimeManager={} blocks, GlobalConfiguration={} blocks. Canonical is TimeManager-derived.",
                derived,
                configured
            );
        }
    }

    /// Optional: warn if the runtime quarantine block setting differs from global constant.
    pub fn assert_quarantine_consistent(&self) {
        let configured = GlobalConfiguration::QUARANTINE_BLOCKS;
        if self.quarantine_blocks() != configured {
            tracing::debug!(
                "[STARTUP][WARN] Quarantine blocks mismatch: TimeManager={} blocks, GlobalConfiguration={} blocks.",
                self.quarantine_blocks(),
                configured
            );
        }
    }

    /// Warn if failover params look self-contradictory.
    pub fn assert_failover_consistent(&self) {
        let bi = self.block_interval_secs().max(1);
        let tau = self.failover_window_secs().max(1);
        let deadline = self.proposal_deadline_secs().max(1);
        let rounds = self.failover_max_rounds().max(1);
        let drift = self.slot_gate_drift_secs();

        if tau > bi {
            tracing::debug!(
                "[STARTUP][WARN] Failover window τ={}s is > block interval {}s; failover scheduling may be ineffective.",
                tau,
                bi
            );
        }

        if deadline > bi {
            tracing::debug!(
                "[STARTUP][WARN] Proposal deadline {}s is > block interval {}s; check SLOT_GOSSIP_BUFFER_SECS.",
                deadline,
                bi
            );
        }

        if rounds == 0 {
            tracing::debug!("[STARTUP][WARN] failover_max_rounds computed as 0; clamped to 1.");
        }

        if drift > 30 {
            tracing::debug!(
                "[STARTUP][WARN] SLOT_GATE_DRIFT_SECS={}s is unusually large; timestamp gating may be too permissive.",
                drift
            );
        }
    }

    // ────────────────────────── Epoch helpers (optional) ─────────────────────

    #[inline]
    pub fn epoch_of_height(&self, height: u64) -> u64 {
        let denom = self.epoch_slots().max(1);
        height.div_euclid(denom)
    }

    #[inline]
    pub fn slot_in_epoch(&self, height: u64) -> u64 {
        let denom = self.epoch_slots().max(1);
        height.rem_euclid(denom)
    }
}

#[inline]
fn validation_err(message: impl Into<String>) -> ErrorDetection {
    ErrorDetection::ValidationError {
        message: message.into(),
        tx_id: None,
    }
}
