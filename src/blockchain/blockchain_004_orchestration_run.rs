//! Top-level orchestration runner extracted from the unified orchestration loop.

use std::{sync::Arc, time::Duration};

use chrono::DateTime;
use futures::{StreamExt, future};
use libp2p::swarm::{Swarm, SwarmEvent};
use tokio::sync::{Mutex as TokioMutex, mpsc, oneshot};
use tokio::time::{Instant, MissedTickBehavior, interval_at};
use tracing::info;

use super::blockchain_003_orchestration_engine::{
    OrchestrationEngine, OrchestrationEngineArgs, SigningKey,
};
use crate::blockchain::{
    blockchain_001_builder::BlockchainBuilder, transaction_005_tx_account_tree::AccountModelTree,
};
use crate::commandline::s_04_view_blockchain_console::ConsoleBus;
use crate::consensus::por_000_ephemeral_registration::NodeEphemeral;
use crate::consensus::por_005_time_management::{LocalMintStage, TimeManager};
use crate::network::p2p_010_netcmd::NetCmd;
use crate::network::{
    p2p_003_behaviour::{OutEvent, RemzarBehaviour},
    p2p_008_broadcast::Broadcaster,
};
use crate::reorganization::reorg_006_manager::ReorgManager;
use crate::runtime::p2p_001_sync_builders::P2pSync;
use crate::runtime::p2p_005_sync_gossipsub::handle_gossipsub;
use crate::runtime::p2p_006_sync_runtime::NodeOpts;
use crate::storage::rocksdb_005_manager::RockDBManager;
use crate::utility::resource_monitor::ResourceMonitor;
use crate::utility::{alpha_002_error_detection_system::ErrorDetection, time_policy::TimePolicy};

// Runtime scheduling only: this module never changes consensus eligibility,
// quorum, leader selection, signatures, or block acceptance rules.
mod slot_scheduler {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum Attempt {
        Initial,
        Retry,
    }

    #[derive(Debug, Default)]
    pub(super) struct SlotScheduler {
        slot: Option<u64>,
        target_height: u64,
        last_round: Option<u64>,
        attempted_in_slot: bool,
        closed: bool,
    }

    impl SlotScheduler {
        /// Observe the actual wall-clock slot, never an interval tick count.
        pub(super) fn observe(&mut self, slot: u64, target_height: u64) -> bool {
            match self.slot {
                Some(previous) if slot < previous => false,
                Some(previous) if slot == previous => {
                    if target_height != self.target_height {
                        self.closed = true;
                    }
                    false
                }
                _ => {
                    self.slot = Some(slot);
                    // A height-based round can straddle a wall-clock slot.
                    // Preserve its reservation across that boundary.
                    if self.target_height != target_height {
                        self.last_round = None;
                    }
                    self.target_height = target_height;
                    self.attempted_in_slot = false;
                    self.closed = false;
                    true
                }
            }
        }

        /// Reserve one attempt per eligible round. A budget denial does not
        /// consume the round or permanently close the slot. All callers still
        /// go through the engine's canonical preflight and fresh timing checks.
        pub(super) fn attempt(
            &mut self,
            slot: u64,
            target_height: u64,
            round: u64,
            budget_available: bool,
        ) -> Option<Attempt> {
            if self.slot != Some(slot)
                || self.target_height != target_height
                || self.closed
                || !budget_available
                || self.last_round.is_some_and(|last| round <= last)
            {
                return None;
            }
            let attempt = if !self.attempted_in_slot {
                Attempt::Initial
            } else {
                Attempt::Retry
            };
            self.last_round = Some(round);
            self.attempted_in_slot = true;
            Some(attempt)
        }
    }
}

pub struct OrchestrationLoopArgs {
    pub db: Arc<RockDBManager>,
    pub node_ephemeral: NodeEphemeral,
    pub mempool: Arc<crate::blockchain::mempool::MemPool>,
    pub sync_engine: Arc<TokioMutex<P2pSync>>,
    pub signing_key: Arc<SigningKey>,
    pub tm: Arc<TimeManager>,
    pub reorg_manager: ReorgManager,
    pub local_wallet: String,
    pub console_bus: ConsoleBus,
}

pub struct OrchestrationLoop {
    pub engine: OrchestrationEngine,
}

impl OrchestrationLoop {
    pub fn new(args: OrchestrationLoopArgs) -> Self {
        Self {
            engine: OrchestrationEngine::new(OrchestrationEngineArgs {
                db: args.db,
                node_ephemeral: args.node_ephemeral,
                mempool: args.mempool,
                sync_engine: args.sync_engine,
                signing_key: args.signing_key,
                tm: args.tm,
                reorg_manager: args.reorg_manager,
                local_wallet: args.local_wallet,
                console_bus: args.console_bus,
            }),
        }
    }

    /// Runtime wall-clock UNIX seconds for orchestration scheduling.
    #[inline]
    fn now_unix_runtime() -> Result<u64, ErrorDetection> {
        TimePolicy::now_unix_secs_runtime()
    }

    /// Runtime-only UTC timestamp string for logs.
    fn runtime_log_timestamp() -> String {
        match TimePolicy::now_unix_secs_runtime() {
            Ok(now_unix) => {
                let Some(now_i64) = i64::try_from(now_unix).ok() else {
                    return format!("unix:{now_unix}");
                };

                DateTime::from_timestamp(now_i64, 0)
                    .map(|dt| dt.to_rfc3339())
                    .unwrap_or_else(|| format!("unix:{now_unix}"))
            }
            Err(_) => "time_unavailable".to_string(),
        }
    }

    pub async fn run_loop(
        &self,
        chain: &mut AccountModelTree,
        swarm: &mut Swarm<RemzarBehaviour>,
        mut shutdown_rx: oneshot::Receiver<()>,
        mut net_rx: Option<mpsc::Receiver<NetCmd>>,
        opts: &NodeOpts,
    ) -> Result<(), ErrorDetection> {
        // Keep the explorer alive for the lifetime of this node loop.
        let _explorer =
            match crate::explorer::explorer_001_api::start_from_env(Arc::clone(&self.engine.db))
                .await
            {
                Ok(handle) => handle,
                Err(error) => {
                    tracing::warn!(
                        %error,
                        "[EXPLORER] API startup failed; node continues"
                    );
                    None
                }
            };

        // Retain the guard until normal exit, error return, or future cancellation.
        let _resource_monitor = match std::path::absolute(&self.engine.db.directory.blockchain_path)
            .and_then(|database_dir| {
                ResourceMonitor::start(database_dir, chain.resource_state_sampler())
            }) {
            Ok(monitor) => Some(monitor),
            Err(error) => {
                tracing::warn!(%error, "[RESOURCE] Monitor startup failed; node continues");
                None
            }
        };

        tracing::debug!(
            "{} Joining all gossip topics at startup…",
            Self::runtime_log_timestamp()
        );
        Broadcaster::new(swarm).join_all_topics().ok();

        let is_founder_mode: bool = opts.founder;

        tracing::debug!(
            "{} [BOOT] node_mode={} local_wallet_present={}",
            Self::runtime_log_timestamp(),
            if is_founder_mode {
                "bootstrap"
            } else {
                "standard"
            },
            !self.engine.local_wallet.is_empty()
        );

        self.engine.tm.cfg().validate()?;
        let bi = self.engine.tm.block_interval();
        let tau_secs = self.engine.tm.failover_window_secs().max(1);
        let tau = Duration::from_secs(tau_secs);
        // Admission is owned by TimeManager and rechecked by the engine and
        // puzzle preparation after preflight; no separate scheduler threshold.
        self.engine.log_ephemeral_boot_snapshot();
        self.engine.init_boot_heartbeat_round();

        // The interval only wakes us. Wall-clock time determines slot and round.
        let scheduler_poll = Duration::from_millis(250);
        let mut scheduler_interval = interval_at(Instant::now(), scheduler_poll);
        scheduler_interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut scheduler = slot_scheduler::SlotScheduler::default();

        tracing::debug!(
            "{} [BOOT][SCHEDULER] slot={}s tau={}s poll={}ms wall_clock_slots=true",
            Self::runtime_log_timestamp(),
            bi.as_secs(),
            tau_secs,
            scheduler_poll.as_millis(),
        );

        let mut sync_interval = interval_at(Instant::now(), tau);
        sync_interval.set_missed_tick_behavior(MissedTickBehavior::Skip);

        let mut kad_interval = interval_at(Instant::now(), Duration::from_secs(45));
        kad_interval.set_missed_tick_behavior(MissedTickBehavior::Skip);

        let mut display_interval = if self.engine.display.log_sequence {
            let mut iv = interval_at(Instant::now(), Duration::from_secs(10));
            iv.set_missed_tick_behavior(MissedTickBehavior::Skip);
            Some(iv)
        } else {
            None
        };

        // Registry heartbeat should not be slower than failover cadence.
        let registry_period = self
            .engine
            .registry_heartbeat_secs
            .map(|secs| Duration::from_secs(secs.max(1)).min(tau));

        let mut registry_interval = if let Some(period) = registry_period {
            let mut iv = interval_at(Instant::now(), period);
            iv.set_missed_tick_behavior(MissedTickBehavior::Delay);
            Some(iv)
        } else {
            None
        };

        let mut last_logged_tip = self.engine.db.get_tip_height()?;
        let mut last_minted_height: Option<u64> = None;

        let mut mint_ticks: u64 = 0;
        let mut failover_retry_ticks: u64 = 0;
        let mut sync_ticks: u64 = 0;
        let mut registry_ticks: u64 = 0;

        self.engine.refresh_wallet_peer_latch(swarm);

        // Immediate sync seed before entering steady-state loop.
        self.engine.seed_sync(swarm).await;

        let mut miner: Option<BlockchainBuilder> = self.engine.initialize_miner();

        // Immediate early registry heartbeat so runtime health and local
        // self-demotion logic are populated before the first mint window.
        if registry_interval.is_some() {
            self.engine
                .handle_registry_tick(swarm, &mut miner, &mut registry_ticks)
                .await;
        }

        // Read-only preparation runs off the swarm task. Installation stays on
        // this owner and rejects output if either height or hash has changed.
        let mut validator_refresh: Option<
            tokio::task::JoinHandle<
                Result<crate::blockchain::validatorstate::PreparedValidatorState, ErrorDetection>,
            >,
        > = None;
        let mut refresh_retry_at = Instant::now();

        loop {
            tokio::select! {
                result = async {
            match validator_refresh.as_mut() {
                        Some(task) => task.await,
                        None => future::pending().await,
                    }
                } => {
                    validator_refresh = None;
                    match result {
                        Ok(Ok(prepared)) => {
                            if let Some(builder) = miner.as_mut() {
                                match builder.validator_state_mut().install_prepared(prepared) {
                                    Ok(true) => {},
                                    Ok(false) => tracing::debug!(
                                        "[VALIDATORS][REFRESH] result=discarded_stale_parent"
                                    ),
                                    Err(error) => {
                                        refresh_retry_at = Instant::now()
                                            .checked_add(Duration::from_secs(1))
                                            .ok_or_else(|| ErrorDetection::ValidationError {
                                                message: "Validator refresh retry deadline overflow".into(),
                                                tx_id: None,
                                            })?;
                                        tracing::warn!(?error, "[VALIDATORS][REFRESH] installation failed");
                                    }
                                }
                            }
                        }
                        Ok(Err(error)) => {
                            refresh_retry_at = Instant::now()
                                .checked_add(Duration::from_secs(1))
                                .ok_or_else(|| ErrorDetection::ValidationError {
                                    message: "Validator refresh retry deadline overflow".into(),
                                    tx_id: None,
                                })?;
                            tracing::warn!(?error, "[VALIDATORS][REFRESH] preparation failed; mint deferred");
                        }
                        Err(error) => {
                            refresh_retry_at = Instant::now()
                                .checked_add(Duration::from_secs(1))
                                .ok_or_else(|| ErrorDetection::ValidationError {
                                    message: "Validator refresh retry deadline overflow".into(),
                                    tx_id: None,
                                })?;
                            tracing::warn!(?error, "[VALIDATORS][REFRESH] worker failed; mint deferred");
                        }
                    }
                }

                // One owner of both slot opening and in-slot retries. A
                // handler crossing a boundary cannot strand the next slot:
                // the first subsequent poll observes and opens that slot.
                _ = scheduler_interval.tick() => {
                    // Do not reserve a round until canonical preparation is
                    // complete. While the worker runs, swarm/sync/heartbeat
                    // branches remain live. Recovery is retried at most once/s.
                    if validator_refresh.is_some() || Instant::now() < refresh_retry_at {
                        continue;
                    }
                    let Some(builder) = miner.as_mut() else { continue; };
                    if !self.engine.prepare_mint_parent(chain, builder) {
                        refresh_retry_at = Instant::now()
                            .checked_add(Duration::from_secs(1))
                            .ok_or_else(|| ErrorDetection::ValidationError {
                                message: "Validator refresh retry deadline overflow".into(),
                                tx_id: None,
                            })?;
                        continue;
                    }
                    match builder.validator_state().is_verified_at_current_tip() {
                        Ok(true) => {},
                        Ok(false) => {
                            let snapshot = builder.validator_state().clone();
                            validator_refresh = Some(tokio::task::spawn_blocking(move || {
                                let started = std::time::Instant::now();
                                let result = snapshot.prepare_refresh(None);
                                tracing::debug!(
                                    "[VALIDATORS][PREPARE] elapsed_ms={} success={}",
                                    started.elapsed().as_millis(), result.is_ok(),
                                );
                                result
                            }));
                            continue;
                        }
                        Err(error) => {
                            refresh_retry_at = Instant::now()
                                .checked_add(Duration::from_secs(1))
                                .ok_or_else(|| ErrorDetection::ValidationError {
                                    message: "Validator refresh retry deadline overflow".into(),
                                    tx_id: None,
                                })?;
                            tracing::warn!(?error, "[VALIDATORS][REFRESH] parent lookup failed; mint deferred");
                            continue;
                        }
                    }
                    // Fresh wall time AFTER preparation; no stale slot/round.
                    let now = Self::now_unix_runtime()?;
                    let slot = self.engine.tm.current_slot_checked(now)?;
                    let target_height = self.engine.db.get_tip_height()?.checked_add(1)
                        .ok_or_else(|| ErrorDetection::ValidationError {
                            message: "Mint target height overflow".into(), tx_id: None,
                        })?;
                    let slot_start = self.engine.tm.slot_start_unix_checked(slot)?;
                    let elapsed = self.engine.tm.secs_into_slot_checked(slot, now)?;
                    if scheduler.observe(slot, target_height) {
                        tracing::debug!(
                            "{} [SLOT][OPEN] slot={} slot_start={} target_height={} elapsed={}s block_interval={}s failover_window={}s",
                            Self::runtime_log_timestamp(), slot, slot_start,
                            target_height, elapsed, bi.as_secs(), tau_secs,
                        );
                    }

                    // A tip ahead of its nominal schedule must wait; asking for
                    // its round early would turn a normal deferral into an error.
                    if now < self.engine.tm.height_start_unix_checked(target_height)? {
                        continue;
                    }
                    let stage = match miner.as_ref() {
                        Some(stage_builder) => {
                            let parent_height = target_height.checked_sub(1)
                                .ok_or_else(|| ErrorDetection::ValidationError {
                                    message: "Mint target has no parent height".into(),
                                    tx_id: None,
                                })?;
                            let parent = self.engine.db.get_block_by_index(parent_height)?
                                .ok_or_else(|| ErrorDetection::NotFound {
                                    resource: format!("canonical mint parent {}", parent_height),
                                })?;
                            stage_builder.consensus().local_mint_stage(target_height, parent.block_hash)
                        }
                        None => LocalMintStage::NeedsPuzzle,
                    };
                    let Some(round) = self.engine.tm.local_attempt_round(target_height, now, stage)? else {
                        continue;
                    };
                    let Some(attempt) = scheduler.attempt(
                        slot, target_height, round, true,
                    ) else {
                        continue;
                    };
                    tracing::debug!(
                        "{} [SCHEDULER][ATTEMPT] slot={} target_height={} round={} elapsed={}s kind={:?}",
                        Self::runtime_log_timestamp(), slot, target_height,
                        round, elapsed, attempt,
                    );
                    match attempt {
                        slot_scheduler::Attempt::Initial => {
                            self.engine.handle_mint_tick(
                                chain, swarm, &mut miner, &mut last_logged_tip,
                                &mut last_minted_height, &mut mint_ticks, is_founder_mode,
                            ).await;
                        }
                        slot_scheduler::Attempt::Retry => {
                            self.engine.handle_failover_retry_tick(
                                chain, swarm, &mut miner, &mut last_logged_tip,
                                &mut last_minted_height, &mut failover_retry_ticks,
                                is_founder_mode,
                            ).await;
                        }
                    }
                    let tip_after = self.engine.db.get_tip_height()?;
                    tracing::debug!(
                        "{} [SCHEDULER][RESULT] slot={} target_height={} tip_after={} resolved={}",
                        Self::runtime_log_timestamp(), slot, target_height,
                        tip_after, tip_after >= target_height,
                    );
                    // The next observation closes the old target if the tip
                    // advanced or rolled back. No additional height is opened
                    // in this slot, even if another block arrives from a peer.
                }

                _ = sync_interval.tick() => {
                    self.engine.handle_sync_tick(swarm, &mut sync_ticks).await;
                }

                _ = kad_interval.tick() => {
                    let _ = swarm
                        .behaviour_mut()
                        .kademlia
                        .get_closest_peers(libp2p::PeerId::random());
                }

                Some(_) = async {
                    if let Some(iv) = registry_interval.as_mut() {
                        iv.tick().await;
                        Some(())
                    } else {
                        None::<()>
                    }
                } => {
                    self.engine
                        .handle_registry_tick(swarm, &mut miner, &mut registry_ticks)
                        .await;
                }

                Some(_) = async {
                    if let Some(iv) = display_interval.as_mut() {
                        iv.tick().await;
                        Some(())
                    } else {
                        None::<()>
                    }
                } => {
                    self.engine.print_new_blocks_since(
                        chain,
                        &mut last_logged_tip,
                        &mut last_minted_height,
                    );
                }

                cmd = async {
                    if let Some(rx) = net_rx.as_mut() {
                        rx.recv().await
                    } else {
                        future::pending::<Option<NetCmd>>().await
                    }
                } => {
                    let receiver_closed = self.engine.handle_net_cmd(swarm, cmd).await;
                    if receiver_closed {
                        net_rx = None;
                    }
                }

                raw_opt = swarm.next() => {
                    let raw = match raw_opt {
                        Some(ev) => ev,
                        None => {
                            break;
                        }
                    };

                    match raw {
                        SwarmEvent::Behaviour(OutEvent::Gossip(ge)) => {
                            match *ge {
                                libp2p::gossipsub::Event::Message {
                                    propagation_source,
                                    message_id,
                                    message,
                                } => {
                                    let src = propagation_source;

                                    let rebuilt_event = libp2p::gossipsub::Event::Message {
                                        propagation_source,
                                        message_id,
                                        message,
                                    };

                                    let mut syn_guard = self.engine.sync_engine.lock().await;
                                    let reg_arc = self.engine.node.ephemeral();

                                    if let Ok(mut reg_guard) = reg_arc.lock() {
                                        handle_gossipsub(
                                            rebuilt_event,
                                            src,
                                            swarm,
                                            chain,
                                            &self.engine.db,
                                            &self.engine.db,
                                            &self.engine.mempool,
                                            &mut reg_guard,
                                            &mut syn_guard,
                                            miner.as_mut(),
                                            &self.engine.local_wallet,
                                            opts,
                                        );
                                    } else {
                                        tracing::debug!(
                                            "{} [GOSSIP] WARN: failed to lock ephemeral registry mutex",
                                            Self::runtime_log_timestamp()
                                        );
                                    }

                                    self.engine.refresh_wallet_peer_latch(swarm);
                                    self.engine.print_new_blocks_since(
                                        chain,
                                        &mut last_logged_tip,
                                        &mut last_minted_height,
                                    );
                                }

                                other_gossip_event => {
                                    self.engine
                                        .route_non_gossip_swarm_event(
                                            SwarmEvent::Behaviour(
                                                OutEvent::Gossip(Box::new(other_gossip_event))
                                            ),
                                            swarm,
                                            miner.as_mut(),
                                        )
                                        .await;

                                    self.engine.refresh_wallet_peer_latch(swarm);
                                    self.engine.print_new_blocks_since(
                                        chain,
                                        &mut last_logged_tip,
                                        &mut last_minted_height,
                                    );
                                }
                            }
                        }

                        other => {
                            self.engine
                                .route_non_gossip_swarm_event(other, swarm, miner.as_mut())
                                .await;

                            self.engine.refresh_wallet_peer_latch(swarm);
                            self.engine.print_new_blocks_since(
                                chain,
                                &mut last_logged_tip,
                                &mut last_minted_height,
                            );
                        }
                    }
                }

                _ = &mut shutdown_rx => {
                    info!("OrchestrationLoop: shutdown signal received");
                    tracing::debug!(
                        "{} [SHUTDOWN] OrchestrationLoop got shutdown signal; exiting loop.",
                        Self::runtime_log_timestamp()
                    );
                    break;
                }
            }
        }

        tracing::debug!(
            "{} OrchestrationLoop exiting normally.",
            Self::runtime_log_timestamp()
        );
        Ok(())
    }

    pub async fn run_until_ctrl_c(
        &self,
        chain: &mut AccountModelTree,
        swarm: &mut Swarm<RemzarBehaviour>,
        net_rx: Option<mpsc::Receiver<NetCmd>>,
        opts: &NodeOpts,
    ) -> Result<(), ErrorDetection> {
        let (_tx, rx) = oneshot::channel::<()>();
        tracing::debug!(
            "{} run_until_ctrl_c waiting (Ctrl-C)…",
            Self::runtime_log_timestamp()
        );
        tokio::select! {
            r = self.run_loop(chain, swarm, rx, net_rx, opts) => r,
            _ = tokio::signal::ctrl_c() => {
                tracing::debug!(
                    "{} Ctrl-C caught; stopping OrchestrationLoop.",
                    Self::runtime_log_timestamp()
                );
                Ok(())
            },
        }
    }
}
