//! Background resource monitoring for one node per process.

use std::fmt;
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::thread::{self, Thread};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use sysinfo::{MemoryRefreshKind, System};

pub const SYSTEM_INTERVAL: Duration = Duration::from_secs(20);
pub const DISK_INTERVAL: Duration = Duration::from_secs(60);
pub const SUMMARY_INTERVAL: Duration = Duration::from_secs(60);
const SYSTEM_STALE_AFTER: Duration = Duration::from_secs(40);
const DISK_STALE_AFTER: Duration = Duration::from_secs(120);
const MIB: u64 = 1_048_576;
const RSS_WARN_BYTES: u64 = 536_870_912;
const RSS_CRITICAL_BYTES: u64 = 1_073_741_824;
const RSS_EMERGENCY_BYTES: u64 = 2_147_483_648;

/// An owned, state summary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateSnapshot {
    pub balances: usize,
    pub recent_blocks: usize,
    pub recent_blocks_cap: usize,
    pub pending_blocks: usize,
    pub pending_blocks_cap: usize,
    pub tip_height: u64,
    pub has_tip: bool,
}

/// Must use nonblocking state reads and return after releasing every guard.
/// Called only on the monitoring thread, once per enabled DEBUG summary.
pub type StateSampler = Arc<dyn Fn() -> Option<StateSnapshot> + Send + Sync + 'static>;

/// Two decimal places, calculated with checked integer arithmetic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Percent(u16);

impl Percent {
    fn ratio(used: u64, total: u64) -> Option<Self> {
        if used > total {
            return None;
        }
        let basis_points = u128::from(used)
            .checked_mul(10_000)?
            .checked_div(u128::from(total))?;
        u16::try_from(basis_points).ok().map(Self)
    }
}

impl fmt::Display for Percent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let whole = self.0.checked_div(100).ok_or(fmt::Error)?;
        let fraction = self.0.checked_rem(100).ok_or(fmt::Error)?;
        write!(f, "{whole}.{fraction:02}")
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Reading<T> {
    Available(T),
    WarmingUp,
    Unavailable,
}

impl<T: fmt::Display> fmt::Display for Reading<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Available(value) => fmt::Display::fmt(value, f),
            Self::WarmingUp => f.write_str("warming_up"),
            Self::Unavailable => f.write_str("unavailable"),
        }
    }
}

impl<T> From<Option<T>> for Reading<T> {
    fn from(value: Option<T>) -> Self {
        match value {
            Some(value) => Self::Available(value),
            None => Self::Unavailable,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct SystemSample {
    pub started_at: Instant,
    pub completed_at: Instant,
    pub cpu_percent: Reading<f32>,
    pub memory_percent: Reading<Percent>,
    pub rss_bytes: Reading<u64>,
}

impl SystemSample {
    pub fn is_stale(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.started_at) >= SYSTEM_STALE_AFTER
    }
}

#[derive(Clone, Copy, Debug)]
pub struct DiskSample {
    pub started_at: Instant,
    pub completed_at: Instant,
    pub used_percent: Reading<Percent>,
    pub total_bytes: Reading<u64>,
    pub available_bytes: Reading<u64>,
}

impl DiskSample {
    pub fn is_stale(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.started_at) >= DISK_STALE_AFTER
    }
}

/// Cached values; None means no attempt has completed for this session yet.
/// A None state with a state_attempted_at value means busy/unavailable state.
#[derive(Clone, Copy, Debug, Default)]
pub struct ResourceSnapshot {
    pub system: Option<SystemSample>,
    pub disk: Option<DiskSample>,
    pub state: Option<StateSnapshot>,
    pub state_attempted_at: Option<Instant>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MonitorStatus {
    WaitingForWorker = 0,
    Running = 1,
    Failed = 2,
    Stopped = 3,
}

struct Session {
    database_dir: PathBuf,
    state_sampler: StateSampler,
    cancelled: AtomicBool,
    status: AtomicU8,
    latest: Mutex<ResourceSnapshot>,
}

impl Session {
    fn status(&self) -> MonitorStatus {
        if self.cancelled.load(Ordering::Acquire) {
            return MonitorStatus::Stopped;
        }
        match self.status.load(Ordering::Acquire) {
            0 => MonitorStatus::WaitingForWorker,
            1 => MonitorStatus::Running,
            _ => MonitorStatus::Failed,
        }
    }

    fn stopped(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

#[derive(Default)]
struct Shared {
    current: Mutex<Option<Arc<Session>>>,
}

struct Worker {
    shared: Arc<Shared>,
    thread: Thread,
}

// Serializes startup only. No OS collection, user callback, or log writer ever
// executes while this or Shared::current is locked.
static WORKER: Mutex<Option<Worker>> = Mutex::new(None);

/// A cancellation guard for one active node. Intentionally not Clone.
#[must_use = "keep the monitor handle alive for the active node-loop lifetime"]
pub struct ResourceMonitor {
    session: Arc<Session>,
    worker_thread: Thread,
}

impl ResourceMonitor {
    /// Starts monitoring without collecting anything on the calling thread.
    ///
    /// Supply the opened database's absolute directory, not the working directory.
    /// No canonicalization or filesystem access is performed here. Duplicate
    /// active starts return AlreadyExists; a stopped/failed session is replaceable.
    pub fn start(database_dir: PathBuf, state_sampler: StateSampler) -> io::Result<Self> {
        if !database_dir.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "resource monitor requires the opened database's absolute directory",
            ));
        }
        let mut slot = WORKER.lock();
        if slot.is_none() {
            *slot = Some(Worker::spawn(new_os_collector)?);
        }
        match slot.as_ref() {
            Some(worker) => worker.start_session(database_dir, state_sampler),
            None => Err(io::Error::other(
                "resource monitor worker was not initialized",
            )),
        }
    }

    /// Signals cancellation immediately; never joins or logs.
    pub fn stop(&self) {
        self.session.cancelled.store(true, Ordering::Release);
        self.worker_thread.unpark();
    }

    pub fn status(&self) -> MonitorStatus {
        self.session.status()
    }

    /// Copies cached values using try_lock; never waits for a fresh measurement.
    /// Call status separately: WaitingForWorker and stale timestamps distinguish
    /// a blocked predecessor/collector from a healthy, sampling worker.
    pub fn latest(&self) -> Option<ResourceSnapshot> {
        self.session.latest.try_lock().map(|snapshot| *snapshot)
    }
}

impl Drop for ResourceMonitor {
    fn drop(&mut self) {
        self.stop();
    }
}

impl Worker {
    fn spawn<F>(factory: F) -> io::Result<Self>
    where
        F: Fn() -> Box<dyn Collector> + Send + 'static,
    {
        let shared = Arc::new(Shared::default());
        let worker_shared = Arc::clone(&shared);
        let handle = thread::Builder::new()
            .name("remzar-resources".to_owned())
            .spawn(move || worker_loop(&worker_shared, &factory))?;
        let worker_thread = handle.thread().clone();
        // The single worker is process-owned, never joined on a Tokio worker or
        // on node shutdown. Its thread is retained for cancellation wakeups.
        drop(handle);
        Ok(Self {
            shared,
            thread: worker_thread,
        })
    }

    fn start_session(
        &self,
        database_dir: PathBuf,
        state_sampler: StateSampler,
    ) -> io::Result<ResourceMonitor> {
        let session = Arc::new(Session {
            database_dir,
            state_sampler,
            cancelled: AtomicBool::new(false),
            status: AtomicU8::new(MonitorStatus::WaitingForWorker as u8),
            latest: Mutex::new(ResourceSnapshot::default()),
        });
        let old_session = {
            let mut current = self.shared.current.lock();
            if current.as_ref().is_some_and(|old| {
                matches!(
                    old.status(),
                    MonitorStatus::WaitingForWorker | MonitorStatus::Running
                )
            }) {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "a resource monitor is already active in this process",
                ));
            }
            current.replace(Arc::clone(&session))
        };
        // Drop user-owned callback captures outside the control lock.
        drop(old_session);
        self.thread.unpark();
        Ok(ResourceMonitor {
            session,
            worker_thread: self.thread.clone(),
        })
    }
}

fn worker_loop(shared: &Shared, factory: &dyn Fn() -> Box<dyn Collector>) {
    loop {
        let session = shared.current.lock().clone();
        let Some(session) = session else {
            thread::park();
            continue;
        };
        if matches!(
            session.status(),
            MonitorStatus::Stopped | MonitorStatus::Failed
        ) {
            let removed = {
                let mut current = shared.current.lock();
                if current
                    .as_ref()
                    .is_some_and(|value| Arc::ptr_eq(value, &session))
                {
                    current.take()
                } else {
                    None
                }
            };
            drop(removed);
            continue;
        }
        // Catch unwinding backend/callback/logging panics on this thread only.
        // No panic handling or errors enter the block-validation call path.
        if catch_unwind(AssertUnwindSafe(|| run_session(&session, factory))).is_err() {
            session
                .status
                .store(MonitorStatus::Failed as u8, Ordering::Release);
        }
    }
}

trait Collector {
    fn system(&mut self) -> SystemSample;
    fn disk(&mut self, database_dir: &Path) -> DiskSample;
}

struct OsCollector {
    system: Option<System>,
    cpu_primed: bool,
}

fn new_os_collector() -> Box<dyn Collector> {
    Box::new(OsCollector {
        system: None,
        cpu_primed: false,
    })
}

impl Collector for OsCollector {
    fn system(&mut self) -> SystemSample {
        let started_at = Instant::now();
        let rss = memory_stats::memory_stats()
            .and_then(|stats| u64::try_from(stats.physical_mem).ok())
            .filter(|bytes| *bytes > 0);
        // Retry failed initialization on the next sample. RSS and disk are independent.
        if self.system.is_none() {
            self.system = System::new().ok();
        }
        let Some(system) = self.system.as_mut() else {
            self.cpu_primed = false;
            return SystemSample {
                started_at,
                completed_at: Instant::now(),
                cpu_percent: Reading::Unavailable,
                memory_percent: Reading::Unavailable,
                rss_bytes: rss.into(),
            };
        };
        system.refresh_cpu_usage();
        let cpu = system.global_cpu_usage();
        let cpu_available =
            !system.cpus().is_empty() && cpu.is_finite() && (0.0..=100.0).contains(&cpu);
        let cpu_percent = if !cpu_available {
            self.cpu_primed = false;
            Reading::Unavailable
        } else if self.cpu_primed {
            Reading::Available(cpu)
        } else {
            self.cpu_primed = true;
            Reading::WarmingUp
        };
        system.refresh_memory_specifics(MemoryRefreshKind::nothing().with_ram());
        let memory = Percent::ratio(system.used_memory(), system.total_memory());
        SystemSample {
            started_at,
            completed_at: Instant::now(),
            cpu_percent,
            memory_percent: memory.into(),
            rss_bytes: rss.into(),
        }
    }

    fn disk(&mut self, database_dir: &Path) -> DiskSample {
        let started_at = Instant::now();
        // fs4's Windows backend resolves a volume before querying its space.
        // Win32 strings terminate at NUL, and volume lookup can succeed for an
        // invalid trailing path. Reject empty/NUL-containing input explicitly
        // instead of accidentally reporting statistics for a truncated path.
        // This is an allocation-free check; it performs no filesystem access.
        let path = database_dir.as_os_str();
        let stats = if path.is_empty() || path.as_encoded_bytes().contains(&0) {
            None
        } else {
            fs4::statvfs(database_dir).ok()
        };
        let used_percent = stats.as_ref().and_then(|stats| {
            let used = stats.total_space().checked_sub(stats.free_space())?;
            Percent::ratio(used, stats.total_space())
        });
        DiskSample {
            started_at,
            completed_at: Instant::now(),
            used_percent: used_percent.into(),
            total_bytes: stats.as_ref().map(fs4::FsStats::total_space).into(),
            available_bytes: stats.as_ref().map(fs4::FsStats::available_space).into(),
        }
    }
}

/// Advance to a future slot after completing an operation, skipping overdue slots.
fn next_deadline(previous: Instant, interval: Duration, now: Instant) -> Option<Instant> {
    let slots = now
        .saturating_duration_since(previous)
        .as_nanos()
        .checked_div(interval.as_nanos())?
        .checked_add(1)?;
    let advance = u32::try_from(slots)
        .ok()
        .and_then(|slots| interval.checked_mul(slots));
    advance
        .and_then(|advance| previous.checked_add(advance))
        .or_else(|| now.checked_add(interval))
}

fn run_session(session: &Session, factory: &dyn Fn() -> Box<dyn Collector>) {
    let mut collector = factory();
    let now = Instant::now();
    let mut system_due = now;
    let mut disk_due = now;
    let Some(mut summary_due) = now.checked_add(SUMMARY_INTERVAL) else {
        session
            .status
            .store(MonitorStatus::Failed as u8, Ordering::Release);
        return;
    };
    let mut rss_guard = RssGuard::default();
    session
        .status
        .store(MonitorStatus::Running as u8, Ordering::Release);

    while !session.stopped() {
        if Instant::now() >= system_due {
            let sample = collector.system();
            if session.stopped() {
                return;
            }
            session.latest.lock().system = Some(sample);
            if !sample.is_stale(Instant::now()) {
                rss_guard.observe(sample.rss_bytes);
            }
            let Some(next) = next_deadline(system_due, SYSTEM_INTERVAL, Instant::now()) else {
                break;
            };
            system_due = next;
        }
        if session.stopped() {
            return;
        }
        if Instant::now() >= disk_due {
            let sample = collector.disk(&session.database_dir);
            if session.stopped() {
                return;
            }
            session.latest.lock().disk = Some(sample);
            let Some(next) = next_deadline(disk_due, DISK_INTERVAL, Instant::now()) else {
                break;
            };
            disk_due = next;
        }
        if session.stopped() {
            return;
        }
        if Instant::now() >= summary_due {
            sample_and_log_summary(session);
            let Some(next) = next_deadline(summary_due, SUMMARY_INTERVAL, Instant::now()) else {
                break;
            };
            summary_due = next;
        }
        if session.stopped() {
            return;
        }
        let wake_at = system_due.min(disk_due).min(summary_due);
        thread::park_timeout(wake_at.saturating_duration_since(Instant::now()));
    }
    if !session.stopped() {
        session
            .status
            .store(MonitorStatus::Failed as u8, Ordering::Release);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RssSeverity {
    Warning,
    Critical,
    Emergency,
}

#[derive(Default)]
struct RssGuard {
    previous: Option<RssSeverity>,
}

impl RssGuard {
    fn transition(&mut self, rss: Reading<u64>) -> Option<RssSeverity> {
        let Reading::Available(bytes) = rss else {
            return None;
        };
        let severity = if bytes >= RSS_EMERGENCY_BYTES {
            Some(RssSeverity::Emergency)
        } else if bytes >= RSS_CRITICAL_BYTES {
            Some(RssSeverity::Critical)
        } else if bytes >= RSS_WARN_BYTES {
            Some(RssSeverity::Warning)
        } else {
            None
        };
        if severity == self.previous {
            return None;
        }
        self.previous = severity;
        severity
    }

    fn observe(&mut self, rss: Reading<u64>) {
        let severity = self.transition(rss);
        let Reading::Available(bytes) = rss else {
            return;
        };
        let Some(rss_mb) = bytes.checked_div(MIB) else {
            return;
        };
        match severity {
            Some(RssSeverity::Warning) => tracing::warn!(
                rss_mb,
                threshold_mb = 512_u64,
                severity = "warning",
                action = "observe_only",
                "[RESOURCE][MEMORY][RSS_GUARD]"
            ),
            Some(RssSeverity::Critical) => tracing::error!(
                rss_mb,
                threshold_mb = 1_024_u64,
                severity = "critical",
                action = "observe_only",
                "[RESOURCE][MEMORY][RSS_GUARD]"
            ),
            Some(RssSeverity::Emergency) => tracing::error!(
                rss_mb,
                threshold_mb = 2_048_u64,
                severity = "emergency",
                action = "observe_only",
                "[RESOURCE][MEMORY][RSS_GUARD]"
            ),
            None => {}
        }
    }
}

fn log_summary(snapshot: ResourceSnapshot, database_dir: &Path) {
    let now = Instant::now();
    if let Some(sample) = snapshot.system {
        tracing::debug!(
            cpu_percent = %sample.cpu_percent,
            age_ms = now.saturating_duration_since(sample.started_at).as_millis(),
            stale = sample.is_stale(now), cpu_scope = "system",
            "[RESOURCE][CPU]"
        );
        let rss_mb = match sample.rss_bytes {
            Reading::Available(bytes) => bytes.checked_div(MIB).into(),
            Reading::WarmingUp => Reading::WarmingUp,
            Reading::Unavailable => Reading::Unavailable,
        };
        tracing::debug!(
            memory_percent = %sample.memory_percent, rss_mb = %rss_mb,
            age_ms = now.saturating_duration_since(sample.started_at).as_millis(),
            stale = sample.is_stale(now), memory_scope = "system", rss_scope = "process",
            "[RESOURCE][MEMORY]"
        );
    } else {
        tracing::debug!("[RESOURCE][CPU] cpu_percent=unavailable");
        tracing::debug!("[RESOURCE][MEMORY] memory_percent=unavailable rss_mb=unavailable");
    }
    if let Some(sample) = snapshot.disk {
        tracing::debug!(
            disk_percent = %sample.used_percent, total_bytes = %sample.total_bytes,
            available_bytes = %sample.available_bytes, database_dir = %database_dir.display(),
            age_ms = now.saturating_duration_since(sample.started_at).as_millis(),
            stale = sample.is_stale(now), "[RESOURCE][DISK]"
        );
    } else {
        tracing::debug!(database_dir = %database_dir.display(), "[RESOURCE][DISK] disk_percent=unavailable");
    }
    if let Some(state) = snapshot.state {
        tracing::debug!(
            balances = state.balances,
            recent_blocks = state.recent_blocks,
            recent_blocks_cap = state.recent_blocks_cap,
            pending_blocks = state.pending_blocks,
            pending_blocks_cap = state.pending_blocks_cap,
            tip_height = state.tip_height,
            has_tip = state.has_tip,
            state_serializes_blocks = false,
            "[RESOURCE][STATE]"
        );
    } else {
        tracing::debug!("[RESOURCE][STATE] state=unavailable state_serializes_blocks=false");
    }
}

fn sample_and_log_summary(session: &Session) {
    if tracing::enabled!(tracing::Level::DEBUG) {
        let attempted_at = Instant::now();
        let state = (session.state_sampler)();
        if session.stopped() {
            return;
        }
        let snapshot = {
            let mut latest = session.latest.lock();
            latest.state = state;
            latest.state_attempted_at = Some(attempted_at);
            *latest
        };
        log_summary(snapshot, &session.database_dir);
    }
}
