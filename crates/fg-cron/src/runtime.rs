//! Scheduling runtime (WP-62 §3.3): one loop per enabled task, each with
//! its own [`CancellationToken`]; overlapping triggers are skipped and
//! recorded; run-now executes outside the schedule with the same skip
//! rule; draining stops scheduling and gives in-flight runs the
//! [`limits::SHUTDOWN_DEADLINE`] grace period before the module returns.
//!
//! Missed triggers are not compensated: schedules are computed from "now"
//! at (re)start, matching the upstream model where each task simply waits
//! for its next occurrence. Unchanged schedules keep their armed timers.
//! A scheduled trigger reads the current execution input before starting.

use std::{
    collections::{BTreeMap, HashMap},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use fg_core::settings::Settings;
use jiff::tz::TimeZone;
use time::OffsetDateTime;
use tokio::{
    sync::{RwLock as AsyncRwLock, watch},
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;

use crate::{
    exec,
    history::{History, RunRecord, RunSummary},
    model::{FileConfig, Task, TaskKind, limits},
    schedule,
};

/// Injectable clock for deterministic tests; production uses UTC system
/// time.
pub type NowFn = Arc<dyn Fn() -> OffsetDateTime + Send + Sync>;

/// Outcome of a run-now request.
#[derive(Clone, Debug)]
pub enum RunNow {
    /// No task with this key.
    NotFound,
    /// The previous run was still going; a skipped record was written.
    Busy,
    /// The run finished; the record is also in the history.
    Record(RunRecord),
}

/// State shared with the detached execution tasks.
struct Inner {
    history: RwLock<BTreeMap<String, History>>,
    running: RwLock<HashMap<String, Arc<AtomicBool>>>,
    inflight: AtomicUsize,
    exec_root: CancellationToken,
    http: Option<exec::http::HttpExecutor>,
    now: NowFn,
}

impl Inner {
    fn push_record(&self, task: &Task, record: RunRecord) {
        log_run(task.kind, &record);
        self.history
            .write()
            .expect("history lock")
            .entry(task.key.clone())
            .or_default()
            .push(record);
    }

    fn now(&self) -> OffsetDateTime {
        (self.now)()
    }
}

fn log_run(kind: TaskKind, record: &RunRecord) {
    let kind = match kind {
        TaskKind::Command => "command",
        TaskKind::Http => "http",
    };
    let source = if record.manual { "manual" } else { "scheduled" };
    let status = if record.skipped {
        "skipped"
    } else if record.success {
        "succeeded"
    } else {
        "failed"
    };
    let duration = record.duration.as_millis();
    let level = if !record.success && !record.skipped {
        tracing::Level::WARN
    } else if record.manual {
        tracing::Level::INFO
    } else {
        tracing::Level::DEBUG
    };
    // Keep output summaries in the scoped job history. The system log
    // only gets the outcome, trigger type and elapsed time.
    match level {
        tracing::Level::WARN => tracing::warn!(
            target: "fg_core::cron", kind, source, status, "cron run finished in {duration} ms"
        ),
        tracing::Level::INFO => tracing::info!(
            target: "fg_core::cron", kind, source, status, "cron run finished in {duration} ms"
        ),
        _ => tracing::debug!(
            target: "fg_core::cron", kind, source, status, "cron run finished in {duration} ms"
        ),
    }
}

/// Marks a task as running; releases the flag on drop.
struct RunningGuard {
    flag: Arc<AtomicBool>,
    inner: Arc<Inner>,
}

impl Drop for RunningGuard {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::SeqCst);
        self.inner.inflight.fetch_sub(1, Ordering::SeqCst);
    }
}

struct ScheduledLoop {
    token: CancellationToken,
    spec: String,
    next_run: watch::Receiver<Option<OffsetDateTime>>,
}

/// The cron scheduler. Share it (`Arc`) between the module loop (`run`)
/// and the management routes (`run_now`, `history`, `forget`,
/// `on_change_handle`).
pub struct Scheduler {
    config: Arc<AsyncRwLock<FileConfig>>,
    inner: Arc<Inner>,
    loops: Mutex<HashMap<String, ScheduledLoop>>,
    reload_tx: watch::Sender<u64>,
    reload_rx: watch::Receiver<u64>,
    settings: Option<watch::Receiver<Arc<Settings>>>,
    zone: watch::Sender<Option<TimeZone>>,
}

impl Scheduler {
    /// Creates a scheduler over the shared desired config. Config changes
    /// reach it through [`Scheduler::on_change_handle`].
    pub fn new(
        config: Arc<AsyncRwLock<FileConfig>>,
        http: Option<exec::http::HttpExecutor>,
    ) -> Self {
        Self::with_clock(config, http, Arc::new(OffsetDateTime::now_utc))
    }

    /// Same, with an injectable clock (tests).
    pub fn with_clock(
        config: Arc<AsyncRwLock<FileConfig>>,
        http: Option<exec::http::HttpExecutor>,
        now: NowFn,
    ) -> Self {
        let (reload_tx, reload_rx) = watch::channel(0);
        Self {
            config,
            inner: Arc::new(Inner {
                history: RwLock::new(BTreeMap::new()),
                running: RwLock::new(HashMap::new()),
                inflight: AtomicUsize::new(0),
                exec_root: CancellationToken::new(),
                http,
                now,
            }),
            loops: Mutex::new(HashMap::new()),
            reload_tx,
            reload_rx,
            settings: None,
            zone: watch::Sender::new(Some(TimeZone::UTC)),
        }
    }

    pub(crate) fn with_settings(
        mut self,
        settings: Option<watch::Receiver<Arc<Settings>>>,
    ) -> Self {
        if settings.is_some() {
            self.zone.send_replace(None);
        }
        self.settings = settings;
        self
    }

    /// Same effective timezone used when arming calendar tasks.
    pub(crate) fn effective_zone(&self) -> Option<TimeZone> {
        self.zone.borrow().clone()
    }

    /// The change hook for the routes: wakes the module loop to reconcile timers.
    pub fn on_change_handle(self: &Arc<Self>) -> Arc<dyn Fn() + Send + Sync> {
        let scheduler = Arc::clone(self);
        Arc::new(move || {
            scheduler
                .reload_tx
                .send_modify(|generation| *generation += 1);
        })
    }

    /// Snapshot of one task's history, oldest first.
    pub fn history(&self, key: &str) -> Vec<RunRecord> {
        self.inner
            .history
            .read()
            .expect("history lock")
            .get(key)
            .map(|history| history.records().cloned().collect())
            .unwrap_or_default()
    }

    /// Reads the latest retained metadata without copying execution output.
    pub(crate) fn history_summary(&self, key: &str, limit: usize) -> (usize, Vec<RunSummary>) {
        self.inner
            .history
            .read()
            .expect("history lock")
            .get(key)
            .map_or_else(
                || (0, Vec::new()),
                |history| {
                    let summaries = history.records().rev().take(limit).map(RunSummary::from);
                    (history.len(), summaries.collect())
                },
            )
    }

    /// Reads the timer armed by the matching enabled task loop, if any.
    pub fn next_run(&self, task: &Task) -> Option<OffsetDateTime> {
        if !task.enable {
            return None;
        }
        let loops = self.loops.lock().expect("loops lock");
        let schedule = loops.get(&task.key)?;
        if schedule.spec != task.spec || schedule.next_run.has_changed().is_err() {
            return None;
        }
        *schedule.next_run.borrow()
    }

    /// Number of runs currently executing (scheduled or manual).
    pub fn inflight(&self) -> usize {
        self.inner.inflight.load(Ordering::SeqCst)
    }

    pub(crate) fn is_running(&self, key: &str) -> bool {
        self.inner
            .running
            .read()
            .expect("running lock")
            .get(key)
            .is_some_and(|flag| flag.load(Ordering::SeqCst))
    }

    /// Drops a task's history and running flag (the task is gone).
    pub fn forget(&self, key: &str) {
        self.inner
            .history
            .write()
            .expect("history lock")
            .remove(key);
        self.inner
            .running
            .write()
            .expect("running lock")
            .remove(key);
    }

    /// Runs the module: maintains a timer per enabled task until `drain` fires.
    pub async fn run(self: Arc<Self>, mut drain: watch::Receiver<bool>) -> anyhow::Result<()> {
        let _cancel_on_exit = self.inner.exec_root.clone().drop_guard();
        if *drain.borrow() {
            return Ok(());
        }
        let mut reload_rx = self.reload_rx.clone();
        let mut generation = *reload_rx.borrow_and_update();
        let mut settings = self.settings.clone();
        let mut applied = settings
            .as_mut()
            .map(|receiver| Arc::clone(&receiver.borrow_and_update()));
        let initial_zone = match &applied {
            Some(settings) => load_time_zone(&settings.time_zone).await,
            None => TimeZone::UTC,
        };
        self.zone.send_replace(Some(initial_zone));
        let zone_rx = self.zone.subscribe();
        let mut loops = JoinSet::new();
        self.reconcile_schedules(&mut loops, &zone_rx).await;
        loop {
            tokio::select! {
                biased;
                _ = drain.changed() => break,
                changed = reload_rx.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    let current = *reload_rx.borrow_and_update();
                    if current != generation {
                        generation = current;
                        self.reconcile_schedules(&mut loops, &zone_rx).await;
                    }
                }
                current = async {
                    let Some(receiver) = &mut settings else {
                        return std::future::pending().await;
                    };
                    receiver.changed().await.ok()?;
                    Some(Arc::clone(&receiver.borrow_and_update()))
                } => {
                    if let Some(current) = current {
                        if applied.as_ref().is_some_and(|old| old.time_zone != current.time_zone) {
                            let zone = load_time_zone(&current.time_zone).await;
                            self.zone.send_replace(Some(zone));
                        }
                        applied = Some(current);
                    } else {
                        settings = None;
                    }
                }
                Some(result) = loops.join_next(), if !loops.is_empty() => {
                    if result.is_err() {
                        tracing::warn!(target: "fg_core::cron", "cron task loop failed");
                    }
                }
            }
        }
        // Draining: stop scheduling, stop in-flight runs, wait out the
        // shutdown deadline.
        self.inner.exec_root.cancel();
        self.stop_loops();
        let deadline = Instant::now() + limits::SHUTDOWN_DEADLINE;
        while self.inflight() > 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        if self.inflight() > 0 {
            tracing::warn!(
                target: "fg_core::cron",
                "cron shutdown deadline reached with {} run(s) still active",
                self.inflight()
            );
        }
        while loops.join_next().await.is_some() {}
        Ok(())
    }

    /// Runs a task immediately, bypassing the schedule but not the
    /// overlap rule; the record carries `manual: true`. A run still in
    /// progress leads to a skipped record and [`RunNow::Busy`].
    pub async fn run_now(&self, key: &str) -> RunNow {
        let config = self.config.read().await;
        let Some(task) = config.tasks.iter().find(|task| task.key == key).cloned() else {
            return RunNow::NotFound;
        };
        // Serialize admission against removal, just as the scheduled loop does.
        let guard = self.try_start(&task.key);
        drop(config);
        let Some(_guard) = guard else {
            self.inner
                .push_record(&task, skipped_record(&self.inner, true));
            return RunNow::Busy;
        };
        let started = self.inner.now();
        let token = self.inner.exec_root.child_token();
        let record = exec::run_record(&task, true, self.inner.http.clone(), &token, started).await;
        self.inner.push_record(&task, record.clone());
        RunNow::Record(record)
    }

    /// Marks the task running (or reports it busy); the guard releases the
    /// flag on drop.
    fn try_start(&self, key: &str) -> Option<RunningGuard> {
        let flag = self
            .inner
            .running
            .write()
            .expect("running lock")
            .entry(key.to_owned())
            .or_default()
            .clone();
        flag.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .ok()
            .map(|_| {
                self.inner.inflight.fetch_add(1, Ordering::SeqCst);
                RunningGuard {
                    flag,
                    inner: Arc::clone(&self.inner),
                }
            })
    }

    /// Keep valid timers, cancel obsolete ones, and arm newly enabled schedules.
    async fn reconcile_schedules(
        self: &Arc<Self>,
        loops: &mut JoinSet<()>,
        zone: &watch::Receiver<Option<TimeZone>>,
    ) {
        let config = self.config.read().await;
        let enabled: HashMap<_, _> = config
            .tasks
            .iter()
            .filter(|task| task.enable)
            .map(|task| (task.key.as_str(), task.spec.as_str()))
            .collect();
        let mut schedules = self.loops.lock().expect("loops lock");
        schedules.retain(|key, schedule| {
            let keep = enabled.get(key.as_str()) == Some(&schedule.spec.as_str())
                && schedule.next_run.has_changed().is_ok();
            if !keep {
                schedule.token.cancel();
            }
            keep
        });
        for (key, spec) in enabled {
            if schedules.contains_key(key) {
                continue;
            }
            let key = key.to_owned();
            let spec = spec.to_owned();
            let token = CancellationToken::new();
            let (next_run, observed) = watch::channel(None);
            schedules.insert(
                key.clone(),
                ScheduledLoop {
                    token: token.clone(),
                    spec: spec.clone(),
                    next_run: observed,
                },
            );
            let scheduler = Arc::clone(self);
            let zone = zone.clone();
            loops.spawn(async move {
                task_loop(&scheduler, &key, &spec, token, zone, next_run).await;
            });
        }
    }

    fn stop_loops(&self) {
        for (_, schedule) in self.loops.lock().expect("loops lock").drain() {
            schedule.token.cancel();
        }
    }
}

async fn load_time_zone(name: &str) -> TimeZone {
    if name.is_empty() {
        return tokio::task::spawn_blocking(TimeZone::system)
            .await
            .unwrap_or(TimeZone::UTC);
    }
    match embedded_time_zone(name) {
        Some(zone) => zone,
        None => {
            tracing::warn!(target: "fg_core::cron", "invalid cron time zone; using UTC");
            TimeZone::UTC
        }
    }
}

/// Resolves a recognized zone from the embedded database without reading the host timezone.
pub(crate) fn embedded_time_zone(name: &str) -> Option<TimeZone> {
    let (name, data) = jiff_tzdb::get(name)?;
    TimeZone::tzif(name, data).ok()
}

/// The per-task loop: wait for the next trigger, then fire unless the
/// previous run is still going (in which case the trigger is skipped and
/// recorded).
async fn task_loop(
    scheduler: &Arc<Scheduler>,
    key: &str,
    spec: &str,
    token: CancellationToken,
    mut zone_updates: watch::Receiver<Option<TimeZone>>,
    next_run: watch::Sender<Option<OffsetDateTime>>,
) {
    let parsed = match schedule::parse(spec) {
        Ok(parsed) => parsed,
        Err(_) => {
            tracing::warn!(target: "fg_core::cron", "invalid cron spec; task loop not started");
            return;
        }
    };
    let calendar = parsed.is_calendar();
    let mut zone = zone_updates
        .borrow_and_update()
        .clone()
        .unwrap_or(TimeZone::UTC);
    loop {
        if token.is_cancelled() {
            return;
        }
        let now = scheduler.inner.now();
        let Some(next) = parsed.next_in_zone(now, &zone) else {
            tracing::warn!(target: "fg_core::cron", "schedule has no next trigger; task loop stopped");
            return;
        };
        let wait = Duration::try_from(next - now).unwrap_or(Duration::ZERO);
        next_run.send_replace(next.checked_to_offset(time::UtcOffset::UTC));
        tokio::select! {
            biased;
            _ = token.cancelled() => return,
            changed = zone_updates.changed(), if calendar => {
                if changed.is_err() {
                    return;
                }
                next_run.send_replace(None);
                zone = zone_updates.borrow_and_update().clone().unwrap_or(TimeZone::UTC);
                continue;
            }
            _ = tokio::time::sleep(wait) => {}
        }
        next_run.send_replace(None);
        let config = scheduler.config.read().await;
        if token.is_cancelled() {
            return;
        }
        let Some(task) = config
            .tasks
            .iter()
            .find(|task| task.key == key && task.enable && task.spec == spec)
        else {
            return;
        };
        // The overlap rule is applied in `fire`: a trigger landing while
        // the previous run is still going is skipped and recorded.
        // Hold the snapshot read lock through admission so a completed disable
        // cannot be followed by a previously armed trigger.
        scheduler.fire(task.clone());
    }
}

/// The record for a skipped trigger.
fn skipped_record(inner: &Inner, manual: bool) -> RunRecord {
    RunRecord {
        started: inner.now(),
        duration: Duration::ZERO,
        success: false,
        manual,
        skipped: true,
        output: "已跳过：上一次执行尚未结束".into(),
    }
}

impl Scheduler {
    /// Detached execution of one scheduled trigger; releases the running
    /// flag when the run finishes.
    fn fire(&self, task: Task) {
        let Some(_guard) = self.try_start(&task.key) else {
            self.inner
                .push_record(&task, skipped_record(&self.inner, false));
            return;
        };
        let inner = Arc::clone(&self.inner);
        let token = inner.exec_root.child_token();
        let started = inner.now();
        tokio::spawn(async move {
            let record = exec::run_record(&task, false, inner.http.clone(), &token, started).await;
            inner.push_record(&task, record);
            drop(_guard);
        });
    }
}
