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
    fmt::Write as _,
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
    history::{History, HistoryOutcome, RunRecord, RunSummary},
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

pub(crate) enum StartHttpError {
    NotFound,
    WrongKind,
    Busy,
    Unavailable,
}

/// State shared with the detached execution tasks.
struct Inner {
    history: RwLock<BTreeMap<String, History>>,
    running: Mutex<HashMap<String, Arc<RunControl>>>,
    inflight: AtomicUsize,
    exec_root: CancellationToken,
    http: Option<exec::http::HttpExecutor>,
    now: NowFn,
}

impl Inner {
    fn push_record(&self, key: &str, kind: TaskKind, record: RunRecord) {
        log_run(kind, &record);
        self.history
            .write()
            .expect("history lock")
            .entry(key.to_owned())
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
    let status = if record.cancelled {
        "cancelled"
    } else if record.skipped {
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

/// Public metadata of one admitted execution.
#[derive(Clone, Debug, serde::Serialize, schemars::JsonSchema)]
pub(crate) struct Execution {
    /// Exact execution identity. A later run of this task gets a different ID.
    id: String,
    /// The start of the execution in UTC RFC 3339.
    started: String,
    /// The admitted configuration's timeout in seconds.
    timeout: u32,
    manual: bool,
}

struct RunControl {
    token: CancellationToken,
    kind: TaskKind,
    execution: Option<Execution>,
    cancelled: AtomicBool,
}

impl RunControl {
    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Relaxed);
        self.token.cancel();
    }
}

/// Marks a task as running; releases only the matching execution on drop.
struct RunningGuard {
    key: String,
    control: Arc<RunControl>,
    inner: Arc<Inner>,
    started: OffsetDateTime,
    began: Instant,
}

impl RunningGuard {
    async fn execute(self, task: Task, manual: bool) -> RunRecord {
        let record = exec::run_record(
            &task,
            manual,
            self.inner.http.clone(),
            &self.control.token,
            self.started,
        )
        .await;
        self.finish(task.kind, record)
    }

    fn finish(self, kind: TaskKind, mut record: RunRecord) -> RunRecord {
        // Serialize cancellation with publication of the final history record.
        let mut running = self.inner.running.lock().expect("running lock");
        if self.control.cancelled.load(Ordering::Relaxed) {
            record = self.cancelled_record(record.manual, record.duration);
        }
        if self.remove(&mut running) {
            self.inner.push_record(&self.key, kind, record.clone());
        }
        drop(running);
        record
    }

    fn remove(&self, running: &mut HashMap<String, Arc<RunControl>>) -> bool {
        if running
            .get(&self.key)
            .is_some_and(|current| Arc::ptr_eq(current, &self.control))
        {
            running.remove(&self.key);
            return true;
        }
        false
    }

    fn cancelled_record(&self, manual: bool, duration: Duration) -> RunRecord {
        RunRecord {
            started: self.started,
            duration,
            success: false,
            manual,
            skipped: false,
            cancelled: true,
            output: match self.control.kind {
                TaskKind::Http => "HTTP 任务执行已取消",
                TaskKind::Command => "命令任务执行已取消",
            }
            .into(),
        }
    }
}

impl Drop for RunningGuard {
    fn drop(&mut self) {
        let mut running = self.inner.running.lock().expect("running lock");
        // The manual run's requester can disconnect after a cancellation was accepted.
        if self.remove(&mut running)
            && self.control.cancelled.load(Ordering::Relaxed)
            && let Some(execution) = &self.control.execution
        {
            self.inner.push_record(
                &self.key,
                self.control.kind,
                self.cancelled_record(execution.manual, self.began.elapsed()),
            );
        }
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
                running: Mutex::new(HashMap::new()),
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
    pub(crate) fn history_summary(
        &self,
        key: &str,
        limit: usize,
        outcome: Option<HistoryOutcome>,
    ) -> (usize, Vec<RunSummary>) {
        self.inner
            .history
            .read()
            .expect("history lock")
            .get(key)
            .map_or_else(
                || (0, Vec::new()),
                |history| {
                    let mut matched = history.records().rev().filter(|record| {
                        outcome.is_none_or(|value| value == HistoryOutcome::from(*record))
                    });
                    let summaries: Vec<_> =
                        matched.by_ref().take(limit).map(RunSummary::from).collect();
                    (summaries.len() + matched.count(), summaries)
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
            .lock()
            .expect("running lock")
            .contains_key(key)
    }

    /// Reads the admitted execution of the requested kind, independently of later task edits.
    pub(crate) fn execution(&self, key: &str, kind: TaskKind) -> Option<Execution> {
        self.inner
            .running
            .lock()
            .expect("running lock")
            .get(key)
            .filter(|run| run.kind == kind)?
            .execution
            .clone()
    }

    /// Cancels exactly the observed execution if its kind matches and it has not finalized.
    pub(crate) fn cancel_execution(&self, key: &str, kind: TaskKind, id: &str) -> bool {
        let running = self.inner.running.lock().expect("running lock");
        let Some(run) = running.get(key) else {
            return false;
        };
        if run.kind != kind
            || run
                .execution
                .as_ref()
                .is_none_or(|execution| execution.id != id)
        {
            return false;
        }
        run.cancel();
        true
    }

    /// Cancels a removed task's admitted execution and drops its history.
    pub fn forget(&self, key: &str) {
        let mut running = self.inner.running.lock().expect("running lock");
        if let Some(run) = running.remove(key) {
            run.cancel();
        }
        self.inner
            .history
            .write()
            .expect("history lock")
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
        let started = self.inner.now();
        let guard = self.try_start(&task, started, true);
        drop(config);
        let Some(guard) = guard else {
            self.inner
                .push_record(&task.key, task.kind, skipped_record(&self.inner, true));
            return RunNow::Busy;
        };
        RunNow::Record(guard.execute(task, true).await)
    }

    /// Admits a manual HTTP run without tying its lifetime to the response.
    pub(crate) async fn start_http_execution(
        &self,
        key: &str,
    ) -> Result<Execution, StartHttpError> {
        let config = self.config.read().await;
        let task = config
            .tasks
            .iter()
            .find(|task| task.key == key)
            .ok_or(StartHttpError::NotFound)?;
        if task.kind != TaskKind::Http || task.http.is_none() {
            return Err(StartHttpError::WrongKind);
        }
        if self.inner.exec_root.is_cancelled() {
            return Err(StartHttpError::Unavailable);
        }
        let guard = self
            .try_start(task, self.inner.now(), true)
            .ok_or(StartHttpError::Busy)?;
        let execution = guard
            .control
            .execution
            .clone()
            .ok_or(StartHttpError::Unavailable)?;
        let task = task.clone();
        drop(config);
        tokio::spawn(guard.execute(task, true));
        Ok(execution)
    }

    fn try_start(
        &self,
        task: &Task,
        started: OffsetDateTime,
        manual: bool,
    ) -> Option<RunningGuard> {
        let mut running = self.inner.running.lock().expect("running lock");
        let std::collections::hash_map::Entry::Vacant(entry) = running.entry(task.key.clone())
        else {
            return None;
        };
        let timeout = match task.kind {
            TaskKind::Http => task.http.as_ref().map(|http| http.timeout),
            TaskKind::Command => cfg!(unix).then(|| task.command_timeout_seconds()),
        };
        let execution = timeout.and_then(|timeout| {
            let mut random = [0_u8; 16];
            if let Err(error) = getrandom::fill(&mut random) {
                tracing::warn!(target: "fg_core::cron", %error, "cron execution ID unavailable");
                return None;
            }
            let mut id = String::with_capacity(32);
            for byte in random {
                write!(id, "{byte:02x}").expect("writing to a String cannot fail");
            }
            Some(Execution {
                id,
                started: crate::history::format_started(started),
                timeout,
                manual,
            })
        });
        let control = Arc::new(RunControl {
            token: self.inner.exec_root.child_token(),
            kind: task.kind,
            execution,
            cancelled: AtomicBool::new(false),
        });
        entry.insert(Arc::clone(&control));
        self.inner.inflight.fetch_add(1, Ordering::SeqCst);
        Some(RunningGuard {
            key: task.key.clone(),
            control,
            inner: Arc::clone(&self.inner),
            started,
            began: Instant::now(),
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
        cancelled: false,
        output: "已跳过：上一次执行尚未结束".into(),
    }
}

impl Scheduler {
    /// Detached execution of one scheduled trigger; releases the running
    /// flag when the run finishes.
    fn fire(&self, task: Task) {
        let started = self.inner.now();
        let Some(guard) = self.try_start(&task, started, false) else {
            self.inner
                .push_record(&task.key, task.kind, skipped_record(&self.inner, false));
            return;
        };
        tokio::spawn(guard.execute(task, false));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::HttpTask;

    fn fixture() -> (Scheduler, Task) {
        let task = Task {
            key: "012345abcdef".into(),
            kind: TaskKind::Http,
            http: Some(HttpTask::default()),
            ..Task::default()
        };
        let scheduler = Scheduler::new(Arc::new(AsyncRwLock::new(FileConfig::default())), None);
        (scheduler, task)
    }

    fn successful_record() -> RunRecord {
        RunRecord {
            started: OffsetDateTime::UNIX_EPOCH,
            duration: Duration::from_millis(1),
            success: true,
            manual: false,
            skipped: false,
            cancelled: false,
            output: "HTTP 200".into(),
        }
    }

    #[test]
    fn cancellation_and_completion_publish_one_winning_outcome() {
        let (scheduler, task) = fixture();
        let start = || {
            let guard = scheduler
                .try_start(&task, OffsetDateTime::UNIX_EPOCH, false)
                .unwrap();
            let execution = scheduler.execution(&task.key, TaskKind::Http).unwrap();
            (guard, execution)
        };
        let (guard, observed) = start();
        assert!(scheduler.cancel_execution(&task.key, TaskKind::Http, &observed.id));
        assert!(scheduler.cancel_execution(&task.key, TaskKind::Http, &observed.id));
        assert!(guard.control.token.is_cancelled());
        let record = guard.finish(task.kind, successful_record());
        assert!(record.cancelled);
        assert!(!record.success);
        assert!(!record.manual);
        assert_eq!(scheduler.history(&task.key), std::slice::from_ref(&record));

        let (next, observed_next) = start();
        assert!(!scheduler.cancel_execution(&task.key, TaskKind::Http, &observed.id));
        assert!(!next.control.token.is_cancelled());
        let success = next.finish(task.kind, successful_record());
        assert!(!scheduler.cancel_execution(&task.key, TaskKind::Http, &observed_next.id));
        assert!(success.success);
        assert_eq!(scheduler.history(&task.key), [record, success]);
        assert_eq!(scheduler.inflight(), 0);
    }

    #[test]
    fn dropping_a_cancelled_run_preserves_history_but_forgetting_it_does_not() {
        let (scheduler, task) = fixture();
        let start = || {
            scheduler
                .try_start(&task, OffsetDateTime::UNIX_EPOCH, true)
                .unwrap()
        };
        let guard = start();
        let observed = scheduler.execution(&task.key, TaskKind::Http).unwrap();
        assert!(scheduler.cancel_execution(&task.key, TaskKind::Http, &observed.id));
        drop(guard);
        let record = scheduler.history(&task.key).pop().unwrap();
        assert!(record.cancelled);
        assert!(record.manual);

        let old = start();
        scheduler.forget(&task.key);
        assert!(old.control.token.is_cancelled());
        let new = start();
        let observed = scheduler.execution(&task.key, TaskKind::Http).unwrap();
        assert!(old.finish(task.kind, successful_record()).cancelled);
        assert!(scheduler.history(&task.key).is_empty());
        assert_eq!(
            scheduler.execution(&task.key, TaskKind::Http).unwrap().id,
            observed.id
        );
        assert_eq!(scheduler.inflight(), 1);
        drop(new);
        assert_eq!(scheduler.inflight(), 0);
    }
}
