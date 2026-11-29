//! Interruptible background task manager with bounded ring output and
//! three cancellation semantics (WP-60 §3.2 / §3.3).

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

use crate::model::limits;

/// Unique identifier for a background task.
pub type TaskId = String;

/// Boxed future type for background tasks.
pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Background task category.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TaskKind {
    Pull,
    Push,
    Build,
    ComposeUp,
    ComposeDown,
    CheckUpdates,
    Upgrade,
    BatchUpgrade,
    ImportVolume,
    ExportVolume,
    SelfUpgrade,
}

/// Lifecycle state of a task.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", content = "error", rename_all = "camelCase")]
pub enum TaskState {
    Running,
    Done,
    Error(String),
    Cancelled,
}

impl TaskState {
    pub fn is_finished(&self) -> bool {
        !matches!(self, Self::Running)
    }
}

/// How a running task reacts to cancellation requests (WP-60 §3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CancelSemantics {
    /// Cancel immediately via `CancellationToken` (pull, push, build, check-updates).
    Immediate,
    /// Send interrupt signal (SIGINT), wait `grace` (default 30s), then force-kill (SIGKILL) (compose).
    Signal { grace: Duration },
    /// Finish processing the current container, then stop cleanly (batch upgrade).
    AfterCurrent,
    /// Non-interruptible critical section (e.g. mid-recreate of a container).
    NotResponding,
}

/// Result returned by [`TaskManager::cancel`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CancelOutcome {
    Cancelled,
    Cancelling,
    StillRunning,
    AlreadyFinished,
    NotFound,
}

/// Signal delivered to a `Signal`-managed task (such as `docker compose`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessSignal {
    Interrupt,
    Kill,
}

/// Bounded ring buffer of output lines with line-count and byte caps.
#[derive(Clone, Debug)]
pub struct OutputRing {
    lines: VecDeque<String>,
    total_bytes: usize,
    max_lines: usize,
    max_bytes: usize,
    dropped_lines: u64,
}

impl Default for OutputRing {
    fn default() -> Self {
        Self::new(limits::MAX_TASK_OUTPUT_LINES, limits::MAX_TASK_OUTPUT_BYTES)
    }
}

impl OutputRing {
    pub fn new(max_lines: usize, max_bytes: usize) -> Self {
        Self {
            lines: VecDeque::new(),
            total_bytes: 0,
            max_lines: max_lines.max(1),
            max_bytes: max_bytes.max(64),
            dropped_lines: 0,
        }
    }

    pub fn push(&mut self, line: impl Into<String>) {
        let mut line = line.into();
        if line.len() > self.max_bytes {
            // Truncate safely on UTF-8 boundary.
            let mut end = self.max_bytes;
            while end > 0 && !line.is_char_boundary(end) {
                end -= 1;
            }
            line.truncate(end);
        }
        self.total_bytes += line.len();
        self.lines.push_back(line);
        while self.lines.len() > self.max_lines || self.total_bytes > self.max_bytes {
            if let Some(evicted) = self.lines.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(evicted.len());
                self.dropped_lines += 1;
            } else {
                break;
            }
        }
    }

    pub fn lines(&self) -> Vec<String> {
        self.lines.iter().cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.lines.len()
    }

    pub fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    pub fn dropped_lines(&self) -> u64 {
        self.dropped_lines
    }
}

/// Public snapshot of a task returned by APIs and surviving UI reloads.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskView {
    pub id: TaskId,
    pub kind: TaskKind,
    pub title: String,
    pub state: TaskState,
    pub cancel_semantics: CancelSemantics,
    pub output: Vec<String>,
    pub dropped_lines: u64,
    pub started_at: u64,
    pub ended_at: Option<u64>,
}

/// Internal task record.
struct TaskRecord {
    id: TaskId,
    kind: TaskKind,
    title: String,
    state: TaskState,
    cancel_semantics: CancelSemantics,
    output: OutputRing,
    started_at: u64,
    ended_at: Option<u64>,
    cancel: CancellationToken,
    signal_tx: Option<mpsc::UnboundedSender<ProcessSignal>>,
    cancel_requested: bool,
    done_tx: watch::Sender<bool>,
}

impl TaskRecord {
    fn view(&self) -> TaskView {
        TaskView {
            id: self.id.clone(),
            kind: self.kind,
            title: self.title.clone(),
            state: self.state.clone(),
            cancel_semantics: self.cancel_semantics,
            output: self.output.lines(),
            dropped_lines: self.output.dropped_lines(),
            started_at: self.started_at,
            ended_at: self.ended_at,
        }
    }
}

/// Error returned by a task body distinguishing cancellation from failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TaskError {
    Cancelled,
    Failed(String),
}

impl std::fmt::Display for TaskError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cancelled => f.write_str("task cancelled"),
            Self::Failed(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for TaskError {}

impl From<anyhow::Error> for TaskError {
    fn from(err: anyhow::Error) -> Self {
        Self::Failed(err.to_string())
    }
}

/// Handle passed into a running background task.
#[derive(Clone)]
pub struct TaskHandle {
    id: TaskId,
    cancel: CancellationToken,
    inner: Arc<Mutex<RegistryInner>>,
    signal_rx: Arc<tokio::sync::Mutex<Option<mpsc::UnboundedReceiver<ProcessSignal>>>>,
}

impl TaskHandle {
    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    pub fn append_line(&self, line: impl Into<String>) {
        let mut guard = self.inner.lock().expect("task registry lock");
        if let Some(rec) = guard.tasks.get_mut(&self.id) {
            rec.output.push(line);
        }
    }

    /// Updates cancellation semantics dynamically (e.g. entering a non-interruptible
    /// container-recreate section marks `CancelSemantics::NotResponding`).
    pub fn set_cancel_semantics(&self, semantics: CancelSemantics) {
        let mut guard = self.inner.lock().expect("task registry lock");
        if let Some(rec) = guard.tasks.get_mut(&self.id) {
            rec.cancel_semantics = semantics;
        }
    }

    /// Takes the signal receiver for `CancelSemantics::Signal` tasks.
    pub async fn take_signal_rx(&self) -> Option<mpsc::UnboundedReceiver<ProcessSignal>> {
        self.signal_rx.lock().await.take()
    }
}

struct RegistryInner {
    tasks: HashMap<TaskId, TaskRecord>,
    order: VecDeque<TaskId>,
    max_finished: usize,
    output_max_lines: usize,
    output_max_bytes: usize,
}

impl RegistryInner {
    fn prune_finished(&mut self) {
        let mut finished_ids: Vec<TaskId> = self
            .order
            .iter()
            .filter(|id| {
                self.tasks
                    .get(*id)
                    .is_some_and(|rec| rec.state.is_finished())
            })
            .cloned()
            .collect();
        while finished_ids.len() > self.max_finished {
            let victim = finished_ids.remove(0);
            self.tasks.remove(&victim);
            self.order.retain(|id| id != &victim);
        }
    }
}

/// Manages concurrent background tasks with bounded history and cancellation.
#[derive(Clone)]
pub struct TaskManager {
    inner: Arc<Mutex<RegistryInner>>,
}

impl Default for TaskManager {
    fn default() -> Self {
        Self::new(
            limits::MAX_FINISHED_TASKS,
            limits::MAX_TASK_OUTPUT_LINES,
            limits::MAX_TASK_OUTPUT_BYTES,
        )
    }
}

impl TaskManager {
    pub fn new(max_finished: usize, output_max_lines: usize, output_max_bytes: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(RegistryInner {
                tasks: HashMap::new(),
                order: VecDeque::new(),
                max_finished: max_finished.max(1),
                output_max_lines,
                output_max_bytes,
            })),
        }
    }

    /// Spawns a background task and returns its [`TaskId`].
    pub fn spawn<F>(
        &self,
        kind: TaskKind,
        title: impl Into<String>,
        semantics: CancelSemantics,
        f: F,
    ) -> TaskId
    where
        F: FnOnce(TaskHandle) -> BoxFut<'static, Result<(), TaskError>> + Send + 'static,
    {
        let id = random_task_id();
        let cancel = CancellationToken::new();
        let (signal_tx, signal_rx) = mpsc::unbounded_channel();
        let (done_tx, _done_rx) = watch::channel(false);

        {
            let mut guard = self.inner.lock().expect("task registry lock");
            let ring = OutputRing::new(guard.output_max_lines, guard.output_max_bytes);
            guard.tasks.insert(
                id.clone(),
                TaskRecord {
                    id: id.clone(),
                    kind,
                    title: title.into(),
                    state: TaskState::Running,
                    cancel_semantics: semantics,
                    output: ring,
                    started_at: unix_now(),
                    ended_at: None,
                    cancel: cancel.clone(),
                    signal_tx: Some(signal_tx),
                    cancel_requested: false,
                    done_tx,
                },
            );
            guard.order.push_back(id.clone());
        }

        let handle = TaskHandle {
            id: id.clone(),
            cancel: cancel.clone(),
            inner: Arc::clone(&self.inner),
            signal_rx: Arc::new(tokio::sync::Mutex::new(Some(signal_rx))),
        };
        let inner = Arc::clone(&self.inner);
        let task_id = id.clone();

        tokio::spawn(async move {
            let result = f(handle).await;
            let mut guard = inner.lock().expect("task registry lock");
            if let Some(rec) = guard.tasks.get_mut(&task_id) {
                rec.state = match result {
                    Ok(()) => {
                        if rec.cancel_requested
                            && matches!(rec.cancel_semantics, CancelSemantics::Immediate)
                        {
                            // Record actual result if task finished cleanly right before cancel took effect.
                            TaskState::Done
                        } else {
                            TaskState::Done
                        }
                    }
                    Err(TaskError::Cancelled) => TaskState::Cancelled,
                    Err(TaskError::Failed(msg)) => TaskState::Error(msg),
                };
                rec.ended_at = Some(unix_now());
                rec.signal_tx = None;
                let _ = rec.done_tx.send(true);
            }
            guard.prune_finished();
        });

        id
    }

    /// Requests cancellation of `id` according to its [`CancelSemantics`].
    pub async fn cancel(&self, id: &str) -> CancelOutcome {
        let (semantics, cancel_token, signal_tx, done_rx) = {
            let mut guard = self.inner.lock().expect("task registry lock");
            let Some(rec) = guard.tasks.get_mut(id) else {
                return CancelOutcome::NotFound;
            };
            if rec.state.is_finished() {
                return CancelOutcome::AlreadyFinished;
            }
            if rec.cancel_semantics == CancelSemantics::NotResponding {
                return CancelOutcome::StillRunning;
            }
            let already_requested = rec.cancel_requested;
            rec.cancel_requested = true;
            let sem = rec.cancel_semantics;
            let tok = rec.cancel.clone();
            let sig = if already_requested {
                None
            } else {
                rec.signal_tx.clone()
            };
            let done_rx = rec.done_tx.subscribe();
            (sem, tok, sig, done_rx)
        };

        match semantics {
            CancelSemantics::Immediate => {
                cancel_token.cancel();
                CancelOutcome::Cancelled
            }
            CancelSemantics::AfterCurrent => {
                cancel_token.cancel();
                CancelOutcome::Cancelling
            }
            CancelSemantics::Signal { grace } => {
                cancel_token.cancel();
                if let Some(tx) = signal_tx {
                    let _ = tx.send(ProcessSignal::Interrupt);
                    let mut done_rx = done_rx;
                    tokio::spawn(async move {
                        let exited = tokio::time::timeout(grace, async {
                            while !*done_rx.borrow() {
                                if done_rx.changed().await.is_err() {
                                    break;
                                }
                            }
                        })
                        .await
                        .is_ok();
                        if !exited {
                            let _ = tx.send(ProcessSignal::Kill);
                        }
                    });
                }
                CancelOutcome::Cancelling
            }
            CancelSemantics::NotResponding => CancelOutcome::StillRunning,
        }
    }

    /// Waits until `id` transitions to a finished state and returns its final view.
    pub async fn wait(&self, id: &str) -> Option<TaskView> {
        let mut done_rx = {
            let guard = self.inner.lock().expect("task registry lock");
            let rec = guard.tasks.get(id)?;
            if rec.state.is_finished() {
                return Some(rec.view());
            }
            rec.done_tx.subscribe()
        };
        while !*done_rx.borrow() {
            if done_rx.changed().await.is_err() {
                break;
            }
        }
        self.get(id)
    }

    pub fn get(&self, id: &str) -> Option<TaskView> {
        let guard = self.inner.lock().expect("task registry lock");
        guard.tasks.get(id).map(TaskRecord::view)
    }

    /// Lists all active and retained finished tasks (newest last).
    pub fn list(&self) -> Vec<TaskView> {
        let guard = self.inner.lock().expect("task registry lock");
        guard
            .order
            .iter()
            .filter_map(|id| guard.tasks.get(id).map(TaskRecord::view))
            .collect()
    }

    /// Removes all finished tasks from history and returns the number cleared.
    pub fn clear_finished(&self) -> usize {
        let mut guard = self.inner.lock().expect("task registry lock");
        let finished: Vec<TaskId> = guard
            .tasks
            .iter()
            .filter(|(_, rec)| rec.state.is_finished())
            .map(|(id, _)| id.clone())
            .collect();
        let count = finished.len();
        for id in &finished {
            guard.tasks.remove(id);
        }
        let inner = &mut *guard;
        inner.order.retain(|id| inner.tasks.contains_key(id));
        count
    }

    /// Signals all currently running tasks to cancel (used during module drain).
    pub fn shutdown(&self) {
        let guard = self.inner.lock().expect("task registry lock");
        for rec in guard.tasks.values() {
            if !rec.state.is_finished() {
                rec.cancel.cancel();
                if let Some(tx) = &rec.signal_tx {
                    let _ = tx.send(ProcessSignal::Interrupt);
                }
            }
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn random_task_id() -> String {
    let mut bytes = [0u8; 6];
    let _ = getrandom::fill(&mut bytes);
    let mut out = String::with_capacity(12);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_output_ring_is_bounded() {
        let mut ring = OutputRing::new(5, 100);
        for i in 0..12 {
            ring.push(format!("line-{i:02}"));
        }
        assert_eq!(ring.len(), 5);
        assert_eq!(ring.dropped_lines(), 7);
        assert_eq!(
            ring.lines(),
            vec!["line-07", "line-08", "line-09", "line-10", "line-11"]
        );

        let mut byte_ring = OutputRing::new(100, 64);
        for i in 0..10 {
            byte_ring.push(format!("0123456789-{i}"));
        }
        assert!(byte_ring.total_bytes() <= 64);
        assert!(byte_ring.dropped_lines() > 0);
    }

    #[tokio::test]
    async fn task_cancel_semantics_all_modes() {
        let mgr = TaskManager::default();

        // 1. Immediate cancellation (pull/push/build).
        let id_imm = mgr.spawn(
            TaskKind::Pull,
            "pull nginx",
            CancelSemantics::Immediate,
            |handle| {
                Box::pin(async move {
                    handle.append_line("pulling...");
                    handle.token().cancelled().await;
                    Err(TaskError::Cancelled)
                })
            },
        );
        assert_eq!(mgr.cancel(&id_imm).await, CancelOutcome::Cancelled);
        let view = mgr.wait(&id_imm).await.unwrap();
        assert_eq!(view.state, TaskState::Cancelled);

        // 2. Signal cancellation: SIGINT then grace -> SIGKILL.
        let signals = Arc::new(Mutex::new(Vec::new()));
        let signals_clone = Arc::clone(&signals);
        let id_sig = mgr.spawn(
            TaskKind::ComposeUp,
            "compose up app",
            CancelSemantics::Signal {
                grace: Duration::from_millis(50),
            },
            |handle| {
                Box::pin(async move {
                    let mut rx = handle.take_signal_rx().await.unwrap();
                    while let Some(sig) = rx.recv().await {
                        signals_clone.lock().unwrap().push(sig);
                        if sig == ProcessSignal::Kill {
                            return Err(TaskError::Cancelled);
                        }
                    }
                    Ok(())
                })
            },
        );
        // Let task start listening.
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(mgr.cancel(&id_sig).await, CancelOutcome::Cancelling);
        let view = mgr.wait(&id_sig).await.unwrap();
        assert_eq!(view.state, TaskState::Cancelled);
        assert_eq!(
            *signals.lock().unwrap(),
            vec![ProcessSignal::Interrupt, ProcessSignal::Kill]
        );

        // 3. AfterCurrent cancellation: finishes current container then stops.
        let completed = Arc::new(Mutex::new(Vec::new()));
        let completed_clone = Arc::clone(&completed);
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let id_batch = mgr.spawn(
            TaskKind::BatchUpgrade,
            "batch upgrade",
            CancelSemantics::AfterCurrent,
            |handle| {
                Box::pin(async move {
                    let mut started_tx = Some(started_tx);
                    for name in ["c1", "c2", "c3"] {
                        if handle.is_cancelled() {
                            return Err(TaskError::Cancelled);
                        }
                        if let Some(tx) = started_tx.take() {
                            let _ = tx.send(());
                        }
                        tokio::time::sleep(Duration::from_millis(30)).await;
                        completed_clone.lock().unwrap().push(name.to_owned());
                    }
                    Ok(())
                })
            },
        );
        started_rx.await.unwrap();
        assert_eq!(mgr.cancel(&id_batch).await, CancelOutcome::Cancelling);
        let view = mgr.wait(&id_batch).await.unwrap();
        assert_eq!(view.state, TaskState::Cancelled);
        assert_eq!(*completed.lock().unwrap(), vec!["c1".to_owned()]);

        // 4. NotResponding refuses cancellation.
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let id_nr = mgr.spawn(
            TaskKind::Upgrade,
            "recreate container",
            CancelSemantics::NotResponding,
            |_handle| {
                Box::pin(async move {
                    let _ = release_rx.await;
                    Ok(())
                })
            },
        );
        assert_eq!(mgr.cancel(&id_nr).await, CancelOutcome::StillRunning);
        let _ = release_tx.send(());
        let view = mgr.wait(&id_nr).await.unwrap();
        assert_eq!(view.state, TaskState::Done);
    }

    #[tokio::test]
    async fn task_registry_survives_page_reload_and_bounds_history() {
        let mgr = TaskManager::new(3, 100, 4096);
        let (tx, rx) = tokio::sync::oneshot::channel();
        let running_id = mgr.spawn(
            TaskKind::Build,
            "build app",
            CancelSemantics::Immediate,
            |handle| {
                Box::pin(async move {
                    handle.append_line("step 1");
                    let _ = rx.await;
                    Ok(())
                })
            },
        );
        // Spawn 5 finished tasks; only 3 should remain in history alongside the running task.
        for i in 0..5 {
            let tid = mgr.spawn(
                TaskKind::CheckUpdates,
                format!("check-{i}"),
                CancelSemantics::Immediate,
                |_| Box::pin(async { Ok(()) }),
            );
            mgr.wait(&tid).await;
        }
        let listed = mgr.list();
        assert!(
            listed
                .iter()
                .any(|t| t.id == running_id && t.state == TaskState::Running)
        );
        let finished_count = listed.iter().filter(|t| t.state.is_finished()).count();
        assert_eq!(finished_count, 3);

        let cleared = mgr.clear_finished();
        assert_eq!(cleared, 3);
        assert_eq!(mgr.list().len(), 1);
        let _ = tx.send(());
        mgr.wait(&running_id).await;
    }
}
