//! 进程托管（WP-43 §3.3）：启动官方外部程序（参数数组与环境，不经
//! shell）、把输出按行清理打码后写入模块日志、异常退出自动重启（带退避）、
//! 优雅停止（5 秒宽限后强制结束）、版本探测、运行中进程登记。
//!
//! 子进程生命周期与宿主绑定：[`Supervisor`] 被 Drop 时发送终止信号并中止
//! 监督任务（`kill_on_drop` 兜底），避免宿主重启后留下孤儿进程。
//!
//! 日志口径：fg-logging 目前没有托管进程的日志来源，输出行经
//! [`LogHandle`] 交给模块；[`LogHandle::tracing`] 按文档口径把每行接到
//! tracing（target `fg_proc::supervise`），等模块自己的日志来源就绪后再
//! 由装配层替换成写入 fg-logging 的句柄。

pub mod backoff;
pub mod output;

use std::{
    num::NonZeroU32,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use anyhow::{Context, Result, anyhow, bail};
use fg_logging::Level;
use tokio::{
    process::Child,
    sync::{mpsc, oneshot, watch},
};

use crate::registry::{self, Owner};

/// 停止宽限：5 秒（上游 `stopGrace`），超时强制结束。
pub const STOP_GRACE: Duration = Duration::from_secs(5);
/// 强制结束之后等待进程退出的追加宽限。
pub const KILL_GRACE: Duration = Duration::from_secs(2);
/// 版本探测的超时。
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
/// 单行输出的截断长度（超长日志行按 8 KiB 截断，避免长行占满内存）。
pub const LINE_CAP: usize = 8 * 1024;
/// `ExitInfo::output_tail` 保留的尾部字节数。
pub const OUTPUT_TAIL_CAP: usize = 4000;

/// 进程输出日志句柄：模块把清理打码后的每行接到自己的日志来源。
#[derive(Clone)]
pub struct LogHandle {
    line: LogFn,
    start: Option<StartFn>,
}

type StartFn = Arc<dyn Fn(Option<u32>) + Send + Sync + 'static>;
type LogFn = Arc<dyn Fn(Level, &str) + Send + Sync>;

impl LogHandle {
    pub fn new(handle: impl Fn(Level, &str) + Send + Sync + 'static) -> Self {
        Self {
            line: Arc::new(handle),
            start: None,
        }
    }

    /// Receives a new process ID before any lines from that process.
    pub fn with_start_notice(
        mut self,
        start: impl Fn(Option<u32>) + Send + Sync + 'static,
    ) -> Self {
        self.start = Some(Arc::new(start));
        self
    }

    /// 按文档口径接 tracing：target 固定为 `fg_proc::supervise`。注意
    /// fg-logging 的 LogLayer 目前不含托管程序日志来源，此句柄只进入
    /// 标准日志输出；模块接入时传入自己的句柄即可替换。
    pub fn tracing() -> Self {
        Self::new(|level, line| match level {
            Level::Debug => tracing::debug!(target: "fg_proc::supervise", "{line}"),
            Level::Info => tracing::info!(target: "fg_proc::supervise", "{line}"),
            Level::Warn => tracing::warn!(target: "fg_proc::supervise", "{line}"),
            Level::Error => tracing::error!(target: "fg_proc::supervise", "{line}"),
        })
    }

    pub fn write(&self, level: Level, line: &str) {
        (self.line)(level, line);
    }
}

/// 托管进程的启动规格。
#[derive(Clone)]
pub struct Spec {
    pub exe: PathBuf,
    pub args: Vec<std::ffi::OsString>,
    pub env: Vec<(std::ffi::OsString, std::ffi::OsString)>,
    /// Start the program with only the explicitly supplied environment.
    pub clear_env: bool,
    pub cwd: Option<PathBuf>,
    /// 模块 + 实例名，只用于归属与登记。
    pub owner: Owner,
    /// 稳定运行多久后重置退避（默认 30 秒）。
    pub stable_after: Duration,
}

impl std::fmt::Debug for Spec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Spec")
            .field("owner", &self.owner)
            .finish_non_exhaustive()
    }
}

impl Spec {
    pub fn new(owner: Owner, exe: impl Into<PathBuf>) -> Self {
        Self {
            exe: exe.into(),
            args: Vec::new(),
            env: Vec::new(),
            clear_env: false,
            cwd: None,
            owner,
            stable_after: backoff::STABLE_AFTER,
        }
    }
}

/// 上一次退出的信息。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitInfo {
    pub at: SystemTime,
    /// 退出码；被信号结束时为 None。
    pub code: Option<i32>,
    /// 致命信号编号（Unix）；正常退出为 None。
    pub signal: Option<i32>,
    /// 退出前最后的输出（清理打码后），供状态页排障。
    pub output_tail: String,
}

/// 监督器状态快照。
#[derive(Clone, Debug, Default)]
pub struct State {
    pub running: bool,
    pub pid: Option<u32>,
    pub since: Option<SystemTime>,
    pub restarts: u32,
    pub last_exit: Option<ExitInfo>,
    /// 启动失败的原因（可执行文件不存在、没有执行权限等）；不重试，等待
    /// 用户修正配置后再次 `start`。
    pub failed: Option<String>,
}

impl State {
    /// 本次已运行的时长。
    pub fn uptime(&self) -> Option<Duration> {
        self.since.map(|since| {
            SystemTime::now()
                .duration_since(since)
                .unwrap_or(Duration::ZERO)
        })
    }
}

#[derive(Debug)]
pub enum SuperviseError {
    /// 启动失败（可执行文件不存在、没有执行权限等）。
    Start(String),
    /// 停止失败（宽限与强制结束后仍未退出）。
    Stop(String),
}

impl std::fmt::Display for SuperviseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Start(message) => write!(f, "{message}"),
            Self::Stop(message) => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for SuperviseError {}

struct Supervision {
    running: bool,
    pid: Option<u32>,
    since: Option<SystemTime>,
    restarts: u32,
    last_exit: Option<ExitInfo>,
    failed: Option<String>,
}

struct Inner {
    spec: Spec,
    logs: LogHandle,
    state: Mutex<Supervision>,
    /// 停止代号：每调用一次 `stop` / Drop 就增加一次；监督任务只在代号
    /// 与自己启动时一致时继续重启。
    stop_tx: watch::Sender<u64>,
    /// 串行化 start / stop。
    op: tokio::sync::Mutex<()>,
    session: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Inner {
    fn stop_generation(&self) -> u64 {
        *self.stop_tx.subscribe().borrow()
    }
}

/// 一个受管进程的监督器。克隆 `Arc<Supervisor>` 供模块内各处使用；
/// 最后一个句柄被 Drop 时停止进程并移出登记表。
pub struct Supervisor {
    inner: Arc<Inner>,
}

impl Supervisor {
    pub fn new(spec: Spec, logs: LogHandle) -> Arc<Self> {
        let (stop_tx, _) = watch::channel(0u64);
        Arc::new(Self {
            inner: Arc::new(Inner {
                spec,
                logs,
                state: Mutex::new(Supervision {
                    running: false,
                    pid: None,
                    since: None,
                    restarts: 0,
                    last_exit: None,
                    failed: None,
                }),
                stop_tx,
                op: tokio::sync::Mutex::new(()),
                session: tokio::sync::Mutex::new(None),
            }),
        })
    }

    /// 启动进程；已在运行时先停止旧进程。启动失败（可执行文件不存在、
    /// 没有执行权限）时不重试：记录状态与日志，等待用户修正配置。
    pub async fn start(&self) -> Result<(), SuperviseError> {
        let _op = self.inner.op.lock().await;
        if self.inner.session.lock().await.is_some() {
            self.stop_locked().await?;
        }
        self.spawn_locked().await
    }

    /// Restarts the current child with its existing specification if the observed PID and
    /// start time match. Returns `false` without a stop signal if the observation is stale.
    ///
    /// # Errors
    /// Returns an error if stopping or spawning the child fails.
    pub async fn restart_if_current(
        &self,
        pid: NonZeroU32,
        since: SystemTime,
    ) -> Result<bool, SuperviseError> {
        let _op = self.inner.op.lock().await;
        {
            let state = self.inner.state.lock().expect("state lock");
            if !state.running || state.pid != Some(pid.get()) || state.since != Some(since) {
                return Ok(false);
            }
            // Publish the stop before the automatic restart loop can replace the observed state.
            self.signal_stop();
        }
        self.wait_stopped().await?;
        self.spawn_locked().await?;
        Ok(true)
    }

    async fn spawn_locked(&self) -> Result<(), SuperviseError> {
        let mut session = self.inner.session.lock().await;
        let (first_tx, first_rx) = oneshot::channel();
        let stop_gen = self.inner.stop_generation();
        let handle = tokio::spawn(session_loop(
            Arc::clone(&self.inner),
            stop_gen,
            first_tx,
            self.inner.stop_tx.subscribe(),
        ));
        *session = Some(handle);
        drop(session);
        match first_rx.await {
            Ok(result) => result,
            Err(_) => Err(SuperviseError::Start("监督任务意外退出".into())),
        }
    }

    /// 优雅停止：发送终止信号，等待 5 秒（`stopGrace`），未退出时强制
    /// 结束。停止后不再重启。
    pub async fn stop(&self) -> Result<(), SuperviseError> {
        let _op = self.inner.op.lock().await;
        self.stop_locked().await
    }

    /// 状态快照：pid / uptime / restarts / last_exit / 启动失败原因。
    pub fn state(&self) -> State {
        let st = self.inner.state.lock().expect("state lock");
        State {
            running: st.running,
            pid: st.pid,
            since: st.since,
            restarts: st.restarts,
            last_exit: st.last_exit.clone(),
            failed: st.failed.clone(),
        }
    }

    async fn stop_locked(&self) -> Result<(), SuperviseError> {
        self.signal_stop();
        self.wait_stopped().await
    }

    fn signal_stop(&self) {
        self.inner
            .stop_tx
            .send_modify(|generation| *generation += 1);
    }

    async fn wait_stopped(&self) -> Result<(), SuperviseError> {
        let mut session = self.inner.session.lock().await;
        if let Some(handle) = session.as_mut() {
            let deadline = STOP_GRACE + KILL_GRACE + Duration::from_secs(1);
            if tokio::time::timeout(deadline, handle).await.is_err() {
                return Err(SuperviseError::Stop("停止超时，进程仍未退出".into()));
            }
            session.take();
        }
        Ok(())
    }
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        let inner = &self.inner;
        inner.stop_tx.send_modify(|generation| *generation += 1);
        // The session owns the child and observes the stop even if a spawn
        // is in progress. Dropping its join handle leaves cleanup running.
    }
}

fn program_name(spec: &Spec) -> String {
    spec.exe
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| spec.owner.instance.clone())
}

fn build_command(spec: &Spec) -> tokio::process::Command {
    let mut command = tokio::process::Command::new(&spec.exe);
    command.args(&spec.args);
    #[cfg(unix)]
    command.process_group(0);
    if spec.clear_env {
        command.env_clear();
    }
    for (key, value) in &spec.env {
        command.env(key, value);
    }
    if let Some(cwd) = &spec.cwd {
        command.current_dir(cwd);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    command
}

#[cfg(unix)]
fn signal_term(pid: u32) {
    let Some(pid) = rustix::process::Pid::from_raw(pid as i32) else {
        return;
    };
    let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::TERM);
}

#[cfg(unix)]
fn force_kill(pid: u32) {
    let Some(pid) = rustix::process::Pid::from_raw(pid as i32) else {
        return;
    };
    let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
}

#[cfg(unix)]
struct ProcessGroup(u32);

#[cfg(unix)]
impl Drop for ProcessGroup {
    fn drop(&mut self) {
        force_kill(self.0);
    }
}

#[cfg(windows)]
fn signal_term(_pid: u32) {
    // Windows 没有通用的优雅终止信号：宽限由后面的强制结束兜底。
}

#[cfg(windows)]
fn force_kill(pid: u32) {
    let _ = std::process::Command::new("taskkill")
        .args(["/F", "/T", "/PID", &pid.to_string()])
        .spawn();
}

fn describe_exit(code: Option<i32>, signal: Option<i32>) -> String {
    match (code, signal) {
        (Some(code), _) => format!("退出码 {code}"),
        (None, Some(signal)) => format!("被信号 {signal} 结束"),
        (None, None) => "无退出状态".into(),
    }
}

fn decode_status(status: Option<std::process::ExitStatus>) -> (Option<i32>, Option<i32>) {
    let Some(status) = status else {
        return (None, None);
    };
    (status.code(), probe_signal(&status))
}

struct OutputTasks {
    tail: Arc<Mutex<String>>,
    readers: Vec<tokio::task::JoinHandle<()>>,
    processor: tokio::task::JoinHandle<()>,
}

async fn spawn_output_tasks(inner: &Inner, child: &mut Child) -> OutputTasks {
    let (line_tx, line_rx) = mpsc::channel::<String>(64);
    let mut readers = Vec::new();
    if let Some(pipe) = child.stdout.take() {
        readers.push(tokio::spawn(read_lines(pipe, line_tx.clone())));
    }
    if let Some(pipe) = child.stderr.take() {
        readers.push(tokio::spawn(read_lines(pipe, line_tx)));
    }
    let tail = Arc::new(Mutex::new(String::new()));
    let processor = tokio::spawn(process_lines(
        line_rx,
        inner.logs.clone(),
        Arc::clone(&tail),
    ));
    OutputTasks {
        tail,
        readers,
        processor,
    }
}

async fn finish_output(tasks: OutputTasks) -> String {
    let mut readers = tasks.readers;
    let mut processor = tasks.processor;
    if tokio::time::timeout(Duration::from_millis(300), async {
        for reader in &mut readers {
            let _ = reader.await;
        }
        let _ = (&mut processor).await;
    })
    .await
    .is_err()
    {
        for reader in readers {
            reader.abort();
        }
        processor.abort();
    }
    match Arc::try_unwrap(tasks.tail) {
        Ok(tail) => tail.into_inner().expect("tail lock"),
        Err(tail) => tail.lock().expect("tail lock").clone(),
    }
}

async fn read_lines<R>(pipe: R, line_tx: mpsc::Sender<String>)
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncBufReadExt;

    let mut reader = tokio::io::BufReader::new(pipe);
    let mut line = Vec::with_capacity(1024);
    while let Ok(chunk) = reader.fill_buf().await {
        if chunk.is_empty() {
            if !line.is_empty() {
                let _ = line_tx
                    .send(String::from_utf8_lossy(&line).into_owned())
                    .await;
            }
            break;
        }
        let newline = chunk.iter().position(|byte| *byte == b'\n');
        let length = newline.unwrap_or(chunk.len());
        let retained = length.min(LINE_CAP - line.len());
        line.extend_from_slice(&chunk[..retained]);
        reader.consume(length + usize::from(newline.is_some()));
        if newline.is_some() {
            let text = String::from_utf8_lossy(&line).into_owned();
            if line_tx.send(text).await.is_err() {
                break;
            }
            line.clear();
        }
    }
}

async fn process_lines(
    mut line_rx: mpsc::Receiver<String>,
    logs: LogHandle,
    tail: Arc<Mutex<String>>,
) {
    while let Some(line) = line_rx.recv().await {
        if line.trim().is_empty() {
            continue;
        }
        let (level, text) = output::process_line(&line);
        logs.write(level, &text);
        let mut tail = tail.lock().expect("tail lock");
        tail.push_str(&text);
        tail.push('\n');
        let excess = tail.len().saturating_sub(OUTPUT_TAIL_CAP);
        if excess > 0 {
            let mut cut = excess;
            while !tail.is_char_boundary(cut) {
                cut += 1;
            }
            tail.drain(..cut);
        }
    }
}

/// 监督任务：启动 → 记录状态 → 等待退出或停止 →（异常退出时）退避后重启。
/// 正常停止、启动失败或监督器被 Drop 时返回。
async fn session_loop(
    inner: Arc<Inner>,
    stop_gen: u64,
    first: oneshot::Sender<Result<(), SuperviseError>>,
    mut stop_rx: watch::Receiver<u64>,
) {
    let mut first = Some(first);
    let mut restarts = inner.state.lock().expect("state lock").restarts;
    let mut backoff =
        backoff::Backoff::new(backoff::INITIAL, backoff::MAX, inner.spec.stable_after);
    while *stop_rx.borrow_and_update() == stop_gen {
        let mut child = match build_command(&inner.spec).spawn() {
            Ok(child) => child,
            Err(error) => {
                let message = format!("启动失败：{error}");
                tracing::warn!(owner = %inner.spec.owner, "{message}");
                inner.logs.write(Level::Error, &message);
                {
                    let mut st = inner.state.lock().expect("state lock");
                    st.running = false;
                    st.pid = None;
                    st.since = None;
                    st.failed = Some(message.clone());
                }
                registry::remove(&inner.spec.owner);
                if let Some(first) = first.take() {
                    let _ = first.send(Err(SuperviseError::Start(message)));
                }
                return;
            }
        };
        let pid = child.id();
        #[cfg(unix)]
        let group = pid.map(ProcessGroup);
        if let Some(start) = &inner.logs.start {
            start(pid);
        }
        let since = SystemTime::now();
        {
            let mut st = inner.state.lock().expect("state lock");
            st.running = true;
            st.pid = pid;
            st.since = Some(since);
            st.failed = None;
        }
        registry::upsert(
            &inner.spec.owner,
            &program_name(&inner.spec),
            pid,
            Some(since),
            restarts,
        );
        if let Some(first) = first.take() {
            let _ = first.send(Ok(()));
        }
        let output = spawn_output_tasks(&inner, &mut child).await;
        let status = tokio::select! {
            biased;
            () = async { let _ = stop_rx.wait_for(|generation| *generation != stop_gen).await; } => {
                if let Some(pid) = pid {
                    signal_term(pid);
                }
                match tokio::time::timeout(STOP_GRACE, child.wait()).await {
                    Ok(status) => status,
                    Err(_) => {
                        if let Some(pid) = pid {
                            force_kill(pid);
                        }
                        let _ = child.start_kill();
                        child.wait().await
                    }
                }
            }
            status = child.wait() => status,
        };
        // A foreground child can exit while its helpers still own the
        // output pipes or network resources. Reap its process group first.
        #[cfg(unix)]
        drop(group);
        drop(child);
        let tail = finish_output(output).await;
        let ran_for = since.elapsed().unwrap_or(Duration::ZERO);
        let (code, signal) = decode_status(status.ok());
        {
            let mut st = inner.state.lock().expect("state lock");
            st.running = false;
            st.pid = None;
            st.last_exit = Some(ExitInfo {
                at: SystemTime::now(),
                code,
                signal,
                output_tail: tail,
            });
        }
        // 正常停止（stop 被调用）不重启。
        if *stop_rx.borrow_and_update() != stop_gen {
            inner.logs.write(Level::Info, "进程已停止");
            registry::remove(&inner.spec.owner);
            return;
        }
        // 异常退出：退避从 1 秒起翻倍；稳定运行超过 stable_after 后重置。
        restarts = restarts.saturating_add(1);
        inner.state.lock().expect("state lock").restarts = restarts;
        let delay = backoff.next_delay(ran_for);
        let message = format!(
            "进程异常退出（{}），{} 秒后重启",
            describe_exit(code, signal),
            delay.as_secs()
        );
        tracing::warn!(owner = %inner.spec.owner, "{message}");
        inner.logs.write(Level::Warn, &message);
        tokio::select! {
            _ = tokio::time::sleep(delay) => {}
            _ = stop_rx.changed() => {
                inner.logs.write(Level::Info, "进程已停止");
                registry::remove(&inner.spec.owner);
                return;
            }
        }
        if *stop_rx.borrow_and_update() != stop_gen {
            inner.logs.write(Level::Info, "进程已停止");
            registry::remove(&inner.spec.owner);
            return;
        }
    }
}

/// 版本探测：运行 `<程序> <版本参数>`，取输出的第一行。
pub async fn probe(exe: &Path, args: &[std::ffi::OsString]) -> Result<String> {
    let mut command = tokio::process::Command::new(exe);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let output = tokio::time::timeout(PROBE_TIMEOUT, async {
        let child = match command.spawn() {
            Err(error) if error.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                // A concurrent fork can retain an executable's write descriptor
                // until the child reaches exec, even after the installer closes it.
                tokio::time::sleep(Duration::from_millis(20)).await;
                command.spawn()?
            }
            result => result?,
        };
        child.wait_with_output().await
    })
    .await
    .map_err(|_| anyhow!("版本探测超过 {} 秒", PROBE_TIMEOUT.as_secs()))?
    .with_context(|| format!("运行 {} 失败（架构不符或缺少动态库）", exe.display()))?;
    if !output.status.success() {
        let signal = probe_signal(&output.status);
        bail!(
            "版本探测退出非 0（{}）",
            describe_exit(output.status.code(), signal)
        );
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let first = stdout
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .ok_or_else(|| anyhow!("版本探测没有输出"))?;
    Ok(first.to_owned())
}

#[cfg(unix)]
fn probe_signal(status: &std::process::ExitStatus) -> Option<i32> {
    use std::os::unix::process::ExitStatusExt;
    status.signal()
}

#[cfg(not(unix))]
fn probe_signal(_: &std::process::ExitStatus) -> Option<i32> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> Spec {
        Spec::new(Owner::new("frp", "test"), "/nonexistent/prog")
    }

    #[test]
    fn supervisor_new_state_idle() {
        let supervisor = Supervisor::new(spec(), LogHandle::tracing());
        let state = supervisor.state();
        assert!(!state.running);
        assert_eq!(state.pid, None);
        assert_eq!(state.uptime(), None);
        assert_eq!(state.last_exit, None);
    }

    #[test]
    fn describe_exit_covers_code_and_signal() {
        assert_eq!(describe_exit(Some(1), None), "退出码 1");
        assert_eq!(describe_exit(None, Some(9)), "被信号 9 结束");
        assert_eq!(describe_exit(None, None), "无退出状态");
    }
}
