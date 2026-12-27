//! Managed-process CPU and resident memory (WP-69 §3.3 托管进程): the
//! registry (WP-43) lists the running programs. Production managed-process
//! sampling reads a bounded registry snapshot on Linux and macOS. A process that
//! vanished keeps its row for one window grace ([`limits::GONE_GRACE`]).
//! CPU deltas use the kernel start time and supervisor launch identity.
//!
//! The raw reader is injectable so the tracker logic is testable without
//! processes; the managed readers keep per-PID CPU baselines.

#[cfg(target_os = "linux")]
use std::fs;
use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, SystemTime},
};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::{sync::Mutex, time::Instant};

use fg_core::sysstat::{HostStats, ProcStats, Procfs, Sysstat};
use serde::Serialize;

use crate::model::limits;

/// One registry entry to sample: the WP-43 registry key (`module:instance`),
/// the program name shown in the panel and the PID when running.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcHandle {
    pub key: String,
    pub name: String,
    pub pid: Option<u32>,
    pub launch: Option<ProcLaunch>,
}

/// Start time and automatic restart count from the supervisor's registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcLaunch {
    pub since: SystemTime,
    pub restarts: u32,
}

/// One raw platform reading. Missing metrics stay `None` (no error value
/// padding — WP-69 §8).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct RawProc {
    pub cpu_percent: Option<f64>,
    pub rss_bytes: Option<u64>,
}

/// Reads one process; stateful (CPU baselines), shared across samples.
pub type RawReader = Arc<dyn Fn(&ProcHandle) -> RawProc + Send + Sync>;

/// One row of the `/api/perf/processes` response. `gone` marks a process
/// within its disappearance grace (values are the last measured ones).
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcView {
    pub key: String,
    pub name: String,
    pub pid: Option<u32>,
    pub cpu: Option<f64>,
    pub rss: Option<u64>,
    pub gone: bool,
    /// Timestamp associated with the numeric readings, when any are available.
    #[serde(skip)]
    pub(crate) sampled_at: Option<SystemTime>,
    #[serde(skip)]
    pub(crate) launch: Option<ProcLaunch>,
    #[serde(skip)]
    pub(crate) generation: u64,
}

#[derive(Debug, Default)]
struct Tracked {
    name: String,
    pid: Option<u32>,
    launch: Option<ProcLaunch>,
    generation: u64,
    last_measurement: Option<(RawProc, SystemTime)>,
    gone_since: Option<SystemTime>,
}

/// Keeps registry rows aligned across samples. A replacement process creates
/// a new history generation and disappearances retain a row for one window.
#[derive(Debug)]
pub struct ProcTracker {
    grace: Duration,
    tracked: BTreeMap<String, Tracked>,
    generation: u64,
}

impl Default for ProcTracker {
    fn default() -> Self {
        Self::new(limits::GONE_GRACE)
    }
}

impl ProcTracker {
    pub fn new(grace: Duration) -> Self {
        Self {
            grace,
            tracked: BTreeMap::new(),
            generation: 0,
        }
    }

    /// Samples every registry entry with `read` and returns the views in
    /// registry order, gone entries (within grace) appended after.
    pub fn sample(
        &mut self,
        list: &[ProcHandle],
        read: &RawReader,
        now: SystemTime,
    ) -> Vec<ProcView> {
        let mut views = Vec::with_capacity(list.len());
        for handle in list {
            let raw = read(handle);
            let sampled_at = (raw.cpu_percent.is_some() || raw.rss_bytes.is_some()).then_some(now);
            let tracked = self.tracked.entry(handle.key.clone()).or_default();
            if tracked.pid != handle.pid
                || tracked.launch != handle.launch
                || tracked.name != handle.name
                || tracked.generation == 0
            {
                self.generation = self.generation.wrapping_add(1);
                tracked.generation = self.generation;
                tracked.last_measurement = None;
            }
            tracked.name = handle.name.clone();
            tracked.pid = handle.pid;
            tracked.launch = handle.launch;
            if let Some(at) = sampled_at {
                tracked.last_measurement = Some((raw, at));
            }
            tracked.gone_since = None;
            views.push(ProcView {
                key: handle.key.clone(),
                name: handle.name.clone(),
                pid: handle.pid,
                cpu: raw.cpu_percent,
                rss: raw.rss_bytes,
                gone: false,
                sampled_at,
                launch: tracked.launch,
                generation: tracked.generation,
            });
        }
        // Registry entries that vanished: keep for one window grace.
        let alive: Vec<&str> = list.iter().map(|handle| handle.key.as_str()).collect();
        let grace = self.grace;
        self.tracked.retain(|key, tracked| {
            if alive.contains(&key.as_str()) {
                return true;
            }
            let since = *tracked.gone_since.get_or_insert(now);
            if now.duration_since(since).unwrap_or_default() < grace {
                // Only gone rows fall back to the last measured values.
                let (raw, sampled_at) = tracked
                    .last_measurement
                    .map_or((RawProc::default(), None), |(raw, at)| (raw, Some(at)));
                views.push(ProcView {
                    key: key.clone(),
                    name: tracked.name.clone(),
                    pid: tracked.pid,
                    cpu: raw.cpu_percent,
                    rss: raw.rss_bytes,
                    gone: true,
                    sampled_at,
                    launch: tracked.launch,
                    generation: tracked.generation,
                });
                true
            } else {
                false
            }
        });
        views
    }
}

/// The production reader: `/proc` on Linux, `ps` on macOS, listing only
/// elsewhere (WP-69 §2).
pub fn sys_reader() -> RawReader {
    #[cfg(target_os = "linux")]
    {
        linux_reader(None, Arc::default())
    }
    #[cfg(target_os = "macos")]
    {
        ps_reader()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Arc::new(|_| RawProc::default())
    }
}

/// Uses the same process reader for the current PID as for managed programs.
pub(crate) fn self_stats() -> Arc<dyn Sysstat> {
    Arc::new(SelfStats {
        reader: sys_reader(),
        process: ProcHandle {
            key: String::new(),
            name: String::new(),
            pid: Some(std::process::id()),
            launch: None,
        },
    })
}

struct SelfStats {
    reader: RawReader,
    process: ProcHandle,
}

impl Sysstat for SelfStats {
    fn host(&self) -> HostStats {
        Procfs.host()
    }

    fn proc(&self) -> ProcStats {
        let raw = (self.reader)(&self.process);
        ProcStats {
            cpu_percent: raw.cpu_percent,
            rss_bytes: raw.rss_bytes.unwrap_or_default(),
            ..ProcStats::default()
        }
    }
}

#[cfg(target_os = "linux")]
type LinuxBaselines = Arc<Mutex<BTreeMap<u32, (LinuxProc, Instant, Option<ProcLaunch>)>>>;

#[cfg(target_os = "linux")]
pub(crate) fn managed_readers() -> (crate::ManagedProcsReader, RawReader) {
    let baselines = LinuxBaselines::default();
    let read = linux_reader(Some(std::process::id()), baselines.clone());
    let list = Arc::new(move || {
        let handles = registered_processes();
        baselines
            .lock()
            .expect("proc baselines poisoned")
            .retain(|pid, _| handles.iter().any(|handle| handle.pid == Some(*pid)));
        handles
    });
    (list, read)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn registered_processes() -> Vec<ProcHandle> {
    fg_proc::registry::running_limited(limits::MANAGED_PROCESS_MAX)
        .into_iter()
        .filter_map(registered_process)
        .collect()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn registered_process(proc: fg_proc::RunningProc) -> Option<ProcHandle> {
    let safe_component = |value: &str| {
        !value.is_empty()
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
    };
    let pid = proc.pid.filter(|pid| *pid != 0)?;
    if !safe_component(proc.module)
        || proc.instance.len() > 64
        || !proc.instance.split(':').all(safe_component)
        || proc.program.len() > 64
        || !safe_component(&proc.program)
    {
        return None;
    }
    Some(ProcHandle {
        key: format!("{}:{}", proc.module, proc.instance),
        name: proc.program,
        pid: Some(pid),
        launch: proc.since.map(|since| ProcLaunch {
            since,
            restarts: proc.restarts,
        }),
    })
}

/// Reads CPU, ownership and RSS from one Linux process-stat snapshot.
#[cfg(target_os = "linux")]
fn linux_reader(parent: Option<u32>, baselines: LinuxBaselines) -> RawReader {
    let page_size = rustix::param::page_size() as u64;
    let clock_ticks_per_second = rustix::param::clock_ticks_per_second() as f64;
    Arc::new(move |handle: &ProcHandle| {
        let Some(pid) = handle.pid else {
            return RawProc::default();
        };
        let stat = fs::read(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|bytes| linux_stat(&bytes))
            .filter(|stat| parent.is_none_or(|parent| parent == stat.parent));
        let now = Instant::now();
        let mut baselines = baselines.lock().expect("proc baselines poisoned");
        let Some(stat) = stat else {
            baselines.remove(&pid);
            return RawProc::default();
        };
        let cpu_percent =
            baselines
                .insert(pid, (stat, now, handle.launch))
                .and_then(|(previous, at, launch)| {
                    if launch != handle.launch {
                        return None;
                    }
                    let elapsed = now.duration_since(at).as_secs_f64();
                    let ticks = stat.cpu_delta(previous)?;
                    if elapsed > 0.0 && clock_ticks_per_second > 0.0 {
                        Some(ticks as f64 / clock_ticks_per_second / elapsed * 100.0)
                    } else {
                        None
                    }
                });
        RawProc {
            cpu_percent,
            rss_bytes: stat
                .resident_pages
                .filter(|_| page_size > 0)
                .and_then(|pages| pages.checked_mul(page_size)),
        }
    })
}

#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LinuxProc {
    parent: u32,
    ticks: u64,
    start_ticks: u64,
    resident_pages: Option<u64>,
}

#[cfg(any(target_os = "linux", test))]
impl LinuxProc {
    fn cpu_delta(self, previous: Self) -> Option<u64> {
        if self.start_ticks != previous.start_ticks {
            return None;
        }
        self.ticks.checked_sub(previous.ticks)
    }
}

/// Parse fields 3–4, 14–15, 22 and 24 after the parenthesized command.
#[cfg(any(target_os = "linux", test))]
fn linux_stat(stat: &[u8]) -> Option<LinuxProc> {
    // The kernel prints comm verbatim, so it can contain non-UTF-8 bytes and
    // closing parentheses. Only the fields after the last ')' are parsed.
    let command_end = stat.iter().rposition(|byte| *byte == b')')?;
    let mut fields = std::str::from_utf8(&stat[command_end + 1..])
        .ok()?
        .split_ascii_whitespace();
    if matches!(fields.next()?, "Z" | "X" | "x") {
        return None;
    }
    let parent = fields.next()?.parse().ok()?;
    let utime: u64 = fields.nth(9)?.parse().ok()?;
    let stime: u64 = fields.next()?.parse().ok()?;
    let start_ticks = fields.nth(6)?.parse().ok()?;
    let resident_pages = fields.nth(1)?.parse().ok();
    Some(LinuxProc {
        parent,
        ticks: utime.checked_add(stime)?,
        start_ticks,
        resident_pages,
    })
}

#[cfg(target_os = "macos")]
struct MacSample {
    start: String,
    cpu_centis: u64,
    at: Instant,
    value: RawProc,
    launch: Option<ProcLaunch>,
}

#[cfg(target_os = "macos")]
impl MacSample {
    fn cpu_since(&self, previous: &Self) -> Option<f64> {
        let elapsed = self.at.duration_since(previous.at).as_secs_f64();
        if self.start != previous.start || self.launch != previous.launch || elapsed == 0.0 {
            return None;
        }
        let centis = self.cpu_centis.checked_sub(previous.cpu_centis)?;
        // One centisecond per elapsed second is one percent.
        Some(centis as f64 / elapsed)
    }
}

/// Take one process table snapshot per tick for at most MANAGED_PROCESS_MAX
/// registered children. A failed or partial query clears the missing rows.
#[cfg(target_os = "macos")]
pub(crate) fn managed_readers() -> (crate::ManagedProcsReader, RawReader) {
    let samples = Arc::new(Mutex::new(BTreeMap::<u32, MacSample>::new()));
    let list = {
        let samples = Arc::clone(&samples);
        Arc::new(move || {
            let handles = registered_processes();
            let pids: Vec<_> = handles.iter().filter_map(|handle| handle.pid).collect();
            let output = if pids.is_empty() {
                None
            } else {
                let filter = pids
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                ps_output(&["-p", &filter, "-o", "pid=,ppid=,lstart=,time=,rss=,stat="])
            };
            let now = Instant::now();
            let mut samples = samples.lock().expect("proc samples poisoned");
            *samples = output
                .as_deref()
                .into_iter()
                .flat_map(str::lines)
                .take(limits::MANAGED_PROCESS_MAX)
                .filter_map(|line| {
                    let (pid, mut sample) = macos_task(line, std::process::id(), now)?;
                    let handle = handles.iter().find(|handle| handle.pid == Some(pid))?;
                    sample.launch = handle.launch;
                    sample.value.cpu_percent = samples
                        .get(&pid)
                        .and_then(|previous| sample.cpu_since(previous));
                    Some((pid, sample))
                })
                .collect();
            handles
        })
    };
    let read: RawReader = Arc::new(move |handle| {
        let samples = samples.lock().expect("proc samples poisoned");
        handle
            .pid
            .and_then(|pid| samples.get(&pid))
            .map_or_else(RawProc::default, |sample| sample.value)
    });
    (list, read)
}

#[cfg(target_os = "macos")]
fn macos_task(line: &str, parent: u32, at: Instant) -> Option<(u32, MacSample)> {
    let mut fields = line.split_whitespace();
    let pid: u32 = fields.next()?.parse().ok()?;
    let ppid: u32 = fields.next()?.parse().ok()?;
    if pid == 0 || ppid != parent {
        return None;
    }
    // lstart is five fields with the C locale, including a seconds-resolution
    // kernel start timestamp. The configured parent must still own the PID.
    let start = [
        fields.next()?,
        fields.next()?,
        fields.next()?,
        fields.next()?,
        fields.next()?,
    ]
    .join(" ");
    let (minutes, seconds) = fields.next()?.split_once(':')?;
    let (seconds, centis) = seconds.split_once('.')?;
    let (minutes, seconds, centis): (u64, u64, u64) = (
        minutes.parse().ok()?,
        seconds.parse().ok()?,
        centis.parse().ok()?,
    );
    if seconds >= 60 || centis >= 100 {
        return None;
    }
    let cpu_centis = minutes
        .checked_mul(6_000)?
        .checked_add(seconds * 100 + centis)?;
    let rss = fields.next()?.parse::<u64>().ok()?.checked_mul(1024)?;
    if fields.next()?.starts_with('Z') || fields.next().is_some() {
        return None;
    }
    Some((
        pid,
        MacSample {
            start,
            cpu_centis,
            at,
            value: RawProc {
                cpu_percent: None,
                rss_bytes: Some(rss),
            },
            launch: None,
        },
    ))
}

/// macOS self-process reading: %cpu is provided directly, RSS is kilobytes.
#[cfg(target_os = "macos")]
fn ps_reader() -> RawReader {
    Arc::new(|handle: &ProcHandle| {
        let Some(pid) = handle.pid else {
            return RawProc::default();
        };
        ps_output(&["-p", &pid.to_string(), "-o", "%cpu=,rss="])
            .as_deref()
            .map_or_else(RawProc::default, parse_ps_output)
    })
}

#[cfg(target_os = "macos")]
fn ps_output(args: &[&str]) -> Option<String> {
    use std::process::{Command, Stdio};

    let mut child = Command::new("/bin/ps")
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .env("TZ", "UTC")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + limits::PROCESS_READ_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => {
                // Only short fixed-format columns for a bounded list of PIDs.
                return String::from_utf8(child.wait_with_output().ok()?.stdout).ok();
            }
            Ok(Some(_)) => return None,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            Ok(None) | Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

/// Parses one line of `ps -o %cpu=,rss=` output (`<percent> <kb>`).
#[cfg(any(target_os = "macos", test))]
fn parse_ps_output(text: &str) -> RawProc {
    let mut fields = text.split_whitespace();
    let cpu_percent = fields
        .next()
        .and_then(|cpu| cpu.parse::<f64>().ok())
        .filter(|cpu| cpu.is_finite() && *cpu >= 0.0);
    let rss_bytes = fields
        .next()
        .and_then(|kb| kb.parse::<u64>().ok())
        .map(|kb| kb.saturating_mul(1024));
    RawProc {
        cpu_percent,
        rss_bytes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn handle(key: &str, pid: Option<u32>) -> ProcHandle {
        ProcHandle {
            key: key.to_owned(),
            name: "frpc".to_owned(),
            pid,
            launch: None,
        }
    }

    fn reader(cpu: Option<f64>, rss: Option<u64>) -> RawReader {
        Arc::new(move |_| RawProc {
            cpu_percent: cpu,
            rss_bytes: rss,
        })
    }

    fn at(secs: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_reads_only_live_owned_rows_with_bounded_numeric_fields() {
        let now = Instant::now();
        let line = "10 2 Wed Dec 2 12:00:12 2026 123:59.12 4096 S";
        let (pid, sample) = macos_task(line, 2, now).unwrap();
        assert_eq!(pid, 10);
        assert_eq!(sample.start, "Wed Dec 2 12:00:12 2026");
        assert_eq!(sample.cpu_centis, 743_912);
        assert_eq!(sample.value.rss_bytes, Some(4 * 1024 * 1024));
        assert!(macos_task(line, 3, now).is_none());
        for invalid in [
            "0 2 Wed Dec 2 12:00:12 2026 0:00.00 0 S",
            "10 2 Wed Dec 2 12:00:12 2026 0:00.00 0 Z",
            "10 2 Wed Dec 2 12:00:12 2026 0:60.00 4096 S",
            "10 2 Wed Dec 2 12:00:12 2026 0:00.00 18446744073709551615 S",
        ] {
            assert!(macos_task(invalid, 2, now).is_none(), "{invalid}");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_ignores_previous_cpu_baseline_for_reused_pid_within_one_second() {
        let now = Instant::now();
        let line = "10 2 Wed Dec 2 12:00:12 2026 0:00.01 4096 S";
        let (_, mut previous) = macos_task(line, 2, now).unwrap();
        let (_, mut sample) = macos_task(line, 2, now + Duration::from_secs(1)).unwrap();
        previous.launch = Some(ProcLaunch {
            since: at(1),
            restarts: 0,
        });
        sample.launch = previous.launch;
        sample.cpu_centis += 10;
        assert_eq!(sample.cpu_since(&previous), Some(10.0));
        sample.launch.as_mut().unwrap().restarts += 1;
        assert_eq!(sample.cpu_since(&previous), None);
    }

    #[test]
    fn tracker_keeps_gone_proc_one_window() {
        let mut tracker = ProcTracker::new(limits::GONE_GRACE);
        let list = vec![handle("frp:main", Some(7))];
        let read = reader(Some(12.5), Some(4096));
        let views = tracker.sample(&list, &read, at(0));
        assert_eq!(views.len(), 1);
        assert!(!views[0].gone);
        assert_eq!(views[0].cpu, Some(12.5));
        assert_eq!(views[0].sampled_at, Some(at(0)));

        // Disappeared at 5 s: still listed (last known values) within grace.
        let views = tracker.sample(&[], &read, at(5));
        assert_eq!(views.len(), 1);
        assert!(views[0].gone);
        assert_eq!(views[0].rss, Some(4096));
        assert_eq!(views[0].sampled_at, Some(at(0)));
        let views = tracker.sample(&[], &read, at(59));
        assert_eq!(views.len(), 1, "still within the 60 s grace");

        // After one window the row drops.
        let views = tracker.sample(&[], &read, at(65));
        assert!(views.is_empty());
    }

    #[test]
    fn tracker_resets_row_on_pid_change() {
        let mut tracker = ProcTracker::new(limits::GONE_GRACE);
        let read = reader(Some(1.0), Some(1024));
        tracker.sample(&[handle("frp:main", Some(7))], &read, at(0));
        // Restart with a new PID: the row resets (no stale gone state).
        let views = tracker.sample(&[handle("frp:main", Some(9))], &reader(None, None), at(5));
        assert_eq!(views.len(), 1);
        assert!(!views[0].gone);
        assert_eq!(views[0].pid, Some(9));
        assert_eq!(views[0].sampled_at, None);
        assert_eq!(views[0].rss, None);

        // A short disappearance followed by a return keeps the row alive.
        let views = tracker.sample(&[], &read, at(10));
        assert!(views[0].gone);
        assert_eq!(views[0].cpu, None);
        assert_eq!(views[0].rss, None);
        assert_eq!(views[0].sampled_at, None);
        let views = tracker.sample(&[handle("frp:main", Some(9))], &read, at(15));
        assert_eq!(views.len(), 1);
        assert!(!views[0].gone);
        assert_eq!(views[0].sampled_at, Some(at(15)));
    }

    #[test]
    fn tracker_starts_new_history_generation_on_same_pid_restart() {
        let mut tracker = ProcTracker::default();
        let read = reader(Some(1.0), Some(1024));
        let mut process = handle("frp:main", Some(7));
        process.launch = Some(ProcLaunch {
            since: at(0),
            restarts: 0,
        });
        let first = tracker.sample(&[process.clone()], &read, at(1));
        let retained = tracker.sample(&[], &read, at(2));
        assert!(retained[0].gone);
        assert_eq!(retained[0].launch, first[0].launch);
        assert_eq!(retained[0].generation, first[0].generation);

        process.launch.as_mut().unwrap().restarts += 1;
        let restarted = tracker.sample(&[process], &reader(None, None), at(3));
        assert_eq!(restarted[0].pid, first[0].pid);
        assert!(!restarted[0].gone);
        assert_ne!(restarted[0].generation, first[0].generation);
        let retained = tracker.sample(&[], &read, at(4));
        assert!(retained[0].gone);
        assert_eq!(retained[0].cpu, None);
        assert_eq!(retained[0].rss, None);
        assert_eq!(retained[0].sampled_at, None);
    }
    #[test]
    fn tracker_orders_registry_rows_then_gone() {
        let mut tracker = ProcTracker::new(limits::GONE_GRACE);
        tracker.sample(
            &[handle("a:1", Some(1)), handle("b:1", Some(2))],
            &reader(None, None),
            at(0),
        );
        let views = tracker.sample(&[handle("b:1", Some(2))], &reader(None, None), at(5));
        assert_eq!(views.len(), 2);
        assert_eq!(views[0].key, "b:1");
        assert!(!views[0].gone);
        assert_eq!(views[1].key, "a:1");
        assert!(views[1].gone);
    }

    #[test]
    fn parse_ps_output_handles_valid_and_missing_values() {
        assert_eq!(
            parse_ps_output("  12.5   4096\n"),
            RawProc {
                cpu_percent: Some(12.5),
                rss_bytes: Some(4096 * 1024),
            }
        );
        assert_eq!(parse_ps_output(""), RawProc::default());
        assert_eq!(parse_ps_output("bad data"), RawProc::default());
    }

    #[test]
    fn linux_stat_uses_kernel_start_time_for_cpu_baseline() {
        let line = b"123 (my ) \xffproc) R 1 2 3 4 5 6 7 8 9 10 40 15 17 0 0 0 0 0 27 32 8";
        let stat = linux_stat(line).expect("valid stat");
        assert_eq!(
            stat,
            LinuxProc {
                parent: 1,
                ticks: 55,
                start_ticks: 27,
                resident_pages: Some(8)
            }
        );
        assert_eq!(LinuxProc { ticks: 60, ..stat }.cpu_delta(stat), Some(5));
        assert_eq!(
            LinuxProc {
                start_ticks: 28,
                ..stat
            }
            .cpu_delta(stat),
            None
        );
        assert_eq!(LinuxProc { ticks: 54, ..stat }.cpu_delta(stat), None);
        assert_eq!(linux_stat(b"garbage"), None);
        let mut dead = *line;
        let state = line.iter().position(|byte| *byte == b'R').unwrap();
        for exit_state in *b"ZXx" {
            dead[state] = exit_state;
            assert_eq!(linux_stat(&dead), None);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn managed_reader_rejects_unowned_pid_and_unsafe_registry_labels() {
        let read = linux_reader(Some(std::process::id()), LinuxBaselines::default());
        let process = handle("perf:current", Some(std::process::id()));
        assert_eq!(read(&process), RawProc::default());

        let mut registered = fg_proc::RunningProc {
            module: "filebrowser",
            instance: "fixture".into(),
            program: "quantum".into(),
            pid: Some(18),
            since: None,
            restarts: 0,
        };
        assert!(registered_process(registered.clone()).is_some());
        registered.instance = "/private/config".into();
        assert!(registered_process(registered.clone()).is_none());
        registered.instance = "fixture".into();
        registered.program = "quantum --token hidden".into();
        assert!(registered_process(registered).is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn managed_reader_drops_cpu_baseline_before_reaping_zombie() -> std::io::Result<()> {
        use std::os::unix::{ffi::OsStrExt, fs::symlink};

        let temporary = tempfile::tempdir()?;
        let executable = temporary
            .path()
            .join(std::ffi::OsStr::from_bytes(b"sleep\xff)"));
        symlink("/bin/sleep", &executable)?;
        let mut child = std::process::Command::new(executable).arg("45").spawn()?;
        let pid = child.id();
        let path = format!("/proc/{pid}/stat");
        let process = handle("perf:child", Some(pid));
        let baselines = LinuxBaselines::default();
        let read = linux_reader(Some(std::process::id()), Arc::clone(&baselines));
        let report = (|| {
            let original_stat = fs::read(&path)?;
            let first = read(&process);
            let second = read(&process);
            child.kill()?;
            let start_wait = Instant::now();
            let exited = loop {
                if fs::read(&path)?
                    .rsplit(|byte| *byte == b')')
                    .next()
                    .is_some_and(|fields| fields.starts_with(b" Z "))
                {
                    break true;
                }
                if start_wait.elapsed() >= Duration::from_secs(2) {
                    break false;
                }
                std::thread::sleep(Duration::from_millis(10));
            };
            Ok::<_, std::io::Error>((original_stat, first, second, exited, read(&process)))
        })();
        let _ = child.kill();
        child.wait()?;
        let (original_stat, first, second, exited, dead) = report?;
        assert!(std::str::from_utf8(&original_stat).is_err());
        assert!(first.rss_bytes.is_some());
        assert!(first.cpu_percent.is_none());
        assert!(second.cpu_percent.is_some_and(|value| value >= 0.0));
        assert!(exited, "the child must be sampled before reaping");
        assert_eq!(dead, RawProc::default());
        assert!(!baselines.lock().unwrap().contains_key(&pid));
        Ok(())
    }
}
