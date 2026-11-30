//! Managed-process CPU and resident memory (WP-69 §3.3 托管进程): the
//! registry (WP-43) lists the running programs. Production managed-process
//! sampling reads a bounded registry snapshot on Linux. A process that
//! vanished keeps its row for one window grace ([`limits::GONE_GRACE`]).
//! Linux measures CPU from the same PID and kernel start time.
//!
//! The raw reader is injectable so the tracker logic is testable without
//! processes; the production reader keeps per-PID tick baselines for the
//! Linux CPU percentage.

#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::time::Instant;
use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, SystemTime},
};
#[cfg(target_os = "linux")]
use std::{fs, sync::Mutex};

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
/// within its disappearance grace (values are the last known ones).
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcView {
    pub key: String,
    pub name: String,
    pub pid: Option<u32>,
    pub cpu: Option<f64>,
    pub rss: Option<u64>,
    pub gone: bool,
}

#[derive(Debug, Default)]
struct Tracked {
    name: String,
    pid: Option<u32>,
    cpu: Option<f64>,
    rss: Option<u64>,
    gone_since: Option<SystemTime>,
}

/// Keeps the registry rows aligned across samples: restarts (PID change)
/// reset the row, disappearances hold one window before dropping.
#[derive(Debug)]
pub struct ProcTracker {
    grace: Duration,
    tracked: BTreeMap<String, Tracked>,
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
            let tracked = self.tracked.entry(handle.key.clone()).or_default();
            if tracked.pid != handle.pid {
                tracked.gone_since = None; // restart: fresh row
            }
            tracked.name = handle.name.clone();
            tracked.pid = handle.pid;
            tracked.cpu = raw.cpu_percent;
            tracked.rss = raw.rss_bytes;
            tracked.gone_since = None;
            views.push(ProcView {
                key: handle.key.clone(),
                name: handle.name.clone(),
                pid: handle.pid,
                cpu: raw.cpu_percent,
                rss: raw.rss_bytes,
                gone: false,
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
                views.push(ProcView {
                    key: key.clone(),
                    name: tracked.name.clone(),
                    pid: tracked.pid,
                    cpu: tracked.cpu,
                    rss: tracked.rss,
                    gone: true,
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
type LinuxBaselines = Arc<Mutex<BTreeMap<u32, (LinuxProc, Instant)>>>;

#[cfg(target_os = "linux")]
pub(crate) fn managed_readers() -> (crate::ManagedProcsReader, RawReader) {
    let baselines = LinuxBaselines::default();
    let read = linux_reader(Some(std::process::id()), baselines.clone());
    let list = Arc::new(move || {
        let handles: Vec<_> = fg_proc::registry::running_limited(limits::MANAGED_PROCESS_MAX)
            .into_iter()
            .filter_map(registered_process)
            .collect();
        baselines
            .lock()
            .expect("proc baselines poisoned")
            .retain(|pid, _| handles.iter().any(|handle| handle.pid == Some(*pid)));
        handles
    });
    (list, read)
}

#[cfg(target_os = "linux")]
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
        let stat = fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|text| linux_stat(&text))
            .filter(|stat| parent.is_none_or(|parent| parent == stat.parent));
        let now = Instant::now();
        let mut baselines = baselines.lock().expect("proc baselines poisoned");
        let Some(stat) = stat else {
            baselines.remove(&pid);
            return RawProc::default();
        };
        let cpu_percent = baselines
            .insert(pid, (stat, now))
            .and_then(|(previous, at)| {
                let elapsed = now.duration_since(at).as_secs_f64();
                let ticks = stat.cpu_delta(previous)?;
                (elapsed > 0.0 && clock_ticks_per_second > 0.0)
                    .then(|| ticks as f64 / clock_ticks_per_second / elapsed * 100.0)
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

/// Parse fields 4, 14–15, 22 and 24 after the parenthesized command.
#[cfg(any(target_os = "linux", test))]
fn linux_stat(stat: &str) -> Option<LinuxProc> {
    let after_command = stat.rsplit_once(')')?.1;
    let mut fields = after_command.split_whitespace();
    let parent = fields.nth(1)?.parse().ok()?;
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

/// macOS `ps` reading: `%cpu` is provided directly, `rss` is kilobytes.
#[cfg(target_os = "macos")]
fn ps_reader() -> RawReader {
    use std::process::{Command, Stdio};

    Arc::new(|handle: &ProcHandle| {
        let Some(pid) = handle.pid else {
            return RawProc::default();
        };
        let child = Command::new("/bin/ps")
            .args(["-p", &pid.to_string(), "-o", "%cpu=,rss="])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn();
        let Ok(mut child) = child else {
            return RawProc::default();
        };
        let deadline = Instant::now() + limits::PROCESS_READ_TIMEOUT;
        loop {
            match child.try_wait() {
                Ok(Some(status)) if status.success() => {
                    // The fixed arguments produce one short row; the child has exited.
                    return child.wait_with_output().map_or_else(
                        |_| RawProc::default(),
                        |output| parse_ps_output(&String::from_utf8_lossy(&output.stdout)),
                    );
                }
                Ok(Some(_)) => return RawProc::default(),
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Ok(None) | Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return RawProc::default();
                }
            }
        }
    })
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

    #[test]
    fn tracker_keeps_gone_proc_one_window() {
        let mut tracker = ProcTracker::new(limits::GONE_GRACE);
        let list = vec![handle("frp:main", Some(7))];
        let read = reader(Some(12.5), Some(4096));
        let views = tracker.sample(&list, &read, at(0));
        assert_eq!(views.len(), 1);
        assert!(!views[0].gone);
        assert_eq!(views[0].cpu, Some(12.5));

        // Disappeared at 5 s: still listed (last known values) within grace.
        let views = tracker.sample(&[], &read, at(5));
        assert_eq!(views.len(), 1);
        assert!(views[0].gone);
        assert_eq!(views[0].rss, Some(4096));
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
        let views = tracker.sample(&[handle("frp:main", Some(9))], &read, at(5));
        assert_eq!(views.len(), 1);
        assert!(!views[0].gone);
        assert_eq!(views[0].pid, Some(9));

        // A short disappearance followed by a return keeps the row alive.
        let views = tracker.sample(&[], &read, at(10));
        assert!(views[0].gone);
        let views = tracker.sample(&[handle("frp:main", Some(9))], &read, at(15));
        assert_eq!(views.len(), 1);
        assert!(!views[0].gone);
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
        let line = "123 (my ) proc) R 1 2 3 4 5 6 7 8 9 10 40 15 17 0 0 0 0 0 27 32 8";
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
        assert_eq!(linux_stat("garbage"), None);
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
}
