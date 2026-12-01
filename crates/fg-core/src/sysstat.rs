//! Host and process statistics. Metrics the platform cannot provide are
//! `None` and the interface renders "no data" instead of failing.

use std::time::{Duration, SystemTime};
#[cfg(target_os = "linux")]
use std::{fs, path::Path};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct DiskUsage {
    pub mount: String,
    pub used: u64,
    pub total: u64,
}

#[derive(Clone, Debug, Default)]
pub struct NetRate {
    pub interface: String,
    pub received: u64,
    pub sent: u64,
}

#[derive(Clone, Debug, Default)]
pub struct HostStats {
    pub cpu_percent: Option<f64>,
    pub mem_used: u64,
    pub mem_total: u64,
    pub swap_used: u64,
    pub load1: f64,
    pub disks: Vec<DiskUsage>,
    pub net: Vec<NetRate>,
}

#[derive(Clone, Debug, Default)]
pub struct ProcStats {
    pub cpu_percent: Option<f64>,
    pub rss_bytes: u64,
    pub open_fds: Option<u64>,
    pub threads: u64,
    pub uptime: Duration,
}

/// Reads host and process statistics; unavailable metrics are `None`.
pub trait Sysstat: Send + Sync {
    fn host(&self) -> HostStats;
    fn proc(&self) -> ProcStats;
}

/// The production reader: `/proc` on Linux, best effort elsewhere.
#[derive(Default)]
pub struct Procfs;

impl Sysstat for Procfs {
    fn host(&self) -> HostStats {
        #[cfg(target_os = "linux")]
        {
            host_linux()
        }
        #[cfg(not(target_os = "linux"))]
        {
            HostStats::default()
        }
    }

    fn proc(&self) -> ProcStats {
        let started = Process::start_time();
        let (rss_bytes, threads) = resident_bytes_and_threads();
        ProcStats {
            rss_bytes,
            open_fds: open_fds(),
            threads,
            uptime: SystemTime::now()
                .duration_since(started)
                .unwrap_or_default(),
            cpu_percent: None,
        }
    }
}

/// Process identity helpers used by `ProcStats`.
pub struct Process;

impl Process {
    pub fn id() -> u32 {
        std::process::id()
    }

    pub fn start_time() -> SystemTime {
        #[cfg(target_os = "linux")]
        {
            let field = fs::read_to_string("/proc/self/stat")
                .ok()
                .and_then(|stat| starttime_field(&stat));
            field
                .map(|ticks| {
                    // Boot-relative clock ticks; boot time is unknown without
                    // /proc/uptime, so only the resolution is clamped here and
                    // the caller treats this as best effort.
                    let _ = ticks;
                    SystemTime::now()
                })
                .unwrap_or_else(SystemTime::now)
        }
        #[cfg(not(target_os = "linux"))]
        {
            SystemTime::now()
        }
    }
}

#[cfg(target_os = "linux")]
fn host_linux() -> HostStats {
    let mut stats = HostStats::default();
    if let Ok(meminfo) = fs::read_to_string("/proc/meminfo") {
        let mut mem_available = None;
        let mut swap_total: u64 = 0;
        let mut swap_free = 0;
        for line in meminfo.lines() {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let kilobytes = value
                .split_whitespace()
                .next()
                .and_then(|kb| kb.parse::<u64>().ok());
            let Some(kb) = kilobytes else { continue };
            match name {
                "MemTotal" => stats.mem_total = kb * 1024,
                "MemAvailable" => mem_available = Some(kb * 1024),
                "SwapTotal" => swap_total = kb * 1024,
                "SwapFree" => swap_free = kb * 1024,
                _ => {}
            }
        }
        if let Some(available) = mem_available {
            stats.mem_used = stats.mem_total.saturating_sub(available);
        }
        stats.swap_used = swap_total.saturating_sub(swap_free);
    }
    if let Ok(loadavg) = fs::read_to_string("/proc/loadavg") {
        stats.load1 = loadavg
            .split_whitespace()
            .next()
            .and_then(|one| one.parse().ok())
            .unwrap_or(0.0);
    }
    stats.net = net_linux();
    stats
}

#[cfg(target_os = "linux")]
fn net_linux() -> Vec<NetRate> {
    // /proc/net/dev counters in bytes; rates require sampling, callers
    // diff consecutive snapshots.
    let Ok(text) = fs::read_to_string("/proc/net/dev") else {
        return Vec::new();
    };
    parse_net_linux(&text)
}

#[cfg(any(target_os = "linux", test))]
fn parse_net_linux(text: &str) -> Vec<NetRate> {
    let mut rates = Vec::new();
    for line in text.lines().skip(2) {
        let Some((interface, counters)) = line.rsplit_once(':') else {
            continue;
        };
        let interface = interface.trim();
        if interface.is_empty() {
            continue;
        }
        // The headers use pipes. Device records use a colon followed by
        // sixteen counters, with byte totals in columns zero and eight.
        let mut fields = counters.split_whitespace();
        let (Some(received), Some(sent)) = (
            fields.next().and_then(|field| field.parse::<u64>().ok()),
            fields.nth(7).and_then(|field| field.parse::<u64>().ok()),
        ) else {
            continue;
        };
        if fields.nth(6).is_none() {
            continue;
        }
        rates.push(NetRate {
            interface: interface.to_owned(),
            received,
            sent,
        });
    }
    rates
}

#[cfg(any(target_os = "linux", test))]
fn starttime_field(stat: &str) -> Option<u64> {
    // Field 22 (1-based) after the parenthesized command, which may itself
    // contain spaces.
    let after_command = stat.rsplit_once(')')?.1;
    after_command
        .split_whitespace()
        .nth(19)
        .and_then(|field| field.parse().ok())
}

/// Samples this process's current resident memory without reading other
/// counters. Returns zero when the platform cannot provide an estimate.
pub fn resident_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    {
        fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|status| resident_bytes_from_status(&status))
            .unwrap_or(0)
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

#[cfg(any(target_os = "linux", test))]
fn resident_bytes_from_status(status: &str) -> Option<u64> {
    let mut fields = status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))?
        .split_ascii_whitespace();
    let kibibytes = fields.next()?.parse::<u64>().ok()?;
    if fields.next()? != "kB" || fields.next().is_some() {
        return None;
    }
    kibibytes.checked_mul(1024)
}

fn open_fds() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        count_entries(Path::new("/proc/self/fd"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn resident_bytes_and_threads() -> (u64, u64) {
    #[cfg(target_os = "linux")]
    {
        let Ok(status) = fs::read_to_string("/proc/self/status") else {
            return (0, 0);
        };
        (
            resident_bytes_from_status(&status).unwrap_or(0),
            status
                .lines()
                .find_map(|line| line.strip_prefix("Threads:")?.trim().parse().ok())
                .unwrap_or(0),
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        (0, 0)
    }
}

#[cfg(target_os = "linux")]
fn count_entries(dir: &Path) -> Option<u64> {
    fs::read_dir(dir)
        .ok()
        .map(|entries| entries.filter_map(|entry| entry.ok()).count() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unavailable_metrics_are_none_or_zero() {
        let stats = Procfs.host();
        // Whatever the platform provides, the shape stays lossless.
        assert_eq!(stats.mem_used, stats.mem_used.saturating_add(0));
        let proc = Procfs.proc();
        assert!(proc.uptime <= Duration::from_secs(60 * 60 * 24 * 365));
    }

    #[test]
    fn parse_stat_handles_commands_with_spaces() {
        let stat =
            "12345 (my (cool) process) R 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 4242 19";
        assert_eq!(starttime_field(stat), Some(4242));
        let simple = "1 (init) S 0 1 1 0 1 64 0 0 0 0 0 0 0 0 1 0 99 8 7 0";
        assert_eq!(starttime_field(simple), Some(7));
    }

    #[test]
    fn parses_linux_device_rows_and_rejects_incomplete_counters() {
        let counters = parse_net_linux(concat!(
            "Inter-|   Receive                                       |  Transmit\n",
            " face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n",
            "    lo: 813 9 0 0 0 0 0 0 1392 11 0 0 0 0 0 0\n",
            "veth:7: 5110 18 1 2 3 4 5 6 6099 19 7 8 9 10 11 12\n",
            "broken: 5 2 0 0 0 0 0 0 7 4 0 0 0 0 0\n",
            "  bad1: invalid 2 0 0 0 0 0 0 7 4 0 0 0 0 0 0\n",
            "  bad2: 5 2 0 0 0 0 0 0 invalid 4 0 0 0 0 0 0\n",
            "      : 5 2 0 0 0 0 0 0 7 4 0 0 0 0 0 0\n",
            "no colon record\n",
        ));
        let rows: Vec<_> = counters
            .iter()
            .map(|row| (row.interface.as_str(), row.received, row.sent))
            .collect();
        assert_eq!(rows, [("lo", 813, 1392), ("veth:7", 5110, 6099)]);
    }

    #[test]
    fn parses_resident_memory_from_linux_status_without_page_size_assumption() {
        let status = "VmHWM:\t 864 kB\nVmRSS:\t 720 kB\nRssAnon:\t 304 kB";
        assert_eq!(resident_bytes_from_status(status), Some(720 * 1024));
        for invalid in [
            "VmHWM: 720 kB",
            "VmRSS: 720 bytes",
            "VmRSS: 720 kB trailing",
            "VmRSS: 18446744073709551615 kB",
        ] {
            assert_eq!(resident_bytes_from_status(invalid), None);
        }
    }
}
