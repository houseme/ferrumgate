//! Performance monitoring runtime (WP-69 §3.3): periodic 5-second sampling
//! of host, process, managed-process and site metrics; three-tier in-memory
//! history; alert state evaluation with `perf.alert` / `perf.recovered`
//! publication on the event bus; site-rename propagation; and Prometheus
//! metric export (`ferrumgate_perf_alerts_firing`).

use std::{
    collections::{BTreeMap, HashSet},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime},
};

use anyhow::Context as _;
use fg_core::{
    events::{Event, EventBus, Kind},
    metrics::{self, Sample as MetricSample},
    sysstat::{DiskUsage, HostStats, NetRate, Procfs, Sysstat},
};
use serde::Serialize;
use tokio::sync::{RwLock, Semaphore, watch};

use crate::{
    alerts::{AlertEvent, AlertState, Evaluator, Readings, SiteReading},
    history::{ExtraMetric, History, ProcPoint, ProcValues, Sample, SiteValues, Values},
    model::{AlertRule, CmpOp, FileConfig, Level, Metric, Window, limits},
    procs::{self, ProcHandle, ProcTracker, ProcView, RawProc, RawReader},
    rfc3339,
    series::Series,
    validate,
};

/// Wall clock source (injectable for deterministic tests).
pub type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync>;

/// Reads per-site statistics from WP-28 (shared ~60 s window).
pub type SiteStatsReader = Arc<dyn Fn() -> Vec<SiteSnapshot> + Send + Sync>;

/// Lists currently running managed processes from WP-43's registry.
pub type ManagedProcsReader = Arc<dyn Fn() -> Vec<ProcHandle> + Send + Sync>;

/// Writes the whole [`FileConfig`] to `perf.json`.
pub type PersistFn = Arc<dyn Fn(&FileConfig) -> anyhow::Result<()> + Send + Sync>;

#[derive(Debug)]
pub(crate) enum ConfigWriteFailure {
    Busy,
    Conflict,
}

impl std::fmt::Display for ConfigWriteFailure {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        output.write_str(match self {
            Self::Busy => "performance configuration is busy",
            Self::Conflict => "performance configuration changed on disk",
        })
    }
}

/// Per-backend status and active connection count provided by WP-28.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackendSnapshot {
    pub name: String,
    pub healthy: bool,
    pub conns: u64,
}

/// One site's instantaneous and ~60 s window readings provided by WP-28.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SiteSnapshot {
    pub name: String,
    pub active: Option<u64>,
    pub qps: Option<f64>,
    pub err5xx: Option<f64>,
    pub latency_p95: Option<f64>,
    pub window_requests: u64,
    pub window_span: Duration,
    pub backends: Vec<BackendSnapshot>,
    pub backends_truncated: bool,
}

/// Row returned by `GET /api/perf/sites`.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SiteView {
    pub name: String,
    pub active: Option<u64>,
    pub qps: Option<f64>,
    pub err5xx: Option<f64>,
    pub latency_p95: Option<f64>,
    pub window_requests: u64,
    pub healthy_backends: usize,
    pub total_backends: usize,
    pub backends: Vec<BackendSnapshot>,
    pub backends_truncated: bool,
}

impl From<&SiteSnapshot> for SiteView {
    fn from(site: &SiteSnapshot) -> Self {
        let healthy_backends = site.backends.iter().filter(|b| b.healthy).count();
        Self {
            name: site.name.clone(),
            active: site.active,
            qps: site.qps,
            err5xx: site.err5xx,
            latency_p95: site.latency_p95,
            window_requests: site.window_requests,
            healthy_backends,
            total_backends: site.backends.len(),
            backends: site.backends.clone(),
            backends_truncated: site.backends_truncated,
        }
    }
}

/// One process row in `GET /api/perf/processes`, including its ~60 s mini curve.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessRowView {
    pub key: String,
    pub name: String,
    pub pid: Option<u32>,
    /// UTC start time when the supervisor identified this launch.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    /// Automatic restart count on the supervisor for this launch.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restarts: Option<u32>,
    pub cpu: Option<f64>,
    pub rss: Option<u64>,
    pub gone: bool,
    /// The status of this row in the latest snapshot.
    pub sample_status: ProcessSampleStatus,
    /// Time of the numeric readings, retained even when the process is gone.
    pub sampled_at: Option<String>,
    pub history: Vec<ProcPoint>,
}

/// Distinguishes a measured row, a registered row with no readings, and a
/// row retained during the grace period after leaving the process registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ProcessSampleStatus {
    Available,
    Unavailable,
    Gone,
}

/// Response payload of `GET /api/perf/processes`.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessesView {
    /// Time of the latest published snapshot, or null before sampling.
    pub sampled_at: Option<String>,
    /// Age of that snapshot in milliseconds, independent of wall-clock changes.
    pub sample_age_ms: Option<u64>,
    pub processes: Vec<ProcessRowView>,
    pub total_cpu: Option<f64>,
    pub total_rss: Option<u64>,
}

/// Response item of `GET /api/perf/alerts`.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActiveAlertView {
    pub rule: String,
    pub rule_name: String,
    pub metric: Option<Metric>,
    pub level: Option<Level>,
    pub object: Option<String>,
    pub state: &'static str,
    pub value: Option<f64>,
    pub since: String,
    pub duration_secs: u64,
}

/// Alert counters included in `GET /api/perf/overview`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AlertsSummary {
    pub firing: usize,
    pub pending: usize,
}

/// Response payload of `GET /api/perf/overview`.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OverviewView {
    pub range: &'static str,
    pub step: u32,
    /// `netRxBps` and `netTxBps` are aggregate host rates in bytes per second.
    /// The series carry timestamps and numeric samples only.
    pub series: BTreeMap<&'static str, Series>,
    pub alerts: AlertsSummary,
}

pub(crate) enum OverviewMetric {
    Alertable(Metric),
    Extra(ExtraMetric),
}

impl OverviewMetric {
    pub(crate) fn from_tag(tag: &str) -> Option<Self> {
        Metric::ALL
            .into_iter()
            .find(|metric| metric.tag() == tag)
            .map(Self::Alertable)
            .or_else(|| {
                ExtraMetric::ALL
                    .into_iter()
                    .find(|metric| metric.tag() == tag)
                    .map(Self::Extra)
            })
    }
}

/// External capabilities injected by the assembler (conventions §3.4).
#[derive(Clone)]
pub struct Deps {
    /// Host & Gately process statistics provider (WP-17).
    pub sysstat: Arc<dyn Sysstat>,
    /// Path of the config directory used to pick the matching disk mount.
    pub config_mount: Option<PathBuf>,
    /// Site statistics reader (WP-28); `None` when the web module is absent.
    pub site_stats: Option<SiteStatsReader>,
    /// Managed process list reader (WP-43); `None` when unused.
    pub managed_procs: Option<ManagedProcsReader>,
    /// Per-process CPU/RSS reader (defaults to `/proc` on Linux, `ps` on macOS).
    pub proc_reader: RawReader,
    /// Wall clock (defaults to [`SystemTime::now`]).
    pub clock: Clock,
    /// Sampling cadence (defaults to [`limits::SAMPLE_INTERVAL`], 5 seconds).
    pub sample_interval: Duration,
}

impl Default for Deps {
    fn default() -> Self {
        Self {
            sysstat: Arc::new(Procfs),
            config_mount: None,
            site_stats: None,
            managed_procs: None,
            proc_reader: procs::sys_reader(),
            clock: Arc::new(SystemTime::now),
            sample_interval: limits::SAMPLE_INTERVAL,
        }
    }
}

#[derive(Clone, Debug)]
struct RuleMeta {
    name: String,
    metric: Metric,
    op: CmpOp,
    threshold: f64,
    level: Level,
}

impl From<&AlertRule> for RuleMeta {
    fn from(rule: &AlertRule) -> Self {
        Self {
            name: rule.name.clone(),
            metric: rule.metric,
            op: rule.op,
            threshold: rule.threshold,
            level: rule.level,
        }
    }
}

#[derive(Debug)]
struct NetBaseline {
    interfaces: Vec<NetRate>,
    at: SystemTime,
}

#[derive(Debug, Default)]
struct PerfState {
    history: History,
    evaluator: Evaluator,
    procs: ProcTracker,
    last_sites: Vec<SiteSnapshot>,
    last_procs: Vec<ProcView>,
    last_sampled_at: Option<(SystemTime, Instant)>,
    last_net: Option<NetBaseline>,
    rule_meta: BTreeMap<String, RuleMeta>,
    rules_total: usize,
    rules_enabled: usize,
}

/// Core performance monitoring service shared by the background sampler,
/// management routes, and root-level hooks (metrics, `rename_sites`,
/// `site_removed`).
pub struct PerfService {
    config: Arc<RwLock<FileConfig>>,
    writer: Arc<Semaphore>,
    persist: PersistFn,
    events: EventBus,
    deps: Deps,
    read_config_disk: bool,
    site_stats: std::sync::OnceLock<SiteStatsReader>,
    state: Mutex<PerfState>,
}

impl PerfService {
    /// Creates a new service initialized with `initial_rules` (used to seed
    /// rule metadata and Prometheus counters before the first sample).
    pub fn new(
        config: Arc<RwLock<FileConfig>>,
        initial_rules: &[AlertRule],
        persist: PersistFn,
        events: EventBus,
        deps: Deps,
    ) -> Arc<Self> {
        Self::with_disk_sampling(config, initial_rules, persist, events, deps, false)
    }

    pub(crate) fn with_disk_sampling(
        config: Arc<RwLock<FileConfig>>,
        initial_rules: &[AlertRule],
        persist: PersistFn,
        events: EventBus,
        mut deps: Deps,
        read_config_disk: bool,
    ) -> Arc<Self> {
        let mut state = PerfState::default();
        update_rule_counts(&mut state, initial_rules);
        record_rule_meta(&mut state, initial_rules);
        let site_stats = deps
            .site_stats
            .take()
            .map_or_else(std::sync::OnceLock::new, std::sync::OnceLock::from);
        Arc::new(Self {
            config,
            writer: Arc::new(Semaphore::new(1)),
            persist,
            events,
            deps,
            read_config_disk,
            site_stats,
            state: Mutex::new(state),
        })
    }

    /// Live desired `perf.json` configuration.
    pub fn config(&self) -> Arc<RwLock<FileConfig>> {
        Arc::clone(&self.config)
    }

    /// Persistence callback for `perf.json`.
    pub fn persist(&self) -> &PersistFn {
        &self.persist
    }

    /// A started write owns the permit until persistence and publication finish,
    /// even when the client stops waiting. Readers can use the previous snapshot
    /// while disk I/O is in progress.
    pub(crate) async fn change_config<T: Send + 'static, E: Send + 'static>(
        self: &Arc<Self>,
        change: impl FnOnce(&mut FileConfig) -> Result<(T, bool), E> + Send + 'static,
    ) -> anyhow::Result<Result<T, E>> {
        let permit = self
            .writer
            .clone()
            .try_acquire_owned()
            .map_err(|_| anyhow::Error::msg(ConfigWriteFailure::Busy))?;
        let service = self.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let current = service.config.blocking_read();
            let mut candidate = current.clone();
            let (value, changed) = match change(&mut candidate) {
                Ok(result) => result,
                Err(error) => return Ok(Err(error)),
            };
            if changed && candidate != *current {
                drop(current);
                (service.persist)(&candidate)?;
                let mut live = service.config.blocking_write();
                *live = candidate;
                service.sync_rules(&live.rules);
            }
            Ok(Ok(value))
        })
        .await
        .context("join perf.json write task")?
    }

    /// Installs the gateway reader before the production sampler starts.
    pub fn set_site_stats(&self, reader: SiteStatsReader) -> bool {
        self.site_stats.set(reader).is_ok()
    }

    /// Runs one sampling & alert-evaluation pass. Blocking OS readers run on
    /// Tokio's blocking pool so the state mutex is never held across I/O.
    pub async fn sample_once(&self) -> Vec<AlertEvent> {
        let mut deps = self.deps.clone();
        deps.site_stats = self.site_stats.get().cloned();
        let read_config_disk = self.read_config_disk;
        // Dropping the wait on drain also aborts a sampler still queued for
        // a blocking worker. A started platform probe can finish its bounded read.
        let mut sampler = tokio::task::JoinSet::new();
        sampler.spawn_blocking(move || gather_raw(&deps, read_config_disk));
        let Some(Ok(raw)) = sampler.join_next().await else {
            tracing::warn!("perf sampling task aborted");
            return Vec::new();
        };
        let now = (self.deps.clock)();
        let sampled_at = Instant::now();
        // Take the rules after collecting readings. Hold the snapshot through
        // publication so a config write cannot race with an older evaluation.
        let config = self.config.read().await;
        let rules = &config.rules;
        let (emitted, metas) = {
            let mut state = self.lock();
            update_rule_counts(&mut state, rules);
            record_rule_meta(&mut state, rules);

            let host_load1 = host_load1(&raw.host);
            let (net_rx_bps, net_tx_bps) =
                compute_net_rates(&mut state.last_net, raw.host.net, now);
            let proc_raw_map: BTreeMap<String, RawProc> = raw
                .procs
                .iter()
                .map(|(handle, raw_proc)| (handle.key.clone(), *raw_proc))
                .collect();
            let handles: Vec<ProcHandle> =
                raw.procs.iter().map(|(handle, _)| handle.clone()).collect();
            let lookup: RawReader = Arc::new(move |handle: &ProcHandle| {
                proc_raw_map.get(&handle.key).copied().unwrap_or_default()
            });
            let proc_views = state.procs.sample(&handles, &lookup, now);

            let host_mem = (raw.host.mem_total > 0)
                .then_some(raw.host.mem_used as f64 / raw.host.mem_total as f64 * 100.0);
            let host_disk = raw.host_disk;
            let proc_rss =
                (raw.proc_stats.rss_bytes > 0).then_some(raw.proc_stats.rss_bytes as f64);

            let mut sample_sites = BTreeMap::new();
            let mut reading_sites = BTreeMap::new();
            let mut reading_backends = BTreeMap::new();
            for site in &raw.sites {
                let mut backend_conns = BTreeMap::new();
                for backend in &site.backends {
                    backend_conns.insert(backend.name.clone(), backend.conns as f64);
                }
                sample_sites.insert(
                    site.name.clone(),
                    SiteValues {
                        active: site.active.map(|value| value as f64),
                        qps: site.qps,
                        err5xx: site.err5xx,
                        latency_p95: site.latency_p95,
                        backends: backend_conns.clone(),
                    },
                );
                reading_sites.insert(
                    site.name.clone(),
                    SiteReading {
                        active: site.active.map(|value| value as f64),
                        qps: site.qps,
                        err5xx: site.err5xx,
                        latency_p95: site.latency_p95,
                        window_requests: site.window_requests,
                        window_span: site.window_span,
                    },
                );
                if !backend_conns.is_empty() {
                    reading_backends.insert(site.name.clone(), backend_conns);
                }
            }

            let mut sample_procs = BTreeMap::new();
            for view in proc_views.iter().filter(|view| !view.gone) {
                sample_procs.insert(
                    view.key.clone(),
                    ProcValues {
                        generation: view.generation,
                        cpu: view.cpu,
                        rss: view.rss.map(|bytes| bytes as f64),
                    },
                );
            }

            let sample = Sample {
                at: now,
                values: Values {
                    host_cpu: raw.host.cpu_percent,
                    host_mem,
                    host_disk,
                    host_load1,
                    net_rx_bps,
                    net_tx_bps,
                    proc_cpu: raw.proc_stats.cpu_percent,
                    proc_rss,
                },
                sites: sample_sites,
                procs: sample_procs,
            };
            state.history.push(sample);
            state.last_sites = raw.sites;
            state.last_procs = proc_views;
            state.last_sampled_at = Some((now, sampled_at));

            let readings = Readings {
                host_cpu: raw.host.cpu_percent,
                host_mem,
                host_disk,
                proc_cpu: raw.proc_stats.cpu_percent,
                proc_rss,
                sites: reading_sites,
                backends: reading_backends,
            };
            let events = state.evaluator.evaluate(rules, &readings, now);
            let metas = state.rule_meta.clone();
            prune_rule_meta(&mut state, rules);
            (events, metas)
        };
        self.publish_events(&emitted, &metas, now);
        emitted
    }

    /// Reconciles rule mutations (edit, enable/disable, delete) immediately
    /// against the evaluator and publishes any resulting recovery events.
    pub fn sync_rules(&self, rules: &[AlertRule]) -> Vec<AlertEvent> {
        let now = (self.deps.clock)();
        let (emitted, metas) = {
            let mut state = self.lock();
            update_rule_counts(&mut state, rules);
            record_rule_meta(&mut state, rules);
            let events = state.evaluator.sync_rules(rules, now);
            let metas = state.rule_meta.clone();
            prune_rule_meta(&mut state, rules);
            (events, metas)
        };
        self.publish_events(&emitted, &metas, now);
        emitted
    }

    /// Clears a deleted or stopped site's active alerts without emitting a
    /// recovery notification (WP-69 §3.3.3).
    pub fn site_removed(&self, site: &str) {
        let mut state = self.lock();
        state.evaluator.site_removed(site);
        state.last_sites.retain(|entry| entry.name != site);
    }

    /// Propagates web-site renames into `rules[].sites` and persists
    /// `perf.json`. Returns `Ok(false)` when no rule references any renamed
    /// site (no-op); leaves in-memory state untouched if persistence fails.
    pub async fn rename_sites(
        self: &Arc<Self>,
        renames: &BTreeMap<String, String>,
    ) -> anyhow::Result<bool> {
        if renames.is_empty() {
            return Ok(false);
        }
        let renames = renames.clone();
        self.change_config(move |candidate| {
            let mut changed = false;
            for rule in &mut candidate.rules {
                let mut updated = Vec::with_capacity(rule.sites.len());
                let mut seen = HashSet::with_capacity(rule.sites.len());
                for site in &rule.sites {
                    let next = renames.get(site).unwrap_or(site);
                    changed |= next != site;
                    if seen.insert(next) {
                        updated.push(next.clone());
                    } else {
                        changed = true;
                    }
                }
                rule.sites = updated;
            }
            if changed {
                *candidate = validate::normalize(std::mem::take(candidate));
                let problems = validate::validate(candidate);
                if let Some(first) = problems.first() {
                    anyhow::bail!(
                        "invalid perf configuration after site rename: {} {}",
                        first.field,
                        first.reason
                    );
                }
            }
            Ok((changed, changed))
        })
        .await?
    }

    /// Runs the periodic 5-second sampling and evaluation loop until `drain`
    /// transitions to `true` (or its sender is dropped).
    pub async fn run_loop(self: Arc<Self>, mut drain: watch::Receiver<bool>) {
        if *drain.borrow_and_update() {
            return;
        }
        let interval_duration = if self.deps.sample_interval.is_zero() {
            limits::SAMPLE_INTERVAL
        } else {
            self.deps.sample_interval
        };
        let mut ticker = tokio::time::interval(interval_duration);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                _ = wait_drain(&mut drain) => break,
                _ = ticker.tick() => {
                    tokio::select! {
                        biased;
                        _ = wait_drain(&mut drain) => break,
                        _ = self.sample_once() => {}
                    }
                }
            }
        }
    }

    /// Chart series and alert summary for `GET /api/perf/overview`.
    pub fn overview(&self, window: Window) -> OverviewView {
        self.overview_selected(window, None)
    }

    pub(crate) fn overview_selected(
        &self,
        window: Window,
        selected: Option<OverviewMetric>,
    ) -> OverviewView {
        let state = self.lock();
        let series = match selected {
            Some(OverviewMetric::Alertable(metric)) => {
                BTreeMap::from([(metric.tag(), state.history.series(metric, window))])
            }
            Some(OverviewMetric::Extra(metric)) => {
                BTreeMap::from([(metric.tag(), state.history.extra_series(metric, window))])
            }
            None => Metric::ALL
                .into_iter()
                .map(|metric| (metric.tag(), state.history.series(metric, window)))
                .chain(
                    ExtraMetric::ALL
                        .into_iter()
                        .map(|metric| (metric.tag(), state.history.extra_series(metric, window))),
                )
                .collect(),
        };
        OverviewView {
            range: window.range(),
            step: window.step(),
            series,
            alerts: AlertsSummary {
                firing: state.evaluator.firing_count(),
                pending: state.evaluator.pending_count(),
            },
        }
    }

    /// Snapshot of current sites for `GET /api/perf/sites`.
    pub fn sites(&self) -> Vec<SiteView> {
        let state = self.lock();
        state.last_sites.iter().map(SiteView::from).collect()
    }

    /// Snapshot of managed processes and their per-launch ~60 s mini curves for
    /// `GET /api/perf/processes`. When `scope` is non-empty, only processes
    /// whose key equals `scope` or starts with `"{scope}:"` are returned.
    pub fn processes(&self, scope: Option<&str>) -> ProcessesView {
        let scope = scope.map(str::trim).filter(|s| !s.is_empty());
        let state = self.lock();
        let mut processes = Vec::new();
        let mut total_cpu: Option<f64> = None;
        let mut total_rss: Option<u64> = None;
        for view in &state.last_procs {
            if let Some(prefix) = scope {
                let matches = view.key == prefix
                    || view
                        .key
                        .strip_prefix(prefix)
                        .is_some_and(|rest| rest.starts_with(':'));
                if !matches {
                    continue;
                }
            }
            if let Some(cpu) = view.cpu {
                total_cpu = Some(total_cpu.unwrap_or(0.0) + cpu);
            }
            if let Some(rss) = view.rss {
                total_rss = Some(total_rss.unwrap_or(0).saturating_add(rss));
            }
            processes.push(ProcessRowView {
                key: view.key.clone(),
                name: view.name.clone(),
                pid: view.pid,
                started_at: view.launch.map(|launch| rfc3339(launch.since)),
                restarts: view.launch.map(|launch| launch.restarts),
                cpu: view.cpu,
                rss: view.rss,
                gone: view.gone,
                sample_status: if view.gone {
                    ProcessSampleStatus::Gone
                } else if view.sampled_at.is_some() {
                    ProcessSampleStatus::Available
                } else {
                    ProcessSampleStatus::Unavailable
                },
                sampled_at: view.sampled_at.map(rfc3339),
                history: state.history.proc_history(&view.key, view.generation),
            });
        }
        ProcessesView {
            sampled_at: state
                .last_sampled_at
                .map(|(wall_time, _)| rfc3339(wall_time)),
            sample_age_ms: state
                .last_sampled_at
                .map(|(_, at)| u64::try_from(at.elapsed().as_millis()).unwrap_or(u64::MAX)),
            processes,
            total_cpu,
            total_rss,
        }
    }

    /// Active (pending and firing) alerts for `GET /api/perf/alerts`.
    pub fn active_alerts(&self) -> Vec<ActiveAlertView> {
        let now = (self.deps.clock)();
        let state = self.lock();
        state
            .evaluator
            .active()
            .into_iter()
            .filter_map(|active| {
                let (label, since) = match active.state {
                    AlertState::Normal => return None,
                    AlertState::Pending { since } => ("pending", since),
                    AlertState::Firing { since } => ("firing", since),
                };
                let meta = state.rule_meta.get(&active.rule);
                Some(ActiveAlertView {
                    rule_name: meta
                        .map(|m| m.name.clone())
                        .unwrap_or_else(|| active.rule.clone()),
                    metric: meta.map(|m| m.metric),
                    level: meta.map(|m| m.level),
                    rule: active.rule,
                    object: active.object,
                    state: label,
                    value: active.value,
                    since: rfc3339(since),
                    duration_secs: now.duration_since(since).unwrap_or_default().as_secs(),
                })
            })
            .collect()
    }

    /// Number of currently firing alert objects (`ferrumgate_perf_alerts_firing`).
    pub fn firing_count(&self) -> usize {
        self.lock().evaluator.firing_count()
    }

    /// Number of currently pending alert objects.
    pub fn pending_count(&self) -> usize {
        self.lock().evaluator.pending_count()
    }

    /// Prometheus metric samples for this module (WP-69 §3.3).
    pub fn metric_samples(&self) -> Vec<MetricSample> {
        let state = self.lock();
        vec![
            MetricSample::gauge(
                "ferrumgate_perf_alerts_firing",
                "Number of currently firing performance alerts.",
                state.evaluator.firing_count() as f64,
            ),
            MetricSample::gauge(
                "ferrumgate_perf_alerts_pending",
                "Number of currently pending performance alerts.",
                state.evaluator.pending_count() as f64,
            ),
            MetricSample::gauge(
                "ferrumgate_perf_rules_total",
                "Total configured performance alert rules.",
                state.rules_total as f64,
            ),
            MetricSample::gauge(
                "ferrumgate_perf_rules_enabled",
                "Enabled performance alert rules.",
                state.rules_enabled as f64,
            ),
        ]
    }

    /// Renders this module's Prometheus text exposition (`GET /api/perf/metrics`).
    pub fn render_metrics(&self) -> String {
        metrics::write_text(&self.metric_samples())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, PerfState> {
        self.state.lock().expect("perf state poisoned")
    }

    fn publish_events(
        &self,
        events: &[AlertEvent],
        metas: &BTreeMap<String, RuleMeta>,
        now: SystemTime,
    ) {
        for alert in events {
            match alert {
                AlertEvent::Fired {
                    rule,
                    object,
                    value,
                } => {
                    let meta = metas.get(rule);
                    let mut event = Event::new(Kind::PerfAlert, crate::MODULE_ID);
                    event.time = now;
                    if let Some(meta) = meta {
                        event.level = meta.level.event_level();
                        event.args.push(("rule", meta.name.clone()));
                        event.args.push(("metric", meta.metric.tag().to_owned()));
                        event.args.push(("op", meta.op.tag().to_owned()));
                        event
                            .args
                            .push(("threshold", format_number(meta.threshold)));
                        event.fields.push(("metric", meta.metric.tag().to_owned()));
                    } else {
                        event.args.push(("rule", rule.clone()));
                    }
                    event.args.push(("ruleKey", rule.clone()));
                    event.args.push(("value", format_number(*value)));
                    event.fields.push(("ruleKey", rule.clone()));
                    if let Some(object) = object {
                        event.args.push(("object", object.clone()));
                        event.fields.push(("object", object.clone()));
                    }
                    event.dedup = Some(format!("perf:{rule}:{}", object.as_deref().unwrap_or("")));
                    self.events.publish(event);
                }
                AlertEvent::Recovered {
                    rule,
                    object,
                    reason,
                } => {
                    let meta = metas.get(rule);
                    let mut event = Event::new(Kind::PerfRecovered, crate::MODULE_ID);
                    event.time = now;
                    event.level = fg_core::events::Level::Info;
                    let rule_name = meta.map(|m| m.name.clone()).unwrap_or_else(|| rule.clone());
                    event.args.push(("rule", rule_name));
                    event.args.push(("ruleKey", rule.clone()));
                    event.args.push(("reason", reason.tag().to_owned()));
                    event.fields.push(("ruleKey", rule.clone()));
                    event.fields.push(("reason", reason.tag().to_owned()));
                    if let Some(meta) = meta {
                        event.args.push(("metric", meta.metric.tag().to_owned()));
                        event.fields.push(("metric", meta.metric.tag().to_owned()));
                    }
                    if let Some(object) = object {
                        event.args.push(("object", object.clone()));
                        event.fields.push(("object", object.clone()));
                    }
                    self.events.publish(event);
                }
            }
        }
    }
}

struct RawSample {
    host: HostStats,
    host_disk: Option<f64>,
    proc_stats: fg_core::sysstat::ProcStats,
    sites: Vec<SiteSnapshot>,
    procs: Vec<(ProcHandle, RawProc)>,
}

fn gather_raw(deps: &Deps, read_config_disk: bool) -> RawSample {
    let mut host = deps.sysstat.host();
    // Normalize the sampled vector before publishing, so interface order
    // does not affect continuity and no duplicate baseline allocation is needed.
    let non_loopback = |iface: &NetRate| !matches!(iface.interface.as_str(), "lo" | "lo0");
    if host.net.iter().any(non_loopback) {
        host.net.retain(non_loopback);
    }
    host.net
        .sort_unstable_by(|left, right| left.interface.cmp(&right.interface));
    let config_mount = deps.config_mount.as_deref();
    let host_disk = if read_config_disk {
        config_mount.and_then(config_disk_percent)
    } else {
        disk_usage_percent(&host.disks, config_mount)
    };
    let proc_stats = deps.sysstat.proc();
    let sites = deps
        .site_stats
        .as_ref()
        .map(|reader| reader())
        .unwrap_or_default();
    let procs = deps
        .managed_procs
        .as_ref()
        .map(|list| {
            list()
                .into_iter()
                .map(|handle| {
                    let raw = (deps.proc_reader)(&handle);
                    (handle, raw)
                })
                .collect()
        })
        .unwrap_or_default();
    RawSample {
        host,
        host_disk,
        proc_stats,
        sites,
        procs,
    }
}

#[cfg(unix)]
fn config_disk_percent(path: &Path) -> Option<f64> {
    use rustix::fs::{Mode, OFlags, fstatvfs, open};

    let dir = open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let stat = fstatvfs(dir).ok()?;
    if stat.f_frsize == 0 {
        return None;
    }
    used_blocks_percent(stat.f_blocks, stat.f_bfree)
}

#[cfg(not(unix))]
fn config_disk_percent(_: &Path) -> Option<f64> {
    None
}

#[cfg(unix)]
fn used_blocks_percent(total: u64, free: u64) -> Option<f64> {
    if total == 0 {
        return None;
    }
    // Free blocks reserved for privileged use are still not in use.
    let used = total.checked_sub(free)?;
    Some(used as f64 / total as f64 * 100.0)
}

fn update_rule_counts(state: &mut PerfState, rules: &[AlertRule]) {
    state.rules_total = rules.len();
    state.rules_enabled = rules.iter().filter(|rule| rule.enable).count();
}

fn record_rule_meta(state: &mut PerfState, rules: &[AlertRule]) {
    for rule in rules {
        state
            .rule_meta
            .insert(rule.key.clone(), RuleMeta::from(rule));
    }
}

fn prune_rule_meta(state: &mut PerfState, rules: &[AlertRule]) {
    let live: HashSet<&str> = rules.iter().map(|rule| rule.key.as_str()).collect();
    state.rule_meta.retain(|key, _| live.contains(key.as_str()));
}

fn host_load1(host: &HostStats) -> Option<f64> {
    if !host.load1.is_finite() {
        return None;
    }
    if host.load1 == 0.0
        && host.cpu_percent.is_none()
        && host.mem_total == 0
        && host.disks.is_empty()
    {
        return None;
    }
    Some(host.load1)
}

fn disk_usage_percent(disks: &[DiskUsage], config_mount: Option<&Path>) -> Option<f64> {
    let target = config_mount.and_then(|path| path.to_str());
    let matched = target.and_then(|path| {
        disks
            .iter()
            .filter(|disk| disk.total > 0 && mount_matches(&disk.mount, path))
            .max_by_key(|disk| disk.mount.len())
    });
    let chosen = matched
        .or_else(|| {
            disks
                .iter()
                .find(|disk| disk.total > 0 && disk.mount == "/")
        })
        .or_else(|| disks.iter().find(|disk| disk.total > 0))?;
    Some(chosen.used as f64 / chosen.total as f64 * 100.0)
}

fn mount_matches(mount: &str, path: &str) -> bool {
    if mount == "/" {
        return path.starts_with('/');
    }
    let mount = mount.trim_end_matches('/');
    path == mount
        || path
            .strip_prefix(mount)
            .is_some_and(|rest| rest.starts_with('/'))
}

// Both rates use the same interval and selected interfaces. A reset on any
// interface invalidates that interval, even if another interface grew.
fn compute_net_rates(
    baseline: &mut Option<NetBaseline>,
    interfaces: Vec<NetRate>,
    now: SystemTime,
) -> (Option<f64>, Option<f64>) {
    if interfaces.is_empty() {
        return (None, None);
    }
    let rates = baseline.as_ref().and_then(|previous| {
        let elapsed = now.duration_since(previous.at).ok()?.as_secs_f64();
        if elapsed == 0.0 || interfaces.len() != previous.interfaces.len() {
            return None;
        }
        let (received, sent) = interfaces.iter().zip(&previous.interfaces).try_fold(
            (0u64, 0u64),
            |(received, sent), (current, old)| {
                if current.interface != old.interface {
                    return None;
                }
                Some((
                    received.checked_add(current.received.checked_sub(old.received)?)?,
                    sent.checked_add(current.sent.checked_sub(old.sent)?)?,
                ))
            },
        )?;
        Some((received as f64 / elapsed, sent as f64 / elapsed))
    });
    *baseline = Some(NetBaseline {
        interfaces,
        at: now,
    });
    rates.map_or((None, None), |(rx, tx)| (Some(rx), Some(tx)))
}

fn format_number(value: f64) -> String {
    if value.is_finite() && value.fract() == 0.0 && value.abs() < 1e15 {
        format!("{}", value as i64)
    } else {
        format!("{value:.2}")
    }
}

async fn wait_drain(drain: &mut watch::Receiver<bool>) {
    while !*drain.borrow_and_update() {
        if drain.changed().await.is_err() {
            break;
        }
    }
}

#[cfg(all(test, unix))]
mod disk_tests {
    use super::used_blocks_percent;

    #[test]
    fn disk_use_requires_coherent_nonzero_capacity() {
        assert_eq!(used_blocks_percent(0, 0), None);
        assert_eq!(used_blocks_percent(10, 11), None);
        assert_eq!(used_blocks_percent(100, 100), Some(0.0));
        assert_eq!(used_blocks_percent(100, 25), Some(75.0));
        assert_eq!(used_blocks_percent(u64::MAX, 0), Some(100.0));
    }
}

#[cfg(test)]
mod net_tests {
    use super::*;

    #[test]
    fn network_delta_rebases_when_the_sum_overflows() {
        let counters = |rx_a, rx_b, tx| {
            vec![
                NetRate {
                    interface: "test-a".into(),
                    received: rx_a,
                    sent: tx,
                },
                NetRate {
                    interface: "test-b".into(),
                    received: rx_b,
                    sent: tx,
                },
            ]
        };
        let time = |seconds| SystemTime::UNIX_EPOCH + Duration::from_secs(seconds);
        let mut baseline = None;
        assert_eq!(
            compute_net_rates(&mut baseline, counters(0, 0, 0), time(0)),
            (None, None)
        );
        assert_eq!(
            compute_net_rates(&mut baseline, counters(u64::MAX, 1, 1), time(1)),
            (None, None)
        );
        assert_eq!(
            compute_net_rates(&mut baseline, counters(u64::MAX, 2, 2), time(2)),
            (Some(1.0), Some(2.0))
        );
    }
}
