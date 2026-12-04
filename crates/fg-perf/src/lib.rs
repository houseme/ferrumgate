//! WP-69 性能监控（可选模块，feature `perf`）：把主机、FerrumGate 进程、
//! 托管进程与各站点的性能数据汇总展示，并在指标持续超过阈值时经事件总线
//! 发布 `perf.alert` / `perf.recovered` 通知。
//!
//! 布局与分层遵循 `docs/plan/00-conventions.md` §2，行为细节见
//! `docs/plan/WP-69-perf.md`。
//!
//! 装配方式（根包统一接线）：
//!
//! ```ignore
//! let module = fg_perf::Module::new(store, events, fg_perf::Deps { .. })?;
//! let router = module.mount_admin(router); // 挂到受保护的管理路由（/api/perf/…）
//! let service = module.service();          // 供指标导出与站点改名回调
//! registry.spawn(module, drain);           // Module::run 每 5 秒采样并评估
//! ```

#![forbid(unsafe_code)]

pub mod alerts;
pub mod history;
pub mod model;
pub mod procs;
pub mod routes;
pub mod runtime;
pub mod series;
pub mod validate;

use std::{
    sync::{Arc, Mutex},
    time::SystemTime,
};

use anyhow::{Context as _, Result};
use fg_config::{ConfigStore, Loaded};
use fg_core::events::EventBus;
use tokio::sync::{RwLock, watch};

pub use alerts::{
    ActiveAlert, AlertEvent, AlertState, Evaluator, Readings, RecoverReason, RuleChange,
    SiteReading,
};
pub use history::{ExtraMetric, History, ProcPoint, ProcValues, Sample, SiteValues, Values};
pub use model::{AlertRule, CmpOp, FileConfig, Level, Metric, Window, limits, presets};
pub use procs::{ProcHandle, ProcLaunch, ProcTracker, ProcView, RawProc, RawReader, sys_reader};
pub use routes::{RoutesState, mount};
pub use runtime::{
    ActiveAlertView, AlertsSummary, BackendSnapshot, Clock, Deps, ManagedProcsReader, OverviewView,
    PerfService, PersistFn, ProcessRowView, ProcessesView, SiteSnapshot, SiteStatsReader, SiteView,
};
pub use series::{Point, Series};
pub use validate::{
    Problem, normalize, normalize_rule, random_key, semantic_eq, valid_key, validate,
};

/// Module identifier registered in `fg_core::module::Module::ID`.
pub const MODULE_ID: &str = "perf";

/// Configuration file stem (`perf.json`).
pub const CONFIG_NAME: &str = model::FILE_NAME;

/// Default 5-second sampling and evaluation interval (WP-69 §3.2).
pub const SAMPLE_INTERVAL: std::time::Duration = limits::SAMPLE_INTERVAL;

/// Number of samples in the 60-second short ring (`60s / 5s = 12`).
pub const SHORT_SLOTS: usize = limits::SHORT_SLOTS;

/// Formats a [`SystemTime`] as UTC RFC 3339 (conventions §3.5).
pub fn rfc3339(time: SystemTime) -> String {
    time::OffsetDateTime::from(time)
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned())
}

/// The performance monitoring module: owns the loaded `perf.json`,
/// [`PerfService`] and route state.
pub struct Module {
    service: Arc<PerfService>,
    state: Arc<RoutesState>,
}

impl Module {
    /// Loads `perf.json` (missing file → empty rule list), normalizes it,
    /// logs any validation problems so the UI can repair them, and prepares
    /// [`PerfService`] and the management routes.
    pub fn new(store: Arc<ConfigStore>, events: EventBus, deps: Deps) -> Result<Self> {
        let config = match store.load::<FileConfig>(CONFIG_NAME)? {
            Loaded::Found(config) => Some(normalize(config)),
            Loaded::Missing => None,
        };
        if let Some(config) = &config {
            for problem in validate(config) {
                tracing::warn!(
                    field = %problem.field,
                    reason = %problem.reason,
                    "perf.json has a problem; fix it in the management UI"
                );
            }
        }
        Ok(Self::from_config(store, events, deps, config, false))
    }

    /// Prepares production sampling when `perf.json` exists. Unavailable
    /// platform metrics remain unset.
    pub fn configured(store: Arc<ConfigStore>, events: EventBus) -> Result<Option<Self>> {
        let Loaded::Found(config) = store.load::<FileConfig>(CONFIG_NAME)? else {
            return Ok(None);
        };
        let config = normalize(config);
        let problems = validate(&config);
        anyhow::ensure!(
            problems.is_empty(),
            "invalid perf.json ({} validation problems)",
            problems.len()
        );
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let (processes, process_reader) = procs::managed_readers();
        let deps = Deps {
            sysstat: procs::self_stats(),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            managed_procs: Some(processes),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            proc_reader: process_reader,
            ..Deps::default()
        };
        Ok(Some(Self::from_config(
            store,
            events,
            deps,
            Some(config),
            true,
        )))
    }

    fn from_config(
        store: Arc<ConfigStore>,
        events: EventBus,
        mut deps: Deps,
        previous: Option<FileConfig>,
        read_config_disk: bool,
    ) -> Self {
        if deps.config_mount.is_none() {
            deps.config_mount = Some(store.dir().to_path_buf());
        }
        let active = previous.clone().unwrap_or_default();
        let initial_rules = active.rules.clone();
        let config = Arc::new(RwLock::new(active));
        let previous = Mutex::new(previous);
        let persist: PersistFn = Arc::new(move |config: &FileConfig| {
            let mut previous = previous.lock().expect("perf persistence lock poisoned");
            let raw = store.load_raw(CONFIG_NAME)?;
            let disk = raw
                .as_deref()
                .map(serde_json::from_slice::<FileConfig>)
                .transpose()
                .map_err(|_| anyhow::Error::msg(runtime::ConfigWriteFailure::Conflict))?
                .map(normalize);
            if disk != *previous {
                return Err(anyhow::Error::msg(runtime::ConfigWriteFailure::Conflict));
            }
            match store.save_if_unchanged(CONFIG_NAME, raw.as_deref(), config) {
                Ok(Some(_)) => {}
                Ok(None) => {
                    return Err(anyhow::Error::msg(runtime::ConfigWriteFailure::Conflict));
                }
                Err(error) => {
                    // The file can already have been replaced if syncing the
                    // directory or pruning history failed. Keep the sampler
                    // aligned with the committed file in that case.
                    if !matches!(store.load::<FileConfig>(CONFIG_NAME), Ok(Loaded::Found(ref written)) if written == config)
                    {
                        return Err(error).with_context(|| format!("save {CONFIG_NAME}.json"));
                    }
                    tracing::warn!(%error, "perf.json replaced with storage warning");
                }
            }
            *previous = Some(normalize(config.clone()));
            Ok(())
        });
        let service = PerfService::with_disk_sampling(
            config,
            &initial_rules,
            persist,
            events,
            deps,
            read_config_disk,
        );
        let state = Arc::new(RoutesState {
            service: Arc::clone(&service),
        });
        Self { service, state }
    }

    /// Mounts the management routes (`/api/perf/…`) onto `router`.
    pub fn mount(&self, router: axum::Router) -> axum::Router {
        routes::mount(router, Arc::clone(&self.state))
    }

    /// Mounts the production performance views through the shared management
    /// authorization, audit and OpenAPI pipeline.
    pub fn mount_admin(&self, router: fg_admin::ApiRouter) -> fg_admin::ApiRouter {
        routes::mount_admin(router, Arc::clone(&self.state))
    }

    /// Handle to the underlying [`PerfService`] (for Prometheus scrapes,
    /// site-rename hooks, `site_removed`, or tests).
    pub fn service(&self) -> Arc<PerfService> {
        Arc::clone(&self.service)
    }

    /// Live desired `perf.json` configuration.
    pub fn config(&self) -> Arc<RwLock<FileConfig>> {
        self.service.config()
    }
}

impl fg_core::module::Module for Module {
    const ID: &'static str = MODULE_ID;

    async fn run(self, drain: watch::Receiver<bool>) -> Result<()> {
        tracing::info!(module = MODULE_ID, "starting perf sampling loop");
        self.service.run_loop(drain).await;
        tracing::info!(module = MODULE_ID, "stopped perf sampling loop");
        Ok(())
    }
}
