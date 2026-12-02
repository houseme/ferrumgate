//! WP-62 计划任务（可选模块，feature `cron`）：按 cron 表达式定时执行命令
//! 或发起 HTTP 请求。模块布局与分层遵循 `docs/plan/00-conventions.md` §2，
//! 行为细节见 `docs/plan/WP-62-cron.md`。
//!
//! 根进程使用 [`Module::configured`] 打开显式配置，再注册管理接口和调度任务：
//!
//! ```ignore
//! if let Some(module) = fg_cron::Module::configured(store, fg_cron::Deps::default())? {
//!     let router = module.mount_admin(router);
//!     fg_core::module::Module::run(module, drain).await?;
//! }
//! ```
//!
//! 目录模式经 [`Deps::http`] 注入全局出站限制与自定义 DNS。日历表达式可经
//! [`Deps::settings`] 订阅全局时区。

#![forbid(unsafe_code)]

pub mod exec;
pub mod history;
pub mod model;
pub mod routes;
pub mod runtime;
pub mod schedule;
pub mod validate;

use std::sync::Arc;

use anyhow::{Context, Result};
use fg_config::{ConfigStore, Loaded};
use fg_core::settings::Settings;
use tokio::sync::{RwLock, watch};

pub use exec::http::HttpExecutor;
pub use history::{History, RunRecord};
pub use model::{FileConfig, HttpTask, Task, TaskKind};
pub use routes::{PersistFn, RecordView, RoutesState, TaskView, mount};
pub use runtime::{NowFn, RunNow, Scheduler};
pub use schedule::{Schedule, ScheduleError, describe, parse};
pub use validate::{Problem, normalize, validate};

/// The module's configuration file (`cron.json`).
pub const CONFIG_NAME: &str = "cron";

/// External capabilities the module needs, injected by the assembler
/// (conventions §3.4). Absent providers fall back to the built-ins.
#[derive(Clone, Default)]
pub struct Deps {
    /// Outbound HTTP runner for `http` tasks (custom DNS, egress
    /// restrictions). `None` uses the built-in reqwest executor.
    pub http: Option<HttpExecutor>,
    /// Injectable clock; `None` uses UTC system time.
    pub clock: Option<runtime::NowFn>,
    /// Global settings containing the calendar time zone. An empty setting
    /// follows the system zone. With no subscription, schedules use UTC.
    pub settings: Option<watch::Receiver<Arc<Settings>>>,
}

/// The cron module: owns the loaded config, the scheduler and the routes.
/// The assembler calls [`Module::mount_admin`] before running it.
pub struct Module {
    scheduler: Arc<Scheduler>,
    state: Arc<RoutesState>,
    cleanup: Arc<routes::cleanup::Cleanup>,
}

impl Module {
    /// Loads `cron.json`, normalizes it (problems are logged, not fatal)
    /// and prepares the scheduler plus route state.
    pub fn new(store: Arc<ConfigStore>, deps: Deps) -> Result<Self> {
        let config = match store.load::<FileConfig>(CONFIG_NAME)? {
            Loaded::Found(config) => normalize(config),
            Loaded::Missing => FileConfig::default(),
        };
        let problems = validate(&config);
        for problem in &problems {
            tracing::warn!(
                field = %problem.field,
                reason = %problem.reason,
                "cron.json has a problem; fix it in the management UI"
            );
        }
        Ok(Self::from_config(store, deps, config))
    }

    /// Opens an explicitly configured module. A missing file keeps the
    /// module disabled. Invalid configuration is rejected before any task
    /// can be scheduled.
    pub fn configured(store: Arc<ConfigStore>, deps: Deps) -> Result<Option<Self>> {
        let Loaded::Found(config) = store.load::<FileConfig>(CONFIG_NAME)? else {
            return Ok(None);
        };
        let config = normalize(config);
        let problems = validate(&config);
        if !problems.is_empty() {
            anyhow::bail!("invalid cron.json ({} validation problems)", problems.len());
        }
        Ok(Some(Self::from_config(store, deps, config)))
    }

    fn from_config(store: Arc<ConfigStore>, deps: Deps, config: FileConfig) -> Self {
        let config = Arc::new(RwLock::new(config));
        let scheduler = match deps.clock {
            Some(clock) => Scheduler::with_clock(config.clone(), deps.http, clock),
            None => Scheduler::new(config.clone(), deps.http),
        };
        let scheduler = Arc::new(scheduler.with_settings(deps.settings));
        let persist_store = Arc::clone(&store);
        let persist: PersistFn = Arc::new(move |current, candidate| {
            let raw = persist_store.load_raw(CONFIG_NAME)?;
            let stored = match raw.as_deref() {
                Some(bytes) => match serde_json::from_slice(bytes) {
                    Ok(config) => normalize(config),
                    Err(_) => return Ok(false),
                },
                None => FileConfig::default(),
            };
            if &stored != current {
                return Ok(false);
            }
            persist_store
                .save_if_unchanged(CONFIG_NAME, raw.as_deref(), candidate)
                .map(|saved| saved.is_some())
                .with_context(|| format!("save {CONFIG_NAME}.json"))
        });
        let on_change = scheduler.on_change_handle();
        let state = Arc::new(RoutesState {
            config,
            on_change,
            persist,
            scheduler: Arc::clone(&scheduler),
        });
        let cleanup = Arc::new(routes::cleanup::Cleanup::new(store, Arc::clone(&state)));
        Self {
            scheduler,
            state,
            cleanup,
        }
    }

    /// Registers the cron routes under the management API's authorization,
    /// audit and OpenAPI machinery.
    pub fn mount_admin(&self, router: fg_admin::ApiRouter) -> fg_admin::ApiRouter {
        let router = routes::mount_admin(router, Arc::clone(&self.state));
        self.cleanup.mount(router)
    }

    /// Adds the management routes (`/api/cron/…`) to the assembler's
    /// router. Authentication is applied by the surrounding management
    /// router (permission domain `cron`).
    pub fn mount(&self, router: axum::Router) -> axum::Router {
        routes::mount(router, Arc::clone(&self.state))
    }

    /// The scheduler handle (run-now from other tooling, tests).
    pub fn scheduler(&self) -> Arc<Scheduler> {
        Arc::clone(&self.scheduler)
    }
}

impl fg_core::module::Module for Module {
    const ID: &'static str = "cron";

    async fn run(self, drain: watch::Receiver<bool>) -> Result<()> {
        self.scheduler.run(drain).await
    }
}
