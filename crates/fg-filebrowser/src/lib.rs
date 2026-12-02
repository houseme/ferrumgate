//! WP-66 File Browser（可选模块，feature `filebrowser`）：托管 FileBrowser
//! Quantum（`gtsteffaniak/filebrowser`；原版已归档）。模块布局与分层遵循
//! `docs/plan/00-conventions.md` §2，行为细节见 `docs/plan/WP-66-filebrowser.md`。
//!
//! 根进程在 `filebrowser.json` 存在时准备模块，再注册管理接口。启停变更保存后随根进程重启应用：
//!
//! ```ignore
//! if let Some(module) = fg_filebrowser::Module::configured(store)? {
//!     let router = module.mount_admin(router);
//!     fg_core::module::Module::run(module, drain).await?;
//! }
//! ```
//!
//! 每个实例一个独立的 Quantum 进程（fg-proc 监督）：配置文件写入实例
//! 数据目录（0600），管理员密码经 `FILEBROWSER_ADMIN_PASSWORD` 环境变量
//! 传入（配置文件中只有 `${VAR}` 引用），每次启动同步为 Gately 中的设置。
//! 共享目录与 Gately 配置目录重叠会被直接拒绝——File Browser 无法隐藏
//! 其中的子树。

#![forbid(unsafe_code)]

pub mod install;
pub mod instance;
pub mod model;
pub mod render;
pub mod routes;
pub mod validate;

use std::{path::PathBuf, sync::Arc};

use anyhow::{Context, Result, ensure};
use fg_config::{ConfigStore, Loaded};
use tokio::sync::{RwLock, watch};

pub use instance::{InstanceRuntime, InstanceStatus};
pub use model::{AuthMethod, FileConfig, InstallConfig, Instance, Settings, Source};
pub use routes::{PersistFn, RoutesState, mount};
pub use validate::{Problem, Warning};

/// The module's configuration file (`filebrowser.json`).
pub const CONFIG_NAME: &str = "filebrowser";

/// External capabilities injected by the assembler (conventions §3.4).
#[derive(Clone)]
pub struct Deps {
    /// The managed-process handle (WP-43): binary resolution, supervision
    /// and the online installer.
    pub proc: Arc<fg_proc::Proc>,
    /// Download channel for the installer; `None` reports
    /// 「下载通道未配置」 until fg-net's outbound HTTP is wired in.
    pub fetch: Option<fg_proc::install::HttpGetter>,
}

/// The filebrowser module: owns the loaded config, the instance runtime
/// and the routes.
pub struct Module {
    runtime: Arc<InstanceRuntime>,
    state: Arc<RoutesState>,
    managed_store: Option<Arc<ConfigStore>>,
}

impl Module {
    /// Loads `filebrowser.json`, normalizes it (problems are logged, not
    /// fatal) and prepares the runtime plus route state.
    pub fn new(store: Arc<ConfigStore>, deps: Deps) -> Result<Self> {
        let config = match store.load::<FileConfig>(CONFIG_NAME)? {
            Loaded::Found(config) => config,
            Loaded::Missing => FileConfig::default(),
        };
        Self::from_config(store, Some(deps), config)
    }

    /// Prepares a locally configured File Browser with no installer or program discovery.
    pub fn configured(store: Arc<ConfigStore>) -> Result<Option<Self>> {
        let Loaded::Found(mut config) = store.load::<FileConfig>(CONFIG_NAME)? else {
            return Ok(None);
        };
        validate::normalize_managed(&mut config)?;
        Self::from_config(store, None, config).map(Some)
    }

    fn from_config(
        store: Arc<ConfigStore>,
        deps: Option<Deps>,
        config: FileConfig,
    ) -> Result<Self> {
        let managed = deps.is_none();
        let config_dir: PathBuf = store.dir().to_path_buf();
        let mut config = config;
        // Overlaps cannot be fixed automatically — refuse the file loudly
        // so the operator moves the share, instead of serving the config.
        let overlaps = validate::validate_overlaps(&config, &config_dir);
        for problem in &overlaps {
            tracing::warn!(
                field = %problem.field,
                reason = %problem.reason,
                "filebrowser.json shares overlap the config dir; refusing to start instances"
            );
        }
        if managed {
            ensure!(
                overlaps.is_empty(),
                "filebrowser.json has an overlapping share"
            );
        } else {
            let _ = validate::normalize(&mut config);
        }
        for warning in validate::warnings(&config) {
            tracing::warn!(
                field = %warning.field,
                reason = %warning.reason,
                "filebrowser.json warning"
            );
        }
        let program_path = (!config.settings.program_path.is_empty())
            .then(|| PathBuf::from(&config.settings.program_path));
        let program_digest = validate::program_digest(&config.settings)?;
        let config = Arc::new(RwLock::new(config));
        let runtime = Arc::new(InstanceRuntime::with_proc(
            config_dir.clone(),
            deps.as_ref().map(|deps| deps.proc.clone()),
            program_digest,
        ));
        runtime.set_program_path(program_path);
        let installer = deps.map(|deps| (deps.proc.installer(&install::SPEC), deps.fetch));
        let persist_store = Arc::clone(&store);
        let persist: PersistFn = Arc::new(move |config: &FileConfig| {
            persist_store
                .save(CONFIG_NAME, config)
                .map(|_| ())
                .with_context(|| format!("save {CONFIG_NAME}.json"))
        });
        let state = Arc::new(RoutesState {
            config_dir,
            config,
            runtime: Arc::clone(&runtime),
            installer,
            persist,
        });
        Ok(Self {
            runtime,
            state,
            managed_store: managed.then_some(store),
        })
    }

    /// Adds the management routes (`/api/filebrowser/…`) to the
    /// assembler's router (permission domain `filebrowser`).
    pub fn mount(&self, router: axum::Router) -> axum::Router {
        routes::mount(router, Arc::clone(&self.state))
    }

    /// Registers the local configuration, process status and staged toggles.
    pub fn mount_admin(&self, router: fg_admin::ApiRouter) -> fg_admin::ApiRouter {
        routes::mount_admin(router, Arc::clone(&self.state), self.managed_store.clone())
    }

    /// The instance runtime handle (status probes, tests).
    pub fn runtime(&self) -> Arc<InstanceRuntime> {
        Arc::clone(&self.runtime)
    }

    /// Starts every enabled instance whose sources exist; missing sources
    /// surface in the card's `failed`. Called by `run` on startup.
    async fn reconcile(&self) {
        if self.state.installer.is_none() && fg_admin::demo::enabled() {
            return;
        }
        let enabled: Vec<Instance> = {
            let config = self.state.config.read().await;
            config
                .instances
                .iter()
                .filter(|instance| instance.enable)
                .cloned()
                .collect()
        };
        for instance in enabled {
            if let Err(reason) = self.runtime.start(&instance).await {
                tracing::warn!(
                    key = %instance.key,
                    reason,
                    "filebrowser instance did not start"
                );
            }
        }
    }
}

impl fg_core::module::Module for Module {
    const ID: &'static str = "filebrowser";

    async fn run(self, mut drain: watch::Receiver<bool>) -> Result<()> {
        tokio::select! {
            biased;
            () = async { let _ = drain.wait_for(|stopping| *stopping).await; } => {}
            () = self.reconcile() => {
                let _ = drain.wait_for(|stopping| *stopping).await;
            }
        }
        let _ =
            tokio::time::timeout(model::limits::SHUTDOWN_DEADLINE, self.runtime.stop_all()).await;
        Ok(())
    }
}

impl Drop for Module {
    fn drop(&mut self) {
        self.runtime.abort_all();
    }
}
