//! WP-60 Docker Management (`fg-docker`):
//! Pure-Rust async Docker Engine HTTP/1.1 client, container/image/network/volume/compose
//! management, self-container & self-compose protection, self-upgrade helper orchestration,
//! one-click container upgrade with automatic failure rollback, interruptible background
//! tasks with bounded ring output, read-only secret redaction, Docker event watcher,
//! container log follower, and WebSocket terminal reusing `fg_webterminal::ws`.

#![forbid(unsafe_code)]

pub mod client;
pub mod compose;
pub mod events;
mod inventory;
pub mod model;
pub mod redact;
pub mod routes;
pub mod self_protect;
pub mod tasks;
pub mod upgrade;
pub mod validate;

pub use inventory::Inventory;

use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use fg_config::{ConfigStore, Loaded};
use fg_core::events::EventBus;
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

use crate::client::{DockerClient, DockerTransport};
use crate::compose::{CommandComposeRunner, ComposeRunner, ComposeStore};
use crate::model::{DockerSummary, Settings, limits};
use crate::self_protect::{
    DefaultSelfDetector, SelfDetector, SelfGuard, collect_self_upgrade_helpers,
};
use crate::tasks::TaskManager;
use crate::upgrade::{UpdateTracker, check_all_container_updates};
use crate::validate::{normalize_settings, validate_settings};

/// Configuration file name in `fg-config` (`docker.json`).
pub const CONFIG_NAME: &str = "docker";

/// External dependencies injected by the host assembly (or test harness).
#[derive(Default)]
pub struct Deps {
    /// Core event bus for publishing `Kind::DockerExited` and `Kind::DockerUpdate`.
    pub event_bus: Option<EventBus>,
    /// Optional custom transport (e.g. `FnTransport` over `tokio::io::duplex` for tests).
    pub transport: Option<Arc<dyn DockerTransport>>,
    /// Optional custom self-container detector (defaults to `/proc/self/cgroup` + `HOSTNAME`).
    pub self_detector: Option<Arc<dyn SelfDetector>>,
    /// Optional custom Compose CLI runner (defaults to `CommandComposeRunner`).
    pub compose_runner: Option<Arc<dyn ComposeRunner>>,
    /// Optional override for event watcher retry interval (defaults to 30s).
    pub events_retry_interval: Option<Duration>,
    /// Optional override for self-upgrade helper collection interval (defaults to 5s).
    pub helper_collect_interval: Option<Duration>,
}

/// Shared runtime handle for the Docker module.
pub struct DockerHandle {
    store: Arc<ConfigStore>,
    settings: RwLock<Settings>,
    client: Arc<ArcSwap<DockerClient>>,
    pinned_transport: Option<Arc<dyn DockerTransport>>,
    pub self_guard: Arc<SelfGuard>,
    pub tasks: Arc<TaskManager>,
    pub updates: Arc<UpdateTracker>,
    pub compose_store: ComposeStore,
    pub compose_runner: Arc<dyn ComposeRunner>,
    pub event_bus: Option<EventBus>,
    events_retry_interval: Duration,
    helper_collect_interval: Duration,
}

impl DockerHandle {
    /// Opens `docker.json` from `store` (falling back to normalized defaults) and initializes
    /// the Docker handle, client, self-protection guard, compose store, and task manager.
    pub fn open(store: Arc<ConfigStore>, deps: Deps) -> Result<Arc<Self>> {
        let settings = match store.load::<Settings>(CONFIG_NAME)? {
            Loaded::Found(cfg) => normalize_settings(cfg),
            Loaded::Missing => normalize_settings(Settings::default()),
        };
        validate_settings(&settings).context("validate docker settings")?;

        let client = match &deps.transport {
            Some(t) => DockerClient::with_transport(Arc::clone(t)),
            None => DockerClient::from_host(&settings.host).map_err(|e| anyhow::anyhow!("{e}"))?,
        };
        let compose_store = ComposeStore::open(&store)?;
        let detector: Arc<dyn SelfDetector> = deps
            .self_detector
            .unwrap_or_else(|| Arc::new(DefaultSelfDetector));
        let compose_runner: Arc<dyn ComposeRunner> = deps
            .compose_runner
            .unwrap_or_else(|| Arc::new(CommandComposeRunner::default()));

        Ok(Arc::new(Self {
            store,
            settings: RwLock::new(settings),
            client: Arc::new(ArcSwap::from_pointee(client)),
            pinned_transport: deps.transport,
            self_guard: Arc::new(SelfGuard::new(detector)),
            tasks: Arc::new(TaskManager::default()),
            updates: Arc::new(UpdateTracker::new()),
            compose_store,
            compose_runner,
            event_bus: deps.event_bus,
            events_retry_interval: deps
                .events_retry_interval
                .unwrap_or(limits::EVENTS_RETRY_INTERVAL),
            helper_collect_interval: deps
                .helper_collect_interval
                .unwrap_or(limits::SELF_UPGRADE_COLLECT_INTERVAL),
        }))
    }

    /// Returns a cloned snapshot of the current `Settings`.
    pub fn settings_snapshot(&self) -> Settings {
        self.settings.read().expect("settings read lock").clone()
    }

    /// Persists validated `Settings` to `docker.json` and hot-swaps the Docker client if `host` changed.
    pub fn save_settings(&self, new_settings: Settings) -> Result<()> {
        let normalized = normalize_settings(new_settings);
        validate_settings(&normalized)?;
        let next_client = match &self.pinned_transport {
            Some(t) => DockerClient::with_transport(Arc::clone(t)),
            None => {
                DockerClient::from_host(&normalized.host).map_err(|e| anyhow::anyhow!("{e}"))?
            }
        };
        self.store
            .save(CONFIG_NAME, &normalized)
            .context("save docker.json")?;
        *self.settings.write().expect("settings write lock") = normalized;
        self.client.store(Arc::new(next_client));
        Ok(())
    }

    /// Returns a cheap clone of the active [`DockerClient`].
    pub fn client(&self) -> DockerClient {
        (**self.client.load()).clone()
    }

    /// Returns the shared `ArcSwap<DockerClient>` slot (used by background watchers).
    pub fn client_slot(&self) -> Arc<ArcSwap<DockerClient>> {
        Arc::clone(&self.client)
    }

    /// Builds the Axum management router serving `/api/docker/*`.
    pub fn router(self: &Arc<Self>) -> axum::Router {
        routes::router(Arc::clone(self))
    }

    /// Computes overview summary counts (unhealthy containers still count as running per WP-60 §3.3).
    pub async fn summary(&self) -> DockerSummary {
        let client = self.client();
        match client.list_containers(true).await {
            Ok(containers) => {
                let total = containers.len();
                let running = containers.iter().filter(|c| c.is_running()).count();
                let stopped = total.saturating_sub(running);
                let abnormal = containers.iter().filter(|c| c.is_abnormal()).count();
                let images = client.list_images().await.map(|v| v.len()).unwrap_or(0);
                DockerSummary {
                    connected: true,
                    error: None,
                    total,
                    running,
                    stopped,
                    abnormal,
                    images,
                }
            }
            Err(err) => DockerSummary {
                connected: false,
                error: Some(err.to_string()),
                ..DockerSummary::default()
            },
        }
    }

    // -----------------------------------------------------------------------
    // Cross-module capabilities exposed via Deps (WP-60 §3.3)
    // -----------------------------------------------------------------------

    /// Restarts a container by name or ID (used by certificate deployment, WP-33).
    pub async fn restart_container(&self, name_or_id: &str) -> Result<()> {
        self.client()
            .restart_container(name_or_id, None)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))
    }

    /// Lists primary names of all containers (used by certificate deploy & guard selectors).
    pub async fn list_container_names(&self) -> Result<Vec<String>> {
        let containers = self
            .client()
            .list_containers(true)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let mut names: Vec<String> = containers
            .iter()
            .map(|c| c.primary_name().to_owned())
            .collect();
        names.sort();
        Ok(names)
    }

    /// Follows a container's stdout/stderr log lines until `cancel` triggers
    /// (used by WP-52 `fg-guard` `DockerFollow`).
    pub async fn follow_container_logs(
        &self,
        name_or_id: &str,
        tail: Option<usize>,
        cancel: CancellationToken,
    ) -> Result<mpsc::Receiver<String>> {
        events::follow_container_logs(&self.client(), name_or_id, tail, cancel)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))
    }
}

/// Docker module implementing [`fg_core::module::Module`] (`ID = "docker"`).
pub struct Module {
    handle: Arc<DockerHandle>,
}

/// Type alias matching the `<Name>Module` convention across crates.
pub type DockerModule = Module;

impl Module {
    pub fn new(handle: Arc<DockerHandle>) -> Self {
        Self { handle }
    }

    pub fn handle(&self) -> Arc<DockerHandle> {
        Arc::clone(&self.handle)
    }
}

impl fg_core::module::Module for Module {
    const ID: &'static str = "docker";

    async fn run(self, mut drain: watch::Receiver<bool>) -> Result<()> {
        let cancel = CancellationToken::new();

        // Refresh self-container & self-compose-project identity on startup.
        self.handle
            .self_guard
            .refresh_from_docker(&self.handle.client())
            .await;

        let mut workers = Vec::new();

        // 1. Docker Engine event stream watcher (retries every 30s).
        if let Some(bus) = self.handle.event_bus.clone() {
            let slot = self.handle.client_slot();
            let retry = self.handle.events_retry_interval;
            let c = cancel.clone();
            workers.push(tokio::spawn(async move {
                events::watch_events_loop(slot, bus, retry, c).await;
            }));
        }

        // 2. Self-upgrade helper collector (every 5s per WP-60 §3.4).
        {
            let handle = Arc::clone(&self.handle);
            let interval = self.handle.helper_collect_interval;
            let c = cancel.clone();
            workers.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = c.cancelled() => break,
                        _ = tokio::time::sleep(interval) => {
                            if let Ok(collected) = collect_self_upgrade_helpers(&handle.client()).await {
                                for (name, logs) in collected {
                                    tracing::info!(helper = %name, bytes = logs.len(), "collected finished self-upgrade helper container");
                                }
                            }
                        }
                    }
                }
            }));
        }

        // 3. Periodic image update check loop (respects `autoCheckHours`; 0 = disabled).
        {
            let handle = Arc::clone(&self.handle);
            let c = cancel.clone();
            workers.push(tokio::spawn(async move {
                loop {
                    let hours = handle.settings_snapshot().auto_check_hours;
                    let wait = if hours == 0 {
                        Duration::from_secs(60)
                    } else {
                        Duration::from_secs(u64::from(hours) * 3600)
                    };
                    tokio::select! {
                        _ = c.cancelled() => break,
                        _ = tokio::time::sleep(wait) => {
                            let snap = handle.settings_snapshot();
                            if snap.enable && snap.auto_check_hours > 0 {
                                let _ = check_all_container_updates(
                                    &handle.client(),
                                    &snap,
                                    &handle.updates,
                                    handle.event_bus.as_ref(),
                                )
                                .await;
                            }
                        }
                    }
                }
            }));
        }

        // Wait until drain is signaled or sender drops.
        while !*drain.borrow() {
            if drain.changed().await.is_err() {
                break;
            }
        }

        cancel.cancel();
        self.handle.tasks.shutdown();
        for w in workers {
            let _ = w.await;
        }
        Ok(())
    }
}
