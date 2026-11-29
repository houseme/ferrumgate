//! WP-63 WebDAV file sharing service module (`fg-webdav`, Cargo feature `webdav`).

#![forbid(unsafe_code)]

pub mod handler;
pub mod model;
pub mod routes;
pub mod runtime;
pub mod validate;

use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
    time::SystemTime,
};

use anyhow::{Context, Result, ensure};
use fg_config::{ConfigStore, Loaded};
use fg_core::events::EventBus;
use fg_files::{FailureReporter, FileUsersStore, ServiceKind, ServiceUsage, Throttle};
use fg_net::openports::OpenPorts;
use rustls::server::ResolvesServerCert;
use tokio::sync::{RwLock, watch};

pub use model::{LocalUser, RuntimeTimeouts, Settings, limits};
pub use routes::{PersistFn, RoutesState, mount, mount_fileusers};
pub use runtime::{RuntimeSnapshot, RuntimeStatus, WebDavRuntime};
pub use validate::Problem;

/// Configuration file stem (`webdav.json`).
pub const CONFIG_NAME: &str = "webdav";

/// External capabilities injected by the assembler (conventions §3.4).
#[derive(Clone)]
pub struct Deps {
    /// Shared file-service users store (reused by WebDAV, FTP, SMB).
    pub shared_users: Arc<FileUsersStore>,
    /// Certificate provider for SNI TLS when `settings.tls` is enabled.
    pub certs: Option<Arc<dyn ResolvesServerCert>>,
    /// Open-port registry so intrusion protection recognizes listening ports.
    pub open_ports: Option<Arc<OpenPorts>>,
    /// Optional runtime log handle (conventions §3.5).
    pub logs: Option<fg_logging::LogHandle>,
    /// Connection and upload idle timeouts (defaults match WP-63 §3.4).
    pub timeouts: RuntimeTimeouts,
    /// Bcrypt hashing cost for newly submitted local user passwords.
    pub bcrypt_cost: u32,
}

impl Deps {
    const DEFAULT_BCRYPT_COST: u32 = 10;

    /// Builds default dependencies around an existing `FileUsersStore`.
    pub fn new(shared_users: Arc<FileUsersStore>) -> Self {
        Self {
            shared_users,
            certs: None,
            open_ports: None,
            logs: None,
            timeouts: RuntimeTimeouts::default(),
            bcrypt_cost: Self::DEFAULT_BCRYPT_COST,
        }
    }
}

/// The WebDAV module: owns loaded settings, runtime listener, and management routes.
pub struct Module {
    runtime: Arc<WebDavRuntime>,
    state: Arc<RoutesState>,
}

impl Module {
    /// Prepares the directory-mode WebDAV listener when its config file exists.
    /// Direct HTTP Basic authentication is restricted to loopback service.
    pub fn configured(store: Arc<ConfigStore>, events: EventBus) -> Result<Option<Self>> {
        let Loaded::Found(mut settings) = store.load::<Settings>(CONFIG_NAME)? else {
            return Ok(None);
        };
        if settings.enable {
            ensure!(
                !settings.tls,
                "WebDAV TLS requires the live gateway certificate provider"
            );
            let listen = settings
                .listen_ip
                .get_or_insert(IpAddr::V4(Ipv4Addr::LOCALHOST));
            ensure!(
                listen.is_loopback(),
                "WebDAV HTTP listener must bind to loopback"
            );
        }
        let users = FileUsersStore::load_with_options(
            store.clone(),
            Arc::new(Throttle::new()),
            Arc::new(FailureReporter::new(Some(events))),
            Deps::DEFAULT_BCRYPT_COST,
            Arc::new(SystemTime::now),
        )
        .unwrap_or_else(|error| error.store);
        let problems = validate::validate_settings(&settings, users.usable_user_count(), true);
        ensure!(
            problems.is_empty(),
            "invalid WebDAV configuration fields: {}",
            problems
                .into_iter()
                .map(|problem| problem.field)
                .collect::<Vec<_>>()
                .join(", ")
        );
        ensure!(
            !settings
                .users
                .iter()
                .any(|user| user.password == limits::SECRET_MASK)
                && (!settings.shared_users
                    || !users
                        .snapshot()
                        .users
                        .iter()
                        .any(|user| user.password == limits::SECRET_MASK)),
            "WebDAV configuration contains a masked password instead of a stored credential"
        );
        Ok(Some(Self::from_config(store, Deps::new(users), settings)))
    }

    /// Loads `webdav.json`, registers WebDAV usage with `deps.shared_users`,
    /// and prepares the runtime and management route state.
    pub fn new(store: Arc<ConfigStore>, deps: Deps) -> Result<Self> {
        let settings = match store.load::<Settings>(CONFIG_NAME)? {
            Loaded::Found(s) => s,
            Loaded::Missing => Settings::default(),
        };

        Ok(Self::from_config(store, deps, settings))
    }

    fn from_config(store: Arc<ConfigStore>, deps: Deps, settings: Settings) -> Self {
        let runtime = WebDavRuntime::new(
            settings.clone(),
            Arc::clone(&deps.shared_users),
            deps.certs,
            deps.open_ports,
            deps.timeouts,
        );

        let settings_lock = Arc::new(RwLock::new(settings));
        let usage_runtime = Arc::downgrade(&runtime);
        deps.shared_users.register_service(Arc::new(move || {
            let Some(usage_runtime) = usage_runtime.upgrade() else {
                return ServiceUsage {
                    kind: ServiceKind::Webdav,
                    enabled: false,
                    shared_users: false,
                    local_user_count: 0,
                    local_usernames: HashSet::new(),
                };
            };
            let snap = usage_runtime.snapshot();
            let local_usernames: HashSet<String> = snap
                .settings
                .users
                .iter()
                .map(|u| u.name.to_lowercase())
                .collect();
            ServiceUsage {
                kind: ServiceKind::Webdav,
                enabled: snap.settings.enable,
                shared_users: snap.settings.shared_users,
                local_user_count: snap.settings.users.len(),
                local_usernames,
            }
        }));

        let persist_store = Arc::clone(&store);
        let persist: PersistFn = Arc::new(move |cfg: &Settings| {
            persist_store
                .save(CONFIG_NAME, cfg)
                .map(|_| ())
                .with_context(|| format!("save {CONFIG_NAME}.json"))
        });

        let state = Arc::new(RoutesState {
            settings: settings_lock,
            shared_users: deps.shared_users,
            runtime: Arc::clone(&runtime),
            persist,
            bcrypt_cost: deps.bcrypt_cost,
        });

        Self { runtime, state }
    }

    /// Mounts `/api/webdav/*` routes onto the management router.
    pub fn mount(&self, router: axum::Router) -> axum::Router {
        routes::mount(router, Arc::clone(&self.state))
    }

    /// Mounts both `/api/webdav/*` and `/api/fileusers*` routes onto `router`.
    pub fn mount_with_fileusers(&self, router: axum::Router) -> axum::Router {
        let router = self.mount(router);
        routes::mount_fileusers(router, Arc::clone(&self.state.shared_users))
    }

    /// Returns the runtime handle (status inspection, tests).
    pub fn runtime(&self) -> Arc<WebDavRuntime> {
        Arc::clone(&self.runtime)
    }

    /// Returns the shared route state (for tests).
    pub fn routes_state(&self) -> Arc<RoutesState> {
        Arc::clone(&self.state)
    }
}

impl fg_core::module::Module for Module {
    const ID: &'static str = "webdav";

    async fn run(self, mut drain: watch::Receiver<bool>) -> Result<()> {
        if *drain.borrow_and_update() {
            return Ok(());
        }
        let initial = self.state.settings.read().await.clone();
        if initial.enable
            && let Err(err) = self.runtime.apply(initial).await
        {
            tracing::warn!(%err, "WebDAV failed to start on module launch");
        }
        let _ = drain.wait_for(|stop| *stop).await;
        self.runtime.stop().await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn configured_is_opt_in_and_refuses_unavailable_transport() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        let events = EventBus::default();
        assert!(Module::configured(store.clone(), events.clone())?.is_none());
        store.save(CONFIG_NAME, &Settings::default())?;
        let disabled = Module::configured(store.clone(), events.clone())?
            .context("explicitly configured WebDAV")?;
        assert!(!disabled.runtime().status().running);

        for (settings, error) in [
            (
                Settings {
                    enable: true,
                    listen_ip: Some(Ipv4Addr::UNSPECIFIED.into()),
                    ..Settings::default()
                },
                "WebDAV HTTP listener must bind to loopback",
            ),
            (
                Settings {
                    enable: true,
                    tls: true,
                    ..Settings::default()
                },
                "WebDAV TLS requires the live gateway certificate provider",
            ),
        ] {
            store.save(CONFIG_NAME, &settings)?;
            let result = Module::configured(store.clone(), events.clone());
            assert_eq!(
                result
                    .err()
                    .context("invalid enabled WebDAV settings")?
                    .to_string(),
                error
            );
        }
        Ok(())
    }
}
