//! WP-64 FTP & FTPS file sharing service module (`fg-ftp`, Cargo feature `ftp`).

#![forbid(unsafe_code)]

pub mod auth;
pub mod data;
pub mod model;
pub mod routes;
pub mod runtime;
pub mod session;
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

pub use auth::{AuthenticatedUser, FtpAuth, FtpAuthError};
pub use data::{
    AsyncDataIo, BoxFut, BoxedDataIo, DataStream, DataTransport, PassiveListener, PassivePortPool,
    PendingDataChannel, TcpDataTransport,
};
pub use model::{LocalUser, RuntimeTimeouts, Settings, TlsMode, limits};
pub use routes::{PersistFn, RoutesState, mount};
pub use runtime::{FtpRuntime, RuntimeStatus, SharedUsersAction, build_open_ports_list};
pub use session::{ConnectionMeta, SessionContext, SessionRegistry, serve_session};
pub use validate::Problem;

/// Configuration file stem (`ftp.json`).
pub const CONFIG_NAME: &str = "ftp";

/// External capabilities injected by the assembler (conventions §3.4).
#[derive(Clone)]
pub struct Deps {
    /// Shared file-service users store (reused by WebDAV, FTP, SMB).
    pub shared_users: Arc<FileUsersStore>,
    /// Certificate provider for SNI TLS (`AUTH TLS` and implicit FTPS).
    pub certs: Option<Arc<dyn ResolvesServerCert>>,
    /// Open-port registry so intrusion protection recognizes control + passive ports.
    pub open_ports: Option<Arc<OpenPorts>>,
    /// Optional timeout overrides (defaults match WP-64 §3.4: 900s idle, 30s connection).
    pub timeouts: RuntimeTimeouts,
    /// Bcrypt hashing cost for newly submitted local user passwords.
    pub bcrypt_cost: u32,
}

impl Deps {
    /// Builds default dependencies around an existing `FileUsersStore`.
    pub fn new(shared_users: Arc<FileUsersStore>) -> Self {
        Self {
            shared_users,
            certs: None,
            open_ports: None,
            timeouts: RuntimeTimeouts::default(),
            bcrypt_cost: limits::DEFAULT_BCRYPT_COST,
        }
    }
}

/// The FTP & FTPS module: owns loaded settings, runtime listener, and management routes.
pub struct Module {
    runtime: Arc<FtpRuntime>,
    state: Arc<RoutesState>,
}

impl Module {
    /// Prepares the explicitly configured directory-mode FTP service.
    pub fn configured(store: Arc<ConfigStore>, events: EventBus) -> Result<Option<Self>> {
        let Loaded::Found(mut settings) = store.load::<Settings>(CONFIG_NAME)? else {
            return Ok(None);
        };
        if settings.enable {
            ensure!(
                !settings.tls_mode.requires_tls(),
                "FTPS requires the live gateway certificate provider"
            );
            let listen = *settings
                .listen_ip
                .get_or_insert(IpAddr::V4(Ipv4Addr::LOCALHOST));
            ensure!(
                listen.is_loopback(),
                "FTP control listener must bind to loopback"
            );
            ensure!(
                settings.public_host.is_none_or(|address| address == listen),
                "FTP publicHost must match its loopback listener"
            );
            // Directory-mode cleartext accepts passive file transfers only.
            settings.disable_active_mode = true;
        }
        let users = FileUsersStore::load_with_options(
            store.clone(),
            Arc::new(Throttle::new()),
            Arc::new(FailureReporter::new(Some(events))),
            limits::DEFAULT_BCRYPT_COST,
            Arc::new(SystemTime::now),
        )
        .or_else(|error| {
            ensure!(
                !(settings.enable && settings.shared_users),
                "invalid shared users configuration for FTP"
            );
            Ok::<_, anyhow::Error>(error.store)
        })?;
        let problems =
            validate::validate_settings(&settings, users.usable_user_count(), false, true);
        ensure!(
            problems.is_empty(),
            "invalid FTP configuration fields: {}",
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
            "FTP configuration contains a masked password instead of a stored credential"
        );
        Ok(Some(Self::from_config(store, Deps::new(users), settings)))
    }

    /// Loads `ftp.json`, registers FTP usage with `deps.shared_users`, and
    /// prepares the runtime and management route state.
    pub fn new(store: Arc<ConfigStore>, deps: Deps) -> Result<Self> {
        let settings = match store.load::<Settings>(CONFIG_NAME)? {
            Loaded::Found(s) => s,
            Loaded::Missing => Settings::default(),
        };
        Ok(Self::from_config(store, deps, settings))
    }

    fn from_config(store: Arc<ConfigStore>, deps: Deps, mut settings: Settings) -> Self {
        validate::normalize_settings(&mut settings);

        let runtime = FtpRuntime::new(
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
                    kind: ServiceKind::Ftp,
                    enabled: false,
                    shared_users: false,
                    local_user_count: 0,
                    local_usernames: HashSet::new(),
                };
            };
            let snap = usage_runtime.snapshot();
            let local_usernames: HashSet<String> =
                snap.users.iter().map(|u| u.name.to_lowercase()).collect();
            ServiceUsage {
                kind: ServiceKind::Ftp,
                enabled: snap.enable,
                shared_users: snap.shared_users,
                local_user_count: snap.users.len(),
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

    /// Mounts `/api/ftp/*` routes onto the management router.
    pub fn mount(&self, router: axum::Router) -> axum::Router {
        routes::mount(router, Arc::clone(&self.state))
    }

    /// Returns the runtime handle (status inspection, `disconnect_user`, tests).
    pub fn runtime(&self) -> Arc<FtpRuntime> {
        Arc::clone(&self.runtime)
    }

    /// Returns the shared route state (for tests).
    pub fn routes_state(&self) -> Arc<RoutesState> {
        Arc::clone(&self.state)
    }
}

impl fg_core::module::Module for Module {
    const ID: &'static str = "ftp";

    async fn run(self, mut drain: watch::Receiver<bool>) -> Result<()> {
        if *drain.borrow() {
            return Ok(());
        }
        let initial = self.state.settings.read().await.clone();
        if initial.enable
            && let Err(err) = self.runtime.apply(initial).await
        {
            tracing::warn!(%err, "FTP failed to start on module launch");
        }
        let _ = drain.wait_for(|stopping| *stopping).await;
        self.runtime.stop().await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[tokio::test]
    async fn configured_requires_opt_in_and_rejects_nonlocal_or_unavailable_tls() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        let events = EventBus::default();
        assert!(Module::configured(store.clone(), events.clone())?.is_none());

        store.save(CONFIG_NAME, &json!({"enable": true, "tlsMode": 2}))?;
        let result = Module::configured(store.clone(), events.clone());
        assert!(matches!(result, Err(error) if error.to_string().contains("certificate provider")));

        store.save(CONFIG_NAME, &json!({"enable": true, "listenIp": "0.0.0.0"}))?;
        let result = Module::configured(store, events);
        assert!(matches!(result, Err(error) if error.to_string().contains("loopback")));
        Ok(())
    }
}
