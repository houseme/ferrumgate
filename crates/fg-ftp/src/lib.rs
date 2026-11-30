//! WP-64 FTP & FTPS file sharing service module (`fg-ftp`, Cargo feature `ftp`).

#![forbid(unsafe_code)]

pub mod auth;
pub mod data;
pub mod model;
pub mod routes;
pub mod runtime;
pub mod session;
pub mod validate;

use std::{collections::HashSet, sync::Arc, time::SystemTime};

use anyhow::{Context, Result};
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
        let users = FileUsersStore::load_with_options(
            store.clone(),
            Arc::new(Throttle::new()),
            Arc::new(FailureReporter::new(Some(events))),
            limits::DEFAULT_BCRYPT_COST,
            Arc::new(SystemTime::now),
        )
        .unwrap_or_else(|error| error.store);
        // The gateway supplies managed certificates before the module runs.
        // Mandatory TLS is checked again by the runtime before it binds.
        validate::validate_managed_settings(&settings, &users, true)?;
        if settings.enable {
            settings.listen_ip = settings.managed_listen_ip();
            // Directory-mode FTP and FTPS accept passive file transfers only.
            settings.disable_active_mode = true;
        }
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
            store,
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
    async fn configured_requires_opt_in_and_refuses_to_bind_without_a_tls_provider() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let share = directory.path().join("share");
        std::fs::create_dir(&share)?;
        let store = ConfigStore::open(&directory.path().join("private"))?;
        let events = EventBus::default();
        assert!(Module::configured(store.clone(), events.clone())?.is_none());

        store.save(
            CONFIG_NAME,
            &json!({"enable": true, "tlsMode": 2, "users": [{
                "name": "fixture", "password": "fixture-password", "root": share
            }]}),
        )?;
        let module = Module::configured(store.clone(), events.clone())?.expect("configured FTP");
        let runtime = module.runtime();
        let err = runtime
            .apply((*runtime.snapshot()).clone())
            .await
            .expect_err("mandatory TLS needs a certificate provider");
        assert!(err.to_string().contains("certificate provider"));
        assert!(runtime.bound_addr().is_none());

        store.save(CONFIG_NAME, &json!({"enable": true, "listenIp": "0.0.0.0"}))?;
        let result = Module::configured(store, events);
        assert!(matches!(result, Err(error) if error.to_string().contains("loopback")));
        Ok(())
    }
}
