//! WP-65 SMB file sharing service module (`fg-smb`, Cargo feature `smb`).
//!
//! Implements Decision D5 Path 2 (Managed Samba `smbd`):
//! - Pure-Rust config, user, and share layout model (`model`, `validate`, `shares`)
//! - Injection-resistant, deterministic `smb.conf` renderer & atomic `0600` writer (`smbconf`)
//! - Pure-Rust DNS-SD / mDNS responder advertising `_smb._tcp.local.` (`mdns`)
//! - `fg-proc` process supervision, selective password-change handling, `OpenPorts`
//!   registration, shared `Throttle` / `FailureReporter`, and graceful drain (`runtime`)
//! - Axum management API routes (`/api/smb/*`, `routes`)

#![forbid(unsafe_code)]

pub mod mdns;
pub mod model;
pub mod routes;
pub mod runtime;
pub mod shares;
pub mod smbconf;
pub mod validate;

use std::{collections::HashSet, sync::Arc};

use anyhow::{Context, Result};
use fg_config::{ConfigStore, Loaded};
use fg_files::{FileUsersStore, ServiceKind, ServiceUsage};
use fg_net::openports::OpenPorts;
use fg_proc::Proc;
use tokio::sync::{RwLock, watch};

pub use mdns::{MdnsConfig, MdnsEncodeError, MdnsResponder, encode_announcement, encode_goodbye};
pub use model::{
    LocalUser, PreAuthPermit, PreAuthPolicy, PreAuthRejection, PreAuthTracker, Settings, limits,
};
pub use routes::{PersistFn, RoutesState, mount};
pub use runtime::{
    ApplyOutcome, DisconnectUserFn, PasswordSyncFn, RuntimeStatus, SharedUsersAction, SmbRuntime,
};
pub use shares::{
    ConnectionAddresses, ShareSpec, ShareView, build_shares, compute_veto_files,
    connection_addresses, has_colliding_share_names, shares_for_account, shares_for_local_user,
};
pub use smbconf::{
    ConfError, RenderedBundle, render_bundle, render_smb_conf, write_atomic_0600, write_bundle,
};
pub use validate::{
    AccountSource, EffectiveAccount, Problem, ResolvedAccounts, SharedUserIssue, advisory_notes,
    check_shared_user_compatibility, mask_settings, merge_passwords, normalize_settings,
    resolve_accounts, valid_name, validate_settings,
};

/// Configuration file stem (`smb.json`).
pub const CONFIG_NAME: &str = "smb";

/// External capabilities injected by the assembler (conventions §3.4).
#[derive(Clone)]
pub struct Deps {
    /// Shared file-service users store (reused by WebDAV, FTP, SMB).
    pub shared_users: Arc<FileUsersStore>,
    /// Managed process supervisor & binary resolver (`fg-proc`).
    pub proc: Arc<Proc>,
    /// Open-port registry so intrusion protection recognizes the SMB TCP port.
    pub open_ports: Option<Arc<OpenPorts>>,
    /// Optional password-sync hook (defaults to `smbpasswd -c <smb.conf> -s -a <user>`).
    pub password_sync: Option<PasswordSyncFn>,
    /// Optional user-disconnect hook for password-only updates without restarting `smbd`.
    pub disconnect_user: Option<DisconnectUserFn>,
    /// Optional host/IP hint shown in `GET /api/smb/shares` connection addresses
    /// when `listenIp` is unset.
    pub host_hint: Option<String>,
}

impl Deps {
    /// Builds default dependencies around an existing `FileUsersStore` and `Proc`.
    pub fn new(shared_users: Arc<FileUsersStore>, proc: Arc<Proc>) -> Self {
        Self {
            shared_users,
            proc,
            open_ports: None,
            password_sync: None,
            disconnect_user: None,
            host_hint: None,
        }
    }
}

/// The SMB file sharing module: owns loaded settings, managed `smbd` runtime,
/// and management routes.
pub struct Module {
    runtime: Arc<SmbRuntime>,
    state: Arc<RoutesState>,
}

impl Module {
    /// Loads `smb.json`, registers SMB usage with `deps.shared_users`, and
    /// prepares the runtime and management route state.
    pub fn new(store: Arc<ConfigStore>, deps: Deps) -> Result<Self> {
        let mut settings = match store.load::<Settings>(CONFIG_NAME)? {
            Loaded::Found(s) => s,
            Loaded::Missing => Settings::default(),
        };
        validate::normalize_settings(&mut settings);

        let data_dir = store.data_dir(limits::DATA_DIR_NAME)?;
        let protected_dirs = vec![store.dir().to_path_buf()];

        let runtime = SmbRuntime::new(
            settings.clone(),
            Arc::clone(&deps.shared_users),
            Arc::clone(&deps.proc),
            data_dir,
            protected_dirs,
            deps.open_ports,
            deps.password_sync,
            deps.disconnect_user,
        );

        let settings_lock = Arc::new(RwLock::new(settings));
        let usage_runtime = Arc::clone(&runtime);
        deps.shared_users.register_service(Arc::new(move || {
            let snap = usage_runtime.snapshot();
            let local_usernames: HashSet<String> =
                snap.users.iter().map(|u| u.name.to_lowercase()).collect();
            ServiceUsage {
                kind: ServiceKind::Smb,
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
            host_hint: deps.host_hint,
        });

        Ok(Self { runtime, state })
    }

    /// Mounts `/api/smb/*` routes onto the management router.
    pub fn mount(&self, router: axum::Router) -> axum::Router {
        routes::mount(router, Arc::clone(&self.state))
    }

    /// Returns the SMB runtime handle (status, `apply`, `on_shared_users_changed`, tests).
    pub fn runtime(&self) -> Arc<SmbRuntime> {
        Arc::clone(&self.runtime)
    }

    /// Returns the shared management route state (for tests).
    pub fn routes_state(&self) -> Arc<RoutesState> {
        Arc::clone(&self.state)
    }
}

impl fg_core::module::Module for Module {
    const ID: &'static str = "smb";

    async fn run(self, mut drain: watch::Receiver<bool>) -> Result<()> {
        let initial = self.state.settings.read().await.clone();
        if initial.enable
            && let Err(err) = self.runtime.apply(initial).await
        {
            tracing::warn!(%err, "SMB failed to start on module launch");
        }
        tokio::select! {
            () = std::future::pending::<()>() => {}
            _ = drain.changed() => {
                self.runtime.stop().await;
            }
        }
        Ok(())
    }
}
