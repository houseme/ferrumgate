//! System-level routes: status, build information, module states and the
//! public address lookup.

mod diagnostics;
mod history;
mod info;
pub mod metrics;
pub mod onboarding;
pub mod probe;
pub mod publicip;
pub mod selfcheck;
mod status;
pub mod storage;

use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

use crate::{ApiRouter, ListenerBatchChecks};
use fg_core::{registry::CATALOG, settings::Settings, sysstat::Procfs};

/// Inputs for the system routes: configuration directory, module
/// resolution, process start time and the effective settings snapshot.
pub struct SystemRoutes {
    pub config_dir: PathBuf,
    pub modules: Arc<(fg_core::registry::Registry, fg_core::registry::Enabled)>,
    pub started_at: SystemTime,
    pub settings: Arc<Settings>,
    /// Performs the public address lookups; production callers pass the
    /// default URL-based implementation, tests stub it.
    pub public_ip: publicip::Lookup,
    /// Performs one HEAD request for the probe; the host crate owns TLS.
    pub probe_head: probe::HeadLookup,
    /// Samples an explicitly configured time reference during self-check.
    pub clock: Option<selfcheck::ClockLookup>,
    /// Read-only findings from mounted modules.
    pub module_selfchecks: Option<selfcheck::ModuleSelfchecks>,
    /// Configuration storage for onboarding state.
    pub onboarding_store: Arc<fg_config::ConfigStore>,
    /// The batch-apply hold shared with the modules.
    pub hold: Arc<fg_core::apply_hold::ApplyHold>,
    /// The management listener this process started with.
    pub admin_listen: SocketAddr,
    /// Whether the administrator configured an external browser origin.
    pub external_admin_origin: bool,
    /// L4 hop registrations for access-path tracing.
    pub hops: Arc<fg_core::access_path::HopRegistry>,
    /// Signing key for Web-service path headers.
    pub signing_key: Arc<Vec<u8>>,
    /// Accounts behind the confirmation session checks.
    pub accounts: Arc<fg_auth::AccountManager>,
}

/// The immutable snapshot behind the status and info responses.
pub struct SummarySource {
    pub config_dir: PathBuf,
    pub modules: Arc<(fg_core::registry::Registry, fg_core::registry::Enabled)>,
    pub started_at: SystemTime,
    pub proc_rss_bytes: u64,
    pub settings: Arc<Settings>,
}

impl SystemRoutes {
    /// Wires `GET /api/status` and `GET /api/system/info`, both scoped to
    /// `status:read`. Call before `finish`.
    pub fn register(self, router: ApiRouter) -> ApiRouter {
        let uptime = Uptime {
            start: Instant::now(),
            offset: self.started_at.elapsed().unwrap_or_default(),
        };
        self.register_with_uptime(router, uptime, ListenerBatchChecks::default(), None)
    }

    /// Registers the routes with the host's monotonic process start.
    /// `started_at` remains the wall-clock timestamp shown to operators.
    pub fn register_from_start(
        self,
        router: ApiRouter,
        start: Instant,
        listener_batch_checks: ListenerBatchChecks,
    ) -> ApiRouter {
        self.register_from_start_with_metrics(router, start, listener_batch_checks, None)
    }

    /// Registers optional live module samples on the protected metrics route.
    pub fn register_from_start_with_metrics(
        self,
        router: ApiRouter,
        start: Instant,
        listener_batch_checks: ListenerBatchChecks,
        module_samples: Option<metrics::ModuleSamples>,
    ) -> ApiRouter {
        self.register_with_uptime(
            router,
            Uptime {
                start,
                offset: Duration::ZERO,
            },
            listener_batch_checks,
            module_samples,
        )
    }

    fn register_with_uptime(
        self,
        router: ApiRouter,
        uptime: Uptime,
        listener_batch_checks: ListenerBatchChecks,
        module_samples: Option<metrics::ModuleSamples>,
    ) -> ApiRouter {
        let source = Arc::new(SummarySource {
            proc_rss_bytes: <Procfs as fg_core::sysstat::Sysstat>::proc(&Procfs).rss_bytes,
            config_dir: self.config_dir.clone(),
            modules: self.modules,
            started_at: self.started_at,
            settings: self.settings,
        });
        let public_ip = publicip::PublicIpCache::new(self.public_ip);
        let onboarding_store = self.onboarding_store;
        let router = probe::mount(router, self.probe_head);
        let router = selfcheck::mount(router, self.clock, self.module_selfchecks);
        let external_logs = PathBuf::from(&source.settings.log_dir);
        let external_logs = (!source.settings.disable_log_persist && external_logs.is_absolute())
            .then_some(external_logs);
        let router = storage::mount(router, source.config_dir.clone(), external_logs);
        let router = onboarding::mount(router, onboarding_store.clone(), self.accounts.clone());
        let router = metrics::mount(router, uptime, module_samples);
        let router = diagnostics::mount(router, source.clone(), onboarding_store.clone(), uptime);
        let router = history::mount(router, onboarding_store.clone());
        let confirm = crate::confirm::ConfirmState {
            store: onboarding_store.clone(),
            accounts: self.accounts,
        };
        let router = crate::confirm::mount(
            router,
            confirm.clone(),
            self.admin_listen,
            self.external_admin_origin,
        );
        let router = crate::changeset::mount(
            router,
            Arc::new(crate::changeset::ChangesetState {
                hold: self.hold,
                confirm,
                admin_listen: self.admin_listen,
                settings: source.settings.clone(),
                hops: self.hops,
                signing_key: self.signing_key,
                listener_batch_checks,
            }),
        );
        public_ip.mount(info::mount(status::mount(router, &source, uptime), &source))
    }
}

#[derive(Clone, Copy)]
struct Uptime {
    start: Instant,
    offset: Duration,
}

impl Uptime {
    fn seconds(self) -> u64 {
        self.offset.saturating_add(self.start.elapsed()).as_secs()
    }
}

impl SummarySource {
    pub fn module_states(&self) -> Vec<ModuleState> {
        let (registry, enabled) = &*self.modules;
        CATALOG
            .iter()
            .map(|entry| ModuleState {
                id: entry.id,
                group: entry.group,
                status: match registry.status(enabled, entry.id) {
                    Some(fg_core::registry::Status::Enabled) => "enabled",
                    Some(fg_core::registry::Status::Disabled) => "disabled",
                    _ => "absent",
                },
            })
            .collect()
    }
}

#[derive(Serialize, schemars::JsonSchema)]
pub struct ModuleState {
    pub id: &'static str,
    pub group: &'static str,
    pub status: &'static str,
}

use serde::Serialize;
