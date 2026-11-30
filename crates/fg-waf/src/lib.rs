//! WP-55 WAF integration layer (`fg-waf`, optional module, Cargo feature `waf`).
//!
//! Sits on top of [`fg_waf_engine`] and provides:
//! - Instance configuration model (`waf.json`) & pure validation ([`model`], [`mod@validate`])
//! - Bypass rules for admin sessions, trusted authenticated users, and dual-layer markers ([`bypass`])
//! - Request body buffering, `reject` / `partial`, `skipBodyPaths`, and HTTP/2 gRPC streaming bypass ([`buffer`])
//! - WebDAV compatibility mode & `Expect: 100-continue` support ([`webdav_mode`])
//! - SafeLine (t1k) external detector client ([`safeline`])
//! - Built-in representative OWASP CRS v4 catalog ([`crs`])
//! - [`WafProvider`] / [`WafManager`] runtime, hit logs, `waf.blocked` events, and Prometheus `ferrumgate_waf_*` samples ([`provider`])
//! - Axum management routes for instances, SafeLine test, and CRS files ([`routes`])

#![forbid(unsafe_code)]

pub mod buffer;
pub mod bypass;
pub mod crs;
mod inventory;
pub mod model;
pub mod provider;
pub mod routes;
pub mod safeline;
pub mod validate;
pub mod webdav_mode;

use std::sync::Arc;

use anyhow::{Context, Result};
use fg_config::{ConfigStore, Loaded};
use fg_core::{events::EventBus, metrics::Sample};
use tokio::sync::{RwLock, watch};

pub use buffer::{
    AsyncBodyDecision, BodyDecision, BodyPolicy, BodySkipReason, buffer_async_body,
    is_grpc_streaming, prepare_body, should_skip_body_path,
};
pub use bypass::{
    AdminSession, BypassContext, BypassReason, SiteTrustPolicy, VisitorAuth, check_bypass,
};
pub use crs::{CRS_FILES, CRS_VERSION, CrsFile, CrsFileMeta};
pub use inventory::WafInventory;
pub use model::{
    BodyLimitAction, FileConfig, Instance, Mode, RuleSet, RuleSetKind, SafeLine, limits,
};
pub use provider::{
    HitLogEntry, InstanceStatus, LogFilter, RequestOutcome, Verdict, WafManager, WafProvider,
    WafRequest, render_block_body, sanitize_visitor_text, try_compile_instance,
};
pub use routes::{InstanceView, PersistFn, RoutesState, mount};
pub use safeline::{
    AsyncReadWrite, FnTransport, SafeLineClient, SafeLineError, SafeLineRequest,
    SafeLineTestResult, SafeLineTransport, SafeLineVerdict, SystemTransport, t1k,
};
pub use validate::{
    Problem, SafeLineAddr, generate_key, is_valid_key, normalize, normalize_instance, validate,
    validate_instance, validate_safeline,
};

/// Configuration file stem stored in [`ConfigStore`] (`waf.json`).
pub const CONFIG_NAME: &str = "waf";

/// External dependencies injected by the assembler (conventions §3.4).
#[derive(Clone, Default)]
pub struct Deps {
    /// Event bus receiving `fg_core::events::Kind::WafBlocked` events.
    pub events: Option<EventBus>,
    /// Optional custom SafeLine transport (defaults to [`SystemTransport`]).
    pub safeline_transport: Option<Arc<dyn SafeLineTransport>>,
}

/// The WAF module owning the loaded config, [`WafManager`], and management route state.
pub struct Module {
    manager: Arc<WafManager>,
    state: Arc<RoutesState>,
}

impl Module {
    /// Loads `waf.json`, normalizes it, logs any validation issues (non-fatal),
    /// compiles all instances, and prepares the management route state.
    pub fn new(store: Arc<ConfigStore>, deps: Deps) -> Result<Self> {
        let config = match store.load::<FileConfig>(CONFIG_NAME)? {
            Loaded::Found(cfg) => normalize(cfg),
            Loaded::Missing => FileConfig::default(),
        };
        for problem in validate(&config) {
            tracing::warn!(
                field = %problem.field,
                reason = %problem.reason,
                "waf.json has a validation problem; fix it in the management UI"
            );
        }

        let transport = deps
            .safeline_transport
            .unwrap_or_else(|| Arc::new(SystemTransport));
        let manager = Arc::new(WafManager::from_config(&config, deps.events, transport));

        let persist_store = Arc::clone(&store);
        let persist: PersistFn = Arc::new(move |cfg: &FileConfig| {
            persist_store
                .save(CONFIG_NAME, cfg)
                .map(|_| ())
                .with_context(|| format!("save {CONFIG_NAME}.json"))
        });

        let state = Arc::new(RoutesState {
            config: Arc::new(RwLock::new(config)),
            manager: Arc::clone(&manager),
            persist,
        });

        Ok(Self { manager, state })
    }

    /// Mounts `/api/waf/*` management routes onto `router`.
    pub fn mount(&self, router: axum::Router) -> axum::Router {
        routes::mount(router, Arc::clone(&self.state))
    }

    /// Returns the shared [`WafManager`] implementing [`WafProvider`].
    pub fn manager(&self) -> Arc<WafManager> {
        Arc::clone(&self.manager)
    }

    /// Returns a trait-object [`WafProvider`] handle for the web service pipeline.
    pub fn provider(&self) -> Arc<dyn WafProvider> {
        Arc::clone(&self.manager) as Arc<dyn WafProvider>
    }

    /// Exports Prometheus `ferrumgate_waf_*` samples.
    pub fn metrics(&self) -> Vec<Sample> {
        self.manager.samples()
    }
}

impl fg_core::module::Module for Module {
    const ID: &'static str = "waf";

    async fn run(self, mut drain: watch::Receiver<bool>) -> Result<()> {
        // Wait until the assembler signals drain; all hot-path work runs on caller tasks.
        while !*drain.borrow() {
            if drain.changed().await.is_err() {
                break;
            }
        }
        Ok(())
    }
}
