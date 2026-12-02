//! WP-42 STUN 穿透（可选模块，feature `stun`）：`stun.json` 的模型与校验、
//! RFC 5389 最小子集的 STUN 客户端、映射保持运行时与管理接口。模块布局与
//! 分层遵循 `docs/plan/00-conventions.md` §2，行为细节见
//! `docs/plan/WP-42-stun.md`。
//!
//! 装配方式（根包统一接线，本包不进 REGISTRY/bootstrap）：
//!
//! ```ignore
//! let module = fg_stun::Module::new(store, fg_stun::Deps {
//!     events: Some(event_bus),                    // stun.changed 事件
//!     fw_open: Some(fg_net::fwopen::Group::new("stun")), // 自动放行（可选）
//! })?;
//! let router = module.mount(router);              // 挂到管理路由（/api/stun/…）
//! registry.spawn(module, drain);                  // Module::run 跑映射保持循环
//! ```
//!
//! 发现的公网地址经 [`Runtime::snapshot`] 以只读快照发布，供 L4 /
//! protoroute（WP-36/WP-35）消费；规则循环同时维护 UPnP IGD /
//! NAT-PMP 网关映射（[`upnp`]，多层 NAT 时只保留通道端口）、在映射
//! 学习/变化时触发 Webhook 与脚本通知（[`notify`]），并以
//! [`StunCheck`] 暴露自检。内置转发（`disableForward` 关闭时的
//! targetAddresses 管道）依赖 WP-36 的 L4 数据面，待其落地后接入。

#![forbid(unsafe_code)]

pub mod channel;
mod forward;
pub mod model;
pub mod notify;
pub mod routes;
pub mod runtime;
pub mod selfcheck;
pub mod stun;
pub mod upnp;
pub mod validate;

use std::sync::Arc;

use anyhow::{Context, Result};
use fg_config::{ConfigStore, Loaded};
use fg_core::events::EventBus;
use tokio::sync::{RwLock as AsyncRwLock, watch};

pub use channel::{Action, Channel, ChannelState, Timings, Transition};
pub use model::{Bind, BindMode, FileConfig, Proto, Rule, Settings, WebhookConfig};
pub use notify::Notification;
pub use routes::{PersistFn, RoutesState, RuleView, StatusView, mount};
pub use runtime::{EntryStatus, Runtime, RuntimeSnapshot};
pub use selfcheck::StunCheck;
pub use validate::{Problem, normalize, validate};

/// The module's configuration file (`stun.json`).
pub const CONFIG_NAME: &str = "stun";

/// External capabilities the module needs, injected by the assembler
/// (conventions §3.4). Absent providers degrade gracefully: without the
/// event bus no `stun.changed` is published, without the firewall group
/// auto-firewall registrations are skipped.
#[derive(Clone, Default)]
pub struct Deps {
    /// Event bus for `stun.changed` publications (consumed by DDNS,
    /// WP-40).
    pub events: Option<EventBus>,
    /// Firewall opening group (WP-37); the runtime registers the channel
    /// port of rules with `autoFirewall` through it.
    pub fw_open: Option<Arc<fg_net::fwopen::Group>>,
}

/// The STUN module: owns the loaded config, the mapping runtime and the
/// routes. The assembler calls [`Module::mount`] before running it.
pub struct Module {
    runtime: Arc<Runtime>,
    state: Arc<RoutesState>,
    outbound: Option<watch::Receiver<Arc<fg_core::settings::Settings>>>,
}

impl Module {
    /// Loads `stun.json`, normalizes it (problems are logged, not fatal)
    /// and prepares the runtime plus route state.
    pub fn new(store: Arc<ConfigStore>, deps: Deps) -> Result<Self> {
        let config = match store.load::<FileConfig>(CONFIG_NAME)? {
            Loaded::Found(config) => normalize(config),
            Loaded::Missing => FileConfig::default(),
        };
        Ok(Self::from_config(store, deps, config, None))
    }

    /// Prepares explicit directory channels controlled by the live outbound policy.
    pub fn configured(
        store: Arc<ConfigStore>,
        events: EventBus,
        outbound: watch::Receiver<Arc<fg_core::settings::Settings>>,
    ) -> Result<Option<Self>> {
        let Loaded::Found(config) = store.load::<FileConfig>(CONFIG_NAME)? else {
            return Ok(None);
        };
        let config = validate::normalize_managed(config)?;
        let requested = config.settings.enable
            && config
                .rules
                .iter()
                .any(|rule| rule.enable && rule.auto_firewall);
        let fw_open = match fg_net::fwopen::Group::scoped(store.dir(), "stun", requested) {
            Ok(group) => group,
            Err(error) => {
                tracing::warn!(%error, "could not acquire the STUN firewall opening scope");
                None
            }
        };
        Ok(Some(Self::from_config(
            store,
            Deps {
                events: Some(events),
                fw_open,
            },
            config,
            Some(outbound),
        )))
    }

    fn from_config(
        store: Arc<ConfigStore>,
        deps: Deps,
        config: FileConfig,
        outbound: Option<watch::Receiver<Arc<fg_core::settings::Settings>>>,
    ) -> Self {
        for problem in validate(&config) {
            tracing::warn!(
                module = "stun",
                field = %problem.field,
                reason = %problem.reason,
                "stun.json has a problem; fix it in the management UI"
            );
        }
        let config = Arc::new(AsyncRwLock::new(config));
        let mut runtime = Runtime::new(config.clone(), deps.events, deps.fw_open);
        if outbound.is_some() {
            runtime = runtime.for_directory();
        }
        let runtime = Arc::new(runtime);
        let persist_store = Arc::clone(&store);
        let persist: PersistFn = Arc::new(move |config: &FileConfig| {
            persist_store
                .save(CONFIG_NAME, config)
                .map(|_| ())
                .with_context(|| format!("save {CONFIG_NAME}.json"))
        });
        let on_change = runtime.on_change_handle();
        let state = Arc::new(RoutesState {
            config,
            on_change,
            persist,
            runtime: Arc::clone(&runtime),
        });
        Self {
            runtime,
            state,
            outbound,
        }
    }

    /// Adds the management routes (`/api/stun/…`) to the assembler's
    /// router. Authentication is applied by the surrounding management
    /// router (permission domain `stun`).
    pub fn mount(&self, router: axum::Router) -> axum::Router {
        if self.outbound.is_some() {
            return router;
        }
        routes::mount(router, Arc::clone(&self.state))
    }

    /// Returns the state used by the protected read-only management routes.
    pub fn routes_state(&self) -> Arc<RoutesState> {
        Arc::clone(&self.state)
    }

    /// The runtime handle (snapshot / metrics / restart from other
    /// tooling, tests).
    pub fn runtime(&self) -> Arc<Runtime> {
        Arc::clone(&self.runtime)
    }
}

impl fg_core::module::Module for Module {
    const ID: &'static str = "stun";

    async fn run(self, drain: watch::Receiver<bool>) -> Result<()> {
        self.runtime.run_with_policy(drain, self.outbound).await
    }
}
