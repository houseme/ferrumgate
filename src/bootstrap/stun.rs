use std::sync::Arc;

use anyhow::Result;
use axum::http::Method;
use fg_admin::{ApiRouter, SettingsState};
use fg_config::ConfigStore;
use fg_core::events::EventBus;
use fg_stun::{Module, routes};

pub(super) fn prepare(
    store: Arc<ConfigStore>,
    settings: &SettingsState,
    events: EventBus,
    demo: bool,
) -> Result<Option<Module>> {
    if demo
        || settings
            .snapshot()
            .disabled_modules
            .iter()
            .any(|id| id == "stun")
    {
        return Ok(None);
    }
    Module::configured(store, events, settings.subscribe())
}

pub(super) fn mount(router: ApiRouter, module: &Module) -> ApiRouter {
    let settings = module.routes_state();
    let rules = settings.clone();
    router
        .route(
            Method::GET,
            "/api/stun/settings",
            "Get STUN mapping settings",
            move || routes::managed_settings(settings),
        )
        .route(
            Method::GET,
            "/api/stun/rules",
            "List STUN rules and channel status",
            move || routes::managed_rules(rules),
        )
}

#[cfg(feature = "mod-ddns")]
pub(super) fn ddns_lookup(module: &Module) -> fg_ddns::StunLookup {
    use fg_ddns::{StunPart, StunValue};

    let runtime = module.runtime();
    Arc::new(move |rule, part| {
        let endpoint = runtime.mapped_endpoint(rule)?;
        Some(match part {
            StunPart::Port => StunValue::Port(endpoint.port()),
            StunPart::Ip => StunValue::Ip(endpoint.ip()),
            StunPart::Addr => StunValue::Addr(endpoint.to_string()),
        })
    })
}
