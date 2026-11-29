use std::sync::Arc;

use anyhow::Result;
use axum::{Json, http::Method};
use fg_admin::{ApiRouter, SettingsState};
use fg_config::ConfigStore;
use fg_protoroute::{Module, routes::rule_views};

pub(super) fn prepare(
    store: Arc<ConfigStore>,
    settings: &SettingsState,
    demo: bool,
) -> Result<Option<Module>> {
    if demo
        || settings
            .snapshot()
            .disabled_modules
            .iter()
            .any(|id| id == "protoroute")
    {
        return Ok(None);
    }
    Module::configured(store)
}

pub(super) fn mount(router: ApiRouter, module: &Module) -> ApiRouter {
    let rules = module.manager();
    let settings = module.manager();
    router
        .route(
            Method::GET,
            "/api/protoroute/rules",
            "List protocol routing rules and runtime status",
            move || async move { Json(rule_views(&rules).await) },
        )
        .route(
            Method::GET,
            "/api/protoroute/settings",
            "Get protocol routing settings",
            move || async move { Json(settings.config().await.settings) },
        )
}
