use std::sync::Arc;

use anyhow::Result;
use axum::http::Method;
use fg_admin::{ApiRouter, SettingsState};
use fg_config::ConfigStore;
use fg_core::events::EventBus;
use fg_smb::{Module, routes};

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
            .any(|id| id == "smb")
    {
        return Ok(None);
    }
    Module::configured(store, events)
}

pub(super) fn mount(router: ApiRouter, module: &Module) -> ApiRouter {
    let settings = module.routes_state();
    let status = module.runtime();
    router
        .route(
            Method::GET,
            "/api/smb/settings",
            "Get masked SMB settings",
            move || routes::managed_settings(settings),
        )
        .route(
            Method::GET,
            "/api/smb/status",
            "Get managed SMB supervisor status",
            move || async move { routes::managed_status(&status) },
        )
}
