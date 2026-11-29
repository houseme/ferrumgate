use std::sync::Arc;

use anyhow::Result;
use axum::http::Method;
use fg_admin::{ApiRouter, SettingsState};
use fg_config::ConfigStore;
use fg_core::events::EventBus;
use fg_ftp::{Module, routes};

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
            .any(|id| id == "ftp")
    {
        return Ok(None);
    }
    Module::configured(store, events)
}

pub(super) fn mount(router: ApiRouter, module: &Module) -> ApiRouter {
    let settings = module.routes_state();
    let status = settings.clone();
    router
        .route(
            Method::GET,
            "/api/ftp/settings",
            "Get masked FTP settings",
            move || routes::get_settings(settings),
        )
        .route(
            Method::GET,
            "/api/ftp/status",
            "Get FTP listener status",
            move || routes::get_status(status),
        )
}
