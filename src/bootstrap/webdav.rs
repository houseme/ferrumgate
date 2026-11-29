use std::sync::Arc;

use anyhow::Result;
use axum::http::Method;
use fg_admin::{ApiRouter, SettingsState};
use fg_config::ConfigStore;
use fg_core::events::EventBus;
use fg_webdav::{Module, routes};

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
            .any(|id| id == "webdav")
    {
        return Ok(None);
    }
    Module::configured(store, events)
}

pub(super) fn mount(router: ApiRouter, module: &Module) -> ApiRouter {
    let settings = module.routes_state();
    let status = settings.clone();
    let users = settings.shared_users.clone();
    router
        .route(
            Method::GET,
            "/api/webdav/settings",
            "Get masked WebDAV settings",
            move || routes::get_settings(settings),
        )
        .route(
            Method::GET,
            "/api/webdav/status",
            "Get WebDAV listener status",
            move || routes::get_status(status),
        )
        .route(
            Method::GET,
            "/api/fileusers",
            "List shared file service users",
            move || routes::get_fileusers(users),
        )
}
