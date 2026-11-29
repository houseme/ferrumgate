use std::sync::Arc;

use anyhow::Result;
use axum::{Json, http::Method, response::IntoResponse as _};
use fg_admin::{ApiRouter, SettingsState};
use fg_config::ConfigStore;
use fg_webterminal::WebTerminalInventory;
use serde_json::json;

pub(super) fn prepare(
    store: &ConfigStore,
    settings: &SettingsState,
    demo: bool,
) -> Result<Option<WebTerminalInventory>> {
    if demo
        || settings
            .snapshot()
            .disabled_modules
            .iter()
            .any(|id| id == "webterminal")
    {
        return Ok(None);
    }
    WebTerminalInventory::configured(store)
}

pub(super) fn mount(router: ApiRouter, inventory: &WebTerminalInventory) -> ApiRouter {
    let connections = Arc::new(inventory.clone());
    let credentials = connections.clone();
    let settings = connections.clone();
    router
        .route(
            Method::GET,
            "/api/webterminal/connections",
            "List configured terminal targets",
            move || async move { Json(&connections.connections).into_response() },
        )
        .route(
            Method::GET,
            "/api/webterminal/credentials",
            "List terminal credential preset metadata",
            move || async move { Json(&credentials.credentials).into_response() },
        )
        .route(
            Method::GET,
            "/api/webterminal/settings",
            "Get Web Terminal settings",
            move || async move { Json(&settings.settings).into_response() },
        )
        .route(
            Method::GET,
            "/api/webterminal/status",
            "Get Web Terminal inventory status",
            || async {
                Json(json!({
                    "configured": true,
                    "readOnly": true,
                    "sessionsAvailable": false,
                }))
            },
        )
}
