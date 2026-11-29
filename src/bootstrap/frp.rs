use std::sync::Arc;

use anyhow::Result;
use axum::{Json, http::Method, response::IntoResponse as _};
use fg_admin::{ApiRouter, SettingsState};
use fg_config::ConfigStore;
use fg_frp::FrpInventory;
use serde_json::json;

pub(super) fn prepare(
    store: &ConfigStore,
    settings: &SettingsState,
    demo: bool,
) -> Result<Option<FrpInventory>> {
    if demo
        || settings
            .snapshot()
            .disabled_modules
            .iter()
            .any(|id| id == "frp")
    {
        return Ok(None);
    }
    FrpInventory::configured(store)
}

pub(super) fn mount(router: ApiRouter, inventory: &FrpInventory) -> ApiRouter {
    let clients = Arc::new(inventory.clone());
    let servers = clients.clone();
    let proxies = clients.clone();
    let settings = clients.clone();
    router
        .route(
            Method::GET,
            "/api/frp/clients",
            "List configured frp clients",
            move || async move { Json(&clients.clients).into_response() },
        )
        .route(
            Method::GET,
            "/api/frp/servers",
            "List configured frp servers",
            move || async move { Json(&servers.servers).into_response() },
        )
        .route(
            Method::GET,
            "/api/frp/proxies",
            "List configured frp proxies",
            move || async move { Json(&proxies.proxies).into_response() },
        )
        .route(
            Method::GET,
            "/api/frp/settings",
            "Get frp settings metadata",
            move || async move { Json(&settings.settings).into_response() },
        )
        .route(
            Method::GET,
            "/api/frp/status",
            "Get frp inventory status",
            || async {
                Json(json!({"configured": true, "readOnly": true, "runtimeAvailable": false}))
            },
        )
}
