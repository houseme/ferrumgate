use std::sync::Arc;

use anyhow::Result;
use axum::{Json, http::Method, response::IntoResponse as _};
use fg_admin::{ApiRouter, SettingsState};
use fg_config::ConfigStore;
use fg_tailscale::TailscaleInventory;
use serde_json::json;

pub(super) fn prepare(
    store: &ConfigStore,
    settings: &SettingsState,
    demo: bool,
) -> Result<Option<TailscaleInventory>> {
    if demo
        || settings
            .snapshot()
            .disabled_modules
            .iter()
            .any(|id| id == "tailscale")
    {
        return Ok(None);
    }
    TailscaleInventory::configured(store)
}

pub(super) fn mount(router: ApiRouter, inventory: &TailscaleInventory) -> ApiRouter {
    let instance_count = inventory.instances().len();
    let enabled_count = inventory.enabled_count();
    let inventory = Arc::new(inventory.clone());
    router
        .route(
            Method::GET,
            "/api/tailscale/instances",
            "List configured Tailscale instance metadata",
            move || async move { Json(inventory.instances()).into_response() },
        )
        .route(
            Method::GET,
            "/api/tailscale/status",
            "Get Tailscale inventory status",
            move || async move {
                Json(json!({
                    "configured": true,
                    "readOnly": true,
                    "runtimeAvailable": false,
                    "instanceCount": instance_count,
                    "enabledCount": enabled_count,
                }))
            },
        )
}
