use std::sync::Arc;

use anyhow::Result;
use axum::{Json, http::Method, response::IntoResponse as _};
use fg_admin::{ApiRouter, SettingsState};
use fg_config::ConfigStore;
use fg_easytier::EasyTierInventory;
use serde_json::json;

pub(super) fn prepare(
    store: &ConfigStore,
    settings: &SettingsState,
    demo: bool,
) -> Result<Option<EasyTierInventory>> {
    if demo
        || settings
            .snapshot()
            .disabled_modules
            .iter()
            .any(|id| id == "easytier")
    {
        return Ok(None);
    }
    EasyTierInventory::configured(store)
}

pub(super) fn mount(router: ApiRouter, inventory: &EasyTierInventory) -> ApiRouter {
    let inventory = Arc::new(inventory.clone());
    let instance_count = inventory.instances().len();
    let enabled_count = inventory.enabled_count();
    router
        .route(
            Method::GET,
            "/api/easytier/instances",
            "List EasyTier instance metadata",
            move || async move { Json(inventory.instances()).into_response() },
        )
        .route(
            Method::GET,
            "/api/easytier/status",
            "Get EasyTier inventory status",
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
