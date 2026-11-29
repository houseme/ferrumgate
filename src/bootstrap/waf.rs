use std::sync::Arc;

use anyhow::Result;
use axum::{Json, http::Method, response::IntoResponse as _};
use fg_admin::{ApiRouter, SettingsState};
use fg_config::ConfigStore;
use fg_waf::WafInventory;
use serde_json::json;

pub(super) fn prepare(
    store: &ConfigStore,
    settings: &SettingsState,
    demo: bool,
) -> Result<Option<WafInventory>> {
    if demo
        || settings
            .snapshot()
            .disabled_modules
            .iter()
            .any(|id| id == "waf")
    {
        return Ok(None);
    }
    WafInventory::configured(store)
}

pub(super) fn mount(router: ApiRouter, inventory: &WafInventory) -> ApiRouter {
    let instance_count = inventory.instances.len();
    let instances = Arc::new(inventory.clone());
    router
        .route(
            Method::GET,
            "/api/waf/instances",
            "List configured WAF instance metadata",
            move || async move { Json(&instances.instances).into_response() },
        )
        .route(
            Method::GET,
            "/api/waf/status",
            "Get WAF inventory status",
            move || async move {
                Json(json!({
                    "configured": true,
                    "instanceCount": instance_count,
                    "readOnly": true,
                    "enforcementAvailable": false,
                    "externalProviderAvailable": false,
                }))
            },
        )
        .route(
            Method::GET,
            "/api/waf/crs",
            "List built-in WAF rule catalog metadata",
            || async {
                Json(json!({
                    "version": fg_waf::CRS_VERSION,
                    "files": fg_waf::crs::list_files(),
                }))
            },
        )
}
