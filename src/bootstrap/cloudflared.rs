use std::sync::Arc;

use anyhow::Result;
use axum::{Json, http::Method, response::IntoResponse as _};
use fg_admin::{ApiRouter, SettingsState};
use fg_cloudflared::CloudflaredInventory;
use fg_config::ConfigStore;
use serde_json::json;

pub(super) fn prepare(
    store: &ConfigStore,
    settings: &SettingsState,
    demo: bool,
) -> Result<Option<CloudflaredInventory>> {
    if demo
        || settings
            .snapshot()
            .disabled_modules
            .iter()
            .any(|id| id == fg_cloudflared::MODULE_ID)
    {
        return Ok(None);
    }
    CloudflaredInventory::configured(store)
}

pub(super) fn mount(router: ApiRouter, inventory: &CloudflaredInventory) -> ApiRouter {
    let inventory = Arc::new(inventory.clone());
    router
        .route(
            Method::GET,
            "/api/cloudflared/tunnels",
            "List configured Cloudflare Tunnel metadata",
            move || async move { Json(&inventory.tunnels).into_response() },
        )
        .route(
            Method::GET,
            "/api/cloudflared/status",
            "Get Cloudflare Tunnel inventory status",
            || async {
                Json(json!({
                    "configured": true,
                    "readOnly": true,
                    "runtimeActive": false,
                }))
            },
        )
}
