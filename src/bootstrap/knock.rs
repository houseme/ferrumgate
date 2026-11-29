use std::sync::Arc;

use anyhow::Result;
use axum::{Json, http::Method, response::IntoResponse as _};
use fg_admin::{ApiRouter, SettingsState};
use fg_config::ConfigStore;
use fg_knock::KnockInventory;
use serde_json::json;

pub(super) fn prepare(
    store: &ConfigStore,
    settings: &SettingsState,
    demo: bool,
) -> Result<Option<KnockInventory>> {
    if demo
        || settings
            .snapshot()
            .disabled_modules
            .iter()
            .any(|id| id == "knock")
    {
        return Ok(None);
    }
    KnockInventory::configured(store)
}

pub(super) fn mount(router: ApiRouter, inventory: &KnockInventory) -> ApiRouter {
    let rules = Arc::new(inventory.clone());
    let settings = rules.clone();
    let status = json!({
        "configured": true,
        "readOnly": true,
        "runtimeActive": false,
        "rules": inventory.rules.len(),
        "enabledRules": inventory.rules.iter().filter(|rule| rule.enable).count(),
    });
    router
        .route(
            Method::GET,
            "/api/knock/rules",
            "List configured port authorization rule metadata",
            move || async move { Json(&rules.rules).into_response() },
        )
        .route(
            Method::GET,
            "/api/knock/settings",
            "Get port authorization settings metadata",
            move || async move { Json(&settings.settings).into_response() },
        )
        .route(
            Method::GET,
            "/api/knock/status",
            "Get port authorization inventory status",
            move || async move { Json(status) },
        )
}
