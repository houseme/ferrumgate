use anyhow::Result;
use axum::{Json, http::Method, response::IntoResponse as _};
use fg_admin::{ApiRouter, SettingsState};
use fg_config::ConfigStore;
use fg_netbird::{MODULE_ID, NetBirdInventory};

pub(super) fn prepare(
    store: &ConfigStore,
    settings: &SettingsState,
    demo: bool,
) -> Result<Option<NetBirdInventory>> {
    if demo
        || settings
            .snapshot()
            .disabled_modules
            .iter()
            .any(|id| id == MODULE_ID)
    {
        return Ok(None);
    }
    NetBirdInventory::configured(store)
}

pub(super) fn mount(router: ApiRouter, inventory: &NetBirdInventory) -> ApiRouter {
    let instances = inventory.clone();
    let status = inventory.clone();
    router
        .route(
            Method::GET,
            "/api/netbird/instances",
            "List the configured NetBird instances",
            move || async move { Json(instances.instances()).into_response() },
        )
        .route(
            Method::GET,
            "/api/netbird/status",
            "Get NetBird inventory status",
            move || async move { Json(status.status()) },
        )
}
