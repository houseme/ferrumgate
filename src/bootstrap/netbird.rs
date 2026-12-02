use std::sync::Arc;

use anyhow::Result;
use axum::{Json, http::Method, response::IntoResponse as _};
use fg_admin::{ApiRouter, SettingsState};
use fg_config::ConfigStore;
use fg_netbird::{MODULE_ID, ManagedProcess, NetBirdInventory};
use serde_json::json;
use tokio::sync::watch;

pub(super) struct Module {
    inventory: NetBirdInventory,
    managed: Option<Arc<ManagedProcess>>,
    outbound: watch::Receiver<Arc<fg_core::settings::Settings>>,
}

impl Module {
    pub(super) fn mount(&self, router: ApiRouter) -> ApiRouter {
        mount(router, &self.inventory, self.managed.clone())
    }

    pub(super) async fn run(self, drain: watch::Receiver<bool>) -> Result<()> {
        if let Some(managed) = self.managed {
            managed.run(self.outbound, drain).await?;
        }
        Ok(())
    }
}

pub(super) fn mount(
    router: ApiRouter,
    inventory: &NetBirdInventory,
    managed: Option<Arc<ManagedProcess>>,
) -> ApiRouter {
    let inventory = inventory.clone();
    let mut status = inventory.status();
    status.runtime_available = managed.is_some();
    router
        .route(
            Method::GET,
            "/api/netbird/instances",
            "List the configured NetBird instances",
            move || async move { Json(inventory.instances()).into_response() },
        )
        .route(
            Method::GET,
            "/api/netbird/status",
            "Get NetBird inventory status",
            move || async move {
                let mut status = json!(status);
                if let Some(instance) = managed {
                    status["instance"] = json!(instance.status());
                }
                Json(status)
            },
        )
}

pub(super) fn prepare(
    store: &ConfigStore,
    settings: &SettingsState,
    demo: bool,
) -> Result<Option<Module>> {
    if demo
        || settings
            .snapshot()
            .disabled_modules
            .iter()
            .any(|id| id == MODULE_ID)
    {
        return Ok(None);
    }
    Ok(
        NetBirdInventory::prepare(store)?.map(|(inventory, managed)| Module {
            inventory,
            managed: managed.map(Arc::new),
            outbound: settings.subscribe(),
        }),
    )
}
