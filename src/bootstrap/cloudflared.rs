use std::sync::Arc;

use anyhow::Result;
use axum::{Json, http::Method, response::IntoResponse as _};
use fg_admin::{ApiRouter, SettingsState};
use fg_cloudflared::{CloudflaredInventory, ManagedConnector};
use fg_config::ConfigStore;
use serde_json::json;
use tokio::sync::watch;

pub(super) struct Module {
    inventory: CloudflaredInventory,
    managed: Option<Arc<ManagedConnector>>,
    outbound: watch::Receiver<Arc<fg_core::settings::Settings>>,
}

impl Module {
    pub(super) fn mount(&self, router: ApiRouter) -> ApiRouter {
        mount(router, &self.inventory, self.managed.clone())
    }

    pub(super) async fn run(self, drain: watch::Receiver<bool>) -> Result<()> {
        if let Some(connector) = self.managed {
            connector.run(self.outbound, drain).await?;
        }
        Ok(())
    }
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
            .any(|id| id == fg_cloudflared::MODULE_ID)
    {
        return Ok(None);
    }
    Ok(
        CloudflaredInventory::prepare(store)?.map(|(inventory, managed)| Module {
            inventory,
            managed: managed.map(Arc::new),
            outbound: settings.subscribe(),
        }),
    )
}

pub(super) fn mount(
    router: ApiRouter,
    inventory: &CloudflaredInventory,
    managed: Option<Arc<ManagedConnector>>,
) -> ApiRouter {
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
            move || async move {
                let mut status = json!({
                    "configured": true,
                    "readOnly": true,
                    "runtimeActive": false,
                });
                if let Some(connector) = managed {
                    let state = connector.status();
                    status["runtimeActive"] = json!(state.process.running);
                    status["connector"] = json!(state);
                }
                Json(status)
            },
        )
}
