use std::sync::Arc;

use anyhow::Result;
use axum::{
    Json,
    http::{Method, StatusCode},
    response::IntoResponse as _,
};
use fg_admin::{ApiError, ApiJson, ApiRouter, RouteModels, SettingsState};
use fg_config::ConfigStore;
use fg_netbird::{MODULE_ID, ManagedInstance, NetBirdInventory};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::watch;

pub(super) struct Module {
    inventory: NetBirdInventory,
    managed: Option<Arc<ManagedInstance>>,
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
    managed: Option<Arc<ManagedInstance>>,
) -> ApiRouter {
    let inventory = inventory.clone();
    let mut status = inventory.status();
    status.runtime_available = managed.is_some();
    let pause_instance = managed.clone();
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
                    let sample = instance.status();
                    let pinned = instance.program_pin_configured();
                    let verified = pinned && sample.running && sample.pid.is_some();
                    let mut process = json!(sample);
                    process["paused"] = json!(instance.paused());
                    process["programPinConfigured"] = json!(pinned);
                    process["runningProgramVerified"] = json!(verified);
                    status["instance"] = process;
                }
                Json(status)
            },
        )
        .modeled_route(
            Method::PUT,
            "/api/netbird/instance/pause",
            "Request a temporary pause or resume for the managed NetBird instance",
            RouteModels::default()
                .request::<PauseState>()
                .response::<PauseState>(),
            move |ApiJson(request): ApiJson<PauseState>| async move {
                let instance = pause_instance.ok_or_else(|| {
                    ApiError::new(
                        StatusCode::NOT_FOUND,
                        "managed NetBird instance is unavailable",
                    )
                })?;
                instance.set_paused(request.paused);
                Ok::<_, ApiError>(Json(request))
            },
        )
}

#[derive(Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct PauseState {
    paused: bool,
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
