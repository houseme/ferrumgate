use std::sync::Arc;

use anyhow::Result;
use axum::{
    Json,
    extract::{FromRequest, Request},
    http::{Method, StatusCode},
    response::IntoResponse as _,
};
use fg_admin::{ApiError, ApiJson, ApiRouter, SettingsState};
use fg_config::ConfigStore;
use fg_frp::{
    FrpInventory, ManagedClients,
    import::{PreviewError, preview_metadata},
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::{Semaphore, watch};

const MAX_PREVIEW_UPLOAD: u64 = 1 << 20;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PreviewRequest {
    content: String,
}

pub(super) struct Module {
    inventory: FrpInventory,
    managed: Option<Arc<ManagedClients>>,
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
            .any(|id| id == "frp")
    {
        return Ok(None);
    }
    Ok(
        FrpInventory::prepare(store)?.map(|(inventory, managed)| Module {
            inventory,
            managed: managed.map(Arc::new),
            outbound: settings.subscribe(),
        }),
    )
}

pub(super) fn mount(
    router: ApiRouter,
    inventory: &FrpInventory,
    runtime: Option<Arc<ManagedClients>>,
) -> ApiRouter {
    let clients = Arc::new(inventory.clone());
    let servers = clients.clone();
    let proxies = clients.clone();
    let settings = clients.clone();
    let import_worker = Arc::new(Semaphore::new(1));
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
        .upload_route(
            Method::POST,
            "/api/frp/import",
            "Preview an offline frp configuration import",
            MAX_PREVIEW_UPLOAD,
            move |request: Request| preview(import_worker, request),
        )
        .route(
            Method::GET,
            "/api/frp/status",
            "Get frp inventory status",
            move || async move {
                let mut status = json!({
                    "configured": true, "readOnly": true, "runtimeAvailable": runtime.is_some()
                });
                if let Some(runtime) = runtime {
                    let instances = runtime.status().await;
                    for (kind, field, count) in [
                        ("frpc", "clients", "runningClients"),
                        ("frps", "servers", "runningServers"),
                    ] {
                        let entries = instances.iter().filter(|instance| instance.kind == kind);
                        status[count] =
                            json!(entries.clone().filter(|instance| instance.running).count());
                        status[field] = json!(entries.map(|instance| json!({
                            "key": instance.key, "running": instance.running, "pid": instance.pid,
                            "restarts": instance.restarts
                        })).collect::<Vec<_>>());
                    }
                }
                Json(status)
            },
        )
}

async fn preview(worker: Arc<Semaphore>, request: Request) -> Result<Json<Value>, ApiError> {
    let permit = worker.try_acquire_owned().map_err(|_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "frp import preview is busy",
        )
    })?;
    let ApiJson(PreviewRequest { content }) = ApiJson::from_request(request, &()).await?;
    let metadata = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        preview_metadata(&content)
    })
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "frp import preview failed",
        )
    })?
    .map_err(|error| match error {
        PreviewError::Limit => ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "frp import preview exceeds the content or entry limit",
        ),
        PreviewError::Invalid => ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid or unrecognized frp configuration",
        ),
    })?;
    Ok(Json(metadata))
}
