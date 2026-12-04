use std::{sync::Arc, time::Duration};

use anyhow::Result;
use axum::{
    Json,
    extract::Path,
    http::{Method, StatusCode},
};
use fg_admin::{ApiError, ApiJson, ApiRouter, RouteModels, SettingsState};
use fg_config::ConfigStore;
use fg_nettools::{
    DiagnosticStartError, DnsDiagnostics, RecordKind, interfaces, model::LoopbackFamily,
};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use tokio::{sync::Semaphore, time::timeout};

const INTERFACE_READ_TIMEOUT: Duration = Duration::from_secs(2);

pub(super) fn prepare(
    store: Arc<ConfigStore>,
    settings: &SettingsState,
    demo: bool,
) -> Result<Option<DnsDiagnostics>> {
    if demo
        || settings
            .snapshot()
            .disabled_modules
            .iter()
            .any(|module| module == "nettools")
    {
        return Ok(None);
    }
    DnsDiagnostics::configured(&store, settings.subscribe())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RunRequest {
    tool: String,
    name: String,
    record: Option<RecordKind>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoopbackPingRequest {
    #[serde(default)]
    family: LoopbackFamily,
}

pub(super) fn mount(router: ApiRouter, module: &DnsDiagnostics) -> ApiRouter {
    let run = module.service();
    let ping = run.clone();
    let list = run.clone();
    let get = run.clone();
    let cancel = run.clone();
    let settings = run.clone();
    let inventory_enabled = run.local_interfaces_enabled();
    let router = router
        .route(
            Method::POST,
            "/api/nettools/run",
            "Run one DNS query using the configured resolver",
            move |ApiJson(request): ApiJson<RunRequest>| async move {
                if request.tool != "dns" {
                    return Err(ApiError::new(StatusCode::BAD_REQUEST, "only the dns tool is available"));
                }
                run.start(&request.name, request.record.unwrap_or(RecordKind::A))
                    .map(|job| Json(job.to_json()))
                    .map_err(|error| start_error(error, "DNS resolver is not configured"))
            },
        )
        .route(Method::GET, "/api/nettools/tasks", "List recent diagnostic jobs", move || async move {
            Json(json!({"tasks": list.list().iter().map(|job| job.to_json()).collect::<Vec<_>>() }))
        })
        .route(Method::GET, "/api/nettools/tasks/{id}", "Get diagnostic job status", move |Path(id): Path<String>| async move {
            get.get(&id).map(|job| Json(job.to_json())).ok_or_else(job_missing)
        })
        .route(Method::DELETE, "/api/nettools/tasks/{id}", "Cancel or dismiss a diagnostic job", move |Path(id): Path<String>| async move {
            cancel.cancel(&id).then(|| Json(json!({"ok": true}))).ok_or_else(job_missing)
        })
        .route(Method::GET, "/api/nettools/settings", "Show diagnostic capabilities and limits", move || async move {
            let caps = settings.caps();
            let resolver = settings.resolver_configured();
            let ping = settings.loopback_ping_enabled();
            let tools = [resolver.then_some("dns"), ping.then_some("ping")]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>();
            Json(json!({
                "tools": tools,
                "resolverConfigured": resolver,
                "maxRunning": caps.max_running,
                "maxTasks": caps.max_tasks,
                "maxTaskLines": caps.max_task_lines,
                "queryTimeoutSeconds": fg_nettools::model::limits::DNS_TIMEOUT.as_secs(),
                "loopbackPingTimeoutSeconds": ping.then_some(fg_nettools::model::limits::PING_TIMEOUT.as_secs()),
                "loopbackPingFamilies": ping.then_some(["ipv4", "ipv6"]),
                "localInterfaces": inventory_enabled,
            }))
        });
    let router = if inventory_enabled {
        let slot = Arc::new(Semaphore::new(1));
        router.modeled_route(
            Method::GET,
            "/api/nettools/interfaces",
            "Read IPv4 and IPv6 addresses assigned to local interfaces",
            RouteModels::default()
                .response::<interfaces::Inventory>()
                .error_response(StatusCode::TOO_MANY_REQUESTS, "Interface inventory is busy")
                .error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Local interface inventory is unavailable",
                ),
            move || read_local_interfaces(slot),
        )
    } else {
        router
    };
    if !ping.loopback_ping_enabled() {
        return router;
    }
    router.route(
        Method::POST,
        "/api/nettools/ping-loopback",
        "Run one unprivileged echo to the selected loopback family",
        move |ApiJson(fields): ApiJson<Map<String, Value>>| async move {
            let request: LoopbackPingRequest = serde_json::from_value(Value::Object(fields))
                .map_err(|_| {
                    ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "loopback ping accepts only an optional ipv4 or ipv6 family",
                    )
                })?;
            ping.start_loopback_ping(request.family)
                .map(|job| Json(job.to_json()))
                .map_err(|error| start_error(error, "loopback ping is disabled"))
        },
    )
}

async fn read_local_interfaces(
    slot: Arc<Semaphore>,
) -> Result<Json<interfaces::Inventory>, ApiError> {
    let permit = slot
        .try_acquire_owned()
        .map_err(|_| ApiError::new(StatusCode::TOO_MANY_REQUESTS, "interface inventory is busy"))?;
    let worker = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        interfaces::read()
    });
    match timeout(INTERFACE_READ_TIMEOUT, worker).await {
        Ok(Ok(Ok(inventory))) => Ok(Json(inventory)),
        Ok(Ok(Err(error))) => {
            tracing::warn!(%error, "could not read local interface inventory");
            Err(interface_inventory_unavailable())
        }
        Ok(Err(_)) | Err(_) => Err(interface_inventory_unavailable()),
    }
}

fn interface_inventory_unavailable() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "local interface inventory is unavailable",
    )
}

fn start_error(error: DiagnosticStartError, unavailable: &'static str) -> ApiError {
    let (status, message) = match error {
        DiagnosticStartError::Invalid => (StatusCode::BAD_REQUEST, "invalid DNS query name"),
        DiagnosticStartError::Denied => (
            StatusCode::FORBIDDEN,
            "diagnostic is denied by target policy",
        ),
        DiagnosticStartError::Restricted => {
            (StatusCode::FORBIDDEN, "outbound diagnostics are restricted")
        }
        DiagnosticStartError::Busy => (
            StatusCode::TOO_MANY_REQUESTS,
            "diagnostic job limit reached",
        ),
        DiagnosticStartError::Stopped => {
            (StatusCode::SERVICE_UNAVAILABLE, "diagnostics are stopping")
        }
        DiagnosticStartError::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, unavailable),
    };
    ApiError::new(status, message)
}

fn job_missing() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "diagnostic job not found")
}
