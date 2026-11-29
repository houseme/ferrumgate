use std::sync::Arc;

use anyhow::Result;
use axum::{
    Json,
    extract::Path,
    http::{Method, StatusCode},
};
use fg_admin::{ApiError, ApiJson, ApiRouter, SettingsState};
use fg_config::ConfigStore;
use fg_nettools::{DnsDiagnostics, DnsStartError, RecordKind};
use serde::Deserialize;
use serde_json::json;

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

pub(super) fn mount(router: ApiRouter, module: &DnsDiagnostics) -> ApiRouter {
    let run = module.service();
    let list = run.clone();
    let get = run.clone();
    let cancel = run.clone();
    let settings = run.clone();
    router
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
                    .map_err(|error| match error {
                        DnsStartError::Invalid => ApiError::new(StatusCode::BAD_REQUEST, "invalid DNS query name"),
                        DnsStartError::Denied => ApiError::new(StatusCode::FORBIDDEN, "DNS query is denied by target policy"),
                        DnsStartError::Restricted => ApiError::new(StatusCode::FORBIDDEN, "outbound DNS diagnostics are restricted"),
                        DnsStartError::Busy => ApiError::new(StatusCode::TOO_MANY_REQUESTS, "DNS job limit reached"),
                        DnsStartError::Stopped => ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "DNS diagnostics are stopping"),
                    })
            },
        )
        .route(Method::GET, "/api/nettools/tasks", "List recent DNS diagnostic jobs", move || async move {
            Json(json!({"tasks": list.list().iter().map(|job| job.to_json()).collect::<Vec<_>>() }))
        })
        .route(Method::GET, "/api/nettools/tasks/{id}", "Get DNS diagnostic job status", move |Path(id): Path<String>| async move {
            get.get(&id).map(|job| Json(job.to_json())).ok_or_else(job_missing)
        })
        .route(Method::DELETE, "/api/nettools/tasks/{id}", "Cancel or dismiss a DNS diagnostic job", move |Path(id): Path<String>| async move {
            cancel.cancel(&id).then(|| Json(json!({"ok": true}))).ok_or_else(job_missing)
        })
        .route(Method::GET, "/api/nettools/settings", "Show DNS diagnostic limits", move || async move {
            let caps = settings.caps();
            Json(json!({
                "tools": ["dns"],
                "resolverConfigured": true,
                "maxRunning": caps.max_running,
                "maxTasks": caps.max_tasks,
                "maxTaskLines": caps.max_task_lines,
                "queryTimeoutSeconds": fg_nettools::model::limits::DNS_TIMEOUT.as_secs(),
            }))
        })
}

fn job_missing() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "DNS diagnostic job not found")
}
