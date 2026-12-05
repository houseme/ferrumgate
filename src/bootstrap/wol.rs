use std::sync::Arc;

use anyhow::Result;
use axum::{
    Json,
    body::Bytes,
    extract::{Path, RawQuery},
    http::{HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use fg_admin::{ApiError, ApiJson, ApiRouter, SettingsState};
use fg_config::ConfigStore;
use fg_wol::{ManagedWakeError, ManagedWol};
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupRequest {
    keys: Vec<String>,
    group: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RenameRequest {
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RemarkRequest {
    remark: String,
}

pub(super) fn prepare(
    store: &Arc<ConfigStore>,
    settings: &SettingsState,
    demo: bool,
) -> Result<Option<ManagedWol>> {
    if demo
        || settings
            .snapshot()
            .disabled_modules
            .iter()
            .any(|module| module == "wol")
    {
        return Ok(None);
    }
    ManagedWol::configured(store.clone(), settings.subscribe())
}

pub(super) fn mount(router: ApiRouter, module: &ManagedWol) -> ApiRouter {
    let devices = module.clone();
    let settings = module.clone();
    let readiness = module.clone();
    let reachability = module.clone();
    let wake = module.clone();
    let edit = module.clone();
    let rename = module.clone();
    let remark = module.clone();
    router
        .route(
            Method::GET,
            "/api/wol/devices",
            "List Wake-on-LAN inventory",
            move || async move { Json(devices.devices()).into_response() },
        )
        .route(
            Method::GET,
            "/api/wol/devices/{key}/readiness",
            "Show Wake-on-LAN device readiness",
            move |Path(key): Path<String>| async move {
                let result = readiness.wake_readiness(&key).map_err(wake_error)?;
                Ok::<_, ApiError>(
                    ([(header::CACHE_CONTROL, "no-store")], Json(result)).into_response(),
                )
            },
        )
        .route(
            Method::GET,
            "/api/wol/settings",
            "Show Wake-on-LAN capabilities",
            move || async move {
                Json(json!({
                    "enable": true,
                    "manualWakeOnly": true,
                    "outboundRestricted": settings.outbound_restricted(),
                }))
            },
        )
        .upload_route(
            Method::POST,
            "/api/wol/devices/{key}/status",
            "Check one configured Wake-on-LAN endpoint",
            1,
            move |Path(key): Path<String>, RawQuery(query): RawQuery, body: Bytes| async move {
                if query.is_some_and(|query| !query.is_empty()) || !body.is_empty() {
                    return Err(ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "Wake-on-LAN status accepts only a device key",
                    ));
                }
                let result = reachability
                    .check_reachability(&key)
                    .await
                    .map_err(wake_error)?;
                Ok::<_, ApiError>(Json(result).into_response())
            },
        )
        .route(
            Method::PUT,
            "/api/wol/devices-group",
            "Stage Wake-on-LAN device groups",
            move |ApiJson(request): ApiJson<GroupRequest>| async move {
                let result = edit.group_devices(request.keys, request.group).await?;
                let restart = result.changed;
                let mut response = Json(result).into_response();
                if restart {
                    response.headers_mut().insert(
                        "x-ferrumgate-activation",
                        HeaderValue::from_static("restart"),
                    );
                }
                Ok::<_, fg_wol::routes::ApiError>(response)
            },
        )
        .upload_route(
            Method::PUT,
            "/api/wol/devices/{key}/name",
            "Stage a Wake-on-LAN device display name",
            1024,
            move |Path(key): Path<String>, ApiJson(request): ApiJson<RenameRequest>| async move {
                let changed = rename.rename_device(key, request.name).await?;
                Ok::<_, fg_wol::routes::ApiError>(staged_edit_response(changed))
            },
        )
        .upload_route(
            Method::PUT,
            "/api/wol/devices/{key}/remark",
            "Stage a Wake-on-LAN device display remark",
            4096,
            move |Path(key): Path<String>, ApiJson(request): ApiJson<RemarkRequest>| async move {
                let changed = remark.remark_device(key, request.remark).await?;
                Ok::<_, fg_wol::routes::ApiError>(staged_edit_response(changed))
            },
        )
        .route(
            Method::POST,
            "/api/wol/devices/{key}/wake",
            "Wake one configured device",
            move |Path(key): Path<String>| async move {
                wake.wake(&key).await.map(Json).map_err(wake_error)
            },
        )
}

fn staged_edit_response(changed: bool) -> Response {
    let mut response = Json(json!({"ok": true})).into_response();
    if changed {
        response.headers_mut().insert(
            "x-ferrumgate-activation",
            HeaderValue::from_static("restart"),
        );
    }
    response
}

fn wake_error(error: ManagedWakeError) -> ApiError {
    let (status, message) = match error {
        ManagedWakeError::Missing => (StatusCode::NOT_FOUND, "Wake-on-LAN device not found"),
        ManagedWakeError::Unavailable => (
            StatusCode::CONFLICT,
            "Wake-on-LAN requires an enabled device with explicit unicast targets",
        ),
        ManagedWakeError::Restricted => {
            (StatusCode::FORBIDDEN, "outbound Wake-on-LAN is restricted")
        }
        ManagedWakeError::Busy => (
            StatusCode::TOO_MANY_REQUESTS,
            "a Wake-on-LAN request is already running",
        ),
        ManagedWakeError::TimedOut => {
            (StatusCode::GATEWAY_TIMEOUT, "Wake-on-LAN request timed out")
        }
        ManagedWakeError::SendFailed => (
            StatusCode::BAD_GATEWAY,
            "could not send Wake-on-LAN packets",
        ),
    };
    ApiError::new(status, message)
}
