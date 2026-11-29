use anyhow::Result;
use axum::{
    Json,
    extract::Path,
    http::{Method, StatusCode},
    response::IntoResponse,
};
use fg_admin::{ApiError, ApiRouter, SettingsState};
use fg_config::ConfigStore;
use fg_wol::{ManagedWakeError, ManagedWol};
use serde_json::json;

pub(super) fn prepare(
    store: &ConfigStore,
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
    ManagedWol::configured(store, settings.subscribe())
}

pub(super) fn mount(router: ApiRouter, module: &ManagedWol) -> ApiRouter {
    let devices = module.clone();
    let settings = module.clone();
    let wake = module.clone();
    router
        .route(
            Method::GET,
            "/api/wol/devices",
            "List Wake-on-LAN inventory",
            move || async move { Json(devices.devices()).into_response() },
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
        .route(
            Method::POST,
            "/api/wol/devices/{key}/wake",
            "Wake one configured device",
            move |Path(key): Path<String>| async move {
                wake.wake(&key).await.map(Json).map_err(wake_error)
            },
        )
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
