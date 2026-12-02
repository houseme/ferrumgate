use std::{sync::Arc, time::Duration};

use super::{
    ACTIVATION, CONFIG, ConfigChange, WebAdmin, busy, candidate_error, edit_config_with_snapshot,
    internal, preview_header, preview_mac, receipt,
};
use axum::{
    Extension, Json,
    extract::Path,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::IntoResponse,
};
use fg_admin::{
    ApiError, ApiJson, ApiRouter, RouteModels, WEB_LISTENER_PREVIEW,
    access::listener::TcpAcceptedAt,
    confirm::{CONFIRM_HEADER, confirmation_requested},
};
use fg_core::access_path::PathRisk;
use fg_gateway::web::{FileConfig, model::ListenerBind, routes};
use hmac::Mac;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

const PORT_PATH: &str = "/api/webservice/listeners/{key}/port";
const PREVIEW_PATH: &str = "/api/webservice/listeners/{key}/port/preview";
const PORT_PREVIEW_DOMAIN: &[u8] = b"ferrumgate:web-primary-port:v1\0";
const MAX_BODY: u64 = 1024;

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct PortChange {
    port: u16,
}

#[derive(Serialize, JsonSchema)]
struct SavedPort {
    ok: bool,
}

pub(super) fn mount(router: ApiRouter, state: Arc<WebAdmin>) -> ApiRouter {
    let preflight = state.clone();
    router
        .modeled_upload_route(
            Method::POST,
            PREVIEW_PATH,
            "Preflight a new port for the saved primary loopback Web listener",
            MAX_BODY,
            RouteModels::default()
                .request::<PortChange>()
                .response_header(WEB_LISTENER_PREVIEW, "Exact port change receipt when the proposed address can bind")
                .error_response(StatusCode::CONFLICT, "The saved Web configuration or primary listener changed")
                .error_response(StatusCode::SERVICE_UNAVAILABLE, "The Web configuration workers are busy"),
            move |Path(key): Path<String>,
                  accepted: Option<Extension<TcpAcceptedAt>>,
                  source: Option<Extension<fg_net::ClientAddr>>,
                  uri: Uri,
                  headers: HeaderMap,
                  ApiJson(change): ApiJson<PortChange>| async move {
                guarded_access(&preflight, accepted, source, &uri, &headers)
                    .map_err(IntoResponse::into_response)?;
                let secret = preflight.preview_key.ok_or_else(|| {
                    ApiError::new(StatusCode::BAD_REQUEST, "Web listener preflight is unavailable for this launch").into_response()
                })?;
                preview(preflight, secret, key, change.port).await.map_err(candidate_error)
            },
        )
        .modeled_upload_route(
            Method::PUT,
            PORT_PATH,
            "Stage a guarded restart on a new port for the saved primary loopback Web listener",
            MAX_BODY,
            RouteModels::default()
                .request::<PortChange>()
                .response::<SavedPort>()
                .optional_header(WEB_LISTENER_PREVIEW, "Exact receipt required from the primary listener port preflight")
                .optional_header(CONFIRM_HEADER, "Send 1 to authorize staging a guarded restart")
                .response_header(ACTIVATION, "The saved port change requires restart")
                .error_response(StatusCode::CONFLICT, "The candidate, saved configuration or primary listener changed, or a confirmation is pending")
                .error_response(StatusCode::PRECONDITION_REQUIRED, "The confirmation header and exact primary port receipt are required")
                .error_response(StatusCode::SERVICE_UNAVAILABLE, "The Web configuration write workers are busy"),
            move |Path(key): Path<String>,
                  accepted: Option<Extension<TcpAcceptedAt>>,
                  source: Option<Extension<fg_net::ClientAddr>>,
                  uri: Uri,
                  headers: HeaderMap,
                  ApiJson(change): ApiJson<PortChange>| async move {
                let timeout = guarded_access(&state, accepted, source, &uri, &headers)
                    .map_err(IntoResponse::into_response)?;
                let confirmed = confirmation_requested(&headers).map_err(IntoResponse::into_response)?;
                let tag = preview_header(&headers, WEB_LISTENER_PREVIEW, "invalid Web listener preview receipt")
                    .map_err(IntoResponse::into_response)?;
                let Some(tag) = tag.filter(|_| confirmed) else {
                    return Err(ApiError::new(
                        StatusCode::PRECONDITION_REQUIRED,
                        "guarded primary Web port change requires confirmation and a preflight receipt",
                    ).into_response());
                };
                let secret = state.preview_key;
                let port = change.port;
                Ok(edit_config_with_snapshot(state, Some(timeout), move |file, raw| {
                    if !secret.is_some_and(|secret| port_receipt_mac(&secret, raw, &key, port).verify_slice(&tag).is_ok()) {
                        return Err(routes::Failure::Api(
                            StatusCode::CONFLICT,
                            "Web listener preview no longer matches; run preflight again",
                        ));
                    }
                    update_primary_port(file, &key, port)?;
                    Ok((Json(SavedPort { ok: true }), ConfigChange::Restart))
                }).await)
            },
        )
}

fn guarded_access(
    state: &WebAdmin,
    accepted: Option<Extension<TcpAcceptedAt>>,
    source: Option<Extension<fg_net::ClientAddr>>,
    uri: &Uri,
    headers: &HeaderMap,
) -> Result<Duration, ApiError> {
    let Some((settings, accounts)) = &state.guarded else {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "guarded Web listener staging is unavailable for this launch",
        ));
    };
    if !settings.direct_confirmation_session(accepted, source, uri, headers, accounts) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "direct administrator session required for save confirmation",
        ));
    }
    let settings = settings.snapshot();
    if settings
        .disabled_modules
        .iter()
        .any(|module| module == CONFIG)
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "Web service is disabled in saved settings",
        ));
    }
    settings
        .confirm_timeout()
        .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "save confirmation is disabled"))
}

fn update_primary_port(
    file: &mut FileConfig,
    key: &str,
    port: u16,
) -> Result<ListenerBind, routes::Failure> {
    if key.is_empty()
        || key == "batch-delete"
        || key.len() > 64
        || !key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Err(routes::Failure::Api(
            StatusCode::BAD_REQUEST,
            "invalid item key",
        ));
    }
    let inactive = || {
        routes::Failure::Api(
            StatusCode::CONFLICT,
            "expected the saved primary loopback Web listener",
        )
    };
    let Some(listener) = file.listeners.iter_mut().find(|listener| listener.enable) else {
        return Err(inactive());
    };
    if !file.settings.enable || listener.key != key || listener.auto_firewall {
        return Err(inactive());
    }
    let mut binding = listener.binding().map_err(|_| inactive())?;
    if !binding.address.ip().is_loopback() || binding.address.port() == 0 {
        return Err(inactive());
    }
    if port == 0 || port == binding.address.port() {
        return Err(routes::Failure::Api(
            StatusCode::BAD_REQUEST,
            "expected a different nonzero Web listener port",
        ));
    }
    listener.port = port;
    binding.address.set_port(port);
    Ok(binding)
}

fn port_receipt_mac(
    secret: &[u8],
    raw: Option<&[u8]>,
    key: &str,
    port: u16,
) -> hmac::SimpleHmac<sha2::Sha256> {
    preview_mac(
        PORT_PREVIEW_DOMAIN,
        secret,
        raw,
        true,
        &[key.to_owned(), port.to_string()],
    )
}

async fn preview(
    state: Arc<WebAdmin>,
    secret: [u8; 32],
    key: String,
    port: u16,
) -> Result<(HeaderMap, Json<Vec<PathRisk>>), routes::Failure> {
    let permit = state
        .workers
        .clone()
        .try_acquire_owned()
        .map_err(|_| route_failure(busy()))?;
    let store = state.store.clone();
    let (raw, candidate, binding, tag, permit) = tokio::task::spawn_blocking(move || {
        let raw = store
            .load_raw(CONFIG)
            .map_err(|_| route_failure(internal()))?;
        let mut candidate = raw
            .as_deref()
            .map(serde_json::from_slice::<FileConfig>)
            .transpose()
            .map_err(|_| route_failure(internal()))?
            .unwrap_or_default();
        let bind = update_primary_port(&mut candidate, &key, port)?;
        let tag = receipt(port_receipt_mac(&secret, raw.as_deref(), &key, port));
        Ok::<_, routes::Failure>((raw, candidate, bind, tag, permit))
    })
    .await
    .map_err(|_| route_failure(internal()))??;
    routes::check_candidate(&candidate, state.store.dir()).await?;
    let findings = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let findings = super::super::listener_preflight::probe_with_tcp_families(
            CONFIG,
            &["port"],
            [(binding.address, binding.ipv6_only)],
            Vec::new(),
        );
        if !state
            .store
            .raw_matches(CONFIG, raw.as_deref())
            .map_err(|_| internal())?
        {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "Web configuration changed during preflight",
            ));
        }
        Ok(findings)
    })
    .await
    .map_err(|_| route_failure(internal()))?
    .map_err(route_failure)?;
    let mut headers = HeaderMap::new();
    if findings.is_empty() {
        headers.insert(WEB_LISTENER_PREVIEW, tag);
    }
    Ok((headers, Json(findings)))
}

fn route_failure(error: ApiError) -> routes::Failure {
    routes::Failure::Api(error.status, error.message)
}
