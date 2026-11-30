//! Management and public agent HTTP routes for Wake-on-LAN (`fg-wol`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::SystemTime;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Extension, Json, Router};
use serde::{Deserialize, Serialize};

use crate::WolState;
use crate::agent::hub::{AgentStatus, PollError};
use crate::agent::scripts::{get_script, script_checksums};
use crate::magic::WakeResult;
use crate::model::{
    Action, BemfaSettings, BemfaStatus, Device, DeviceStatus, Settings, ShutdownMode,
    generate_agent_token, generate_key, limits,
};
use crate::shutdown::{ShutdownError, ShutdownOutcome};
use crate::validate::{
    normalize_bemfa, normalize_device, normalize_settings, validate_bemfa_settings,
    validate_device, validate_settings, validate_unique_bemfa_topic,
};

/// Request-scoped security context optionally injected by host middleware (or tests).
#[derive(Debug, Clone)]
pub struct RequestContext {
    /// Granted API scopes; `None` means session/full admin access.
    pub scopes: Option<HashSet<String>>,
    /// True if the client IP is on the global ban list.
    pub is_banned: bool,
    /// True if the server has "LAN-only access" enabled.
    pub lan_only: bool,
    /// True if the client IP belongs to a private/LAN subnet.
    pub is_lan: bool,
    /// True if the request satisfied the security entry path / login check.
    pub entry_verified: bool,
}

impl Default for RequestContext {
    fn default() -> Self {
        Self {
            scopes: None,
            is_banned: false,
            lan_only: false,
            is_lan: true,
            entry_verified: true,
        }
    }
}

/// Returns `true` if `path` is under `/api/wol/public/agent/`.
pub fn is_public_agent_route(path: &str) -> bool {
    path.starts_with("/api/wol/public/agent/")
}

/// Derive required permission scopes for a WoL route (WP-72 §4 & `00-conventions.md` §3.3).
/// Returns `None` for public agent endpoints.
pub fn required_scopes(
    method: &Method,
    path: &str,
    target_shutdown_mode: Option<ShutdownMode>,
) -> Option<&'static [&'static str]> {
    if is_public_agent_route(path) {
        return None;
    }

    if method == Method::GET && path == "/api/wol/ssh-targets" {
        return Some(&["wol:read", "webterminal:read"]);
    }

    // Creating, modifying, or copying a device may reference Web Terminal SSH connections.
    if (method == Method::POST && path == "/api/wol/devices")
        || (method == Method::PUT
            && path
                .strip_prefix("/api/wol/devices/")
                .is_some_and(|tail| !tail.contains('/')))
        || (method == Method::POST && path.ends_with("/copy"))
    {
        return Some(&["wol:write", "webterminal:write"]);
    }

    if method == Method::POST && path.ends_with("/shutdown") {
        if target_shutdown_mode == Some(ShutdownMode::Ssh) {
            return Some(&["wol:write", "webterminal:write"]);
        }
        return Some(&["wol:write"]);
    }

    if method == Method::GET && path.ends_with("/secrets") {
        return Some(&["wol:write"]);
    }

    if method == Method::GET || method == Method::HEAD {
        Some(&["wol:read"])
    } else {
        Some(&["wol:write"])
    }
}

/// Evaluate ban list, LAN-only policy, security entry bypass, and scope checks.
pub fn evaluate_access(
    method: &Method,
    path: &str,
    ctx: Option<&RequestContext>,
    target_shutdown_mode: Option<ShutdownMode>,
    has_valid_agent_token: bool,
) -> Result<(), ApiError> {
    let Some(ctx) = ctx else {
        return Ok(());
    };

    // Ban list and LAN-only always apply, including on public agent routes.
    if ctx.is_banned {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "client is banned"));
    }
    if ctx.lan_only && !ctx.is_lan {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "access restricted to LAN clients",
        ));
    }

    if is_public_agent_route(path) {
        // Security entry check is bypassed for public agent routes.
        if (path.ends_with("/poll") || path.ends_with("/ack")) && !has_valid_agent_token {
            return Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                "invalid agent token",
            ));
        }
        return Ok(());
    }

    if !ctx.entry_verified {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "security entry verification required",
        ));
    }

    if let Some(required) = required_scopes(method, path, target_shutdown_mode)
        && let Some(ref granted) = ctx.scopes
    {
        for scope in required {
            if !granted.contains(*scope) {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    format!("missing required scope: {scope}"),
                ));
            }
        }
    }

    Ok(())
}

/// Standard JSON error envelope (`{"error": "<message>"}`).
#[derive(Debug, Clone)]
pub struct ApiError {
    pub status: StatusCode,
    pub message: String,
}

impl ApiError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    pub fn bad_request(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, msg)
    }

    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, msg)
    }

    pub fn internal(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, msg)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        #[derive(Serialize)]
        struct Body {
            error: String,
        }
        json_response(
            self.status,
            &Body {
                error: self.message,
            },
        )
    }
}

impl From<ShutdownError> for ApiError {
    fn from(err: ShutdownError) -> Self {
        let status = match &err {
            ShutdownError::NotConfigured(_) | ShutdownError::HttpInvalid(_) => {
                StatusCode::BAD_REQUEST
            }
            ShutdownError::Busy => StatusCode::CONFLICT,
            ShutdownError::Timeout | ShutdownError::AgentAckTimeout => StatusCode::GATEWAY_TIMEOUT,
            ShutdownError::AgentOffline | ShutdownError::AgentRevoked => {
                StatusCode::SERVICE_UNAVAILABLE
            }
            ShutdownError::SshUnavailable => StatusCode::NOT_IMPLEMENTED,
            ShutdownError::SshFailed(_) | ShutdownError::HttpFailed { .. } => {
                StatusCode::BAD_GATEWAY
            }
        };
        ApiError::new(status, err.to_string())
    }
}

fn json_response<T: Serialize>(status: StatusCode, value: &T) -> Response {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    let mut resp = Response::new(axum::body::Body::from(body));
    *resp.status_mut() = status;
    let headers = resp.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn plain_response(status: StatusCode, text: impl Into<String>) -> Response {
    let mut resp = Response::new(axum::body::Body::from(text.into()));
    *resp.status_mut() = status;
    let headers = resp.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// Build the combined router (management API + public agent endpoints).
pub fn router(state: Arc<WolState>) -> Router {
    management_router(Arc::clone(&state)).merge(public_router(state))
}

/// Build the authenticated management API router under `/api/wol/*`.
pub fn management_router(state: Arc<WolState>) -> Router {
    Router::new()
        .route("/api/wol/devices", get(list_devices).post(create_device))
        .route("/api/wol/devices-delete", post(batch_delete_devices))
        .route("/api/wol/devices-enable", put(batch_enable_devices))
        .route("/api/wol/devices-group", put(batch_group_devices))
        .route("/api/wol/devices-order", put(reorder_devices))
        .route(
            "/api/wol/devices/{key}",
            get(get_device).put(update_device).delete(delete_device),
        )
        .route("/api/wol/devices/{key}/copy", post(copy_device))
        .route("/api/wol/devices/{key}/enable", put(enable_device))
        .route("/api/wol/devices/{key}/secrets", get(device_secrets))
        .route("/api/wol/devices/{key}/wake", post(wake_device))
        .route("/api/wol/devices/{key}/shutdown", post(shutdown_device))
        .route("/api/wol/devices/{key}/status", get(get_device_status))
        .route(
            "/api/wol/devices/{key}/agent-token",
            post(regenerate_agent_token),
        )
        .route(
            "/api/wol/devices/{key}/agent-token/regenerate",
            post(regenerate_agent_token),
        )
        .route("/api/wol/agents", get(list_agents))
        .route("/api/wol/agent-scripts", get(list_agent_scripts))
        .route("/api/wol/agent-script/{name}", get(download_agent_script))
        .route("/api/wol/ssh-targets", get(list_ssh_targets))
        .route("/api/wol/settings", get(get_settings).put(put_settings))
        .route("/api/wol/bemfa", get(get_bemfa).put(put_bemfa))
        .route("/api/wol/bemfa/secrets", get(bemfa_secrets))
        .route("/api/wol/status", get(list_status))
        .with_state(state)
}

/// Build the public (unauthenticated-session, token-protected) agent router under `/api/wol/public/agent/*`.
pub fn public_router(state: Arc<WolState>) -> Router {
    Router::new()
        .route("/api/wol/public/agent/poll", post(public_agent_poll))
        .route("/api/wol/public/agent/ack", post(public_agent_ack))
        .route(
            "/api/wol/public/agent/{name}",
            get(public_agent_script).post(public_agent_script),
        )
        .with_state(state)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EnableReq {
    enable: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct KeysReq {
    keys: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BatchEnableReq {
    keys: Vec<String>,
    enable: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BatchGroupReq {
    keys: Vec<String>,
    group: String,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
struct ShutdownReq {
    action: Action,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DeviceSecretsResp {
    agent_token: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RegenerateTokenResp {
    key: String,
    agent_token: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BemfaView {
    settings: BemfaSettings,
    status: BemfaStatus,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BemfaSecretsResp {
    uid: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BatchCountResp {
    updated: usize,
}

fn query_param<'a>(uri: &'a Uri, key: &str) -> Option<&'a str> {
    let query = uri.query()?;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
            && !v.is_empty()
        {
            return Some(v);
        }
    }
    None
}

async fn list_devices(
    State(state): State<Arc<WolState>>,
    ctx: Option<Extension<RequestContext>>,
) -> Result<Response, ApiError> {
    evaluate_access(
        &Method::GET,
        "/api/wol/devices",
        ctx.as_deref(),
        None,
        false,
    )?;
    let cfg = state.snapshot();
    let masked: Vec<Device> = cfg.devices.iter().map(Device::masked).collect();
    Ok(json_response(StatusCode::OK, &masked))
}

async fn get_device(
    State(state): State<Arc<WolState>>,
    Path(key): Path<String>,
    ctx: Option<Extension<RequestContext>>,
) -> Result<Response, ApiError> {
    evaluate_access(
        &Method::GET,
        &format!("/api/wol/devices/{key}"),
        ctx.as_deref(),
        None,
        false,
    )?;
    let cfg = state.snapshot();
    let dev = cfg
        .devices
        .iter()
        .find(|d| d.key == key)
        .ok_or_else(|| ApiError::not_found(format!("device '{key}' not found")))?;
    Ok(json_response(StatusCode::OK, &dev.masked()))
}

async fn create_device(
    State(state): State<Arc<WolState>>,
    ctx: Option<Extension<RequestContext>>,
    Json(mut device): Json<Device>,
) -> Result<Response, ApiError> {
    evaluate_access(
        &Method::POST,
        "/api/wol/devices",
        ctx.as_deref(),
        Some(device.shutdown_mode),
        false,
    )?;

    let _guard = state.write_lock.lock().await;
    let mut cfg = (*state.snapshot()).clone();

    if device.key.trim().is_empty() {
        loop {
            let candidate = generate_key();
            if !cfg.devices.iter().any(|d| d.key == candidate) {
                device.key = candidate;
                break;
            }
        }
    } else if cfg.devices.iter().any(|d| d.key == device.key.trim()) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            format!("device key '{}' already exists", device.key),
        ));
    }

    normalize_device(&mut device);
    if device.shutdown_mode == ShutdownMode::Agent && device.agent_token.is_empty() {
        device.agent_token = generate_agent_token();
    }

    validate_device(&device).map_err(|e| ApiError::bad_request(e.to_string()))?;
    validate_unique_bemfa_topic(&cfg.devices, None, &device.bemfa_topic)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;

    let created = device.masked();
    cfg.devices.push(device);
    state.save_config(cfg)?;
    Ok(json_response(StatusCode::CREATED, &created))
}

async fn update_device(
    State(state): State<Arc<WolState>>,
    Path(key): Path<String>,
    ctx: Option<Extension<RequestContext>>,
    Json(mut incoming): Json<Device>,
) -> Result<Response, ApiError> {
    evaluate_access(
        &Method::PUT,
        "/api/wol/devices/{key}",
        ctx.as_deref(),
        Some(incoming.shutdown_mode),
        false,
    )?;

    let _guard = state.write_lock.lock().await;
    let mut cfg = (*state.snapshot()).clone();

    let pos = cfg
        .devices
        .iter()
        .position(|d| d.key == key)
        .ok_or_else(|| ApiError::not_found(format!("device '{key}' not found")))?;
    let existing = cfg.devices[pos].clone();

    incoming.key = key.clone();
    incoming.merge_secrets(&existing);
    normalize_device(&mut incoming);

    if incoming.shutdown_mode == ShutdownMode::Agent && incoming.agent_token.is_empty() {
        incoming.agent_token = generate_agent_token();
    }

    validate_device(&incoming).map_err(|e| ApiError::bad_request(e.to_string()))?;
    validate_unique_bemfa_topic(&cfg.devices, Some(&key), &incoming.bemfa_topic)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;

    let should_revoke = existing.shutdown_mode == ShutdownMode::Agent
        && (incoming.shutdown_mode != ShutdownMode::Agent
            || incoming.agent_token != existing.agent_token);

    let updated = incoming.masked();
    cfg.devices[pos] = incoming;
    state.save_config(cfg)?;

    if should_revoke {
        state.hub.revoke_device(&key);
    }

    Ok(json_response(StatusCode::OK, &updated))
}

async fn delete_device(
    State(state): State<Arc<WolState>>,
    Path(key): Path<String>,
    ctx: Option<Extension<RequestContext>>,
) -> Result<Response, ApiError> {
    evaluate_access(
        &Method::DELETE,
        &format!("/api/wol/devices/{key}"),
        ctx.as_deref(),
        None,
        false,
    )?;

    let _guard = state.write_lock.lock().await;
    let mut cfg = (*state.snapshot()).clone();
    let before = cfg.devices.len();
    cfg.devices.retain(|d| d.key != key);
    if cfg.devices.len() == before {
        return Err(ApiError::not_found(format!("device '{key}' not found")));
    }

    state.save_config(cfg)?;
    state.hub.revoke_device(&key);
    Ok(json_response(
        StatusCode::OK,
        &BatchCountResp { updated: 1 },
    ))
}

async fn copy_device(
    State(state): State<Arc<WolState>>,
    Path(key): Path<String>,
    ctx: Option<Extension<RequestContext>>,
) -> Result<Response, ApiError> {
    evaluate_access(
        &Method::POST,
        &format!("/api/wol/devices/{key}/copy"),
        ctx.as_deref(),
        None,
        false,
    )?;

    let _guard = state.write_lock.lock().await;
    let mut cfg = (*state.snapshot()).clone();
    let existing = cfg
        .devices
        .iter()
        .find(|d| d.key == key)
        .cloned()
        .ok_or_else(|| ApiError::not_found(format!("device '{key}' not found")))?;

    let mut copy = existing;
    loop {
        let candidate = generate_key();
        if !cfg.devices.iter().any(|d| d.key == candidate) {
            copy.key = candidate;
            break;
        }
    }
    copy.name = format!("{} (copy)", copy.name);
    // Clear bemfaTopic on copy to preserve uniqueness across devices.
    copy.bemfa_topic.clear();
    if copy.shutdown_mode == ShutdownMode::Agent {
        copy.agent_token = generate_agent_token();
    } else {
        copy.agent_token.clear();
    }
    normalize_device(&mut copy);
    validate_device(&copy).map_err(|e| ApiError::bad_request(e.to_string()))?;

    let out = copy.masked();
    cfg.devices.push(copy);
    state.save_config(cfg)?;
    Ok(json_response(StatusCode::CREATED, &out))
}

async fn enable_device(
    State(state): State<Arc<WolState>>,
    Path(key): Path<String>,
    ctx: Option<Extension<RequestContext>>,
    Json(req): Json<EnableReq>,
) -> Result<Response, ApiError> {
    evaluate_access(
        &Method::PUT,
        &format!("/api/wol/devices/{key}/enable"),
        ctx.as_deref(),
        None,
        false,
    )?;

    let _guard = state.write_lock.lock().await;
    let mut cfg = (*state.snapshot()).clone();
    let pos = cfg
        .devices
        .iter()
        .position(|d| d.key == key)
        .ok_or_else(|| ApiError::not_found(format!("device '{key}' not found")))?;

    cfg.devices[pos].enable = req.enable;
    // Per WP-72 §4: WoL devices are normalized to enabled on save.
    normalize_device(&mut cfg.devices[pos]);
    let out = cfg.devices[pos].masked();
    state.save_config(cfg)?;
    Ok(json_response(StatusCode::OK, &out))
}

pub(crate) fn validate_batch_keys<'a>(
    keys: &[String],
    device_keys: impl Iterator<Item = &'a str>,
) -> Result<HashSet<String>, ApiError> {
    if keys.is_empty() {
        return Err(ApiError::bad_request("keys must not be empty"));
    }
    if keys.len() > limits::MAX_BATCH_KEYS {
        return Err(ApiError::bad_request(format!(
            "at most {} keys allowed per batch",
            limits::MAX_BATCH_KEYS
        )));
    }
    let existing: HashSet<&str> = device_keys.collect();
    let mut set = HashSet::with_capacity(keys.len());
    for k in keys {
        if !existing.contains(k.as_str()) {
            return Err(ApiError::not_found(format!("device '{k}' not found")));
        }
        set.insert(k.clone());
    }
    Ok(set)
}

async fn batch_delete_devices(
    State(state): State<Arc<WolState>>,
    ctx: Option<Extension<RequestContext>>,
    Json(req): Json<KeysReq>,
) -> Result<Response, ApiError> {
    evaluate_access(
        &Method::POST,
        "/api/wol/devices-delete",
        ctx.as_deref(),
        None,
        false,
    )?;

    let _guard = state.write_lock.lock().await;
    let mut cfg = (*state.snapshot()).clone();
    let to_delete = validate_batch_keys(
        &req.keys,
        cfg.devices.iter().map(|device| device.key.as_str()),
    )?;
    cfg.devices.retain(|d| !to_delete.contains(&d.key));
    state.save_config(cfg)?;
    for k in &to_delete {
        state.hub.revoke_device(k);
    }
    Ok(json_response(
        StatusCode::OK,
        &BatchCountResp {
            updated: to_delete.len(),
        },
    ))
}

async fn batch_enable_devices(
    State(state): State<Arc<WolState>>,
    ctx: Option<Extension<RequestContext>>,
    Json(req): Json<BatchEnableReq>,
) -> Result<Response, ApiError> {
    evaluate_access(
        &Method::PUT,
        "/api/wol/devices-enable",
        ctx.as_deref(),
        None,
        false,
    )?;

    let _guard = state.write_lock.lock().await;
    let mut cfg = (*state.snapshot()).clone();
    let targets = validate_batch_keys(
        &req.keys,
        cfg.devices.iter().map(|device| device.key.as_str()),
    )?;
    for dev in &mut cfg.devices {
        if targets.contains(&dev.key) {
            dev.enable = req.enable;
            normalize_device(dev);
        }
    }
    state.save_config(cfg)?;
    Ok(json_response(
        StatusCode::OK,
        &BatchCountResp {
            updated: targets.len(),
        },
    ))
}

async fn batch_group_devices(
    State(state): State<Arc<WolState>>,
    ctx: Option<Extension<RequestContext>>,
    Json(req): Json<BatchGroupReq>,
) -> Result<Response, ApiError> {
    evaluate_access(
        &Method::PUT,
        "/api/wol/devices-group",
        ctx.as_deref(),
        None,
        false,
    )?;

    let _guard = state.write_lock.lock().await;
    let mut cfg = (*state.snapshot()).clone();
    let targets = validate_batch_keys(
        &req.keys,
        cfg.devices.iter().map(|device| device.key.as_str()),
    )?;
    let group = req.group.trim().to_string();
    for dev in &mut cfg.devices {
        if targets.contains(&dev.key) {
            dev.group = group.clone();
        }
    }
    state.save_config(cfg)?;
    Ok(json_response(
        StatusCode::OK,
        &BatchCountResp {
            updated: targets.len(),
        },
    ))
}

async fn reorder_devices(
    State(state): State<Arc<WolState>>,
    ctx: Option<Extension<RequestContext>>,
    Json(req): Json<KeysReq>,
) -> Result<Response, ApiError> {
    evaluate_access(
        &Method::PUT,
        "/api/wol/devices-order",
        ctx.as_deref(),
        None,
        false,
    )?;

    let _guard = state.write_lock.lock().await;
    let mut cfg = (*state.snapshot()).clone();
    let _valid = validate_batch_keys(
        &req.keys,
        cfg.devices.iter().map(|device| device.key.as_str()),
    )?;

    let mut by_key: HashMap<String, Device> =
        cfg.devices.drain(..).map(|d| (d.key.clone(), d)).collect();
    let mut ordered = Vec::with_capacity(by_key.len());
    let mut seen = HashSet::new();
    for k in &req.keys {
        if seen.insert(k.clone())
            && let Some(dev) = by_key.remove(k)
        {
            ordered.push(dev);
        }
    }
    // Append any devices not mentioned in `keys` in deterministic key order.
    let mut rest: Vec<Device> = by_key.into_values().collect();
    rest.sort_by(|a, b| a.key.cmp(&b.key));
    ordered.extend(rest);

    let updated = ordered.len();
    cfg.devices = ordered;
    state.save_config(cfg)?;
    Ok(json_response(StatusCode::OK, &BatchCountResp { updated }))
}

async fn device_secrets(
    State(state): State<Arc<WolState>>,
    Path(key): Path<String>,
    ctx: Option<Extension<RequestContext>>,
) -> Result<Response, ApiError> {
    evaluate_access(
        &Method::GET,
        &format!("/api/wol/devices/{key}/secrets"),
        ctx.as_deref(),
        None,
        false,
    )?;

    let cfg = state.snapshot();
    let dev = cfg
        .devices
        .iter()
        .find(|d| d.key == key)
        .ok_or_else(|| ApiError::not_found(format!("device '{key}' not found")))?;
    Ok(json_response(
        StatusCode::OK,
        &DeviceSecretsResp {
            agent_token: dev.agent_token.clone(),
        },
    ))
}

async fn wake_device(
    State(state): State<Arc<WolState>>,
    Path(key): Path<String>,
    ctx: Option<Extension<RequestContext>>,
) -> Result<Response, ApiError> {
    evaluate_access(
        &Method::POST,
        &format!("/api/wol/devices/{key}/wake"),
        ctx.as_deref(),
        None,
        false,
    )?;
    let res: WakeResult = state.wake_device(&key).await?;
    Ok(json_response(StatusCode::OK, &res))
}

async fn shutdown_device(
    State(state): State<Arc<WolState>>,
    Path(key): Path<String>,
    ctx: Option<Extension<RequestContext>>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let req: ShutdownReq = if body.iter().all(|b| b.is_ascii_whitespace()) {
        ShutdownReq::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|e| ApiError::bad_request(format!("invalid shutdown request: {e}")))?
    };

    let cfg = state.snapshot();
    let dev = cfg
        .devices
        .iter()
        .find(|d| d.key == key)
        .ok_or_else(|| ApiError::not_found(format!("device '{key}' not found")))?;

    evaluate_access(
        &Method::POST,
        &format!("/api/wol/devices/{key}/shutdown"),
        ctx.as_deref(),
        Some(dev.shutdown_mode),
        false,
    )?;

    // Authorize and dispatch using the same configuration snapshot, even
    // when a configuration update changes which backend the device uses.
    let outcome: ShutdownOutcome = state.shutdown_configured_device(dev, req.action).await?;
    Ok(json_response(StatusCode::OK, &outcome))
}

async fn get_device_status(
    State(state): State<Arc<WolState>>,
    Path(key): Path<String>,
    ctx: Option<Extension<RequestContext>>,
) -> Result<Response, ApiError> {
    evaluate_access(
        &Method::GET,
        &format!("/api/wol/devices/{key}/status"),
        ctx.as_deref(),
        None,
        false,
    )?;
    let status: DeviceStatus = state.device_status(&key).await?;
    Ok(json_response(StatusCode::OK, &status))
}

async fn list_status(
    State(state): State<Arc<WolState>>,
    ctx: Option<Extension<RequestContext>>,
) -> Result<Response, ApiError> {
    evaluate_access(&Method::GET, "/api/wol/status", ctx.as_deref(), None, false)?;
    let statuses = state.all_device_statuses().await;
    Ok(json_response(StatusCode::OK, &statuses))
}

async fn regenerate_agent_token(
    State(state): State<Arc<WolState>>,
    Path(key): Path<String>,
    ctx: Option<Extension<RequestContext>>,
) -> Result<Response, ApiError> {
    evaluate_access(
        &Method::POST,
        &format!("/api/wol/devices/{key}/agent-token"),
        ctx.as_deref(),
        None,
        false,
    )?;

    let _guard = state.write_lock.lock().await;
    let mut cfg = (*state.snapshot()).clone();
    let pos = cfg
        .devices
        .iter()
        .position(|d| d.key == key)
        .ok_or_else(|| ApiError::not_found(format!("device '{key}' not found")))?;

    let new_token = generate_agent_token();
    cfg.devices[pos].agent_token = new_token.clone();
    state.save_config(cfg)?;
    state.hub.revoke_device(&key);

    Ok(json_response(
        StatusCode::OK,
        &RegenerateTokenResp {
            key,
            agent_token: new_token,
        },
    ))
}

async fn list_agents(
    State(state): State<Arc<WolState>>,
    ctx: Option<Extension<RequestContext>>,
) -> Result<Response, ApiError> {
    evaluate_access(&Method::GET, "/api/wol/agents", ctx.as_deref(), None, false)?;
    let cfg = state.snapshot();
    let now = SystemTime::now();
    let map: BTreeMap<String, AgentStatus> = state.hub.all_statuses(
        cfg.devices
            .iter()
            .filter(|d| d.shutdown_mode == ShutdownMode::Agent)
            .map(|d| d.key.as_str()),
        now,
    );
    Ok(json_response(StatusCode::OK, &map))
}

async fn list_agent_scripts(ctx: Option<Extension<RequestContext>>) -> Result<Response, ApiError> {
    evaluate_access(
        &Method::GET,
        "/api/wol/agent-scripts",
        ctx.as_deref(),
        None,
        false,
    )?;
    Ok(json_response(StatusCode::OK, &script_checksums()))
}

async fn download_agent_script(
    Path(name): Path<String>,
    ctx: Option<Extension<RequestContext>>,
) -> Result<Response, ApiError> {
    evaluate_access(
        &Method::GET,
        &format!("/api/wol/agent-script/{name}"),
        ctx.as_deref(),
        None,
        false,
    )?;
    let script = get_script(&name)
        .ok_or_else(|| ApiError::not_found(format!("unknown agent script: {name}")))?;
    Ok(plain_response(StatusCode::OK, script.content))
}

async fn list_ssh_targets(
    State(state): State<Arc<WolState>>,
    ctx: Option<Extension<RequestContext>>,
) -> Result<Response, ApiError> {
    evaluate_access(
        &Method::GET,
        "/api/wol/ssh-targets",
        ctx.as_deref(),
        None,
        false,
    )?;
    let Some(ref lister) = state.deps.list_ssh_targets else {
        return Err(ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "webterminal module is not included in this build",
        ));
    };
    let targets = lister()
        .await
        .map_err(|e| ApiError::internal(format!("failed to list SSH targets: {e}")))?;
    Ok(json_response(StatusCode::OK, &targets))
}

async fn get_settings(
    State(state): State<Arc<WolState>>,
    ctx: Option<Extension<RequestContext>>,
) -> Result<Response, ApiError> {
    evaluate_access(
        &Method::GET,
        "/api/wol/settings",
        ctx.as_deref(),
        None,
        false,
    )?;
    let cfg = state.snapshot();
    Ok(json_response(StatusCode::OK, &cfg.settings.masked()))
}

async fn put_settings(
    State(state): State<Arc<WolState>>,
    ctx: Option<Extension<RequestContext>>,
    Json(mut incoming): Json<Settings>,
) -> Result<Response, ApiError> {
    evaluate_access(
        &Method::PUT,
        "/api/wol/settings",
        ctx.as_deref(),
        None,
        false,
    )?;

    let _guard = state.write_lock.lock().await;
    let mut cfg = (*state.snapshot()).clone();
    incoming.merge_secrets(&cfg.settings);
    normalize_settings(&mut incoming);
    validate_settings(&incoming).map_err(|e| ApiError::bad_request(e.to_string()))?;

    let masked = incoming.masked();
    cfg.settings = incoming;
    state.save_config(cfg)?;
    Ok(json_response(StatusCode::OK, &masked))
}

async fn get_bemfa(
    State(state): State<Arc<WolState>>,
    ctx: Option<Extension<RequestContext>>,
) -> Result<Response, ApiError> {
    evaluate_access(&Method::GET, "/api/wol/bemfa", ctx.as_deref(), None, false)?;
    let cfg = state.snapshot();
    let status = state
        .bemfa_status
        .read()
        .map(|g| g.clone())
        .unwrap_or_default();
    Ok(json_response(
        StatusCode::OK,
        &BemfaView {
            settings: cfg.settings.bemfa.masked(),
            status,
        },
    ))
}

async fn put_bemfa(
    State(state): State<Arc<WolState>>,
    ctx: Option<Extension<RequestContext>>,
    Json(mut incoming): Json<BemfaSettings>,
) -> Result<Response, ApiError> {
    evaluate_access(&Method::PUT, "/api/wol/bemfa", ctx.as_deref(), None, false)?;

    let _guard = state.write_lock.lock().await;
    let mut cfg = (*state.snapshot()).clone();
    incoming.merge_secrets(&cfg.settings.bemfa);
    normalize_bemfa(&mut incoming);
    validate_bemfa_settings(&incoming).map_err(|e| ApiError::bad_request(e.to_string()))?;

    let masked = incoming.masked();
    cfg.settings.bemfa = incoming;
    state.save_config(cfg)?;

    let status = state
        .bemfa_status
        .read()
        .map(|g| g.clone())
        .unwrap_or_default();
    Ok(json_response(
        StatusCode::OK,
        &BemfaView {
            settings: masked,
            status,
        },
    ))
}

async fn bemfa_secrets(
    State(state): State<Arc<WolState>>,
    ctx: Option<Extension<RequestContext>>,
) -> Result<Response, ApiError> {
    evaluate_access(
        &Method::GET,
        "/api/wol/bemfa/secrets",
        ctx.as_deref(),
        None,
        false,
    )?;
    let cfg = state.snapshot();
    Ok(json_response(
        StatusCode::OK,
        &BemfaSecretsResp {
            uid: cfg.settings.bemfa.uid.clone(),
        },
    ))
}

fn extract_agent_token(headers: &HeaderMap) -> Option<String> {
    if let Some(auth) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        let trimmed = auth.trim();
        if let Some(tok) = trimmed
            .strip_prefix("Bearer ")
            .or_else(|| trimmed.strip_prefix("bearer "))
        {
            let tok = tok.trim();
            if !tok.is_empty() {
                return Some(tok.to_string());
            }
        }
    }
    if let Some(tok) = headers.get("x-agent-token").and_then(|v| v.to_str().ok()) {
        let tok = tok.trim();
        if !tok.is_empty() {
            return Some(tok.to_string());
        }
    }
    None
}

fn extract_client_id(headers: &HeaderMap) -> String {
    headers
        .get("x-agent-client")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("default")
        .to_string()
}

async fn public_agent_poll(
    State(state): State<Arc<WolState>>,
    headers: HeaderMap,
    ctx: Option<Extension<RequestContext>>,
) -> Result<Response, ApiError> {
    let auth_match = match extract_agent_token(&headers) {
        Some(token) => state.find_device_by_agent_token(&token).await,
        None => None,
    };

    evaluate_access(
        &Method::POST,
        "/api/wol/public/agent/poll",
        ctx.as_deref(),
        None,
        auth_match.is_some(),
    )?;

    let Some((device_key, generation)) = auth_match else {
        return Ok(plain_response(StatusCode::UNAUTHORIZED, "unauthorized"));
    };

    let client_id = extract_client_id(&headers);
    match state
        .hub
        .poll_with_generation(
            &device_key,
            &client_id,
            state.deps.agent_poll_wait,
            generation,
        )
        .await
    {
        Ok(res) => Ok(plain_response(StatusCode::OK, res.to_wire_text())),
        Err(PollError::DuplicateClient) => Ok(plain_response(
            StatusCode::CONFLICT,
            "duplicate agent client connected",
        )),
        Err(PollError::Revoked) => Ok(plain_response(StatusCode::UNAUTHORIZED, "revoked")),
    }
}

async fn public_agent_ack(
    State(state): State<Arc<WolState>>,
    headers: HeaderMap,
    uri: Uri,
    ctx: Option<Extension<RequestContext>>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let auth_match = match extract_agent_token(&headers) {
        Some(token) => state.find_device_by_agent_token(&token).await,
        None => None,
    };

    evaluate_access(
        &Method::POST,
        "/api/wol/public/agent/ack",
        ctx.as_deref(),
        None,
        auth_match.is_some(),
    )?;

    let Some((device_key, generation)) = auth_match else {
        return Ok(plain_response(StatusCode::UNAUTHORIZED, "unauthorized"));
    };

    let cmd_id = query_param(&uri, "id")
        .map(ToString::to_string)
        .or_else(|| {
            headers
                .get("x-command-id")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.trim().to_string())
        })
        .or_else(|| {
            let text = String::from_utf8_lossy(&body).trim().to_string();
            if text.is_empty() {
                None
            } else if text.starts_with('{') {
                serde_json::from_str::<serde_json::Value>(&text)
                    .ok()
                    .and_then(|v| v.get("id")?.as_str().map(ToString::to_string))
            } else {
                Some(text)
            }
        })
        .unwrap_or_default();

    if cmd_id.is_empty() {
        return Ok(plain_response(
            StatusCode::BAD_REQUEST,
            "missing command id",
        ));
    }

    if state
        .hub
        .ack_with_generation(&device_key, &cmd_id, generation)
    {
        Ok(plain_response(StatusCode::OK, "ok"))
    } else {
        Ok(plain_response(
            StatusCode::GONE,
            "command expired or unknown",
        ))
    }
}

async fn public_agent_script(
    Path(name): Path<String>,
    ctx: Option<Extension<RequestContext>>,
) -> Result<Response, ApiError> {
    evaluate_access(
        &Method::GET,
        &format!("/api/wol/public/agent/{name}"),
        ctx.as_deref(),
        None,
        true,
    )?;
    let script = get_script(&name)
        .ok_or_else(|| ApiError::not_found(format!("unknown agent script: {name}")))?;
    Ok(plain_response(StatusCode::OK, script.content))
}
