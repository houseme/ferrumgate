//! Management HTTP routes for SMB (`/api/smb/*`, WP-65 §4).
//!
//! Combined with `fg-admin`'s 4 standard module log endpoints
//! (`GET|DELETE /api/smb/logs`, `GET /api/smb/logs/export`,
//! `GET /api/smb/logs/sources`), the endpoints mounted here deliver WP-65's
//! 9-operation parity plus `/api/smb/shares`:
//! - `GET  /api/smb/settings`
//! - `PUT  /api/smb/settings`
//! - `GET  /api/smb/settings/secrets`
//! - `GET  /api/smb/status`
//! - `POST /api/smb/restart`
//! - `GET  /api/smb/shares`

use std::sync::Arc;

use axum::{
    Json, Router,
    body::Bytes,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use fg_config::ConfigStore;
use fg_files::FileUsersStore;
use serde_json::json;
use tokio::sync::RwLock;

use crate::{
    model::Settings,
    runtime::SmbRuntime,
    shares::ShareView,
    validate::{self, Problem},
};

/// Persistence callback saving `smb.json`.
pub type PersistFn = Arc<dyn Fn(&Settings) -> anyhow::Result<()> + Send + Sync>;

/// Shared state for SMB management routes.
pub struct RoutesState {
    pub store: Arc<ConfigStore>,
    pub settings: Arc<RwLock<Settings>>,
    pub shared_users: Arc<FileUsersStore>,
    pub runtime: Arc<SmbRuntime>,
    pub persist: PersistFn,
    pub host_hint: Option<String>,
}

/// Mounts `/api/smb/*` management endpoints onto `router`.
pub fn mount(router: Router, state: Arc<RoutesState>) -> Router {
    let s_get = Arc::clone(&state);
    let s_put = Arc::clone(&state);
    let s_sec = Arc::clone(&state);
    let s_stat = Arc::clone(&state);
    let s_restart = Arc::clone(&state);
    let s_shares = state;

    router
        .route(
            "/api/smb/settings",
            get(move || async move { get_settings(s_get).await })
                .put(move |body: Bytes| async move { put_settings(s_put, body).await }),
        )
        .route(
            "/api/smb/settings/secrets",
            get(move || async move { get_settings_secrets(s_sec).await }),
        )
        .route(
            "/api/smb/status",
            get(move || async move { get_status(s_stat).await }),
        )
        .route(
            "/api/smb/restart",
            post(move || async move { restart(s_restart).await }),
        )
        .route(
            "/api/smb/shares",
            get(move || async move { get_shares(s_shares).await }),
        )
}

async fn get_settings(state: Arc<RoutesState>) -> Response {
    let settings = state.settings.read().await.clone();
    let masked = validate::mask_settings(&settings);
    let status = state.runtime.status();
    let shared = state.shared_users.snapshot();
    let resolved = validate::resolve_accounts(&settings, &shared.users, true);
    let mut warnings = validate::advisory_notes(&settings);
    for issue in &resolved.warnings {
        warnings.push(format!(
            "skipped shared user {:?}: {}",
            issue.username,
            issue.reasons.join("; ")
        ));
    }

    let mut val = serde_json::to_value(&masked).unwrap_or_else(|_| json!({}));
    if let Some(obj) = val.as_object_mut() {
        obj.insert("status".to_string(), json!(status));
        obj.insert("warnings".to_string(), json!(warnings));
        obj.insert("skippedSharedUsers".to_string(), json!(resolved.warnings));
    }
    Json(val).into_response()
}

/// Returns the supervisor state with a safe failure summary.
pub fn managed_status(runtime: &SmbRuntime) -> Response {
    let mut status = runtime.status();
    if status.last_error.is_some() {
        status.last_error = Some("managed SMB failed".into());
    }
    Json(status).into_response()
}

async fn put_settings(state: Arc<RoutesState>, body: Bytes) -> Response {
    let mut submitted: Settings = match serde_json::from_slice(&body) {
        Ok(s) => s,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("invalid request payload: {err}") })),
            )
                .into_response();
        }
    };

    validate::normalize_settings(&mut submitted);
    let mut guard = state.settings.write().await;
    if submitted.smbd_sha256.is_some() || guard.smbd_sha256.is_some() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "smbdSha256 requires startup-managed SMB" })),
        )
            .into_response();
    }

    if let Err(problems) = validate::merge_passwords(&mut submitted, &guard) {
        return problems_response("invalid smb configuration", problems);
    }

    let shared = state.shared_users.snapshot();
    let problems = validate::validate_settings(&submitted, &shared.users, true);
    if !problems.is_empty() {
        return problems_response("invalid smb configuration", problems);
    }

    let resolved = validate::resolve_accounts(&submitted, &shared.users, true);
    let mut warnings = validate::advisory_notes(&submitted);
    for issue in &resolved.warnings {
        warnings.push(format!(
            "skipped shared user {:?}: {}",
            issue.username,
            issue.reasons.join("; ")
        ));
    }

    let persist = Arc::clone(&state.persist);
    let to_save = submitted.clone();
    let saved = tokio::task::spawn_blocking(move || persist(&to_save)).await;
    match saved {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            tracing::warn!(%err, "failed to persist smb.json");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "failed to persist smb configuration" })),
            )
                .into_response();
        }
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "configuration persistence task panicked" })),
            )
                .into_response();
        }
    }

    *guard = submitted.clone();
    drop(guard);

    if let Err(err) = state.runtime.apply(submitted).await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response();
    }

    Json(json!({
        "ok": true,
        "warnings": warnings,
        "skippedSharedUsers": resolved.warnings,
    }))
    .into_response()
}

async fn get_settings_secrets(state: Arc<RoutesState>) -> Response {
    let settings = state.settings.read().await;
    let users: Vec<_> = settings
        .users
        .iter()
        .map(|u| {
            json!({
                "name": u.name,
                "password": u.password,
                "hashed": fg_files::is_bcrypt_hash(&u.password),
            })
        })
        .collect();
    Json(json!({ "users": users })).into_response()
}

async fn get_status(state: Arc<RoutesState>) -> Response {
    Json(state.runtime.status()).into_response()
}

async fn restart(state: Arc<RoutesState>) -> Response {
    match state.runtime.restart().await {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn get_shares(state: Arc<RoutesState>) -> Response {
    let settings = state.settings.read().await.clone();
    let (_, shares, skipped) = state.runtime.resolve_shares(&settings);
    let host = settings
        .listen_ip
        .map(|ip| ip.to_string())
        .or_else(|| state.host_hint.clone())
        .unwrap_or_else(|| "localhost".to_string());

    let views: Vec<ShareView> = shares
        .iter()
        .map(|s| s.to_view(&host, settings.port))
        .collect();

    let mut warnings = validate::advisory_notes(&settings);
    for issue in &skipped {
        warnings.push(format!(
            "skipped shared user {:?}: {}",
            issue.username,
            issue.reasons.join("; ")
        ));
    }

    Json(json!({
        "port": settings.port,
        "requireEncryption": settings.require_encryption,
        "shares": views,
        "warnings": warnings,
        "skippedSharedUsers": skipped,
    }))
    .into_response()
}

fn problems_response(message: &str, problems: Vec<Problem>) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({
            "error": message,
            "problems": problems,
        })),
    )
        .into_response()
}
