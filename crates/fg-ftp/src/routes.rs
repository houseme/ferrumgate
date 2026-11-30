//! Management HTTP routes for FTP & FTPS (`/api/ftp/*`, WP-64 §4).
//!
//! Combined with `fg-admin`'s 4 standard module log endpoints
//! (`GET|DELETE /api/ftp/logs`, `GET /api/ftp/logs/export`,
//! `GET /api/ftp/logs/sources`), the 5 endpoints mounted here deliver
//! WP-64's 9-operation parity.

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

use crate::{model::Settings, runtime::FtpRuntime, validate};

/// Persistence callback saving `ftp.json`.
pub type PersistFn = Arc<dyn Fn(&Settings) -> anyhow::Result<()> + Send + Sync>;

/// Shared state for FTP management routes.
pub struct RoutesState {
    pub store: Arc<ConfigStore>,
    pub settings: Arc<RwLock<Settings>>,
    pub shared_users: Arc<FileUsersStore>,
    pub runtime: Arc<FtpRuntime>,
    pub persist: PersistFn,
    pub bcrypt_cost: u32,
}

impl RoutesState {
    /// Validates desired settings against shared users available on restart.
    pub fn validate_staged_settings(&self, settings: &Settings) -> anyhow::Result<()> {
        if settings.shared_users {
            let users = FileUsersStore::open(self.store.clone());
            validate::validate_managed_settings(settings, &users, self.runtime.has_certs())
        } else {
            validate::validate_managed_settings(
                settings,
                &self.shared_users,
                self.runtime.has_certs(),
            )
        }
    }
}

/// Mounts `/api/ftp/*` management endpoints onto `router`:
/// - `GET  /api/ftp/settings`
/// - `PUT  /api/ftp/settings`
/// - `GET  /api/ftp/settings/secrets`
/// - `GET  /api/ftp/status`
/// - `POST /api/ftp/restart`
pub fn mount(router: Router, state: Arc<RoutesState>) -> Router {
    let s_get = Arc::clone(&state);
    let s_put = Arc::clone(&state);
    let s_sec = Arc::clone(&state);
    let s_stat = Arc::clone(&state);
    let s_restart = state;

    router
        .route(
            "/api/ftp/settings",
            get(move || async move { get_settings(s_get).await })
                .put(move |body: Bytes| async move { put_settings(s_put, body).await }),
        )
        .route(
            "/api/ftp/settings/secrets",
            get(move || async move { get_settings_secrets(s_sec).await }),
        )
        .route(
            "/api/ftp/status",
            get(move || async move { get_status(s_stat).await }),
        )
        .route(
            "/api/ftp/restart",
            post(move || async move { restart(s_restart).await }),
        )
}

/// Returns FTP settings with credentials masked and the current listener status.
pub async fn get_settings(state: Arc<RoutesState>) -> Response {
    let settings = state.settings.read().await.clone();
    let masked = validate::mask_settings(&settings);
    let status = state.runtime.status();
    let mut val = serde_json::to_value(&masked).unwrap_or_else(|_| json!({}));
    if let Some(obj) = val.as_object_mut() {
        obj.insert("status".to_string(), json!(status));
    }
    Json(val).into_response()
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
    if let Err(problems) =
        validate::merge_and_hash_passwords(&mut submitted, &guard, state.bcrypt_cost)
    {
        return problems_response("invalid ftp configuration", problems);
    }

    let usable_shared = state.shared_users.usable_user_count();
    let has_certs = state.runtime.has_certs();
    let problems = validate::validate_settings(&submitted, usable_shared, has_certs, true);
    if !problems.is_empty() {
        return problems_response("invalid ftp configuration", problems);
    }

    let persist = Arc::clone(&state.persist);
    let to_save = submitted.clone();
    let saved = tokio::task::spawn_blocking(move || persist(&to_save)).await;
    match saved {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            tracing::warn!(%err, "failed to persist ftp.json");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "failed to persist ftp configuration" })),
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

    // Detect local users whose password changed so existing sessions are kicked.
    let changed_local_pw: Vec<String> = submitted
        .users
        .iter()
        .filter(|next_u| {
            guard
                .users
                .iter()
                .find(|prev_u| prev_u.name.eq_ignore_ascii_case(&next_u.name))
                .is_some_and(|prev_u| prev_u.password != next_u.password)
        })
        .map(|u| u.name.clone())
        .collect();

    *guard = submitted.clone();
    drop(guard);

    if let Err(err) = state.runtime.apply(submitted).await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response();
    }

    for name in changed_local_pw {
        state.runtime.disconnect_user(&name);
    }

    Json(json!({ "ok": true })).into_response()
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

/// Returns the current listener status.
pub async fn get_status(state: Arc<RoutesState>) -> Response {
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

fn problems_response(message: &str, problems: Vec<validate::Problem>) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({
            "error": message,
            "problems": problems,
        })),
    )
        .into_response()
}
