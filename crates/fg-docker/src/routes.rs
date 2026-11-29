//! Axum management router for `/api/docker/*` (WP-60 §4).

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{FromRequestParts, Path, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use fg_webterminal::ws::{self as term_ws, ClientMsg, ProtocolError, ServerMsg};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use crate::DockerHandle;
use crate::client::DockerError;
use crate::compose::{
    aggregate_compose_projects, build_compose_invocation, collect_compose_logs,
    resolve_project_file, sort_project_containers_self_last,
};
use crate::model::{
    BatchUpgradeRequest, BuildImageRequest, CommitRequest, ComposeDownRequest, ComposeFileRequest,
    ComposeUpRequest, ContainerFilter, ContainerSpec, ExecSpec, FileMkdirRequest,
    FileRenameRequest, FileUploadRequest, FileWriteRequest, NetworkConnectRequest,
    NetworkCreateRequest, NetworkDisconnectRequest, PruneRequest, PullImageRequest,
    PushImageRequest, RenameRequest, Settings, TagImageRequest, VolumeCreateRequest, limits,
};
use crate::redact::{
    CallerContext, CallerRole, redact_container_inspect, redact_container_summary,
    redact_image_inspect, redact_process_list, redact_settings,
};
use crate::self_protect::{
    DestructiveComposeOp, DestructiveContainerOp, build_recreate_body_from_inspect,
};
use crate::tasks::{CancelSemantics, TaskError, TaskKind};
use crate::upgrade::{
    check_all_container_updates, check_image_update, spawn_batch_upgrade, upgrade_container,
};
use crate::validate::{
    container_spec_to_engine_json, find_registry_auth, merge_settings,
    validate_compose_project_name, validate_container_spec, validate_file_edit_size,
    validate_settings,
};

/// Standard JSON API error response (`{"error": "..."}` with `Cache-Control: no-store`).
#[derive(Debug)]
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

    pub fn forbidden(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, msg)
    }

    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, msg)
    }

    pub fn conflict(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, msg)
    }

    pub fn internal(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, msg)
    }
}

impl From<DockerError> for ApiError {
    fn from(err: DockerError) -> Self {
        Self::new(err.status_code(), err.to_string())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut resp = (self.status, Json(json!({ "error": self.message }))).into_response();
        resp.headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        resp
    }
}

fn json_ok<T: Serialize>(value: T) -> Response {
    let mut resp = Json(value).into_response();
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn binary_download(bytes: Vec<u8>, content_type: &'static str, filename: &str) -> Response {
    let mut resp = (StatusCode::OK, bytes).into_response();
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    if let Ok(cd) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        resp.headers_mut().insert(CONTENT_DISPOSITION, cd);
    }
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// Extracts [`CallerContext`] from request extensions or `x-fg-caller-role` / `x-fg-actor-id`.
pub struct ExtractedCaller(pub CallerContext);

impl<S: Send + Sync> FromRequestParts<S> for ExtractedCaller {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        if let Some(ctx) = parts.extensions.get::<CallerContext>() {
            return Ok(Self(ctx.clone()));
        }
        let role = match parts
            .headers
            .get("x-fg-caller-role")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
        {
            Some("readonly") | Some("read_only") | Some("docker:read") => CallerRole::ReadOnly,
            Some("api-write") | Some("api_write") | Some("docker:write") | Some("token") => {
                CallerRole::ApiWrite
            }
            _ => CallerRole::Session,
        };
        let actor_id = parts
            .headers
            .get("x-fg-actor-id")
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("default-session")
            .to_owned();
        Ok(Self(CallerContext { role, actor_id }))
    }
}

fn require_write(caller: &CallerContext) -> Result<(), ApiError> {
    if !caller.can_write() {
        return Err(ApiError::forbidden("只读权限禁止执行写操作"));
    }
    Ok(())
}

fn query_param(uri: &Uri, key: &str) -> Option<String> {
    let q = uri.query()?;
    url::form_urlencoded::parse(q.as_bytes())
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

fn query_bool(uri: &Uri, key: &str) -> bool {
    matches!(
        query_param(uri, key)
            .as_deref()
            .map(str::trim)
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some("1" | "true" | "yes")
    )
}

fn query_usize(uri: &Uri, key: &str) -> Option<usize> {
    query_param(uri, key)?.trim().parse().ok()
}

fn query_u16(uri: &Uri, key: &str) -> u16 {
    query_param(uri, key)
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0)
}

/// Builds the full `/api/docker/*` Axum router backed by `handle`.
pub fn router(handle: Arc<DockerHandle>) -> Router {
    Router::new()
        // Settings
        .route("/api/docker/settings", get(get_settings).put(put_settings))
        .route("/api/docker/settings/secrets", get(get_settings_secrets))
        // System
        .route("/api/docker/info", get(get_info))
        .route("/api/docker/df", get(get_disk_usage))
        .route("/api/docker/disk-usage", get(get_disk_usage))
        .route("/api/docker/prune", post(post_prune))
        .route("/api/docker/summary", get(get_summary))
        // Tasks
        .route("/api/docker/tasks", get(list_tasks).delete(clear_tasks))
        .route("/api/docker/tasks/{id}", get(get_task))
        .route("/api/docker/tasks/{id}/cancel", post(cancel_task))
        // Containers
        .route(
            "/api/docker/containers",
            get(list_containers).post(create_container),
        )
        .route(
            "/api/docker/containers/check-all",
            post(check_all_containers),
        )
        .route(
            "/api/docker/containers/upgrade-batch",
            post(upgrade_batch_containers),
        )
        .route(
            "/api/docker/containers/{id}",
            get(inspect_container).delete(remove_container),
        )
        .route(
            "/api/docker/containers/{id}/secrets",
            get(get_container_secrets),
        )
        .route("/api/docker/containers/{id}/edit", post(edit_container))
        .route("/api/docker/containers/{id}/start", post(start_container))
        .route("/api/docker/containers/{id}/stop", post(stop_container))
        .route(
            "/api/docker/containers/{id}/restart",
            post(restart_container),
        )
        .route("/api/docker/containers/{id}/pause", post(pause_container))
        .route(
            "/api/docker/containers/{id}/unpause",
            post(unpause_container),
        )
        .route("/api/docker/containers/{id}/kill", post(kill_container))
        .route("/api/docker/containers/{id}/rename", post(rename_container))
        .route("/api/docker/containers/{id}/commit", post(commit_container))
        .route("/api/docker/containers/{id}/logs", get(container_logs))
        .route("/api/docker/containers/{id}/stats", get(container_stats))
        .route(
            "/api/docker/containers/{id}/processes",
            get(container_processes),
        )
        .route(
            "/api/docker/containers/{id}/files",
            get(container_files_list)
                .put(container_files_write)
                .delete(container_files_delete),
        )
        .route(
            "/api/docker/containers/{id}/files/list",
            get(container_files_list),
        )
        .route(
            "/api/docker/containers/{id}/files/read",
            get(container_files_read),
        )
        .route(
            "/api/docker/containers/{id}/files/write",
            post(container_files_write),
        )
        .route(
            "/api/docker/containers/{id}/files/upload",
            post(container_files_upload),
        )
        .route(
            "/api/docker/containers/{id}/files/mkdir",
            post(container_files_mkdir),
        )
        .route(
            "/api/docker/containers/{id}/files/rename",
            post(container_files_rename),
        )
        .route(
            "/api/docker/containers/{id}/files/download",
            get(container_files_download),
        )
        .route(
            "/api/docker/containers/{id}/exec/ws",
            get(container_exec_ws),
        )
        .route("/api/docker/containers/{id}/exec", get(container_exec_ws))
        .route(
            "/api/docker/containers/{id}/check",
            post(check_single_container),
        )
        .route(
            "/api/docker/containers/{id}/upgrade",
            post(upgrade_single_container),
        )
        // Images
        .route("/api/docker/images", get(list_images))
        .route("/api/docker/images/pull", post(pull_image))
        .route("/api/docker/images/push", post(push_image))
        .route("/api/docker/images/tag", post(tag_image_body))
        .route("/api/docker/images/build", post(build_image))
        .route(
            "/api/docker/images/check-updates",
            post(check_all_containers),
        )
        .route(
            "/api/docker/images/upgrade-check",
            post(check_all_containers),
        )
        .route("/api/docker/images/import", post(import_image))
        .route("/api/docker/images/load", post(import_image))
        .route("/api/docker/images/search", get(search_images))
        .route(
            "/api/docker/images/{id}",
            get(inspect_image).delete(remove_image),
        )
        .route("/api/docker/images/{id}/tag", post(tag_image_path))
        .route("/api/docker/images/{id}/export", get(export_image))
        // Networks
        .route(
            "/api/docker/networks",
            get(list_networks).post(create_network),
        )
        .route("/api/docker/networks/{id}", delete(remove_network))
        .route("/api/docker/networks/{id}/connect", post(connect_network))
        .route(
            "/api/docker/networks/{id}/disconnect",
            post(disconnect_network),
        )
        // Volumes
        .route("/api/docker/volumes", get(list_volumes).post(create_volume))
        .route("/api/docker/volumes/{name}", delete(remove_volume))
        .route("/api/docker/volumes/{name}/export", get(export_volume))
        .route("/api/docker/volumes/{name}/import", post(import_volume))
        // Compose
        .route("/api/docker/compose", get(list_compose))
        .route("/api/docker/compose/projects", get(list_compose))
        .route("/api/docker/compose/{name}", delete(delete_compose))
        .route("/api/docker/compose/{name}/up", post(compose_up))
        .route("/api/docker/compose/{name}/down", post(compose_down))
        .route("/api/docker/compose/{name}/start", post(compose_start))
        .route("/api/docker/compose/{name}/stop", post(compose_stop))
        .route("/api/docker/compose/{name}/restart", post(compose_restart))
        .route("/api/docker/compose/{name}/pause", post(compose_pause))
        .route("/api/docker/compose/{name}/unpause", post(compose_unpause))
        .route("/api/docker/compose/{name}/logs", get(compose_logs))
        .route(
            "/api/docker/compose/{name}/file",
            get(get_compose_file).put(put_compose_file),
        )
        .route(
            "/api/docker/compose/{name}/config",
            get(get_compose_file).put(put_compose_file),
        )
        .with_state(handle)
}

// ---------------------------------------------------------------------------
// Settings Handlers
// ---------------------------------------------------------------------------

async fn get_settings(State(handle): State<Arc<DockerHandle>>) -> Response {
    let settings = handle.settings_snapshot();
    json_ok(redact_settings(&settings))
}

async fn get_settings_secrets(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    Ok(json_ok(handle.settings_snapshot()))
}

async fn put_settings(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Json(incoming): Json<Settings>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    let existing = handle.settings_snapshot();
    let merged = merge_settings(&existing, incoming);
    validate_settings(&merged).map_err(|e| ApiError::bad_request(e.to_string()))?;
    handle
        .save_settings(merged.clone())
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(json_ok(redact_settings(&merged)))
}

// ---------------------------------------------------------------------------
// System Handlers
// ---------------------------------------------------------------------------

async fn get_info(State(handle): State<Arc<DockerHandle>>) -> Result<Response, ApiError> {
    let client = handle.client();
    let info = client.info().await?;
    let version = client.version().await.unwrap_or_default();
    let self_info = handle.self_guard.info();
    Ok(json_ok(json!({
        "info": info,
        "version": version,
        "self": self_info,
    })))
}

async fn get_disk_usage(State(handle): State<Arc<DockerHandle>>) -> Result<Response, ApiError> {
    let df = handle.client().disk_usage().await?;
    Ok(json_ok(df))
}

async fn post_prune(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Json(req): Json<PruneRequest>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    let result = handle.client().prune(&req).await?;
    Ok(json_ok(result))
}

async fn get_summary(State(handle): State<Arc<DockerHandle>>) -> Response {
    json_ok(handle.summary().await)
}

// ---------------------------------------------------------------------------
// Task Handlers
// ---------------------------------------------------------------------------

async fn list_tasks(State(handle): State<Arc<DockerHandle>>) -> Response {
    json_ok(handle.tasks.list())
}

async fn get_task(
    State(handle): State<Arc<DockerHandle>>,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let task = handle
        .tasks
        .get(&id)
        .ok_or_else(|| ApiError::not_found(format!("任务不存在: {id}")))?;
    Ok(json_ok(task))
}

async fn cancel_task(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    let outcome = handle.tasks.cancel(&id).await;
    Ok(json_ok(json!({ "id": id, "outcome": outcome })))
}

async fn clear_tasks(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    let cleared = handle.tasks.clear_finished();
    Ok(json_ok(json!({ "cleared": cleared })))
}

// ---------------------------------------------------------------------------
// Container Handlers
// ---------------------------------------------------------------------------

async fn list_containers(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    uri: Uri,
) -> Result<Response, ApiError> {
    let filter = match query_param(&uri, "status")
        .as_deref()
        .map(str::trim)
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("running") => ContainerFilter::Running,
        Some("stopped") => ContainerFilter::Stopped,
        Some("abnormal") => ContainerFilter::Abnormal,
        _ => ContainerFilter::All,
    };
    let mut containers = handle.client().list_containers(true).await?;
    let snapshot = containers.clone();
    for c in &mut containers {
        c.is_self = handle.self_guard.is_self_container(&c.id, &snapshot);
        if !caller.can_write() {
            redact_container_summary(c);
        }
    }
    let filtered: Vec<_> = containers
        .into_iter()
        .filter(|c| c.matches_filter(filter))
        .collect();
    Ok(json_ok(filtered))
}

async fn create_container(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Json(spec): Json<ContainerSpec>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    validate_container_spec(&spec).map_err(|e| ApiError::bad_request(e.to_string()))?;
    let client = handle.client();
    if spec.pull {
        let settings = handle.settings_snapshot();
        client
            .pull_image_with_mirrors(
                &spec.image,
                &settings.registries,
                &settings.mirrors,
                CancellationToken::new(),
                |_| {},
            )
            .await?;
    }
    let body = container_spec_to_engine_json(&spec);
    let name = if spec.name.trim().is_empty() {
        None
    } else {
        Some(spec.name.trim())
    };
    let id = client.create_container(name, &body).await?;
    if spec.start
        && let Err(err) = client.start_container(&id).await
    {
        // Clean up newly created container on start failure.
        let _ = client.remove_container(&id, false, true).await;
        return Err(ApiError::from(err));
    }
    Ok(json_ok(json!({ "id": id })))
}

async fn inspect_container(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let client = handle.client();
    let mut detail = client.inspect_container(&id).await?;
    let list = client.list_containers(true).await.unwrap_or_default();
    detail.is_self = handle.self_guard.is_self_container(&detail.id, &list);
    if !caller.can_write() {
        redact_container_inspect(&mut detail);
    }
    Ok(json_ok(detail))
}

async fn get_container_secrets(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    let detail = handle.client().inspect_container(&id).await?;
    Ok(json_ok(json!({
        "env": detail.config.env,
        "cmd": detail.config.cmd,
        "entrypoint": detail.config.entrypoint,
        "args": detail.args,
    })))
}

async fn edit_container(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(id): Path<String>,
    Json(spec): Json<ContainerSpec>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    validate_container_spec(&spec).map_err(|e| ApiError::bad_request(e.to_string()))?;
    let client = handle.client();
    let containers = client.list_containers(true).await.unwrap_or_default();
    handle
        .self_guard
        .check_container_op(DestructiveContainerOp::EditRebuild, &id, &containers)?;

    let old_raw = client.inspect_container_raw(&id).await?;
    let old = client.inspect_container(&id).await?;
    let orig_name = old.name.trim_start_matches('/').to_owned();
    let new_name = if spec.name.trim().is_empty() {
        orig_name.clone()
    } else {
        spec.name.trim().to_owned()
    };
    let was_running = old.state.running;
    let backup_name = format!("{orig_name}-edit-bak");

    let mut body = container_spec_to_engine_json(&spec);
    if body
        .get("Image")
        .and_then(Value::as_str)
        .unwrap_or("")
        .is_empty()
    {
        body = build_recreate_body_from_inspect(&old_raw, &old.config.image);
    }

    if was_running {
        client.stop_container(&old.id, Some(30)).await?;
    }
    client.rename_container(&old.id, &backup_name).await?;

    let created = client.create_container(Some(&new_name), &body).await;
    let new_id = match created {
        Ok(nid) => nid,
        Err(err) => {
            let _ = client.rename_container(&old.id, &orig_name).await;
            if was_running {
                let _ = client.start_container(&old.id).await;
            }
            return Err(ApiError::from(err));
        }
    };
    if (spec.start || was_running)
        && let Err(err) = client.start_container(&new_id).await
    {
        let _ = client.remove_container(&new_id, false, true).await;
        let _ = client.rename_container(&old.id, &orig_name).await;
        if was_running {
            let _ = client.start_container(&old.id).await;
        }
        return Err(ApiError::from(err));
    }
    let _ = client.remove_container(&old.id, false, true).await;
    Ok(json_ok(json!({ "id": new_id })))
}

async fn start_container(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    handle.client().start_container(&id).await?;
    Ok(json_ok(json!({ "ok": true })))
}

async fn stop_container(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    let client = handle.client();
    let containers = client.list_containers(true).await.unwrap_or_default();
    handle
        .self_guard
        .check_container_op(DestructiveContainerOp::Stop, &id, &containers)?;
    client.stop_container(&id, None).await?;
    Ok(json_ok(json!({ "ok": true })))
}

async fn restart_container(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    handle.client().restart_container(&id, None).await?;
    Ok(json_ok(json!({ "ok": true })))
}

async fn pause_container(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    let client = handle.client();
    let containers = client.list_containers(true).await.unwrap_or_default();
    handle
        .self_guard
        .check_container_op(DestructiveContainerOp::Pause, &id, &containers)?;
    client.pause_container(&id).await?;
    Ok(json_ok(json!({ "ok": true })))
}

async fn unpause_container(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    handle.client().unpause_container(&id).await?;
    Ok(json_ok(json!({ "ok": true })))
}

async fn kill_container(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(id): Path<String>,
    uri: Uri,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    let client = handle.client();
    let containers = client.list_containers(true).await.unwrap_or_default();
    handle
        .self_guard
        .check_container_op(DestructiveContainerOp::Kill, &id, &containers)?;
    let signal = query_param(&uri, "signal");
    client.kill_container(&id, signal.as_deref()).await?;
    Ok(json_ok(json!({ "ok": true })))
}

async fn rename_container(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(id): Path<String>,
    Json(req): Json<RenameRequest>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    if req.name.trim().is_empty() {
        return Err(ApiError::bad_request("新容器名称不能为空"));
    }
    handle.client().rename_container(&id, &req.name).await?;
    Ok(json_ok(json!({ "ok": true })))
}

async fn remove_container(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(id): Path<String>,
    uri: Uri,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    let client = handle.client();
    let containers = client.list_containers(true).await.unwrap_or_default();
    handle
        .self_guard
        .check_container_op(DestructiveContainerOp::Remove, &id, &containers)?;
    client
        .remove_container(&id, query_bool(&uri, "volumes"), query_bool(&uri, "force"))
        .await?;
    Ok(json_ok(json!({ "ok": true })))
}

async fn commit_container(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(id): Path<String>,
    Json(req): Json<CommitRequest>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    let image_id = handle.client().commit_container(&id, &req).await?;
    Ok(json_ok(json!({ "id": image_id })))
}

async fn container_logs(
    State(handle): State<Arc<DockerHandle>>,
    Path(id): Path<String>,
    uri: Uri,
) -> Result<Response, ApiError> {
    let logs = handle
        .client()
        .container_logs_snapshot(
            &id,
            query_bool(&uri, "timestamps"),
            query_usize(&uri, "tail"),
        )
        .await?;
    Ok(json_ok(json!({ "logs": logs })))
}

async fn container_stats(
    State(handle): State<Arc<DockerHandle>>,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let stats = handle.client().container_stats_once(&id).await?;
    Ok(json_ok(stats))
}

async fn container_processes(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let mut top = handle.client().container_top(&id).await?;
    if !caller.can_write() {
        redact_process_list(&mut top);
    }
    Ok(json_ok(top))
}

// ---------------------------------------------------------------------------
// Container File Handlers (write-only, <= 1 MiB online edit cap)
// ---------------------------------------------------------------------------

async fn container_files_list(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(id): Path<String>,
    uri: Uri,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    let path = query_param(&uri, "path").unwrap_or_else(|| "/".to_owned());
    let entries = handle.client().list_files(&id, &path).await?;
    Ok(json_ok(entries))
}

async fn container_files_read(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(id): Path<String>,
    uri: Uri,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    let path = query_param(&uri, "path").unwrap_or_else(|| "/".to_owned());
    let bytes = handle.client().read_file(&id, &path).await?;
    let (content, is_base64) = match String::from_utf8(bytes) {
        Ok(text) => (text, false),
        Err(err) => (BASE64_STD.encode(err.into_bytes()), true),
    };
    Ok(json_ok(json!({
        "path": path,
        "content": content,
        "base64": is_base64,
    })))
}

async fn container_files_write(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(id): Path<String>,
    Json(req): Json<FileWriteRequest>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    let bytes = if req.base64 {
        BASE64_STD
            .decode(&req.content)
            .map_err(|e| ApiError::bad_request(format!("base64 解码失败: {e}")))?
    } else {
        req.content.into_bytes()
    };
    validate_file_edit_size(bytes.len())
        .map_err(|e| ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, e.to_string()))?;
    handle.client().write_file(&id, &req.path, &bytes).await?;
    Ok(json_ok(json!({ "ok": true })))
}

async fn container_files_upload(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(id): Path<String>,
    Json(req): Json<FileUploadRequest>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    let mut decoded = Vec::with_capacity(req.files.len());
    for item in req.files {
        let bytes = BASE64_STD
            .decode(&item.content_base64)
            .map_err(|e| ApiError::bad_request(format!("上传文件 {} 解码失败: {e}", item.name)))?;
        decoded.push((item.name, bytes));
    }
    handle
        .client()
        .upload_files(&id, &req.dir, &decoded)
        .await?;
    Ok(json_ok(json!({ "ok": true })))
}

async fn container_files_mkdir(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(id): Path<String>,
    Json(req): Json<FileMkdirRequest>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    handle.client().mkdir(&id, &req.path).await?;
    Ok(json_ok(json!({ "ok": true })))
}

async fn container_files_rename(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(id): Path<String>,
    Json(req): Json<FileRenameRequest>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    handle
        .client()
        .rename_file(&id, &req.old_path, &req.new_path)
        .await?;
    Ok(json_ok(json!({ "ok": true })))
}

async fn container_files_download(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(id): Path<String>,
    uri: Uri,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    let path = query_param(&uri, "path").unwrap_or_else(|| "/".to_owned());
    let gz = handle.client().download_tar_gz(&id, &path).await?;
    Ok(binary_download(gz, "application/gzip", "archive.tar.gz"))
}

async fn container_files_delete(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(id): Path<String>,
    uri: Uri,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    let path = query_param(&uri, "path").unwrap_or_else(|| "/".to_owned());
    handle.client().delete_file(&id, &path).await?;
    Ok(json_ok(json!({ "ok": true })))
}

// ---------------------------------------------------------------------------
// Container Terminal WebSocket (reuses fg_webterminal::ws protocol)
// ---------------------------------------------------------------------------

async fn container_exec_ws(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(id): Path<String>,
    uri: Uri,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    let client = handle.client();
    let inspect = client.inspect_container(&id).await?;
    if !inspect.state.running {
        return Err(ApiError::conflict("容器未运行，无法打开终端"));
    }
    let cmd = match query_param(&uri, "cmd")
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(c) => c.split_whitespace().map(str::to_owned).collect(),
        None => vec!["/bin/sh".to_owned()],
    };
    let spec = ExecSpec {
        cmd,
        user: query_param(&uri, "user").unwrap_or_default(),
        working_dir: query_param(&uri, "workdir").unwrap_or_default(),
        tty: true,
        cols: query_u16(&uri, "cols"),
        rows: query_u16(&uri, "rows"),
    };
    Ok(ws.on_upgrade(move |socket| drive_exec_ws(socket, client, id, spec)))
}

async fn drive_exec_ws(
    socket: WebSocket,
    client: crate::client::DockerClient,
    container_id: String,
    spec: ExecSpec,
) {
    let (mut ws_tx, mut ws_rx) = socket.split();
    let hijacked = match client.exec_start_hijack(&container_id, &spec).await {
        Ok(h) => h,
        Err(err) => {
            let _ = ws_tx
                .send(Message::Text(
                    term_ws::encode(&ServerMsg::Exit(err.to_string())).into(),
                ))
                .await;
            return;
        }
    };

    let exec_id = hijacked.exec_id;
    let _ = ws_tx
        .send(Message::Text(
            term_ws::encode(&ServerMsg::Started(exec_id.clone())).into(),
        ))
        .await;

    let (mut tty_read, mut tty_write) = tokio::io::split(hijacked.stream);
    let mut read_buf = vec![0u8; 4096];

    loop {
        tokio::select! {
            read_res = tty_read.read(&mut read_buf) => {
                match read_res {
                    Ok(0) => {
                        let _ = ws_tx
                            .send(Message::Text(term_ws::encode(&ServerMsg::Exit("closed".into())).into()))
                            .await;
                        break;
                    }
                    Ok(n) => {
                        if ws_tx.send(Message::Binary(Bytes::copy_from_slice(&read_buf[..n]))).await.is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        let _ = ws_tx
                            .send(Message::Text(term_ws::encode(&ServerMsg::Exit(err.to_string())).into()))
                            .await;
                        break;
                    }
                }
            }
            ws_msg = ws_rx.next() => {
                match ws_msg {
                    Some(Ok(Message::Text(text))) => {
                        match term_ws::decode(&text) {
                            Ok(ClientMsg::Input(data)) => {
                                if tty_write.write_all(data.as_bytes()).await.is_err() {
                                    break;
                                }
                            }
                            Ok(ClientMsg::Resize { cols, rows }) => {
                                let _ = client.exec_resize(&exec_id, cols, rows).await;
                            }
                            Ok(ClientMsg::Ping) => {
                                if ws_tx.send(Message::Text(term_ws::encode(&ServerMsg::Pong).into())).await.is_err() {
                                    break;
                                }
                            }
                            Err(ProtocolError::UnknownType(_)) => {}
                            Err(ProtocolError::Malformed(msg)) => {
                                let _ = ws_tx
                                    .send(Message::Text(term_ws::encode(&ServerMsg::Notice(msg)).into()))
                                    .await;
                            }
                        }
                    }
                    Some(Ok(Message::Binary(bin))) => {
                        if tty_write.write_all(&bin).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(_)) => {}
                    Some(Err(_)) => break,
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Upgrade & Update Check Handlers
// ---------------------------------------------------------------------------

async fn check_single_container(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    let client = handle.client();
    let inspect = client.inspect_container(&id).await?;
    let settings = handle.settings_snapshot();
    let status = check_image_update(&client, &inspect.config.image, &settings).await;
    handle.updates.record_status(status.clone());
    Ok(json_ok(status))
}

async fn check_all_containers(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    let client = handle.client();
    let settings = handle.settings_snapshot();
    let results = check_all_container_updates(
        &client,
        &settings,
        &handle.updates,
        handle.event_bus.as_ref(),
    )
    .await?;
    Ok(json_ok(results))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
struct UpgradeSingleBody {
    image: Option<String>,
    force: bool,
}

async fn upgrade_single_container(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(id): Path<String>,
    body: Option<Json<UpgradeSingleBody>>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    let opts = body.map(|Json(b)| b).unwrap_or_default();
    let client = handle.client();
    let settings = handle.settings_snapshot();
    let result = upgrade_container(
        &client,
        &handle.self_guard,
        &settings,
        &id,
        opts.image.as_deref(),
        opts.force,
        CancellationToken::new(),
        |_| {},
    )
    .await?;
    Ok(json_ok(result))
}

async fn upgrade_batch_containers(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Json(req): Json<BatchUpgradeRequest>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    if req.container_ids.is_empty() {
        return Err(ApiError::bad_request("容器列表不能为空"));
    }
    let task_id = spawn_batch_upgrade(
        &handle.tasks,
        handle.client(),
        Arc::clone(&handle.self_guard),
        handle.settings_snapshot(),
        req.container_ids,
        req.force,
    );
    Ok(json_ok(json!({ "taskId": task_id })))
}

// ---------------------------------------------------------------------------
// Image Handlers
// ---------------------------------------------------------------------------

async fn list_images(State(handle): State<Arc<DockerHandle>>) -> Result<Response, ApiError> {
    let images = handle.client().list_images().await?;
    Ok(json_ok(images))
}

async fn inspect_image(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let mut detail = handle.client().inspect_image(&id).await?;
    if !caller.can_write() {
        redact_image_inspect(&mut detail);
    }
    Ok(json_ok(detail))
}

async fn remove_image(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(id): Path<String>,
    uri: Uri,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    handle
        .client()
        .remove_image(&id, query_bool(&uri, "force"))
        .await?;
    Ok(json_ok(json!({ "ok": true })))
}

async fn pull_image(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Json(req): Json<PullImageRequest>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    if req.reference.trim().is_empty() {
        return Err(ApiError::bad_request("镜像名称不能为空"));
    }
    let client = handle.client();
    let settings = handle.settings_snapshot();
    let reference = req.reference.trim().to_owned();
    let title = format!("拉取镜像 {reference}");
    let task_id = handle.tasks.spawn(
        TaskKind::Pull,
        title,
        CancelSemantics::Immediate,
        move |th| {
            Box::pin(async move {
                let h = th.clone();
                match client
                    .pull_image_with_mirrors(
                        &reference,
                        &settings.registries,
                        &settings.mirrors,
                        th.token(),
                        move |line| h.append_line(line),
                    )
                    .await
                {
                    Ok(_) => Ok(()),
                    Err(_) if th.is_cancelled() => Err(TaskError::Cancelled),
                    Err(err) => Err(TaskError::Failed(err.to_string())),
                }
            })
        },
    );
    Ok(json_ok(json!({ "taskId": task_id })))
}

async fn push_image(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Json(req): Json<PushImageRequest>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    if req.reference.trim().is_empty() {
        return Err(ApiError::bad_request("镜像名称不能为空"));
    }
    let client = handle.client();
    let settings = handle.settings_snapshot();
    let reference = req.reference.trim().to_owned();
    let title = format!("推送镜像 {reference}");
    let task_id = handle.tasks.spawn(
        TaskKind::Push,
        title,
        CancelSemantics::Immediate,
        move |th| {
            Box::pin(async move {
                let auth = find_registry_auth(&reference, &settings.registries).cloned();
                let h = th.clone();
                match client
                    .push_image(&reference, auth.as_ref(), th.token(), move |line| {
                        h.append_line(line)
                    })
                    .await
                {
                    Ok(()) => Ok(()),
                    Err(_) if th.is_cancelled() => Err(TaskError::Cancelled),
                    Err(err) => Err(TaskError::Failed(err.to_string())),
                }
            })
        },
    );
    Ok(json_ok(json!({ "taskId": task_id })))
}

async fn tag_image_body(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Json(req): Json<TagImageRequest>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    if req.source.trim().is_empty() || req.repo.trim().is_empty() {
        return Err(ApiError::bad_request("源镜像与目标仓库均不能为空"));
    }
    handle
        .client()
        .tag_image(&req.source, &req.repo, &req.tag)
        .await?;
    Ok(json_ok(json!({ "ok": true })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TagPathBody {
    repo: String,
    #[serde(default)]
    tag: String,
}

async fn tag_image_path(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(id): Path<String>,
    Json(req): Json<TagPathBody>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    handle.client().tag_image(&id, &req.repo, &req.tag).await?;
    Ok(json_ok(json!({ "ok": true })))
}

async fn build_image(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Json(req): Json<BuildImageRequest>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    if req.dockerfile.trim().is_empty() && req.remote.trim().is_empty() {
        return Err(ApiError::bad_request("必须提供 Dockerfile 或远程构建地址"));
    }
    let client = handle.client();
    let title = format!("构建镜像 {}", req.tag);
    let task_id = handle.tasks.spawn(
        TaskKind::Build,
        title,
        CancelSemantics::Immediate,
        move |th| {
            Box::pin(async move {
                let h = th.clone();
                match client
                    .build_image(&req, th.token(), move |line| h.append_line(line))
                    .await
                {
                    Ok(()) => Ok(()),
                    Err(_) if th.is_cancelled() => Err(TaskError::Cancelled),
                    Err(err) => Err(TaskError::Failed(err.to_string())),
                }
            })
        },
    );
    Ok(json_ok(json!({ "taskId": task_id })))
}

async fn import_image(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    body: Bytes,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    let msg = handle.client().import_image(body).await?;
    Ok(json_ok(json!({ "output": msg })))
}

async fn export_image(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    let bytes = handle.client().export_image(&id).await?;
    Ok(binary_download(
        bytes.to_vec(),
        "application/x-tar",
        "image.tar",
    ))
}

async fn search_images(
    State(handle): State<Arc<DockerHandle>>,
    uri: Uri,
) -> Result<Response, ApiError> {
    let term = query_param(&uri, "term").unwrap_or_default();
    let limit = query_usize(&uri, "limit").unwrap_or(25);
    let results = handle.client().search_images(&term, limit).await?;
    Ok(json_ok(results))
}

// ---------------------------------------------------------------------------
// Network Handlers
// ---------------------------------------------------------------------------

async fn list_networks(State(handle): State<Arc<DockerHandle>>) -> Result<Response, ApiError> {
    let nets = handle.client().list_networks().await?;
    Ok(json_ok(nets))
}

async fn create_network(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Json(req): Json<NetworkCreateRequest>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    let id = handle.client().create_network(&req).await?;
    Ok(json_ok(json!({ "id": id })))
}

async fn remove_network(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    handle.client().remove_network(&id).await?;
    Ok(json_ok(json!({ "ok": true })))
}

async fn connect_network(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(id): Path<String>,
    Json(req): Json<NetworkConnectRequest>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    handle.client().connect_network(&id, &req).await?;
    Ok(json_ok(json!({ "ok": true })))
}

async fn disconnect_network(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(id): Path<String>,
    Json(req): Json<NetworkDisconnectRequest>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    handle.client().disconnect_network(&id, &req).await?;
    Ok(json_ok(json!({ "ok": true })))
}

// ---------------------------------------------------------------------------
// Volume Handlers
// ---------------------------------------------------------------------------

async fn list_volumes(State(handle): State<Arc<DockerHandle>>) -> Result<Response, ApiError> {
    let vols = handle.client().list_volumes().await?;
    Ok(json_ok(vols))
}

async fn create_volume(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Json(req): Json<VolumeCreateRequest>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    let vol = handle.client().create_volume(&req).await?;
    Ok(json_ok(vol))
}

async fn remove_volume(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(name): Path<String>,
    uri: Uri,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    handle
        .client()
        .remove_volume(&name, query_bool(&uri, "force"))
        .await?;
    Ok(json_ok(json!({ "ok": true })))
}

async fn export_volume(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(name): Path<String>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    let gz = handle.client().export_volume(&name).await?;
    Ok(binary_download(
        gz,
        "application/gzip",
        &format!("{name}.tar.gz"),
    ))
}

async fn import_volume(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(name): Path<String>,
    body: Bytes,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    handle.client().import_volume(&name, body).await?;
    Ok(json_ok(json!({ "ok": true })))
}

// ---------------------------------------------------------------------------
// Compose Handlers
// ---------------------------------------------------------------------------

async fn list_compose(State(handle): State<Arc<DockerHandle>>) -> Result<Response, ApiError> {
    let containers = handle.client().list_containers(true).await?;
    let projects =
        aggregate_compose_projects(&containers, &handle.compose_store, &handle.self_guard);
    Ok(json_ok(projects))
}

async fn get_compose_file(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(name): Path<String>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    validate_compose_project_name(&name).map_err(|e| ApiError::bad_request(e.to_string()))?;
    let content = handle
        .compose_store
        .read_yaml(&name)
        .map_err(|e| ApiError::not_found(e.to_string()))?;
    Ok(json_ok(json!({ "name": name, "content": content })))
}

async fn put_compose_file(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(name): Path<String>,
    Json(req): Json<ComposeFileRequest>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    validate_compose_project_name(&name).map_err(|e| ApiError::bad_request(e.to_string()))?;
    let (_, file) = handle
        .compose_store
        .write_yaml(&name, &req.content)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok(json_ok(json!({
        "name": name,
        "file": file.to_string_lossy(),
    })))
}

async fn compose_up(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(name): Path<String>,
    body: Option<Json<ComposeUpRequest>>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    validate_compose_project_name(&name).map_err(|e| ApiError::bad_request(e.to_string()))?;
    handle
        .self_guard
        .check_compose_op(DestructiveComposeOp::Up, &name)?;

    let req = body.map(|Json(b)| b).unwrap_or_default();
    if let Some(ref yaml) = req.content {
        handle
            .compose_store
            .write_yaml(&name, yaml)
            .map_err(|e| ApiError::bad_request(e.to_string()))?;
    }

    handle
        .compose_runner
        .check_available()
        .await
        .map_err(|msg| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, msg))?;

    let containers = handle
        .client()
        .list_containers(true)
        .await
        .unwrap_or_default();
    let (work_dir, file) = resolve_project_file(&handle.compose_store, &containers, &name)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;

    let mut sub = vec!["up", "-d"];
    if req.pull {
        sub.push("--pull");
        sub.push("always");
    }
    if req.build {
        sub.push("--build");
    }
    let inv = build_compose_invocation(&name, &file, &work_dir, &sub)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;

    let runner = Arc::clone(&handle.compose_runner);
    let task_id = handle.tasks.spawn(
        TaskKind::ComposeUp,
        format!("compose up {name}"),
        CancelSemantics::Signal {
            grace: limits::COMPOSE_CANCEL_GRACE,
        },
        move |th| {
            Box::pin(async move {
                let sig_rx = th.take_signal_rx().await;
                let h = th.clone();
                let sink = Arc::new(move |line: String| h.append_line(line));
                runner.run(inv, sink, sig_rx).await
            })
        },
    );
    Ok(json_ok(json!({ "taskId": task_id })))
}

async fn compose_down(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(name): Path<String>,
    body: Option<Json<ComposeDownRequest>>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    validate_compose_project_name(&name).map_err(|e| ApiError::bad_request(e.to_string()))?;
    handle
        .self_guard
        .check_compose_op(DestructiveComposeOp::Down, &name)?;

    handle
        .compose_runner
        .check_available()
        .await
        .map_err(|msg| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, msg))?;

    let req = body.map(|Json(b)| b).unwrap_or_default();
    let containers = handle
        .client()
        .list_containers(true)
        .await
        .unwrap_or_default();
    let (work_dir, file) = resolve_project_file(&handle.compose_store, &containers, &name)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;

    let mut sub = vec!["down"];
    if req.remove_volumes {
        sub.push("-v");
    }
    let inv = build_compose_invocation(&name, &file, &work_dir, &sub)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;

    let runner = Arc::clone(&handle.compose_runner);
    let task_id = handle.tasks.spawn(
        TaskKind::ComposeDown,
        format!("compose down {name}"),
        CancelSemantics::Signal {
            grace: limits::COMPOSE_CANCEL_GRACE,
        },
        move |th| {
            Box::pin(async move {
                let sig_rx = th.take_signal_rx().await;
                let h = th.clone();
                let sink = Arc::new(move |line: String| h.append_line(line));
                runner.run(inv, sink, sig_rx).await
            })
        },
    );
    Ok(json_ok(json!({ "taskId": task_id })))
}

async fn compose_start(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(name): Path<String>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    validate_compose_project_name(&name).map_err(|e| ApiError::bad_request(e.to_string()))?;
    let client = handle.client();
    let containers = client.list_containers(true).await?;
    for c in sort_project_containers_self_last(&containers, &name, &handle.self_guard) {
        client.start_container(&c.id).await?;
    }
    Ok(json_ok(json!({ "ok": true })))
}

async fn compose_stop(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(name): Path<String>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    validate_compose_project_name(&name).map_err(|e| ApiError::bad_request(e.to_string()))?;
    handle
        .self_guard
        .check_compose_op(DestructiveComposeOp::Stop, &name)?;
    let client = handle.client();
    let containers = client.list_containers(true).await?;
    for c in sort_project_containers_self_last(&containers, &name, &handle.self_guard) {
        client.stop_container(&c.id, None).await?;
    }
    Ok(json_ok(json!({ "ok": true })))
}

async fn compose_restart(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(name): Path<String>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    validate_compose_project_name(&name).map_err(|e| ApiError::bad_request(e.to_string()))?;
    let client = handle.client();
    let containers = client.list_containers(true).await?;
    // Self container is always restarted last.
    for c in sort_project_containers_self_last(&containers, &name, &handle.self_guard) {
        client.restart_container(&c.id, None).await?;
    }
    Ok(json_ok(json!({ "ok": true })))
}

async fn compose_pause(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(name): Path<String>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    validate_compose_project_name(&name).map_err(|e| ApiError::bad_request(e.to_string()))?;
    handle
        .self_guard
        .check_compose_op(DestructiveComposeOp::Pause, &name)?;
    let client = handle.client();
    let containers = client.list_containers(true).await?;
    for c in sort_project_containers_self_last(&containers, &name, &handle.self_guard) {
        client.pause_container(&c.id).await?;
    }
    Ok(json_ok(json!({ "ok": true })))
}

async fn compose_unpause(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(name): Path<String>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    validate_compose_project_name(&name).map_err(|e| ApiError::bad_request(e.to_string()))?;
    let client = handle.client();
    let containers = client.list_containers(true).await?;
    for c in sort_project_containers_self_last(&containers, &name, &handle.self_guard) {
        client.unpause_container(&c.id).await?;
    }
    Ok(json_ok(json!({ "ok": true })))
}

async fn delete_compose(
    State(handle): State<Arc<DockerHandle>>,
    ExtractedCaller(caller): ExtractedCaller,
    Path(name): Path<String>,
) -> Result<Response, ApiError> {
    require_write(&caller)?;
    validate_compose_project_name(&name).map_err(|e| ApiError::bad_request(e.to_string()))?;
    handle
        .self_guard
        .check_compose_op(DestructiveComposeOp::Delete, &name)?;
    handle
        .compose_store
        .delete_project(&name)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(json_ok(json!({ "ok": true })))
}

async fn compose_logs(
    State(handle): State<Arc<DockerHandle>>,
    Path(name): Path<String>,
    uri: Uri,
) -> Result<Response, ApiError> {
    validate_compose_project_name(&name).map_err(|e| ApiError::bad_request(e.to_string()))?;
    let logs = collect_compose_logs(
        &handle.client(),
        &name,
        query_bool(&uri, "timestamps"),
        query_usize(&uri, "tail"),
    )
    .await?;
    Ok(json_ok(json!({ "logs": logs })))
}
