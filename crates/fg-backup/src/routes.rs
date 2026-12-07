//! Axum management HTTP API for WP-70 (`fg-backup`).
//!
//! Endpoints:
//! - `GET|PUT /api/backup/settings`
//! - `GET     /api/backup/settings/secrets` (plus `/api/backup/secrets` alias)
//! - `GET     /api/backup/list`
//! - `POST    /api/backup/run`
//! - `GET     /api/backup/download/{name}`
//! - `DELETE  /api/backup/{name}`
//! - `POST    /api/backup/restore`
//! - `POST    /api/backup/upload-restore`
//! - `GET     /api/backup/status`

use std::sync::Arc;

use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Path, rejection::PathRejection},
    http::{
        HeaderMap, HeaderValue, StatusCode, Uri,
        header::{CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_TYPE},
    },
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use serde::Deserialize;
use serde_json::json;

use crate::{
    model::{RestoreOptions, Settings, limits},
    restore::RestoreError,
    runtime::{BackupManager, ManagerError},
};

/// Opens a named local archive, optionally requiring its observed revision.
#[cfg(unix)]
pub async fn local_download(
    manager: &BackupManager,
    name: &str,
    expected_revision: Option<String>,
) -> Result<Response, ManagerError> {
    let (reader, size) = manager
        .downloads
        .open_archive(name, expected_revision)
        .await?;
    let content_type = if name.ends_with(".enc") {
        "application/octet-stream"
    } else {
        "application/zip"
    };
    let stream = tokio_util::io::ReaderStream::with_capacity(reader, 64 * 1024);
    Ok(archive_response(
        name,
        content_type,
        size,
        Body::from_stream(stream),
    ))
}

/// Exports the current configuration for the host's administrator-session route.
#[cfg(unix)]
pub async fn download_current(manager: &BackupManager) -> Result<Response, ManagerError> {
    let (name, archive) = manager.export_config().await?;
    let bytes = Bytes::from_owner(archive);
    Ok(archive_response(
        &name,
        "application/zip",
        bytes.len() as u64,
        Body::from(bytes),
    ))
}

#[cfg(unix)]
fn archive_response(name: &str, content_type: &str, size: u64, body: Body) -> Response {
    Response::builder()
        .header(CACHE_CONTROL, "no-store")
        .header(CONTENT_TYPE, content_type)
        .header(CONTENT_LENGTH, size)
        // Both archive paths use canonical ASCII backup filenames.
        .header(
            CONTENT_DISPOSITION,
            format!("attachment; filename=\"{name}\""),
        )
        .header("x-content-type-options", "nosniff")
        .body(body)
        .expect("valid backup download headers")
}

/// Mounts all `/api/backup/*` management routes onto `router`.
pub fn mount(router: Router, manager: Arc<BackupManager>) -> Router {
    let m_get_settings = Arc::clone(&manager);
    let m_put_settings = Arc::clone(&manager);
    let m_secrets = Arc::clone(&manager);
    let m_secrets_alias = Arc::clone(&manager);
    let m_list = Arc::clone(&manager);
    let m_run = Arc::clone(&manager);
    let m_download = Arc::clone(&manager);
    let m_delete = Arc::clone(&manager);
    let m_restore = Arc::clone(&manager);
    let m_upload_restore = Arc::clone(&manager);
    let m_status = manager;

    let upload_route = post(move |uri: Uri, headers: HeaderMap, body: Body| async move {
        upload_restore(m_upload_restore, uri, headers, body).await
    })
    .layer(DefaultBodyLimit::disable());

    router
        .route(
            "/api/backup/settings",
            get(move || async move { get_settings(m_get_settings).await })
                .put(move |body: Bytes| async move { put_settings(m_put_settings, body).await }),
        )
        .route(
            "/api/backup/settings/secrets",
            get(move || async move { get_secrets(m_secrets).await }),
        )
        .route(
            "/api/backup/secrets",
            get(move || async move { get_secrets(m_secrets_alias).await }),
        )
        .route(
            "/api/backup/list",
            get(move || async move { list_backups(m_list).await }),
        )
        .route(
            "/api/backup/run",
            post(move || async move { run_backup(m_run).await }),
        )
        .route(
            "/api/backup/download/{name}",
            get(
                move |path: Result<Path<String>, PathRejection>| async move {
                    download_backup(m_download, path).await
                },
            ),
        )
        .route(
            "/api/backup/{name}",
            delete(
                move |path: Result<Path<String>, PathRejection>| async move {
                    delete_backup(m_delete, path).await
                },
            ),
        )
        .route(
            "/api/backup/restore",
            post(move |body: Bytes| async move { restore_by_name(m_restore, body).await }),
        )
        .route("/api/backup/upload-restore", upload_route)
        .route(
            "/api/backup/status",
            get(move || async move { get_status(m_status).await }),
        )
}

async fn get_settings(manager: Arc<BackupManager>) -> Response {
    json_no_store(StatusCode::OK, manager.settings_masked())
}

async fn put_settings(manager: Arc<BackupManager>, body: Bytes) -> Response {
    if body.is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "empty request body");
    }
    let incoming: Settings = match serde_json::from_slice(&body) {
        Ok(s) => s,
        Err(err) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                &format!("invalid backup settings payload: {err}"),
            );
        }
    };
    match manager.update_settings(incoming).await {
        Ok(masked) => json_no_store(StatusCode::OK, masked),
        Err(err) => manager_error_response(err),
    }
}

async fn get_secrets(manager: Arc<BackupManager>) -> Response {
    json_no_store(StatusCode::OK, manager.secrets())
}

async fn list_backups(manager: Arc<BackupManager>) -> Response {
    match manager.list_backups().await {
        Ok(backups) => json_no_store(StatusCode::OK, json!({ "backups": backups })),
        Err(err) => manager_error_response(err),
    }
}

async fn run_backup(manager: Arc<BackupManager>) -> Response {
    match manager.run_managed_backup().await {
        Ok(res) => json_no_store(StatusCode::OK, res),
        Err(err) => manager_error_response(err),
    }
}

async fn download_backup(
    manager: Arc<BackupManager>,
    path: Result<Path<String>, PathRejection>,
) -> Response {
    let Some(name) = extract_name(path) else {
        return error_response(StatusCode::BAD_REQUEST, "missing backup filename");
    };
    let bytes = match manager.read_backup(&name).await {
        Ok(b) => b,
        Err(err) => return manager_error_response(err),
    };

    let content_type = if name.ends_with(".enc") {
        "application/octet-stream"
    } else {
        "application/zip"
    };
    let safe_name = name.replace(['"', '\\', '\r', '\n'], "_");
    let mut resp = Response::new(Body::from(bytes.clone()));
    *resp.status_mut() = StatusCode::OK;
    let headers = resp.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(len_val) = HeaderValue::from_str(&bytes.len().to_string()) {
        headers.insert(CONTENT_LENGTH, len_val);
    }
    if let Ok(cd) = HeaderValue::from_str(&format!("attachment; filename=\"{safe_name}\"")) {
        headers.insert(CONTENT_DISPOSITION, cd);
    }
    resp
}

async fn delete_backup(
    manager: Arc<BackupManager>,
    path: Result<Path<String>, PathRejection>,
) -> Response {
    let Some(name) = extract_name(path) else {
        return error_response(StatusCode::BAD_REQUEST, "missing backup filename");
    };
    match manager.delete_backup(&name).await {
        Ok(()) => json_no_store(StatusCode::OK, json!({ "ok": true, "deleted": name })),
        Err(err) => manager_error_response(err),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RestoreByNameBody {
    name: String,
    #[serde(default)]
    password: Option<String>,
    #[serde(default = "default_keep_account")]
    keep_account: bool,
}

const fn default_keep_account() -> bool {
    true
}

async fn restore_by_name(manager: Arc<BackupManager>, body: Bytes) -> Response {
    if body.is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "empty request body");
    }
    let req: RestoreByNameBody = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(err) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                &format!("invalid restore payload: {err}"),
            );
        }
    };
    let opts = RestoreOptions {
        password: req.password,
        keep_account: req.keep_account,
    };
    match manager.restore_by_name(&req.name, opts).await {
        Ok(report) => json_no_store(StatusCode::OK, report),
        Err(err) => manager_error_response(err),
    }
}

async fn upload_restore(
    manager: Arc<BackupManager>,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let mut opts = parse_restore_options(&uri, &headers);

    let bytes = match axum::body::to_bytes(body, limits::MAX_UPLOAD_BYTES).await {
        Ok(b) => b,
        Err(_) => {
            return error_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                &format!(
                    "backup upload exceeds maximum size ({} bytes)",
                    limits::MAX_UPLOAD_BYTES
                ),
            );
        }
    };

    if bytes.is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "empty backup upload body");
    }

    if let Some(pw) = opts.password.as_deref()
        && pw.is_empty()
    {
        opts.password = None;
    }

    match manager.restore_from_bytes(bytes.to_vec(), opts).await {
        Ok(report) => json_no_store(StatusCode::OK, report),
        Err(err) => manager_error_response(err),
    }
}

async fn get_status(manager: Arc<BackupManager>) -> Response {
    json_no_store(StatusCode::OK, manager.status())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn extract_name(path: Result<Path<String>, PathRejection>) -> Option<String> {
    match path {
        Ok(Path(name)) if !name.is_empty() => Some(name),
        _ => None,
    }
}

fn parse_restore_options(uri: &Uri, headers: &HeaderMap) -> RestoreOptions {
    let mut opts = RestoreOptions::default();

    if let Some(pw) = headers
        .get("x-backup-password")
        .and_then(|v| v.to_str().ok())
    {
        opts.password = Some(pw.to_string());
    }
    if let Some(ka) = headers
        .get("x-keep-account")
        .and_then(|v| v.to_str().ok())
        .and_then(parse_bool_flag)
    {
        opts.keep_account = ka;
    }

    if let Some(query) = uri.query() {
        for pair in query.split('&') {
            let (k, v) = match pair.split_once('=') {
                Some((k, v)) => (k, percent_decode(v)),
                None => (pair, String::new()),
            };
            match k {
                "password" => opts.password = Some(v),
                "keepAccount" | "keep_account" => {
                    if let Some(b) = parse_bool_flag(&v) {
                        opts.keep_account = b;
                    }
                }
                _ => {}
            }
        }
    }

    opts
}

fn parse_bool_flag(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" => Some(true),
        "0" | "false" | "no" => Some(false),
        _ => None,
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn json_no_store<T: serde::Serialize>(status: StatusCode, value: T) -> Response {
    let mut resp = (status, Json(value)).into_response();
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn error_response(status: StatusCode, message: &str) -> Response {
    json_no_store(status, json!({ "error": message }))
}

fn manager_error_response(err: ManagerError) -> Response {
    match err {
        ManagerError::Validation(problems) => {
            let msg = problems
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ");
            json_no_store(
                StatusCode::BAD_REQUEST,
                json!({ "error": msg, "problems": problems }),
            )
        }
        ManagerError::BadRequest(msg) => error_response(StatusCode::BAD_REQUEST, &msg),
        ManagerError::NotFound(msg) => error_response(StatusCode::NOT_FOUND, &msg),
        ManagerError::Conflict(msg) => error_response(StatusCode::CONFLICT, &msg),
        ManagerError::ArchiveSizeChanged => {
            error_response(StatusCode::CONFLICT, "backup archive size changed")
        }
        ManagerError::ArchiveRevisionChanged => {
            error_response(StatusCode::CONFLICT, "backup archive revision changed")
        }
        ManagerError::Forbidden(msg) => error_response(StatusCode::FORBIDDEN, &msg),
        ManagerError::StorageUnavailable(msg) => {
            error_response(StatusCode::SERVICE_UNAVAILABLE, &msg)
        }
        ManagerError::Io(msg) => error_response(StatusCode::INTERNAL_SERVER_ERROR, &msg),
        ManagerError::Restore(restore_err) => restore_error_response(restore_err),
        ManagerError::UploadTimedOut => error_response(
            StatusCode::REQUEST_TIMEOUT,
            "backup preflight upload timed out",
        ),
    }
}

fn restore_error_response(err: RestoreError) -> Response {
    let status = match &err {
        RestoreError::PayloadTooLarge { .. } => StatusCode::PAYLOAD_TOO_LARGE,
        RestoreError::PasswordRequired => StatusCode::UNPROCESSABLE_ENTITY,
        RestoreError::DecryptionFailed(_)
        | RestoreError::Archive(_)
        | RestoreError::MissingAccountConfig => StatusCode::BAD_REQUEST,
        RestoreError::SnapshotFailed(_) | RestoreError::ApplyFailed(_) => {
            StatusCode::INTERNAL_SERVER_ERROR
        }
    };
    error_response(status, &err.to_string())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn pending_upload_uses_one_slot_without_locking_backup_operations() -> anyhow::Result<()>
    {
        let directory = tempfile::tempdir()?;
        let store = fg_config::ConfigStore::open(directory.path())?;
        let manager = BackupManager::load(store, crate::Deps::default())?;
        {
            let (reader, _writer) = tokio::io::duplex(64);
            let upload = manager.uploaded_restore_preflight(
                Body::from_stream(tokio_util::io::ReaderStream::new(reader)),
                true,
                RestoreOptions::default(),
            );
            tokio::pin!(upload);
            tokio::select! {
                biased;
                result = &mut upload => panic!("stalled upload completed: {result:?}"),
                () = std::future::ready(()) => {},
            }
            assert!(matches!(
                manager
                    .uploaded_restore_preflight(Body::empty(), false, RestoreOptions::default())
                    .await,
                Err(ManagerError::Conflict(_))
            ));
            assert!(
                manager
                    .local_retention_preview()
                    .await?
                    .candidates
                    .is_empty()
            );
        }
        assert!(matches!(
            manager
                .uploaded_restore_preflight(Body::empty(), false, RestoreOptions::default())
                .await,
            Err(ManagerError::Restore(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn current_export_body_uses_its_own_slot_without_blocking_drain() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let store = fg_config::ConfigStore::open(directory.path())?;
        store.save("fixture", &json!({"enabled": true}))?;
        let manager = Arc::new(BackupManager::load(store, crate::Deps::default())?);

        let export = download_current(&manager).await?;
        let entry = manager
            .run_backup_now()
            .await?
            .entry
            .expect("manual run publishes a local archive");
        let _first_download = local_download(&manager, &entry.name, None).await?;
        let _second_download = local_download(&manager, &entry.name, None).await?;
        assert!(matches!(
            download_current(&manager).await,
            Err(ManagerError::Conflict(_))
        ));
        drop(export);
        let replacement = download_current(&manager).await?;

        let (_signal, drain) = tokio::sync::watch::channel(true);
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            manager.clone().run_scheduler(drain),
        )
        .await?;
        drop(replacement);
        assert!(matches!(
            download_current(&manager).await,
            Err(ManagerError::Conflict(_))
        ));
        Ok(())
    }
}
