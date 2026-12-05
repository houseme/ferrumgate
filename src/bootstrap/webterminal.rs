use std::sync::Arc;

use anyhow::Result;
use axum::{
    Json,
    body::Bytes,
    extract::{Path, RawQuery},
    http::{Method, StatusCode},
    response::IntoResponse as _,
};
use fg_admin::{ApiError, ApiJson, ApiRouter, RouteModels, SettingsState};
use fg_config::ConfigStore;
use fg_webterminal::{HostKeyCheckError, SftpCheckError, WebTerminalInventory};
use serde_json::json;

pub(super) fn prepare(
    store: &Arc<ConfigStore>,
    settings: &SettingsState,
    demo: bool,
) -> Result<Option<WebTerminalInventory>> {
    if demo
        || settings
            .snapshot()
            .disabled_modules
            .iter()
            .any(|id| id == "webterminal")
    {
        return Ok(None);
    }
    Ok(WebTerminalInventory::configured(store)?
        .map(|inventory| inventory.with_outbound_policy(settings.subscribe())))
}

pub(super) fn mount(router: ApiRouter, inventory: &WebTerminalInventory) -> ApiRouter {
    let connections = Arc::new(inventory.clone());
    let credentials = connections.clone();
    let settings = connections.clone();
    let probes = connections.clone();
    let sftp = connections.clone();
    let sftp_directory = connections.clone();
    let sftp_listing = connections.clone();
    let sftp_file = connections.clone();
    router
        .route(
            Method::GET,
            "/api/webterminal/connections",
            "List configured terminal targets",
            move || async move { Json(&connections.connections).into_response() },
        )
        .route(
            Method::GET,
            "/api/webterminal/credentials",
            "List terminal credential preset metadata",
            move || async move { Json(&credentials.credentials).into_response() },
        )
        .route(
            Method::GET,
            "/api/webterminal/settings",
            "Get Web Terminal settings",
            move || async move { Json(&settings.settings).into_response() },
        )
        .route(
            Method::GET,
            "/api/webterminal/status",
            "Get Web Terminal inventory status",
            || async {
                Json(json!({
                    "configured": true,
                    "readOnly": true,
                    "sessionsAvailable": false,
                }))
            },
        )
        .route(
            Method::POST,
            "/api/webterminal/security/host-key-check/{key}",
            "Verify the pinned host key of a configured direct SSH target",
            move |Path(key): Path<String>| async move {
                probes.check_host_key(&key).await.map_err(host_key_error)?;
                Ok::<_, ApiError>(Json(json!({ "verified": true })))
            },
        )
        .route(
            Method::POST,
            "/api/webterminal/security/sftp-check/{key}",
            "Check SFTP initialization for a configured pinned SSH target",
            move |Path(key): Path<String>| async move {
                sftp.check_sftp(&key).await.map_err(sftp_check_error)?;
                Ok::<_, ApiError>(Json(json!({ "ready": true })))
            },
        )
        .route(
            Method::POST,
            "/api/webterminal/security/sftp-directory-check/{key}",
            "Check current SFTP metadata for the configured directory",
            move |Path(key): Path<String>| async move {
                sftp_directory
                    .check_sftp_directory(&key)
                    .await
                    .map_err(sftp_check_error)?;
                Ok::<_, ApiError>(Json(json!({ "verified": true })))
            },
        )
        .upload_route(
            Method::POST,
            "/api/webterminal/security/sftp-directory-list/{key}",
            "List immediate entries of the configured pinned SFTP directory",
            1,
            move |Path(key): Path<String>, RawQuery(query): RawQuery, body: Bytes| async move {
                if query.is_some() || !body.is_empty() {
                    return Err(ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "SFTP directory listing accepts only a connection key",
                    ));
                }
                let entries = sftp_listing
                    .list_sftp_directory(&key)
                    .await
                    .map_err(sftp_check_error)?;
                Ok::<_, ApiError>(Json(json!({ "entries": entries })))
            },
        )
        .modeled_upload_route(
            Method::POST,
            "/api/webterminal/security/sftp-file-stat/{key}",
            "Read regular file metadata from the configured pinned SFTP directory",
            1024,
            RouteModels::default().request::<SftpFileName>(),
            move |Path(key): Path<String>,
                  RawQuery(query): RawQuery,
                  ApiJson(SftpFileName { name }): ApiJson<SftpFileName>| async move {
                if query.is_some() {
                    return Err(ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "SFTP file metadata does not accept query parameters",
                    ));
                }
                let metadata = sftp_file
                    .stat_sftp_file(&key, &name)
                    .await
                    .map_err(sftp_check_error)?;
                Ok::<_, ApiError>(Json(metadata))
            },
        )
}

#[derive(serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct SftpFileName {
    /// One filename of at most 255 UTF-8 bytes, with no directory components.
    name: String,
}

fn host_key_error(error: HostKeyCheckError) -> ApiError {
    let (status, message) = match error {
        HostKeyCheckError::NotConfigured => (
            StatusCode::NOT_FOUND,
            "direct numeric SSH target with a pinned host key is not configured",
        ),
        HostKeyCheckError::Restricted => {
            (StatusCode::FORBIDDEN, "SSH host key checks are restricted")
        }
        HostKeyCheckError::Busy => (
            StatusCode::SERVICE_UNAVAILABLE,
            "SSH host key checks are busy",
        ),
        HostKeyCheckError::TimedOut => {
            (StatusCode::GATEWAY_TIMEOUT, "SSH host key check timed out")
        }
        HostKeyCheckError::Mismatch => (
            StatusCode::CONFLICT,
            "SSH host key does not match the configured pin",
        ),
        HostKeyCheckError::HandshakeFailed => {
            (StatusCode::BAD_GATEWAY, "SSH host key handshake failed")
        }
    };
    ApiError::new(status, message)
}

fn sftp_check_error(error: SftpCheckError) -> ApiError {
    let (status, message) = match error {
        SftpCheckError::HostKey(HostKeyCheckError::NotConfigured) => (
            StatusCode::NOT_FOUND,
            "direct numeric SSH target with a pinned host key and supported authentication is not configured",
        ),
        SftpCheckError::HostKey(error) => return host_key_error(error),
        SftpCheckError::ConfigurationChanged => (
            StatusCode::CONFLICT,
            "Web Terminal configuration has changed or is unavailable",
        ),
        SftpCheckError::ModuleTwoFaRequired => (
            StatusCode::FORBIDDEN,
            "SFTP checks are unavailable when Web Terminal two-factor verification is required",
        ),
        SftpCheckError::AuthenticationFailed => (
            StatusCode::BAD_GATEWAY,
            "SSH server rejected the configured authentication",
        ),
        SftpCheckError::SubsystemFailed => (
            StatusCode::BAD_GATEWAY,
            "SSH server did not initialize SFTP",
        ),
        SftpCheckError::DirectoryNotConfigured => (
            StatusCode::NOT_FOUND,
            "a canonical SFTP directory path is not configured",
        ),
        SftpCheckError::DirectoryUnverified => (
            StatusCode::BAD_GATEWAY,
            "SFTP server did not confirm the configured directory metadata",
        ),
        SftpCheckError::DirectoryListingFailed => (
            StatusCode::BAD_GATEWAY,
            "SFTP server did not provide a valid directory listing",
        ),
        SftpCheckError::DirectoryListingLimit => (
            StatusCode::BAD_GATEWAY,
            "SFTP directory listing exceeds the supported limits",
        ),
        SftpCheckError::InvalidFileName => (StatusCode::BAD_REQUEST, "invalid SFTP file name"),
        SftpCheckError::FileNotFound => (StatusCode::NOT_FOUND, "SFTP file not found"),
        SftpCheckError::FileUnverified => (
            StatusCode::BAD_GATEWAY,
            "SFTP server did not confirm regular file metadata",
        ),
    };
    ApiError::new(status, message)
}
