use std::{net::IpAddr, path::Path as FsPath, sync::Arc};

use anyhow::Result;
use axum::{
    Json,
    extract::Path,
    http::{HeaderMap, HeaderValue, Method, StatusCode},
};
use fg_admin::{ApiError, ApiJson, ApiRouter, RouteModels, SettingsState};
use fg_config::ConfigStore;
use fg_core::events::EventBus;
use fg_webdav::{
    CONFIG_NAME, FileUsersStore, LocalUser, Module, RoutesState, RuntimeStatus, Settings,
    StageCreateError, StagePasswordError, StageReadOnlyError, StageRemarkError, routes,
};
use serde::{Deserialize, Serialize, de::IgnoredAny};
use tokio::sync::Semaphore;

const SETTINGS_PATH: &str = "/api/webdav/settings";

pub(super) fn prepare(
    store: Arc<ConfigStore>,
    settings: &SettingsState,
    events: EventBus,
    demo: bool,
) -> Result<Option<Module>> {
    if demo
        || settings
            .snapshot()
            .disabled_modules
            .iter()
            .any(|id| id == "webdav")
    {
        return Ok(None);
    }
    Module::configured_for_gateway(store, events)
}

pub(super) fn prepare_fileusers(
    store: Arc<ConfigStore>,
    module: Option<&Module>,
    demo: bool,
) -> Option<Arc<FileUsersStore>> {
    if demo {
        return None;
    }
    if let Some(module) = module {
        return Some(module.routes_state().shared_users.clone());
    }
    FileUsersStore::open_explicit(store)
}

pub(super) fn mount(
    router: ApiRouter,
    module: Option<&Module>,
    fileusers: Option<&Arc<FileUsersStore>>,
) -> ApiRouter {
    let workers = Arc::new(Semaphore::new(2));
    let router = match module {
        Some(webdav) => mount_webdav(router, webdav, workers.clone()),
        None => router,
    };
    match fileusers {
        Some(users) => mount_fileusers(router, users.clone(), workers, module.is_none()),
        None => router,
    }
}

fn mount_webdav(router: ApiRouter, module: &Module, workers: Arc<Semaphore>) -> ApiRouter {
    let settings = module.routes_state();
    let status = settings.clone();
    let runtime = module.runtime();
    router
        .route(Method::GET, SETTINGS_PATH, "Get masked WebDAV settings", {
            let state = settings.clone();
            let workers = workers.clone();
            move || async move {
                with_config(state, workers, |_, _, config| Ok((config, false)))
                    .await
                    .map(|(view, _)| Json(view))
            }
        })
        .route(
            Method::PUT,
            SETTINGS_PATH,
            "Stage WebDAV listener settings",
            {
                move |ApiJson(update): ApiJson<SettingsUpdate>| async move {
                    let (view, changed) =
                        with_config(settings, workers, move |state, raw, config| {
                            stage_settings(state, raw, config, update)
                        })
                        .await?;
                    let mut headers = HeaderMap::new();
                    if changed {
                        headers.insert(
                            "x-ferrumgate-activation",
                            HeaderValue::from_static("restart"),
                        );
                    }
                    Ok::<_, ApiError>((headers, Json(view)))
                }
            },
        )
        .route(
            Method::POST,
            "/api/webdav/settings/check",
            "Preview managed WebDAV listener metadata",
            move |ApiJson(proposal): ApiJson<fg_webdav::validate::ListenerProposal>| async move {
                Json(
                    fg_webdav::validate::preview_managed_listener_with_certificate(
                        &proposal,
                        |name| runtime.covers_server_name(name),
                    ),
                )
            },
        )
        .route(
            Method::GET,
            "/api/webdav/status",
            "Get WebDAV listener status",
            move || routes::get_status(status),
        )
}

fn mount_fileusers(
    router: ApiRouter,
    users: Arc<FileUsersStore>,
    workers: Arc<Semaphore>,
    hide_paths: bool,
) -> ApiRouter {
    let view = users.clone();
    let summary = users.clone();
    let remarks = users.clone();
    let remark_workers = workers.clone();
    let policy = users.clone();
    let policy_workers = workers.clone();
    let create = users.clone();
    let create_workers = workers.clone();
    router
        .route(
            Method::GET,
            "/api/fileusers",
            "List shared file service users",
            move || async move {
                if hide_paths {
                    routes::get_fileusers_metadata(&view)
                } else {
                    routes::get_fileusers(view).await
                }
            },
        )
        .modeled_upload_route(
            Method::POST,
            "/api/fileusers",
            "Stage a new read-only shared file user",
            8 * 1024,
            RouteModels::default()
                .request::<CreateFileUser>()
                .response::<CreatedFileUser>()
                .response_status(StatusCode::CREATED),
            move |ApiJson(input): ApiJson<CreateFileUser>| async move {
                let view = edit_fileuser(create_workers, move || {
                    create
                        .stage_read_only_user(
                            &input.name,
                            &input.password,
                            FsPath::new(&input.root),
                        )
                        .map_err(create_error)?;
                    Ok(CreatedFileUser {
                        name: input.name,
                        read_only: true,
                    })
                })
                .await?;
                let mut headers = HeaderMap::new();
                headers.insert(
                    "x-ferrumgate-activation",
                    HeaderValue::from_static("restart"),
                );
                Ok::<_, ApiError>((StatusCode::CREATED, headers, Json(view)))
            },
        )
        .route(
            Method::GET,
            "/api/fileusers/summary",
            "Summarize shared file service users",
            move || async move { Json(summary.summary()) },
        )
        .route(
            Method::PUT,
            "/api/fileusers/{name}/remark",
            "Stage a shared file user remark",
            move |Path(name): Path<String>, ApiJson(update): ApiJson<RemarkUpdate>| async move {
                let (remark, changed) = edit_fileuser(remark_workers, move || {
                    remarks
                        .stage_remark(&name, &update.remark)
                        .map_err(remark_error)
                })
                .await?;
                let mut headers = HeaderMap::new();
                if changed {
                    headers.insert(
                        "x-ferrumgate-activation",
                        HeaderValue::from_static("restart"),
                    );
                }
                Ok::<_, ApiError>((headers, Json(serde_json::json!({ "remark": remark }))))
            },
        )
        .route(
            Method::PUT,
            "/api/fileusers/{name}/password",
            "Stage a password for a shared file user with a bcrypt password",
            move |Path(name): Path<String>, ApiJson(update): ApiJson<PasswordUpdate>| async move {
                edit_fileuser(workers, move || {
                    users
                        .stage_password(&name, &update.password)
                        .map_err(password_error)
                })
                .await?;
                let mut headers = HeaderMap::new();
                headers.insert(
                    "x-ferrumgate-activation",
                    HeaderValue::from_static("restart"),
                );
                Ok::<_, ApiError>((headers, Json(serde_json::json!({ "ok": true }))))
            },
        )
        .upload_route(
            Method::PUT,
            "/api/fileusers/{name}/read-only",
            "Stage the read-only policy for a single-root shared file user",
            1024,
            move |Path(name): Path<String>, ApiJson(update): ApiJson<ReadOnlyUpdate>| async move {
                let read_only = update.read_only;
                let changed = edit_fileuser(policy_workers, move || {
                    policy
                        .stage_read_only(&name, read_only)
                        .map_err(read_only_error)
                })
                .await?;
                let mut headers = HeaderMap::new();
                if changed {
                    headers.insert(
                        "x-ferrumgate-activation",
                        HeaderValue::from_static("restart"),
                    );
                }
                Ok::<_, ApiError>((headers, Json(serde_json::json!({ "readOnly": read_only }))))
            },
        )
}

async fn edit_fileuser<T: Send + 'static>(
    workers: Arc<Semaphore>,
    edit: impl FnOnce() -> Result<T, ApiError> + Send + 'static,
) -> Result<T, ApiError> {
    let permit = workers.try_acquire_owned().map_err(|_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "WebDAV configuration workers are busy",
        )
    })?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        edit()
    })
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "shared file user update failed",
        )
    })?
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RemarkUpdate {
    remark: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct CreateFileUser {
    name: String,
    /// At least eight characters and at most 72 UTF-8 bytes.
    password: String,
    /// Existing absolute directory which may be shared.
    root: String,
}

#[derive(Serialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
struct CreatedFileUser {
    name: String,
    read_only: bool,
}

fn create_error(error: StageCreateError) -> ApiError {
    let (status, message) = match error {
        StageCreateError::InvalidName => (StatusCode::BAD_REQUEST, "invalid shared file username"),
        StageCreateError::InvalidPassword => {
            (StatusCode::BAD_REQUEST, "invalid shared file user password")
        }
        StageCreateError::InvalidRoot => (
            StatusCode::BAD_REQUEST,
            "shared file user root must be an existing exposable directory",
        ),
        StageCreateError::AlreadyExists => {
            (StatusCode::CONFLICT, "shared file username already exists")
        }
        StageCreateError::Conflict => (
            StatusCode::CONFLICT,
            "shared file user configuration changed; read it and retry",
        ),
        StageCreateError::Unavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            "shared file user configuration unavailable",
        ),
    };
    ApiError::new(status, message)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasswordUpdate {
    password: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReadOnlyUpdate {
    read_only: bool,
}

fn read_only_error(error: StageReadOnlyError) -> ApiError {
    match error {
        StageReadOnlyError::NotFound => {
            ApiError::new(StatusCode::NOT_FOUND, "shared file user not found")
        }
        StageReadOnlyError::HasNamedMounts => ApiError::new(
            StatusCode::CONFLICT,
            "named mounts have individual read-only policies",
        ),
        StageReadOnlyError::Conflict => ApiError::new(
            StatusCode::CONFLICT,
            "shared file user configuration changed; read it and retry",
        ),
        StageReadOnlyError::Unavailable => ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "shared file user configuration unavailable",
        ),
    }
}

fn password_error(error: StagePasswordError) -> ApiError {
    match error {
        StagePasswordError::InvalidPassword => {
            ApiError::new(StatusCode::BAD_REQUEST, "invalid shared file user password")
        }
        StagePasswordError::NotFound => {
            ApiError::new(StatusCode::NOT_FOUND, "shared file user not found")
        }
        StagePasswordError::UnsupportedPasswordScheme => ApiError::new(
            StatusCode::CONFLICT,
            "only users with an existing bcrypt password can use this rotation endpoint",
        ),
        StagePasswordError::Conflict => ApiError::new(
            StatusCode::CONFLICT,
            "shared file user configuration changed; read it and retry",
        ),
        StagePasswordError::Unavailable => ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "shared file user configuration unavailable",
        ),
    }
}

fn remark_error(error: StageRemarkError) -> ApiError {
    match error {
        StageRemarkError::InvalidRemark => {
            ApiError::new(StatusCode::BAD_REQUEST, "invalid shared file user remark")
        }
        StageRemarkError::NotFound => {
            ApiError::new(StatusCode::NOT_FOUND, "shared file user not found")
        }
        StageRemarkError::Conflict => ApiError::new(
            StatusCode::CONFLICT,
            "shared file user configuration changed; read it and retry",
        ),
        StageRemarkError::Unavailable => ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "shared file user configuration unavailable",
        ),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SettingsUpdate {
    enable: Option<bool>,
    listen_ip: Option<String>,
    port: Option<u16>,
    tls: Option<bool>,
    users: Option<Vec<LocalUser>>,
    shared_users: Option<bool>,
    trusted_proxies: Option<Vec<String>>,
    #[serde(rename = "status")]
    _status: Option<IgnoredAny>,
}

#[derive(Serialize)]
struct SettingsView {
    #[serde(flatten)]
    config: Settings,
    status: RuntimeStatus,
}

async fn with_config(
    state: Arc<RoutesState>,
    workers: Arc<Semaphore>,
    operation: impl FnOnce(&RoutesState, &[u8], Settings) -> Result<(Settings, bool), ApiError>
    + Send
    + 'static,
) -> Result<(SettingsView, bool), ApiError> {
    let permit = workers.try_acquire_owned().map_err(|_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "WebDAV configuration workers are busy",
        )
    })?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let read_error = || {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not read WebDAV configuration",
            )
        };
        let raw = state
            .store
            .load_raw(CONFIG_NAME)
            .map_err(|_| read_error())?
            .ok_or_else(|| {
                ApiError::new(StatusCode::NOT_FOUND, "WebDAV configuration is missing")
            })?;
        let config = serde_json::from_slice(&raw).map_err(|_| read_error())?;
        let (config, changed) = operation(&state, &raw, config)?;
        let mut config = fg_webdav::validate::mask_settings(&config);
        config.listen_ip = config.managed_listen_ip();
        Ok((
            SettingsView {
                config,
                status: state.runtime.status(),
            },
            changed,
        ))
    })
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "WebDAV configuration operation failed",
        )
    })?
}

fn stage_settings(
    state: &RoutesState,
    raw: &[u8],
    mut config: Settings,
    update: SettingsUpdate,
) -> Result<(Settings, bool), ApiError> {
    if update.tls.is_some_and(|value| value != config.tls)
        || update
            .shared_users
            .is_some_and(|value| value != config.shared_users)
        || update
            .trusted_proxies
            .is_some_and(|value| value != config.trusted_proxies)
        || update
            .users
            .is_some_and(|users| users != fg_webdav::validate::mask_settings(&config).users)
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "WebDAV account and transport settings must be managed separately",
        ));
    }
    let enable = update.enable.unwrap_or(config.enable);
    let port = update.port.unwrap_or(config.port);
    let mut listen_ip = config.listen_ip;
    if let Some(raw_ip) = update.listen_ip {
        let raw_ip = raw_ip.trim();
        let requested = if raw_ip.is_empty() {
            None
        } else {
            Some(
                raw_ip
                    .parse::<IpAddr>()
                    .ok()
                    .filter(|ip| ip.is_loopback())
                    .ok_or_else(|| {
                        ApiError::new(
                            StatusCode::BAD_REQUEST,
                            "WebDAV HTTP listener must bind to loopback",
                        )
                    })?,
            )
        };
        if requested != config.managed_listen_ip() {
            listen_ip = requested;
        }
    }

    let changed = enable != config.enable || port != config.port || listen_ip != config.listen_ip;
    config.enable = enable;
    config.port = port;
    config.listen_ip = listen_ip;
    if changed {
        state.validate_staged_settings(&config).map_err(|_| {
            ApiError::new(StatusCode::BAD_REQUEST, "invalid staged WebDAV settings")
        })?;
        let saved = state
            .store
            .save_if_unchanged(CONFIG_NAME, Some(raw), &config)
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "could not save WebDAV configuration",
                )
            })?
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::CONFLICT,
                    "WebDAV configuration changed; read it and retry",
                )
            })?;
        return Ok((config, saved.changed));
    }
    Ok((config, false))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn staged_listener_rejects_stale_configuration() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store = ConfigStore::open(temp.path())?;
        let config = Settings::default();
        store.save(CONFIG_NAME, &config)?;
        let module =
            Module::configured(store.clone(), EventBus::default())?.expect("configured WebDAV");
        let raw = store.load_raw(CONFIG_NAME)?.expect("initial settings");
        let newer = Settings {
            port: 18_801,
            ..Settings::default()
        };
        store.save(CONFIG_NAME, &newer)?;
        let latest = store.load_raw(CONFIG_NAME)?;
        let update = serde_json::from_str(r#"{"port":18802}"#)?;

        let result = stage_settings(&module.routes_state(), &raw, config, update);
        assert_eq!(
            result.expect_err("conflicting staged write").status,
            StatusCode::CONFLICT
        );
        assert_eq!(store.load_raw(CONFIG_NAME)?, latest);
        Ok(())
    }
}
