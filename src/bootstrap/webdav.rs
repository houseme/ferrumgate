use std::{collections::BTreeSet, net::IpAddr, path::Path as FsPath, sync::Arc};

use anyhow::Result;
use axum::{
    Json,
    extract::Path,
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
};
use data_encoding::BASE64URL_NOPAD;
use fg_admin::{ApiError, ApiJson, ApiRouter, RouteModels, SettingsState};
use fg_config::ConfigStore;
use fg_core::events::EventBus;
use fg_webdav::{
    CONFIG_NAME, FileUsersStore, LocalUser, Module, RoutesState, RuntimeStatus, Settings,
    StageCreateError, StagePasswordError, StageReadOnlyError, StageRemarkError, routes,
};
use hmac::{KeyInit, Mac, SimpleHmac};
use serde::{Deserialize, Serialize, de::IgnoredAny};
use sha2::Sha256;
use tokio::sync::Semaphore;

const SETTINGS_PATH: &str = "/api/webdav/settings";
const SHARED_USER_ACCESS_PATH: &str = "/api/webdav/shared-user-access/{name}";
const FILEUSERS_STAGING_PATH: &str = "/api/fileusers/staging";
const FILEUSERS_REVISION: &str = "x-ferrumgate-config-revision";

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
    let router = router
        .route(Method::GET, SETTINGS_PATH, "Get masked WebDAV settings", {
            let state = settings.clone();
            let workers = workers.clone();
            move || async move {
                with_config(state, workers, |state, _, config| {
                    Ok(Json(settings_view(state, &config)))
                })
                .await
            }
        })
        .route(
            Method::PUT,
            SETTINGS_PATH,
            "Stage WebDAV listener settings",
            {
                let settings = settings.clone();
                let workers = workers.clone();
                move |ApiJson(update): ApiJson<SettingsUpdate>| async move {
                    let (view, changed) =
                        with_config(settings, workers, move |state, raw, config| {
                            let (config, changed) = stage_settings(state, raw, config, update)?;
                            Ok((settings_view(state, &config), changed))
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
        );
    mount_shared_user_access(router, settings, workers)
}

fn mount_shared_user_access(
    router: ApiRouter,
    state: Arc<RoutesState>,
    workers: Arc<Semaphore>,
) -> ApiRouter {
    router
        .modeled_route(
            Method::GET,
            SHARED_USER_ACCESS_PATH,
            "Read saved and loaded WebDAV shared-user access policy",
            RouteModels::default().response::<SharedUserAccess>(),
            {
                let state = state.clone();
                let workers = workers.clone();
                move |Path(name): Path<String>| async move {
                    with_config(state, workers, move |state, _, config| {
                        let name = name.to_lowercase();
                        require_shared_user(state, &config, &name)?;
                        Ok(Json(shared_user_access(state, &config, &name)))
                    })
                    .await
                }
            },
        )
        .modeled_upload_route(
            Method::PUT,
            SHARED_USER_ACCESS_PATH,
            "Stage WebDAV-only shared-user access policy",
            1024,
            RouteModels::default()
                .request::<SharedUserAccessUpdate>()
                .response::<SharedUserAccess>(),
            move |Path(name): Path<String>, ApiJson(update): ApiJson<SharedUserAccessUpdate>| async move {
                let (view, changed) = with_config(state, workers, move |state, raw, config| {
                    stage_shared_user_access(state, raw, config, &name.to_lowercase(), update)
                })
                .await?;
                let mut headers = HeaderMap::new();
                if changed {
                    headers.insert("x-ferrumgate-activation", HeaderValue::from_static("restart"));
                }
                Ok::<_, ApiError>((headers, Json(view)))
            },
        )
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SharedUserAccessUpdate {
    expected_denied: bool,
    denied: bool,
}

#[derive(Serialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
struct SharedUserAccess {
    saved_denied: bool,
    loaded_denied: bool,
}

fn shared_user_access(state: &RoutesState, config: &Settings, name: &str) -> SharedUserAccess {
    SharedUserAccess {
        saved_denied: config.denied_shared_users.contains(name),
        loaded_denied: state
            .runtime
            .snapshot()
            .settings
            .denied_shared_users
            .contains(name),
    }
}

fn require_shared_user(state: &RoutesState, config: &Settings, name: &str) -> Result<(), ApiError> {
    // A policy for a removed account remains addressable so it can be cleared.
    if config.denied_shared_users.contains(name) {
        return Ok(());
    }
    let users = FileUsersStore::open(state.store.clone());
    if users.is_broken() {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "shared file user configuration unavailable",
        ));
    }
    if !users
        .snapshot()
        .users
        .iter()
        .any(|user| user.name.to_lowercase() == name)
    {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "shared file user not found",
        ));
    }
    Ok(())
}

fn stage_shared_user_access(
    state: &RoutesState,
    raw: &[u8],
    mut config: Settings,
    name: &str,
    update: SharedUserAccessUpdate,
) -> Result<(SharedUserAccess, bool), ApiError> {
    require_shared_user(state, &config, name)?;
    let saved_denied = config.denied_shared_users.contains(name);
    if saved_denied != update.expected_denied {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "WebDAV shared-user access policy changed; read it and retry",
        ));
    }
    if saved_denied == update.denied {
        return Ok((shared_user_access(state, &config, name), false));
    }
    if update.denied {
        config.denied_shared_users.insert(name.to_owned());
    } else {
        config.denied_shared_users.remove(name);
    }
    state.validate_staged_settings(&config).map_err(|_| {
        ApiError::new(
            StatusCode::CONFLICT,
            "staged WebDAV access policy would invalidate the listener configuration",
        )
    })?;
    let changed = save_staged_settings(state, raw, &config)?;
    Ok((shared_user_access(state, &config, name), changed))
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
    let staging = users.clone();
    let staging_workers = workers.clone();
    let mut key = [0; 32];
    let revision_key = getrandom::fill(&mut key).ok().map(|()| key);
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
                .optional_header("if-match", "Exact revision from shared file user staging")
                .request::<CreateFileUser>()
                .response::<CreatedFileUser>()
                .response_status(StatusCode::CREATED)
                .error_response(
                    StatusCode::PRECONDITION_FAILED,
                    "The saved shared file users have changed",
                ),
            move |headers: HeaderMap, ApiJson(input): ApiJson<CreateFileUser>| async move {
                let matches = staging_precondition(&headers, revision_key)?;
                let view = edit_fileuser(create_workers, move || {
                    create
                        .stage_read_only_user_if(
                            &input.name,
                            &input.password,
                            FsPath::new(&input.root),
                            matches,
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
        .modeled_route(
            Method::GET,
            FILEUSERS_STAGING_PATH,
            "Read shared file user staging counts and the current saved revision",
            RouteModels::default()
                .response::<FileUsersStaging>()
                .response_header(
                    FILEUSERS_REVISION,
                    "Strong revision of the exact saved shared file users",
                )
                .response_header("cache-control", "Staging metadata is not cached")
                .error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Shared file user staging is unavailable",
                ),
            move || async move {
                let key = revision_key.ok_or_else(staging_unavailable)?;
                edit_fileuser(staging_workers, move || {
                    let (status, tag) = staging
                        .staging_status(|raw| staging_mac(&key, raw).finalize().into_bytes())
                        .map_err(|_| staging_unavailable())?;
                    let mut headers = HeaderMap::new();
                    let revision = format!("\"{}\"", BASE64URL_NOPAD.encode(&tag));
                    headers.insert(
                        FILEUSERS_REVISION,
                        HeaderValue::from_str(&revision).expect("quoted base64url revision"),
                    );
                    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                    Ok((
                        headers,
                        Json(FileUsersStaging {
                            saved_users: status.saved_users,
                            loaded_users: status.loaded_users,
                            pending: status.pending,
                        }),
                    ))
                })
                .await
            },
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
        .modeled_upload_route(
            Method::PUT,
            "/api/fileusers/{name}/password",
            "Stage a password for a shared file user with a bcrypt password",
            1024,
            RouteModels::default()
                .optional_header("if-match", "Exact revision from shared file user staging")
                .request::<PasswordUpdate>()
                .error_response(
                    StatusCode::PRECONDITION_FAILED,
                    "The saved shared file users have changed",
                ),
            move |Path(name): Path<String>,
                  headers: HeaderMap,
                  ApiJson(update): ApiJson<PasswordUpdate>| async move {
                let matches = staging_precondition(&headers, revision_key)?;
                edit_fileuser(workers, move || {
                    users
                        .stage_password_if(&name, &update.password, matches)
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

#[derive(Serialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
struct FileUsersStaging {
    saved_users: usize,
    loaded_users: usize,
    pending: bool,
}

fn staging_mac(key: &[u8; 32], raw: Option<&[u8]>) -> SimpleHmac<Sha256> {
    let mut mac = SimpleHmac::new_from_slice(key).expect("fixed HMAC key");
    mac.update(b"ferrumgate:fileusers-staging:v1\0");
    mac.update(&[u8::from(raw.is_some())]);
    mac.update(raw.unwrap_or_default());
    mac
}

fn staging_precondition(
    headers: &HeaderMap,
    key: Option<[u8; 32]>,
) -> Result<impl FnOnce(Option<&[u8]>) -> bool + use<>, ApiError> {
    let mut tags = headers.get_all(header::IF_MATCH).iter();
    let expected = if let Some(value) = tags.next() {
        let invalid = || {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "expected one strong shared file user revision",
            )
        };
        let mut tag = [0; 32];
        let value = value.as_bytes();
        if tags.next().is_some() || value.len() != 45 || value[0] != b'"' || value[44] != b'"' {
            return Err(invalid());
        }
        BASE64URL_NOPAD
            .decode_mut(&value[1..44], &mut tag)
            .map_err(|_| invalid())?;
        Some((key.ok_or_else(staging_unavailable)?, tag))
    } else {
        None
    };
    Ok(move |raw: Option<&[u8]>| {
        expected.is_none_or(|(key, tag)| staging_mac(&key, raw).verify_slice(&tag).is_ok())
    })
}

fn staging_unavailable() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "shared file user staging is unavailable",
    )
}

fn staging_changed() -> ApiError {
    ApiError::new(
        StatusCode::PRECONDITION_FAILED,
        "shared file user configuration changed; read it and retry",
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
        StageCreateError::PreconditionFailed => return staging_changed(),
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

#[derive(Deserialize, schemars::JsonSchema)]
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
        StagePasswordError::PreconditionFailed => staging_changed(),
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
    denied_shared_users: Option<BTreeSet<String>>,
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

async fn with_config<T: Send + 'static>(
    state: Arc<RoutesState>,
    workers: Arc<Semaphore>,
    operation: impl FnOnce(&RoutesState, &[u8], Settings) -> Result<T, ApiError> + Send + 'static,
) -> Result<T, ApiError> {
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
        operation(&state, &raw, config)
    })
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "WebDAV configuration operation failed",
        )
    })?
}

fn settings_view(state: &RoutesState, config: &Settings) -> SettingsView {
    let mut config = fg_webdav::validate::mask_settings(config);
    config.listen_ip = config.managed_listen_ip();
    SettingsView {
        config,
        status: state.runtime.status(),
    }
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
            .denied_shared_users
            .is_some_and(|value| value != config.denied_shared_users)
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
        let changed = save_staged_settings(state, raw, &config)?;
        return Ok((config, changed));
    }
    Ok((config, false))
}

fn save_staged_settings(
    state: &RoutesState,
    raw: &[u8],
    config: &Settings,
) -> Result<bool, ApiError> {
    let saved = state
        .store
        .save_if_unchanged(CONFIG_NAME, Some(raw), config)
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
    Ok(saved.changed)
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
