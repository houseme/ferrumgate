use std::{
    net::Ipv4Addr,
    num::NonZeroU32,
    sync::Arc,
    time::{Duration, SystemTime},
};

use anyhow::Result;
use axum::{
    Json,
    extract::Path,
    http::{Method, StatusCode},
};
use fg_admin::{ApiError, ApiJson, ApiRouter, RouteModels, SettingsState};
use fg_config::ConfigStore;
use fg_core::events::EventBus;
use fg_smb::{
    CONFIG_NAME, Module, RestartError, RoutesState, Settings, SmbRuntime, routes, validate,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

mod share_access;

const MAX_REMARK_CHARS: usize = 256;
const ENCRYPTION_PATH: &str = "/api/smb/settings/encryption";
const ENCRYPTION_BODY_BYTES: u64 = 1024;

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
            .any(|id| id == "smb")
    {
        return Ok(None);
    }
    Module::configured(store, events)
}

pub(super) fn mount(router: ApiRouter, module: &Module) -> ApiRouter {
    let settings = module.routes_state();
    let status = module.runtime();
    let restart = status.clone();
    let workers = Arc::new(Semaphore::new(2));
    let router = share_access::mount(router, settings.clone(), workers.clone());
    let encryption_settings = settings.clone();
    let encryption_workers = workers.clone();
    router
        .route(
            Method::GET,
            "/api/smb/settings",
            "Get masked SMB settings",
            {
                let settings = settings.clone();
                let workers = workers.clone();
                move || {
                    with_settings(settings, workers, |_, _, config| {
                        Ok(masked_settings(config))
                    })
                }
            },
        )
        .modeled_route(
            Method::GET,
            ENCRYPTION_PATH,
            "Compare saved and loaded SMB encryption requirements",
            RouteModels::default().response::<EncryptionPolicy>(),
            {
                let settings = settings.clone();
                let workers = workers.clone();
                move || {
                    with_settings(settings, workers, |state, _, config| {
                        Ok(encryption_policy(state, &config))
                    })
                }
            },
        )
        .modeled_upload_route(
            Method::PUT,
            ENCRYPTION_PATH,
            "Stage stronger SMB encryption for the next restart",
            ENCRYPTION_BODY_BYTES,
            RouteModels::default()
                .request::<EncryptionUpdate>()
                .response::<EncryptionPolicy>()
                .error_response(
                    StatusCode::CONFLICT,
                    "Saved SMB encryption or configuration changed",
                ),
            move |ApiJson(update): ApiJson<EncryptionUpdate>| {
                with_settings(
                    encryption_settings,
                    encryption_workers,
                    move |state, raw, config| stage_encryption(state, raw, config, update),
                )
            },
        )
        .route(
            Method::PUT,
            "/api/smb/users/{name}/remark",
            "Stage an SMB local user remark",
            move |Path(name): Path<String>, ApiJson(update): ApiJson<RemarkUpdate>| {
                with_settings(settings, workers, move |state, raw, config| {
                    stage_remark(state, raw, config, &name, &update.remark).map(masked_settings)
                })
            },
        )
        .route(
            Method::GET,
            "/api/smb/status",
            "Get managed SMB supervisor status",
            move || async move { routes::managed_status(&status) },
        )
        .modeled_upload_route(
            Method::POST,
            "/api/smb/restart",
            "Restart the observed Samba daemon from its verified program snapshot",
            1024,
            RouteModels::default()
                .request::<RestartObservation>()
                .response::<RestartReceipt>()
                .error_response(StatusCode::BAD_REQUEST, "Invalid process observation")
                .error_response(
                    StatusCode::CONFLICT,
                    "Observation is stale or no running verified daemon exists",
                )
                .error_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "Restart JSON exceeds 1024 bytes",
                )
                .error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Supervisor could not finish the restart",
                )
                .error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "SMB runtime is busy or draining",
                ),
            move |ApiJson(observation): ApiJson<RestartObservation>| {
                restart_managed_daemon(restart, observation)
            },
        )
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RestartObservation {
    /// PID of the supervised daemon in the status response.
    expected_pid: NonZeroU32,
    /// UTC start time from the same status response, including fractional seconds.
    #[schemars(extend("format" = "date-time"))]
    expected_since: String,
}

#[derive(Serialize, schemars::JsonSchema)]
struct RestartReceipt {
    /// The supervisor has spawned the replacement daemon.
    ok: bool,
}

async fn restart_managed_daemon(
    runtime: Arc<SmbRuntime>,
    observation: RestartObservation,
) -> Result<Json<RestartReceipt>, ApiError> {
    let since = time::OffsetDateTime::parse(
        &observation.expected_since,
        &time::format_description::well_known::Rfc3339,
    )
    .ok()
    .filter(|timestamp| timestamp.offset().is_utc())
    .and_then(|timestamp| {
        let seconds = u64::try_from(timestamp.unix_timestamp()).ok()?;
        SystemTime::UNIX_EPOCH.checked_add(Duration::new(seconds, timestamp.nanosecond()))
    })
    .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "invalid process start time"))?;

    // Client disconnects must not interrupt a transition after it signals the child.
    tokio::spawn(async move {
        runtime
            .restart_observed(observation.expected_pid, since)
            .await
    })
    .await
    .unwrap_or(Err(RestartError::Failed))
    .map_err(|error| match error {
        RestartError::Unavailable => ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "SMB runtime is busy or draining",
        ),
        RestartError::Stale => ApiError::new(
            StatusCode::CONFLICT,
            "SMB daemon changed or has no running verified program",
        ),
        RestartError::Failed => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "SMB daemon restart failed",
        ),
    })?;
    Ok(Json(RestartReceipt { ok: true }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RemarkUpdate {
    remark: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EncryptionUpdate {
    /// The saved requirement observed in the most recent read.
    expected_require_encryption: bool,
    /// Must be true. The management operation only strengthens the requirement.
    require_encryption: bool,
}

#[derive(Serialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
struct EncryptionPolicy {
    saved_require_encryption: bool,
    loaded_require_encryption: bool,
}

async fn with_settings<T: Send + 'static>(
    state: Arc<RoutesState>,
    workers: Arc<Semaphore>,
    operation: impl FnOnce(&RoutesState, &[u8], Settings) -> Result<T, ApiError> + Send + 'static,
) -> Result<Json<T>, ApiError> {
    let permit = workers.try_acquire_owned().map_err(|_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "SMB configuration workers are busy",
        )
    })?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let read_error = || {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not read SMB configuration",
            )
        };
        let raw = state
            .store
            .load_raw(CONFIG_NAME)
            .map_err(|_| read_error())?
            .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "SMB configuration is missing"))?;
        let config = serde_json::from_slice(&raw).map_err(|_| read_error())?;
        operation(&state, &raw, config).map(Json)
    })
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "SMB configuration operation failed",
        )
    })?
}

fn masked_settings(config: Settings) -> Settings {
    let mut masked = validate::mask_settings(&config);
    masked.listen_ip.get_or_insert(Ipv4Addr::LOCALHOST.into());
    masked
}

fn encryption_policy(state: &RoutesState, config: &Settings) -> EncryptionPolicy {
    EncryptionPolicy {
        saved_require_encryption: config.require_encryption,
        loaded_require_encryption: state.runtime.snapshot().require_encryption,
    }
}

fn stage_encryption(
    state: &RoutesState,
    raw: &[u8],
    mut config: Settings,
    update: EncryptionUpdate,
) -> Result<EncryptionPolicy, ApiError> {
    if !update.require_encryption {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "SMB encryption can only be strengthened",
        ));
    }
    if config.require_encryption != update.expected_require_encryption {
        return Err(configuration_changed());
    }
    if !config.require_encryption {
        config.require_encryption = true;
        save_settings(state, raw, &config)?;
    }
    Ok(encryption_policy(state, &config))
}

fn stage_remark(
    state: &RoutesState,
    raw: &[u8],
    mut config: Settings,
    name: &str,
    remark: &str,
) -> Result<Settings, ApiError> {
    if !validate::valid_name(name) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid SMB username",
        ));
    }
    if remark.chars().any(char::is_control) || remark.trim().chars().count() > MAX_REMARK_CHARS {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "SMB remark must be at most 256 characters without control characters",
        ));
    }
    let remark = remark.trim();
    let name = name.to_lowercase();
    let user = config
        .users
        .iter_mut()
        .find(|user| user.name.to_lowercase() == name)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "SMB local user does not exist"))?;
    if user.remark == remark {
        return Ok(config);
    }
    remark.clone_into(&mut user.remark);
    save_settings(state, raw, &config)?;
    Ok(config)
}

fn save_settings(state: &RoutesState, raw: &[u8], config: &Settings) -> Result<(), ApiError> {
    let shared = state.shared_users.snapshot();
    if !validate::validate_settings(config, &shared.users, false).is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid staged SMB settings",
        ));
    }
    state
        .store
        .save_if_unchanged(CONFIG_NAME, Some(raw), config)
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not save SMB configuration",
            )
        })?
        .ok_or_else(configuration_changed)?;
    Ok(())
}

fn configuration_changed() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "SMB configuration changed; read it and retry",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use fg_smb::LocalUser;

    #[tokio::test]
    async fn stale_settings_operations_do_not_overwrite_a_newer_file() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let share = temp.path().join("fixture");
        std::fs::create_dir(&share)?;
        let store = ConfigStore::open(&temp.path().join("config"))?;
        let mut config = Settings {
            users: vec![LocalUser {
                name: "local".into(),
                password: "Synthetic-smb$123".into(),
                root: share.to_string_lossy().into_owned(),
                ..LocalUser::default()
            }],
            ..Settings::default()
        };
        store.save(CONFIG_NAME, &config)?;
        let module =
            Module::configured(store.clone(), EventBus::default())?.expect("configured SMB");
        let raw = store.load_raw(CONFIG_NAME)?.expect("initial settings");
        let before = config.clone();

        config.port = 19_001;
        store.save(CONFIG_NAME, &config)?;
        let latest = store.load_raw(CONFIG_NAME)?;
        let state = module.routes_state();
        let result = stage_remark(&state, &raw, before.clone(), "local", "stale");
        assert_eq!(
            result.expect_err("stale remark update").status,
            StatusCode::CONFLICT
        );
        let result = stage_encryption(
            &state,
            &raw,
            before,
            EncryptionUpdate {
                expected_require_encryption: false,
                require_encryption: true,
            },
        );
        assert!(matches!(result, Err(error) if error.status == StatusCode::CONFLICT));
        assert_eq!(store.load_raw(CONFIG_NAME)?, latest);
        Ok(())
    }
}
