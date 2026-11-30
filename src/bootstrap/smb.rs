use std::{net::Ipv4Addr, sync::Arc};

use anyhow::Result;
use axum::{
    Json,
    extract::Path,
    http::{Method, StatusCode},
};
use fg_admin::{ApiError, ApiJson, ApiRouter, SettingsState};
use fg_config::ConfigStore;
use fg_core::events::EventBus;
use fg_smb::{CONFIG_NAME, Module, RoutesState, Settings, routes, validate};
use serde::Deserialize;
use tokio::sync::Semaphore;

const MAX_REMARK_CHARS: usize = 256;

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
    let workers = Arc::new(Semaphore::new(2));
    router
        .route(
            Method::GET,
            "/api/smb/settings",
            "Get masked SMB settings",
            {
                let settings = settings.clone();
                let workers = workers.clone();
                move || with_settings(settings, workers, |_, _, config| Ok(config))
            },
        )
        .route(
            Method::PUT,
            "/api/smb/users/{name}/remark",
            "Stage an SMB local user remark",
            move |Path(name): Path<String>, ApiJson(update): ApiJson<RemarkUpdate>| {
                with_settings(settings, workers, move |state, raw, config| {
                    stage_remark(state, raw, config, &name, &update.remark)
                })
            },
        )
        .route(
            Method::GET,
            "/api/smb/status",
            "Get managed SMB supervisor status",
            move || async move { routes::managed_status(&status) },
        )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RemarkUpdate {
    remark: String,
}

async fn with_settings(
    state: Arc<RoutesState>,
    workers: Arc<Semaphore>,
    operation: impl FnOnce(&RoutesState, &[u8], Settings) -> Result<Settings, ApiError> + Send + 'static,
) -> Result<Json<Settings>, ApiError> {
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
        let mut masked = validate::mask_settings(&operation(&state, &raw, config)?);
        masked.listen_ip.get_or_insert(Ipv4Addr::LOCALHOST.into());
        Ok(Json(masked))
    })
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "SMB configuration operation failed",
        )
    })?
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

    let shared = state.shared_users.snapshot();
    if !validate::validate_settings(&config, &shared.users, false).is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid staged SMB settings",
        ));
    }
    state
        .store
        .save_if_unchanged(CONFIG_NAME, Some(raw), &config)
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not save SMB configuration",
            )
        })?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::CONFLICT,
                "SMB configuration changed; read it and retry",
            )
        })?;
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fg_smb::LocalUser;

    #[tokio::test]
    async fn stale_remark_does_not_overwrite_a_newer_file() -> Result<()> {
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
        let result = stage_remark(&module.routes_state(), &raw, before, "local", "stale");
        assert_eq!(
            result.expect_err("stale remark update").status,
            StatusCode::CONFLICT
        );
        assert_eq!(store.load_raw(CONFIG_NAME)?, latest);
        Ok(())
    }
}
