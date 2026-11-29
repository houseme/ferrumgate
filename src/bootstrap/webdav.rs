use std::{net::IpAddr, sync::Arc};

use anyhow::Result;
use axum::{
    Json,
    http::{HeaderMap, HeaderValue, Method, StatusCode},
};
use fg_admin::{ApiError, ApiJson, ApiRouter, SettingsState};
use fg_config::ConfigStore;
use fg_core::events::EventBus;
use fg_webdav::{CONFIG_NAME, LocalUser, Module, RoutesState, RuntimeStatus, Settings, routes};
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
    Module::configured(store, events)
}

pub(super) fn mount(router: ApiRouter, module: &Module) -> ApiRouter {
    let settings = module.routes_state();
    let status = settings.clone();
    let users = settings.shared_users.clone();
    let workers = Arc::new(Semaphore::new(2));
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
            Method::GET,
            "/api/webdav/status",
            "Get WebDAV listener status",
            move || routes::get_status(status),
        )
        .route(
            Method::GET,
            "/api/fileusers",
            "List shared file service users",
            move || routes::get_fileusers(users),
        )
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
