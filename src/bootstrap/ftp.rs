use std::{net::IpAddr, sync::Arc};

use anyhow::Result;
use axum::{
    Json,
    http::{HeaderMap, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
};
use fg_admin::{ApiError, ApiJson, ApiRouter, SettingsState};
use fg_config::ConfigStore;
use fg_core::events::EventBus;
use fg_ftp::{
    CONFIG_NAME, Module, RoutesState, RuntimeStatus, Settings, TlsMode, routes, validate,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

const SETTINGS_PATH: &str = "/api/ftp/settings";
const MAX_STAGED_PASSIVE_PORTS: u32 = 512;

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
            .any(|id| id == "ftp")
    {
        return Ok(None);
    }
    Module::configured(store, events)
}

pub(super) fn mount(router: ApiRouter, module: &Module) -> ApiRouter {
    let state = module.routes_state();
    let workers = Arc::new(Semaphore::new(2));
    router
        .route(
            Method::GET,
            SETTINGS_PATH,
            "Get masked desired FTP settings",
            {
                let state = state.clone();
                let workers = workers.clone();
                move || settings_view(state, workers, SettingsOperation::Read)
            },
        )
        .route(Method::PUT, SETTINGS_PATH, "Stage FTP listener settings", {
            let state = state.clone();
            let workers = workers.clone();
            move |ApiJson(update): ApiJson<SettingsUpdate>| {
                settings_view(state, workers, SettingsOperation::Stage(update))
            }
        })
        .upload_route(
            Method::POST,
            "/api/ftp/settings/preview",
            "Validate FTP listener settings without applying them",
            4096,
            {
                let state = state.clone();
                move |ApiJson(update): ApiJson<SettingsUpdate>| {
                    settings_view(state, workers, SettingsOperation::Preview(update))
                }
            },
        )
        .route(
            Method::GET,
            "/api/ftp/status",
            "Get FTP listener status",
            move || routes::get_status(state),
        )
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SettingsUpdate {
    enable: Option<bool>,
    listen_ip: Option<String>,
    port: Option<u16>,
    passive_start: Option<u16>,
    passive_end: Option<u16>,
    #[serde(default, deserialize_with = "provided")]
    expected_passive_start: Option<u16>,
    #[serde(default, deserialize_with = "provided")]
    expected_passive_end: Option<u16>,
    idle_timeout: Option<u32>,
    #[serde(default, deserialize_with = "provided")]
    expected_idle_timeout: Option<u32>,
    connection_timeout: Option<u32>,
    #[serde(default, deserialize_with = "provided")]
    expected_connection_timeout: Option<u32>,
    #[serde(default, deserialize_with = "provided")]
    max_connections: Option<usize>,
    #[serde(default, deserialize_with = "provided")]
    expected_max_connections: Option<usize>,
    #[serde(default, deserialize_with = "provided")]
    tls_mode: Option<TlsMode>,
    #[serde(default, deserialize_with = "provided")]
    expected_tls_mode: Option<TlsMode>,
}

fn provided<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    value: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(value).map(Some)
}

enum SettingsOperation {
    Read,
    Stage(SettingsUpdate),
    Preview(SettingsUpdate),
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ListenerPreview {
    enable: bool,
    listen_ip: Option<IpAddr>,
    port: u16,
    passive_start: u16,
    passive_end: u16,
    idle_timeout: u32,
    connection_timeout: u32,
    max_connections: usize,
    tls_mode: TlsMode,
}

#[derive(Serialize)]
struct SettingsView {
    #[serde(flatten)]
    config: Settings,
    status: RuntimeStatus,
}

async fn settings_view(
    state: Arc<RoutesState>,
    workers: Arc<Semaphore>,
    operation: SettingsOperation,
) -> Result<Response, ApiError> {
    let permit = workers.try_acquire_owned().map_err(|_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "FTP configuration workers are busy",
        )
    })?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let read_error = || {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not read FTP configuration",
            )
        };
        let raw = state
            .store
            .load_raw(CONFIG_NAME)
            .map_err(|_| read_error())?
            .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "FTP configuration is missing"))?;
        let config = serde_json::from_slice(&raw).map_err(|_| read_error())?;
        let (config, changed) = match operation {
            SettingsOperation::Read => (config, false),
            SettingsOperation::Stage(update) => stage_settings(&state, &raw, config, update)?,
            SettingsOperation::Preview(update) => {
                let (mut candidate, _) = apply_settings_update(config, update)?;
                validate_candidate(&state, &candidate)?;
                validate::normalize_settings(&mut candidate);
                return Ok(Json(ListenerPreview {
                    enable: candidate.enable,
                    listen_ip: candidate.managed_listen_ip(),
                    port: candidate.port,
                    passive_start: candidate.passive_start,
                    passive_end: candidate.passive_end,
                    idle_timeout: candidate.idle_timeout,
                    connection_timeout: candidate.connection_timeout,
                    max_connections: candidate.max_connections,
                    tls_mode: candidate.tls_mode,
                })
                .into_response());
            }
        };
        let mut config = validate::mask_settings(&config);
        validate::normalize_settings(&mut config);
        config.listen_ip = config.managed_listen_ip();
        if config.enable {
            config.disable_active_mode = true;
        }
        let mut headers = HeaderMap::new();
        if changed {
            headers.insert(
                "x-ferrumgate-activation",
                HeaderValue::from_static("restart"),
            );
        }
        Ok((
            headers,
            Json(SettingsView {
                config,
                status: state.runtime.status(),
            }),
        )
            .into_response())
    })
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "FTP configuration operation failed",
        )
    })?
}

fn stage_settings(
    state: &RoutesState,
    raw: &[u8],
    config: Settings,
    update: SettingsUpdate,
) -> Result<(Settings, bool), ApiError> {
    let (config, changed) = apply_settings_update(config, update)?;
    if !changed {
        return Ok((config, false));
    }
    validate_candidate(state, &config)?;
    let saved = state
        .store
        .save_if_unchanged(CONFIG_NAME, Some(raw), &config)
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not save FTP configuration",
            )
        })?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::CONFLICT,
                "FTP configuration changed; read it and retry",
            )
        })?;
    Ok((config, saved.changed))
}

fn validate_candidate(state: &RoutesState, config: &Settings) -> Result<(), ApiError> {
    state
        .validate_staged_settings(config)
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid staged FTP settings"))
}

fn check_expected_timeout(
    new: Option<u32>,
    expected: Option<u32>,
    current_seconds: u64,
    missing_field_message: &'static str,
    stale_message: &'static str,
) -> Result<(), ApiError> {
    if let Some(expected) = expected {
        if new.is_none() {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                missing_field_message,
            ));
        }
        if u64::from(expected) != current_seconds {
            return Err(ApiError::new(StatusCode::CONFLICT, stale_message));
        }
    }
    Ok(())
}

fn apply_settings_update(
    mut config: Settings,
    update: SettingsUpdate,
) -> Result<(Settings, bool), ApiError> {
    let tls_mode = match (update.tls_mode, update.expected_tls_mode) {
        (None, None) => config.tls_mode,
        (None, Some(_)) => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "expectedTlsMode requires tlsMode",
            ));
        }
        (Some(_), None) => {
            return Err(ApiError::new(
                StatusCode::PRECONDITION_REQUIRED,
                "changing tlsMode requires expectedTlsMode",
            ));
        }
        (Some(_), Some(expected)) if expected != config.tls_mode => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "FTP TLS mode has changed; read it and retry",
            ));
        }
        (Some(requested), Some(_))
            if config.tls_mode.requires_tls() && !requested.requires_tls() =>
        {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "FTP settings cannot make mandatory TLS optional",
            ));
        }
        (Some(requested), Some(_)) => requested,
    };
    let enable = update.enable.unwrap_or(config.enable);
    let port = update.port.unwrap_or(config.port);
    match (update.expected_passive_start, update.expected_passive_end) {
        (None, None) => {}
        (Some(start), Some(end))
            if update.passive_start.is_some() || update.passive_end.is_some() =>
        {
            if (start, end) != (config.passive_start, config.passive_end) {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "FTP passive port range has changed; read it and retry",
                ));
            }
        }
        _ => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "expectedPassiveStart and expectedPassiveEnd require both prior values and a passive range update",
            ));
        }
    }
    let passive_start = update.passive_start.unwrap_or(config.passive_start);
    let passive_end = update.passive_end.unwrap_or(config.passive_end);
    let passive_changed =
        (passive_start, passive_end) != (config.passive_start, config.passive_end);
    if passive_start != 0 && passive_start <= passive_end {
        // Keep older saved pools readable and editable outside their port fields.
        if passive_changed
            && u32::from(passive_end) - u32::from(passive_start) + 1 > MAX_STAGED_PASSIVE_PORTS
        {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "FTP passive port range must contain at most 512 ports",
            ));
        }
        if (passive_changed || port != config.port) && (passive_start..=passive_end).contains(&port)
        {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "FTP control port must be outside the passive port range",
            ));
        }
    }
    check_expected_timeout(
        update.idle_timeout,
        update.expected_idle_timeout,
        config.effective_idle_timeout().as_secs(),
        "expectedIdleTimeout requires idleTimeout",
        "FTP idleTimeout has changed; read it and retry",
    )?;
    check_expected_timeout(
        update.connection_timeout,
        update.expected_connection_timeout,
        config.effective_connection_timeout().as_secs(),
        "expectedConnectionTimeout requires connectionTimeout",
        "FTP connectionTimeout has changed; read it and retry",
    )?;
    let idle_timeout = update.idle_timeout.unwrap_or(config.idle_timeout);
    let connection_timeout = update
        .connection_timeout
        .unwrap_or(config.connection_timeout);
    let max_connections = match (update.max_connections, update.expected_max_connections) {
        (None, None) => config.max_connections,
        (None, Some(_)) => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "expectedMaxConnections requires maxConnections",
            ));
        }
        (Some(_), None) => {
            return Err(ApiError::new(
                StatusCode::PRECONDITION_REQUIRED,
                "changing maxConnections requires expectedMaxConnections",
            ));
        }
        (Some(_), Some(expected)) if expected != config.max_connections => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "FTP connection limit has changed; read it and retry",
            ));
        }
        (Some(requested), Some(_)) => requested,
    };
    if !(1..=fg_ftp::limits::MAX_CONNECTIONS).contains(&max_connections) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid FTP connection limit",
        ));
    }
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
                    .filter(IpAddr::is_loopback)
                    .ok_or_else(|| {
                        ApiError::new(
                            StatusCode::BAD_REQUEST,
                            "FTP listener must bind to loopback",
                        )
                    })?,
            )
        };
        if requested != config.managed_listen_ip() {
            listen_ip = requested;
        }
    }
    if enable == config.enable
        && port == config.port
        && listen_ip == config.listen_ip
        && passive_start == config.passive_start
        && passive_end == config.passive_end
        && idle_timeout == config.idle_timeout
        && connection_timeout == config.connection_timeout
        && max_connections == config.max_connections
        && tls_mode == config.tls_mode
    {
        return Ok((config, false));
    }
    config.enable = enable;
    config.port = port;
    config.listen_ip = listen_ip;
    config.passive_start = passive_start;
    config.passive_end = passive_end;
    config.idle_timeout = idle_timeout;
    config.connection_timeout = connection_timeout;
    config.max_connections = max_connections;
    config.tls_mode = tls_mode;
    Ok((config, true))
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
            Module::configured(store.clone(), EventBus::default())?.expect("configured FTP");
        let raw = store.load_raw(CONFIG_NAME)?.expect("initial settings");
        let newer = Settings {
            port: 2122,
            ..Settings::default()
        };
        store.save(CONFIG_NAME, &newer)?;
        let latest = store.load_raw(CONFIG_NAME)?;
        let update = serde_json::from_str(
            r#"{"passiveStart":32000,"passiveEnd":32001,"expectedPassiveStart":0,"expectedPassiveEnd":0}"#,
        )?;

        assert_eq!(
            stage_settings(&module.routes_state(), &raw, config, update)
                .expect_err("conflicting staged write")
                .status,
            StatusCode::CONFLICT
        );
        assert_eq!(store.load_raw(CONFIG_NAME)?, latest);
        Ok(())
    }
}
