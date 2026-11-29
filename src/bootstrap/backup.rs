use std::sync::Arc;

use anyhow::Result;
use axum::{
    Json,
    http::{HeaderMap, HeaderValue, Method, StatusCode},
};
use fg_admin::{ApiError, ApiJson, ApiRouter, SettingsState};
use fg_backup::{ManagerError, Module, model::LocalSettingsUpdate};
use fg_config::ConfigStore;
use fg_core::events::EventBus;
use serde_json::json;

const SETTINGS_PATH: &str = "/api/backup/settings";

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
            .any(|id| id == "backup")
    {
        return Ok(None);
    }
    Module::configured(store, events)
}

pub(super) fn mount(router: ApiRouter, module: &Module) -> ApiRouter {
    #[cfg(unix)]
    let router = {
        let manager = module.manager();
        router.stream_route(
            Method::GET,
            "/api/backup/local/{name}",
            "Download a local configuration archive",
            fg_admin::StreamPolicy::WritersOnly,
            move |axum::extract::Path(name): axum::extract::Path<String>| async move {
                fg_backup::routes::local_download(&manager, &name)
                    .await
                    .map_err(|error| match error {
                        ManagerError::BadRequest(_) => {
                            ApiError::new(StatusCode::BAD_REQUEST, "invalid backup archive request")
                        }
                        ManagerError::NotFound(_) => {
                            ApiError::new(StatusCode::NOT_FOUND, "backup not found")
                        }
                        ManagerError::Forbidden(_) => {
                            ApiError::new(StatusCode::FORBIDDEN, "backup not accessible")
                        }
                        other => api_error(other),
                    })
            },
        )
    };
    let settings = module.manager();
    let stage = settings.clone();
    let status = settings.clone();
    let list = settings.clone();
    let run = settings.clone();
    router
        .route(
            Method::GET,
            SETTINGS_PATH,
            "Get masked backup settings",
            move || async move {
                settings
                    .staged_local_settings()
                    .await
                    .map(Json)
                    .map_err(settings_error)
            },
        )
        .route(
            Method::PUT,
            SETTINGS_PATH,
            "Stage local backup schedule and retention settings",
            move |ApiJson(update): ApiJson<LocalSettingsUpdate>| async move {
                let (settings, changed) = stage
                    .stage_local_settings(update)
                    .await
                    .map_err(settings_error)?;
                let mut headers = HeaderMap::new();
                if changed {
                    headers.insert(
                        "x-ferrumgate-activation",
                        HeaderValue::from_static("restart"),
                    );
                }
                Ok::<_, ApiError>((headers, Json(settings)))
            },
        )
        .route(
            Method::GET,
            "/api/backup/status",
            "Get local backup status",
            move || async move {
                let mut status = status.status();
                if let Some(last) = &mut status.last_run
                    && last.error.is_some()
                {
                    last.error = Some("backup failed".to_owned());
                }
                Json(status)
            },
        )
        .route(
            Method::GET,
            "/api/backup/list",
            "List local backup metadata",
            move || async move {
                let entries = list.local_metadata().await.map_err(api_error)?;
                Ok::<_, ApiError>(Json(json!({ "backups": entries })))
            },
        )
        .route(
            Method::POST,
            "/api/backup/run",
            "Create a local configuration backup",
            move || async move { run.run_backup_now().await.map(Json).map_err(api_error) },
        )
}

fn settings_error(error: ManagerError) -> ApiError {
    match error {
        ManagerError::Validation(problems) => {
            let message = match problems.first().map(|problem| problem.field.as_str()) {
                Some("schedule") => "invalid backup schedule",
                Some("keepCount") => "invalid backup keepCount",
                Some("keepDays") => "invalid backup keepDays",
                _ => "invalid backup settings",
            };
            ApiError::new(StatusCode::BAD_REQUEST, message)
        }
        ManagerError::BadRequest(_) => ApiError::new(
            StatusCode::BAD_REQUEST,
            "backup encryption and destination must be managed separately",
        ),
        ManagerError::Conflict(_) => ApiError::new(
            StatusCode::CONFLICT,
            "backup configuration is busy or has changed",
        ),
        ManagerError::NotFound(_) => {
            ApiError::new(StatusCode::NOT_FOUND, "backup configuration is missing")
        }
        other => api_error(other),
    }
}

fn api_error(error: ManagerError) -> ApiError {
    match error {
        ManagerError::Conflict(_) => ApiError::new(StatusCode::CONFLICT, "backup runtime is busy"),
        _ => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "local backup operation failed",
        ),
    }
}
