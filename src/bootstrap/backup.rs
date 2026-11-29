use std::sync::Arc;

use anyhow::Result;
use axum::{
    Json,
    http::{Method, StatusCode},
};
use fg_admin::{ApiError, ApiRouter, SettingsState};
use fg_backup::{ManagerError, Module};
use fg_config::ConfigStore;
use fg_core::events::EventBus;
use serde_json::json;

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
    let settings = module.manager();
    let status = settings.clone();
    let list = settings.clone();
    let run = settings.clone();
    router
        .route(
            Method::GET,
            "/api/backup/settings",
            "Get masked backup settings",
            move || async move {
                let mut settings = settings.settings_masked();
                settings.mount_key.clear();
                settings.remote_dir.clear();
                Json(settings)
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

fn api_error(error: ManagerError) -> ApiError {
    match error {
        ManagerError::Conflict(_) => ApiError::new(StatusCode::CONFLICT, "backup runtime is busy"),
        _ => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "local backup operation failed",
        ),
    }
}
