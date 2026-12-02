//! Production-only conditional cleanup of an inactive saved task.

use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    Json,
    body::Bytes,
    extract::{Path, rejection::PathRejection},
    http::{Method, StatusCode},
};
use fg_admin::{ApiJson, ApiRouter, RouteModels};
use fg_config::ConfigStore;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{Failure, FileConfig, RoutesState, item_key, locate, normalize};
use crate::CONFIG_NAME;

const PREVIEW_TTL: Duration = Duration::from_secs(30);

pub(crate) struct Cleanup {
    store: Arc<ConfigStore>,
    state: Arc<RoutesState>,
    // The bounded slot holds only the most recently previewed configuration.
    preview: Mutex<Option<Preview>>,
}

struct Preview {
    key: String,
    revision: String,
    raw: Vec<u8>,
    deadline: Instant,
}

#[derive(Serialize, JsonSchema)]
struct CleanupPreview {
    /// One-shot receipt for this task and the exact saved configuration.
    revision: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct CleanupRequest {
    revision: String,
}

#[derive(Serialize, JsonSchema)]
struct Removed {
    removed: usize,
}

impl Cleanup {
    pub(crate) fn new(store: Arc<ConfigStore>, state: Arc<RoutesState>) -> Self {
        Self {
            store,
            state,
            preview: Mutex::new(None),
        }
    }

    pub(crate) fn mount(self: &Arc<Self>, router: ApiRouter) -> ApiRouter {
        let preview = Arc::clone(self);
        let cleanup = Arc::clone(self);
        router
            .modeled_upload_route(
                Method::POST,
                "/api/cron/tasks/{key}/cleanup/preview",
                "Preview removal of an idle disabled task using the exact saved configuration",
                1,
                RouteModels::default()
                    .response::<CleanupPreview>()
                    .error_response(
                        StatusCode::CONFLICT,
                        "The task or configuration is ineligible",
                    ),
                move |path: Result<Path<String>, PathRejection>, body: Bytes| async move {
                    let key = item_key(path)?;
                    if !body.is_empty() {
                        return Err(Failure::Api(
                            StatusCode::BAD_REQUEST,
                            "cleanup preview requires an empty body".into(),
                        ));
                    }
                    preview.prepare(key).await.map(Json)
                },
            )
            .modeled_upload_route(
                Method::POST,
                "/api/cron/tasks/{key}/cleanup",
                "Remove one idle disabled task only when its cleanup receipt still matches",
                1024,
                RouteModels::default()
                    .request::<CleanupRequest>()
                    .response::<Removed>()
                    .error_response(
                        StatusCode::CONFLICT,
                        "The receipt, task, or saved configuration changed",
                    ),
                move |path: Result<Path<String>, PathRejection>,
                      ApiJson(request): ApiJson<CleanupRequest>| async move {
                    let key = item_key(path)?;
                    cleanup.commit(key, request.revision).await.map(Json)
                },
            )
    }

    async fn prepare(self: Arc<Self>, key: String) -> Result<CleanupPreview, Failure> {
        let config = Arc::clone(&self.state.config).write_owned().await;
        tokio::task::spawn_blocking(move || {
            self.idle_disabled(&config, &key)?;
            let raw = self
                .store
                .load_raw(CONFIG_NAME)
                .map_err(|_| unavailable())?
                .ok_or_else(config_changed)?;
            ensure_matches(&raw, &config)?;
            let mut bytes = [0; 16];
            getrandom::fill(&mut bytes).map_err(|_| unavailable())?;
            let revision = format!("{:032x}", u128::from_ne_bytes(bytes));
            let mut slot = self.preview.lock().map_err(|_| unavailable())?;
            *slot = Some(Preview {
                key,
                revision: revision.clone(),
                raw,
                deadline: Instant::now() + PREVIEW_TTL,
            });
            Ok(CleanupPreview { revision })
        })
        .await
        .map_err(|_| unavailable())?
    }

    async fn commit(self: Arc<Self>, key: String, revision: String) -> Result<Removed, Failure> {
        let mut config = Arc::clone(&self.state.config).write_owned().await;
        // Keep the writer lock through publication, even if the HTTP request is dropped.
        tokio::task::spawn_blocking(move || {
            let index = self.idle_disabled(&config, &key)?;
            let preview = {
                let mut slot = self.preview.lock().map_err(|_| unavailable())?;
                let pending = slot.as_ref().ok_or_else(config_changed)?;
                if pending.deadline <= Instant::now() {
                    slot.take();
                    return Err(config_changed());
                }
                if pending.key != key || pending.revision != revision {
                    return Err(config_changed());
                }
                slot.take().expect("matching cleanup preview")
            };
            ensure_matches(&preview.raw, &config)?;
            let mut candidate = config.clone();
            candidate.tasks.remove(index);
            // Retain the original values and field presence of every other task.
            let mut saved: serde_json::Value =
                serde_json::from_slice(&preview.raw).map_err(|_| config_changed())?;
            let tasks = saved
                .get_mut("tasks")
                .and_then(serde_json::Value::as_array_mut)
                .filter(|tasks| index < tasks.len())
                .ok_or_else(config_changed)?;
            tasks.remove(index);
            self.store
                .save_if_unchanged(CONFIG_NAME, Some(&preview.raw), &saved)
                .map_err(|_| unavailable())?
                .ok_or_else(config_changed)?;
            *config = candidate;
            self.state.scheduler.forget(&key);
            drop(config);
            (self.state.on_change)();
            Ok(Removed { removed: 1 })
        })
        .await
        .map_err(|_| unavailable())?
    }

    fn idle_disabled(&self, config: &FileConfig, key: &str) -> Result<usize, Failure> {
        let index = locate(&config.tasks, key)?;
        if config.tasks[index].enable || self.state.scheduler.is_running(key) {
            return Err(Failure::Api(
                StatusCode::CONFLICT,
                "cleanup requires an idle disabled task".into(),
            ));
        }
        Ok(index)
    }
}

fn ensure_matches(raw: &[u8], config: &FileConfig) -> Result<(), Failure> {
    let stored = serde_json::from_slice(raw)
        .map(normalize)
        .map_err(|_| config_changed())?;
    if &stored != config {
        return Err(config_changed());
    }
    Ok(())
}

fn config_changed() -> Failure {
    Failure::Api(
        StatusCode::CONFLICT,
        "cleanup preview is stale; preview the saved task again".into(),
    )
}

fn unavailable() -> Failure {
    Failure::Api(
        StatusCode::INTERNAL_SERVER_ERROR,
        "scheduled task cleanup unavailable".into(),
    )
}
