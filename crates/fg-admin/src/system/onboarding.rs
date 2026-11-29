//! First-run onboarding state: `onboarding.json` in the configuration
//! directory with `scenePending`, `scenes` and `done`. The state is read
//! and written through the config store so the declarative apply and the
//! confirm/rollback flows see it.

use std::{ffi::OsStr, sync::Arc};

use axum::{
    Json,
    http::{Method, StatusCode},
};
use fg_auth::AccountManager;
use fg_config::{ConfigStore, Loaded};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use crate::{ApiError, ApiJson, ApiRouter, RouteModels, http::run_blocking};

const STORE: &str = "onboarding";
const MAX_DONE: usize = 32;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
struct OnboardingState {
    scene_pending: bool,
    scenes: Vec<String>,
    done: Vec<String>,
}

#[derive(Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct OnboardingView {
    pub pending: bool,
    pub scene_pending: bool,
    pub scenes: Vec<String>,
    pub done: Vec<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScenesRequest {
    pub scenes: Vec<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DoneRequest {
    pub item: String,
}

/// Known usage scenes; the interface maps them to module switches via the
/// settings API, never this endpoint.
const SCENES: [&str; 7] = ["web", "forward", "ddns", "mesh", "files", "vps", "all"];

pub(super) fn mount(
    router: ApiRouter,
    store: Arc<ConfigStore>,
    accounts: Arc<AccountManager>,
) -> ApiRouter {
    let dismiss = Arc::new(Onboarding {
        store,
        accounts,
        workers: Arc::new(Semaphore::new(4)),
    });
    let get = dismiss.clone();
    let scenes = dismiss.clone();
    let done = dismiss.clone();
    router
        .modeled_route(
            Method::GET,
            "/api/system/onboarding",
            "Get onboarding progress",
            RouteModels::default().response::<OnboardingView>(),
            move || {
                let get = get.clone();
                async move { get.run(Onboarding::load).await }
            },
        )
        .modeled_route(
            Method::POST,
            "/api/system/onboarding/scenes",
            "Record chosen usage scenes and finish scene selection",
            RouteModels::default()
                .request::<ScenesRequest>()
                .response::<OnboardingView>(),
            move |ApiJson(request): ApiJson<ScenesRequest>| async move {
                scenes
                    .run(move |onboarding| record_scenes(&onboarding.store, request.scenes))
                    .await
            },
        )
        .modeled_route(
            Method::POST,
            "/api/system/onboarding/done",
            "Mark one checklist item as done",
            RouteModels::default()
                .request::<DoneRequest>()
                .response::<OnboardingView>(),
            move |ApiJson(request): ApiJson<DoneRequest>| async move {
                done.run(move |onboarding| record_done(&onboarding.store, &request.item))
                    .await
            },
        )
        .modeled_route(
            Method::POST,
            "/api/system/onboarding/dismiss",
            "Finish or skip onboarding",
            RouteModels::default().response::<OnboardingView>(),
            move || {
                let dismiss = dismiss.clone();
                async move { dismiss.run(Onboarding::dismiss).await }
            },
        )
}

/// Marks a fresh install so the interface can offer scene selection. Call
/// before any configuration file is written; directories that already hold
/// configuration (including from declarative apply) stay untouched.
pub fn mark_fresh_install(store: &ConfigStore) -> anyhow::Result<()> {
    if let Ok(mut entries) = std::fs::read_dir(store.dir())
        && entries.all(|entry| {
            entry.is_ok_and(|entry| entry.path().extension() != Some(OsStr::new("json")))
        })
    {
        store.save_if_unchanged(
            STORE,
            None,
            &OnboardingState {
                scene_pending: true,
                ..OnboardingState::default()
            },
        )?;
    }
    Ok(())
}

struct Onboarding {
    store: Arc<ConfigStore>,
    accounts: Arc<AccountManager>,
    workers: Arc<Semaphore>,
}

impl Onboarding {
    async fn run(
        self: Arc<Self>,
        operation: impl FnOnce(&Self) -> Result<OnboardingState, ApiError> + Send + 'static,
    ) -> Result<Json<OnboardingView>, ApiError> {
        let workers = self.workers.clone();
        run_blocking(
            &workers,
            ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "onboarding is busy"),
            move || {
                let state = operation(&self)?;
                let pending = self.accounts.onboarding_pending();
                Ok(Json(OnboardingView {
                    pending,
                    scene_pending: pending && state.scene_pending,
                    scenes: state.scenes,
                    done: state.done,
                }))
            },
        )
        .await?
    }

    fn load(&self) -> Result<OnboardingState, ApiError> {
        match self.store.load(STORE).map_err(|_| ApiError::internal())? {
            Loaded::Found(state) => Ok(state),
            Loaded::Missing => Ok(OnboardingState::default()),
        }
    }

    fn dismiss(&self) -> Result<OnboardingState, ApiError> {
        let state = update(&self.store, |state| {
            state.scene_pending = false;
            Ok(())
        })?;
        self.accounts
            .dismiss_onboarding()
            .map_err(|_| ApiError::internal())?;
        Ok(state)
    }
}

fn update(
    store: &ConfigStore,
    apply: impl FnOnce(&mut OnboardingState) -> Result<(), ApiError>,
) -> Result<OnboardingState, ApiError> {
    let bytes = store.load_raw(STORE).map_err(|_| ApiError::internal())?;
    let mut state = bytes
        .as_deref()
        .map(serde_json::from_slice)
        .transpose()
        .map_err(|_| ApiError::internal())?
        .unwrap_or_default();
    apply(&mut state)?;
    store
        .save_if_unchanged(STORE, bytes.as_deref(), &state)
        .map_err(|_| ApiError::internal())?
        .ok_or_else(|| ApiError::new(StatusCode::CONFLICT, "onboarding changed concurrently"))?;
    Ok(state)
}

fn record_scenes(store: &ConfigStore, scenes: Vec<String>) -> Result<OnboardingState, ApiError> {
    let mut picked = Vec::new();
    for scene in scenes {
        let scene = scene.trim().to_ascii_lowercase();
        if scene.is_empty() {
            continue;
        }
        if !SCENES.contains(&scene.as_str()) {
            return Err(ApiError::new(
                axum::http::StatusCode::BAD_REQUEST,
                "未知的使用场景",
            ));
        }
        if !picked.contains(&scene) {
            picked.push(scene);
        }
    }
    update(store, |state| {
        state.scenes = picked;
        state.scene_pending = false;
        Ok(())
    })
}

fn record_done(store: &ConfigStore, item: &str) -> Result<OnboardingState, ApiError> {
    let valid = item.len() <= 32
        && item.starts_with(|c: char| c.is_ascii_lowercase())
        && item
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if !valid {
        return Err(ApiError::new(
            axum::http::StatusCode::BAD_REQUEST,
            "清单项编号无效",
        ));
    }
    update(store, |state| {
        if !state.done.iter().any(|existing| existing == item) {
            if state.done.len() >= MAX_DONE {
                return Err(ApiError::new(StatusCode::BAD_REQUEST, "清单项过多"));
            }
            state.done.push(item.to_owned());
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_install_gets_scene_pending_and_used_ones_do_not() {
        let fresh = tempfile::tempdir().unwrap();
        let store = ConfigStore::open(fresh.path()).unwrap();
        mark_fresh_install(&store).unwrap();
        assert!(matches!(
            store.load::<OnboardingState>(STORE).unwrap(),
            Loaded::Found(state) if state.scene_pending
        ));

        let used = tempfile::tempdir().unwrap();
        std::fs::write(used.path().join("ddns.json"), "{}").unwrap();
        let store = ConfigStore::open(used.path()).unwrap();
        mark_fresh_install(&store).unwrap();
        assert!(matches!(
            store.load::<OnboardingState>(STORE).unwrap(),
            Loaded::Missing
        ));
    }
}
