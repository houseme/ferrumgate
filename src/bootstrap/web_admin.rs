use std::sync::Arc;

use axum::{
    Json,
    extract::Path,
    http::{HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
};
use fg_admin::{ApiError, ApiJson, ApiRouter, SECRET_MASK};
use fg_config::{ConfigStore, Loaded};
use fg_gateway::web::{
    FileConfig, Listener,
    routes::{self, BatchEnable, Enable, Keys},
};
use tokio::sync::Semaphore;

const CONFIG: &str = "webservice";
const ACTIVATION: &str = "x-ferrumgate-activation";

struct WebAdmin {
    store: Arc<ConfigStore>,
    workers: Arc<Semaphore>,
}

pub(super) fn mount(router: ApiRouter, store: Arc<ConfigStore>) -> ApiRouter {
    let state = Arc::new(WebAdmin {
        store,
        workers: Arc::new(Semaphore::new(4)),
    });
    router
        .route(
            Method::GET,
            "/api/webservice/listeners",
            "List configured Web listeners",
            {
                let state = state.clone();
                move || async move {
                    let mut listeners = read_config(state).await?.listeners;
                    for listener in &mut listeners {
                        listener.sites.clear();
                    }
                    Ok::<_, ApiError>(Json(listeners))
                }
            },
        )
        .route(
            Method::POST,
            "/api/webservice/listeners",
            "Create a Web listener",
            {
                let state = state.clone();
                move |ApiJson(listener): ApiJson<Listener>| {
                    change_listener(state, listener, routes::create)
                }
            },
        )
        .route(
            Method::POST,
            "/api/webservice/listeners/{key}/copy",
            "Copy a Web listener",
            {
                let state = state.clone();
                move |Path(key): Path<String>, ApiJson(listener): ApiJson<Listener>| {
                    change_listener(state, listener, move |file, listener| {
                        routes::copy(file, &key, listener)
                    })
                }
            },
        )
        .route(
            Method::PUT,
            "/api/webservice/listeners/{key}",
            "Replace a Web listener",
            {
                let state = state.clone();
                move |Path(key): Path<String>, ApiJson(listener): ApiJson<Listener>| {
                    change_listener(state, listener, move |file, listener| {
                        routes::update_metadata(file, &key, listener)
                    })
                }
            },
        )
        .route(
            Method::DELETE,
            "/api/webservice/listeners/{key}",
            "Remove a Web listener",
            {
                let state = state.clone();
                move |Path(key): Path<String>| {
                    change_config(state, move |file| routes::delete(file, &key))
                }
            },
        )
        .route(
            Method::PUT,
            "/api/webservice/listeners/{key}/enable",
            "Enable or disable a Web listener",
            {
                let state = state.clone();
                move |Path(key): Path<String>, ApiJson(Enable { enable }): ApiJson<Enable>| {
                    change_config(state, move |file| routes::enable(file, &key, enable))
                }
            },
        )
        .route(
            Method::PUT,
            "/api/webservice/listeners-order",
            "Reorder Web listeners",
            {
                let state = state.clone();
                move |ApiJson(Keys { keys }): ApiJson<Keys>| {
                    change_config(state, move |file| routes::order(file, keys))
                }
            },
        )
        .route(
            Method::PUT,
            "/api/webservice/listeners-enable",
            "Enable or disable Web listeners",
            {
                let state = state.clone();
                move |ApiJson(BatchEnable { keys, enable }): ApiJson<BatchEnable>| {
                    change_config(state, move |file| routes::batch_enable(file, keys, enable))
                }
            },
        )
        .route(
            Method::POST,
            "/api/webservice/listeners-delete",
            "Remove Web listeners",
            {
                let state = state.clone();
                move |ApiJson(Keys { keys }): ApiJson<Keys>| {
                    change_config(state, move |file| routes::batch_delete(file, keys))
                }
            },
        )
        .route(
            Method::GET,
            "/api/webservice/settings",
            "Get Web settings",
            move || async move {
                let mut settings = read_config(state).await?.settings;
                let mask = |secret: &mut String| {
                    if !secret.is_empty() {
                        *secret = SECRET_MASK.to_owned();
                    }
                };
                mask(&mut settings.auth_secret);
                for user in &mut settings.auth_users {
                    mask(&mut user.password);
                    mask(&mut user.totp_secret);
                }
                Ok::<_, ApiError>(Json(settings))
            },
        )
}

async fn read_config(state: Arc<WebAdmin>) -> Result<FileConfig, ApiError> {
    let permit = state
        .workers
        .clone()
        .try_acquire_owned()
        .map_err(|_| busy())?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let loaded = state.store.load(CONFIG).map_err(|_| internal())?;
        Ok(match loaded {
            Loaded::Found(value) => value,
            Loaded::Missing => FileConfig::default(),
        })
    })
    .await
    .map_err(|_| internal())?
}

async fn change_listener(
    state: Arc<WebAdmin>,
    listener: Listener,
    apply: impl FnOnce(&mut FileConfig, Listener) -> routes::Change<Json<Listener>> + Send + 'static,
) -> Response {
    if !listener.sites.is_empty() {
        return ApiError::new(
            StatusCode::BAD_REQUEST,
            "listener settings cannot include sites",
        )
        .into_response();
    }
    change_config(state, move |file| apply(file, listener)).await
}

async fn change_config<T>(
    state: Arc<WebAdmin>,
    apply: impl FnOnce(&mut FileConfig) -> routes::Change<T> + Send + 'static,
) -> Response
where
    T: IntoResponse + Send + 'static,
{
    let Ok(permit) = state.workers.clone().try_acquire_owned() else {
        return busy().into_response();
    };
    let read_store = state.store.clone();
    let prepared = tokio::task::spawn_blocking(move || {
        let raw = read_store
            .load_raw(CONFIG)
            .map_err(|_| internal().into_response())?;
        let mut config = raw
            .as_deref()
            .map(serde_json::from_slice::<FileConfig>)
            .transpose()
            .map_err(|_| internal().into_response())?
            .unwrap_or_default();
        let (value, changed) = apply(&mut config).map_err(candidate_error)?;
        Ok::<_, Response>((raw, config, value, changed, permit))
    })
    .await;
    let (raw, config, value, changed, permit) = match prepared {
        Ok(Ok(prepared)) => prepared,
        Ok(Err(response)) => return response,
        Err(_) => return internal().into_response(),
    };
    if !changed {
        return value.into_response();
    }
    if let Err(error) = routes::check_candidate(&config).await {
        return candidate_error(error);
    }
    let saved = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        state
            .store
            .save_if_unchanged(CONFIG, raw.as_deref(), &config)
    })
    .await;
    match saved {
        Ok(Ok(Some(saved))) => {
            let mut response = value.into_response();
            if saved.changed {
                response
                    .headers_mut()
                    .insert(ACTIVATION, HeaderValue::from_static("reload-or-restart"));
            }
            response
        }
        Ok(Ok(None)) => ApiError::new(
            StatusCode::CONFLICT,
            "Web configuration changed; read it and retry",
        )
        .into_response(),
        _ => internal().into_response(),
    }
}

fn candidate_error(error: routes::Failure) -> Response {
    if let routes::Failure::Problems(problems) = error {
        let fields: Vec<_> = problems.into_iter().map(|problem| problem.field).collect();
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid Web configuration", "fields": fields})),
        )
            .into_response();
    }
    error.into_response()
}

fn busy() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "Web configuration workers are busy",
    )
}

fn internal() -> ApiError {
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "configuration operation failed",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn concurrent_web_save_preserves_newer_configuration() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        let state = Arc::new(WebAdmin {
            store: store.clone(),
            workers: Arc::new(Semaphore::new(1)),
        });
        store.save(CONFIG, &FileConfig::default())?;
        let (started, loaded) = tokio::sync::oneshot::channel();
        let (continue_change, continue_wait) = std::sync::mpsc::channel();
        let transaction = tokio::spawn(change_config(state, move |config| {
            let _ = started.send(());
            if continue_wait.recv().is_err() {
                return Err(routes::Failure::Api(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "test cancelled",
                ));
            }
            config.settings.response_header_timeout_ms = 21_000;
            Ok((Json(true), true))
        }));
        loaded.await?;
        let mut concurrent = FileConfig::default();
        concurrent.settings.response_header_timeout_ms = 42_000;
        store.save(CONFIG, &concurrent)?;
        continue_change.send(())?;
        assert_eq!(transaction.await?.status(), StatusCode::CONFLICT);
        assert_eq!(store.load::<FileConfig>(CONFIG)?, Loaded::Found(concurrent));
        Ok(())
    }
}
