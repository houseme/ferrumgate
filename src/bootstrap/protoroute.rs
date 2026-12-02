use std::sync::Arc;

use anyhow::Result;
use axum::{
    Json,
    extract::Path,
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
};
use fg_admin::{ApiError, ApiJson, ApiRouter, SettingsState};
use fg_config::ConfigStore;
use fg_protoroute::{
    KnockProvider, Module,
    model::{FileConfig, Route},
    routes::{CONFIG_NAME, EnableBody, rule_views},
    validate::normalize_managed_with_knock,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;

const REVISION_HEADER: &str = "x-ferrumgate-config-revision";

pub(super) fn prepare(
    store: Arc<ConfigStore>,
    settings: &SettingsState,
    demo: bool,
    deps: fg_protoroute::Deps,
) -> Result<Option<Module>> {
    if demo
        || settings
            .snapshot()
            .disabled_modules
            .iter()
            .any(|id| id == "protoroute")
    {
        return Ok(None);
    }
    Module::configured_with(store, deps)
}

pub(super) fn mount(router: ApiRouter, module: &Module) -> ApiRouter {
    let rules = module.manager();
    let settings = module.manager();
    let apply = module.manager();
    let enable_knock = apply.deps().knock.clone();
    let store = module.config_store().clone();
    let read_store = store.clone();
    let write_store = store.clone();
    let writers = Arc::new(Semaphore::new(1));
    let route_writers = writers.clone();
    router
        .route(
            Method::GET,
            "/api/protoroute/rules",
            "List protocol routing rules and runtime status",
            move || async move { Json(rule_views(&rules).await) },
        )
        .route(
            Method::GET,
            "/api/protoroute/settings",
            "Get protocol routing settings",
            move || async move { Json(settings.config().await.settings) },
        )
        .route(
            Method::PUT,
            "/api/protoroute/rules/{key}/routes",
            "Replace routes with an If-Match configuration revision",
            move |Path(key): Path<String>,
                  headers: HeaderMap,
                  ApiJson(routes): ApiJson<Vec<Route>>| async move {
                let mut revisions = headers.get_all(header::IF_MATCH).iter();
                let expected = revisions.next().cloned().ok_or_else(|| {
                    ApiError::new(StatusCode::PRECONDITION_REQUIRED, "If-Match is required")
                })?;
                if revisions.next().is_some() {
                    return Err(ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "expected one configuration revision",
                    ));
                }
                let permit = route_writers.try_acquire_owned().map_err(|_| {
                    ApiError::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "protocol routing configuration writer is busy",
                    )
                })?;
                // Finish publication even if the HTTP client disconnects after the save.
                join_writer(tokio::spawn(async move {
                    let _permit = permit;
                    let (raw, document, candidate) = join_writer(tokio::task::spawn_blocking({
                        let store = write_store.clone();
                        let key = key.clone();
                        let knock = apply.deps().knock.clone();
                        move || {
                            let (raw, mut document, index) = load_routes(&store, &key)?;
                            if expected != revision(&raw) {
                                return Err(ApiError::new(
                                    StatusCode::PRECONDITION_FAILED,
                                    "routing configuration changed",
                                ));
                            }
                            document["rules"][index]["routes"] = json!(routes);
                            let candidate = normalize_managed_with_knock(
                                serde_json::from_value(document.clone()).map_err(|_| invalid())?,
                                knock.as_deref(),
                            )
                            .map_err(|_| invalid())?;
                            Ok((raw, document, candidate))
                        }
                    }))
                    .await?;
                    let (saved, applied) = apply
                        .save_routes(candidate, &key, async move {
                            join_writer(tokio::task::spawn_blocking(move || {
                                let saved = write_store
                                    .save_if_unchanged(CONFIG_NAME, Some(&raw), &document)
                                    .map_err(|_| internal("could not save routing configuration"))?
                                    .ok_or_else(|| {
                                        ApiError::new(
                                            StatusCode::PRECONDITION_FAILED,
                                            "routing configuration changed",
                                        )
                                    })?;
                                Ok(saved.changed)
                            }))
                            .await
                        })
                        .await?;
                    let mut headers = HeaderMap::new();
                    if saved || applied {
                        headers.insert(
                            "x-ferrumgate-activation",
                            HeaderValue::from_static(if applied { "live" } else { "restart" }),
                        );
                    }
                    Ok((headers, Json(json!({"ok": true}))))
                }))
                .await
            },
        )
        .route(
            Method::GET,
            "/api/protoroute/rules/{key}/routes",
            "Read saved routes and their configuration revision",
            move |Path(key): Path<String>| async move {
                join_writer(tokio::task::spawn_blocking(move || {
                    let (raw, mut document, index) = load_routes(&read_store, &key)?;
                    let routes = document["rules"][index]["routes"].take();
                    let mut headers = HeaderMap::new();
                    headers.insert(REVISION_HEADER, revision(&raw));
                    Ok((
                        headers,
                        Json(if routes.is_null() { json!([]) } else { routes }),
                    ))
                }))
                .await
            },
        )
        .route(
            Method::PUT,
            "/api/protoroute/rules/{key}/enable",
            "Stage protocol routing rule activation",
            move |Path(key): Path<String>, ApiJson(update): ApiJson<EnableBody>| {
                set_rule_enable(store, writers, key, update.enable, enable_knock)
            },
        )
}

fn revision(raw: &[u8]) -> HeaderValue {
    HeaderValue::from_str(&format!("\"{}\"", hex::encode(Sha256::digest(raw)))).expect("hex ETag")
}

fn load_routes(store: &ConfigStore, key: &str) -> Result<(Vec<u8>, Value, usize), ApiError> {
    let raw = store
        .load_raw(CONFIG_NAME)
        .map_err(|_| internal("could not read routing configuration"))?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "routing configuration is missing"))?;
    let config: FileConfig = serde_json::from_slice(&raw).map_err(|_| invalid())?;
    let mut matches = config
        .rules
        .iter()
        .enumerate()
        .filter(|(_, rule)| rule.key.trim() == key);
    let (index, _) = matches
        .next()
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "routing rule does not exist"))?;
    if matches.next().is_some() {
        return Err(invalid());
    }
    let document = serde_json::from_slice(&raw).map_err(|_| invalid())?;
    Ok((raw, document, index))
}

async fn join_writer<T>(task: tokio::task::JoinHandle<Result<T, ApiError>>) -> Result<T, ApiError> {
    task.await
        .map_err(|_| internal("routing configuration worker failed"))?
}

fn internal(message: &'static str) -> ApiError {
    ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, message)
}

fn invalid() -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "invalid routing configuration")
}

async fn set_rule_enable(
    store: Arc<ConfigStore>,
    writers: Arc<Semaphore>,
    key: String,
    enable: bool,
    knock: Option<Arc<dyn KnockProvider>>,
) -> Result<(HeaderMap, Json<Value>), ApiError> {
    let permit = writers.try_acquire_owned().map_err(|_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "protocol routing configuration writer is busy",
        )
    })?;
    let changed = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let raw = store
            .load_raw(CONFIG_NAME)
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "could not read routing configuration",
                )
            })?
            .ok_or_else(|| {
                ApiError::new(StatusCode::NOT_FOUND, "routing configuration is missing")
            })?;
        stage_rule_enable(&store, &raw, &key, enable, knock.as_deref())
    })
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "routing configuration writer failed",
        )
    })??;
    let mut headers = HeaderMap::new();
    if changed {
        headers.insert(
            "x-ferrumgate-activation",
            HeaderValue::from_static("restart"),
        );
    }
    Ok((headers, Json(json!({"ok": true}))))
}

fn stage_rule_enable(
    store: &ConfigStore,
    raw: &[u8],
    key: &str,
    enable: bool,
    knock: Option<&dyn KnockProvider>,
) -> Result<bool, ApiError> {
    let mut config: FileConfig = serde_json::from_slice(raw).map_err(|_| invalid())?;
    let mut matching = config
        .rules
        .iter_mut()
        .enumerate()
        .filter(|(_, rule)| rule.key.trim() == key);
    let (index, rule) = matching
        .next()
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "routing rule does not exist"))?;
    if matching.next().is_some() {
        return Err(invalid());
    }
    if rule.enable == enable {
        return Ok(false);
    }
    rule.enable = enable;
    normalize_managed_with_knock(config, knock).map_err(|_| invalid())?;

    // Save the requested flag alone so omitted fields and legacy spellings
    // on unrelated rules keep their original meaning.
    let mut document: Value = serde_json::from_slice(raw).map_err(|_| invalid())?;
    document["rules"][index]["enable"] = Value::Bool(enable);
    let saved = store
        .save_if_unchanged(CONFIG_NAME, Some(raw), &document)
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not save routing configuration",
            )
        })?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::CONFLICT,
                "routing configuration changed; read it and retry",
            )
        })?;
    Ok(saved.changed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staged_activation_rejects_stale_configuration() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store = ConfigStore::open(temp.path())?;
        let mut config = json!({"rules": [{
            "key": "rule",
            "name": "original",
            "enable": false,
            "protocols": ["tcp4"],
            "listenPorts": "18804"
        }]});
        store.save(CONFIG_NAME, &config)?;
        let raw = store.load_raw(CONFIG_NAME)?.expect("original config bytes");
        config["rules"][0]["name"] = json!("newer");
        store.save(CONFIG_NAME, &config)?;
        let latest = store.load_raw(CONFIG_NAME)?;
        store.enable_history(30, &[]);

        let error =
            stage_rule_enable(&store, &raw, "rule", true, None).expect_err("stale activation");
        assert_eq!(error.status, StatusCode::CONFLICT);
        assert_eq!(store.load_raw(CONFIG_NAME)?, latest);
        assert!(store.versions(CONFIG_NAME)?.is_empty());
        Ok(())
    }
}
