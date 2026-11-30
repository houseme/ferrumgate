use std::sync::Arc;

use anyhow::Result;
use axum::{
    Json,
    extract::Path,
    http::{HeaderMap, HeaderValue, Method, StatusCode},
};
use fg_admin::{ApiError, ApiJson, ApiRouter, SettingsState};
use fg_config::ConfigStore;
use fg_protoroute::{
    Module,
    model::FileConfig,
    routes::{CONFIG_NAME, EnableBody, rule_views},
    validate::normalize_managed,
};
use serde_json::{Value, json};
use tokio::sync::Semaphore;

pub(super) fn prepare(
    store: Arc<ConfigStore>,
    settings: &SettingsState,
    demo: bool,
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
    Module::configured(store)
}

pub(super) fn mount(router: ApiRouter, module: &Module) -> ApiRouter {
    let rules = module.manager();
    let settings = module.manager();
    let store = module.config_store().clone();
    let writers = Arc::new(Semaphore::new(1));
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
            "/api/protoroute/rules/{key}/enable",
            "Stage protocol routing rule activation",
            move |Path(key): Path<String>, ApiJson(update): ApiJson<EnableBody>| {
                set_rule_enable(store, writers, key, update.enable)
            },
        )
}

async fn set_rule_enable(
    store: Arc<ConfigStore>,
    writers: Arc<Semaphore>,
    key: String,
    enable: bool,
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
        stage_rule_enable(&store, &raw, &key, enable)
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
) -> Result<bool, ApiError> {
    let invalid = || ApiError::new(StatusCode::BAD_REQUEST, "invalid routing configuration");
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
    normalize_managed(config).map_err(|_| invalid())?;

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

        let error = stage_rule_enable(&store, &raw, "rule", true).expect_err("stale activation");
        assert_eq!(error.status, StatusCode::CONFLICT);
        assert_eq!(store.load_raw(CONFIG_NAME)?, latest);
        assert!(store.versions(CONFIG_NAME)?.is_empty());
        Ok(())
    }
}
