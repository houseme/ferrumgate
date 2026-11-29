use std::{collections::HashSet, sync::Arc, time::SystemTime};

use axum::{
    Json,
    extract::Path,
    http::{HeaderValue, Method, StatusCode},
    response::IntoResponse,
};
use fg_admin::{ApiError, ApiJson, ApiRouter, SECRET_MASK};
use fg_config::ConfigStore;
use fg_gateway::certs::{
    model::{Cert, CertSource, FileConfig, Settings},
    routes::list_view,
    validate::{normalize_settings, validate_managed_upload},
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Semaphore;

const CONFIG: &str = "ssl";
const CERTS: &str = "/api/ssl/certs";
const CERT_ENTRY: &str = "/api/ssl/certs/{key}";
const SETTINGS: &str = "/api/ssl/settings";
const MAX_CERT_CONFIG_WORKERS: usize = 2;
const MAX_PEM_BYTES: usize = 1024 * 1024;
const MAX_GROUP_KEYS: usize = 500;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct UploadCert {
    source: CertSource,
    remark: String,
    #[serde(default)]
    group: String,
    enable: Option<bool>,
    cert_pem: String,
    key_pem: String,
    #[serde(default)]
    issuer_pem: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RotateUpload {
    cert_pem: String,
    key_pem: String,
    #[serde(default)]
    issuer_pem: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CertGroup {
    keys: Vec<String>,
    group: String,
}

pub(super) fn mount(router: ApiRouter, store: Arc<ConfigStore>) -> ApiRouter {
    let workers = Arc::new(Semaphore::new(MAX_CERT_CONFIG_WORKERS));
    let (list_store, list_workers) = (store.clone(), workers.clone());
    let (upload_store, upload_workers) = (store.clone(), workers.clone());
    let (rotate_store, rotate_workers) = (store.clone(), workers.clone());
    let (group_store, group_workers) = (store.clone(), workers.clone());
    let (settings_store, settings_workers) = (store.clone(), workers.clone());
    router
        .route(Method::GET, CERTS, "List certificate entries", move || {
            with_config(list_store, list_workers, |_, _, config| {
                Ok(list_view(&config, SystemTime::now()))
            })
        })
        .route(
            Method::POST,
            CERTS,
            "Register an uploaded certificate",
            move |ApiJson(upload): ApiJson<UploadCert>| async move {
                let Json((key, created)) =
                    with_config(upload_store, upload_workers, move |store, raw, config| {
                        create_upload(store, raw, config, upload)
                    })
                    .await?;
                let mut response = (
                    if created {
                        StatusCode::CREATED
                    } else {
                        StatusCode::OK
                    },
                    Json(json!({"ok": true, "key": key})),
                )
                    .into_response();
                response.headers_mut().insert(
                    "x-ferrumgate-activation",
                    HeaderValue::from_static("reload-or-restart"),
                );
                Ok::<_, ApiError>(response)
            },
        )
        .route(
            Method::PUT,
            CERT_ENTRY,
            "Rotate the PEM of an uploaded certificate",
            move |Path(key): Path<String>, ApiJson(upload): ApiJson<RotateUpload>| async move {
                let Json(changed) =
                    with_config(rotate_store, rotate_workers, move |store, raw, config| {
                        rotate_upload(store, raw, config, &key, upload)
                    })
                    .await?;
                let mut response = Json(json!({"ok": true})).into_response();
                if changed {
                    response.headers_mut().insert(
                        "x-ferrumgate-activation",
                        HeaderValue::from_static("reload-or-restart"),
                    );
                }
                Ok::<_, ApiError>(response)
            },
        )
        .route(
            Method::PUT,
            "/api/ssl/certs-group",
            "Set a group for certificate entries",
            move |ApiJson(group): ApiJson<CertGroup>| {
                with_config(group_store, group_workers, move |store, raw, config| {
                    save_group(store, raw, config, group)
                })
            },
        )
        .route(
            Method::GET,
            SETTINGS,
            "Get certificate renewal settings",
            move || {
                with_config(settings_store, settings_workers, |_, _, mut config| {
                    normalize_settings(&mut config.settings);
                    Ok(config.settings)
                })
            },
        )
        .route(
            Method::PUT,
            SETTINGS,
            "Save certificate renewal settings",
            move |ApiJson(settings): ApiJson<Settings>| {
                with_config(store, workers, move |store, raw, config| {
                    save_settings(store, raw, config, settings)
                })
            },
        )
}

fn save_settings(
    store: &ConfigStore,
    raw: Option<&[u8]>,
    mut config: FileConfig,
    mut settings: Settings,
) -> Result<Value, ApiError> {
    normalize_settings(&mut settings);
    if raw.is_none() || config.settings != settings {
        config.settings = settings;
        // The scheduler reads the saved settings on its next round. No TLS
        // state is replaced as a side effect of editing renewal policy.
        save_config(store, raw, &config)?;
    }
    Ok(json!({"ok": true}))
}

fn create_upload(
    store: &ConfigStore,
    raw: Option<&[u8]>,
    mut config: FileConfig,
    upload: UploadCert,
) -> Result<(String, bool), ApiError> {
    if upload.source != CertSource::Upload {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "only the uploaded certificate source is supported",
        ));
    }
    let mut cert = Cert {
        remark: upload.remark,
        group: upload.group,
        source: upload.source,
        enable: upload.enable.unwrap_or(true),
        cert_pem: upload.cert_pem,
        key_pem: upload.key_pem,
        issuer_pem: upload.issuer_pem,
        ..Cert::default()
    };
    if cert.remark.len() > 128 || !valid_group(&cert.group) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid certificate remark or group",
        ));
    }
    validate_upload_material(&cert)?;
    if let Some(previous) = config.certs.iter().find(|previous| {
        !previous.key.is_empty()
            && previous.source == cert.source
            && previous.remark == cert.remark
            && previous.group == cert.group
            && previous.enable == cert.enable
            && previous.cert_pem == cert.cert_pem
            && previous.key_pem == cert.key_pem
            && previous.issuer_pem == cert.issuer_pem
    }) {
        return Ok((previous.key.clone(), false));
    }
    cert.key = new_cert_key(&config)?;
    let key = cert.key.clone();
    config.certs.push(cert);
    save_config(store, raw, &config)?;
    Ok((key, true))
}

fn rotate_upload(
    store: &ConfigStore,
    raw: Option<&[u8]>,
    mut config: FileConfig,
    key: &str,
    upload: RotateUpload,
) -> Result<bool, ApiError> {
    let mut matches = config.certs.iter_mut().filter(|cert| cert.key == key);
    let cert = matches.next().ok_or(ApiError::new(
        StatusCode::NOT_FOUND,
        "certificate entry not found",
    ))?;
    if matches.next().is_some() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "certificate configuration contains duplicate entry keys",
        ));
    }
    if cert.source != CertSource::Upload {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "only the uploaded certificate source is supported",
        ));
    }
    let keep_key = matches!(upload.key_pem.as_str(), "" | "[masked]" | SECRET_MASK);
    if cert.cert_pem == upload.cert_pem
        && (keep_key || cert.key_pem == upload.key_pem)
        && cert.issuer_pem == upload.issuer_pem
    {
        return Ok(false);
    }
    cert.cert_pem = upload.cert_pem;
    if !keep_key {
        cert.key_pem = upload.key_pem;
    }
    cert.issuer_pem = upload.issuer_pem;
    validate_upload_material(cert)?;
    save_config(store, raw, &config)?;
    Ok(true)
}

fn validate_upload_material(cert: &Cert) -> Result<(), ApiError> {
    if [&cert.cert_pem, &cert.key_pem, &cert.issuer_pem]
        .iter()
        .any(|pem| pem.len() > MAX_PEM_BYTES)
    {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "each certificate PEM field must be at most 1 MiB",
        ));
    }
    if !validate_managed_upload(cert, SystemTime::now()) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid certificate remark or certificate and private key pair",
        ));
    }
    Ok(())
}

fn new_cert_key(config: &FileConfig) -> Result<String, ApiError> {
    for _ in 0..8 {
        let mut bytes = [0u8; 6];
        if getrandom::fill(&mut bytes).is_err() {
            break;
        }
        let key: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        if !config.certs.iter().any(|cert| cert.key == key) {
            return Ok(key);
        }
    }
    Err(ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "could not generate certificate entry key",
    ))
}

fn valid_group(group: &str) -> bool {
    group.chars().count() <= 128 && !group.chars().any(char::is_control)
}

fn save_group(
    store: &ConfigStore,
    raw: Option<&[u8]>,
    mut config: FileConfig,
    request: CertGroup,
) -> Result<Value, ApiError> {
    if request.keys.is_empty()
        || request.keys.len() > MAX_GROUP_KEYS
        || request.keys.iter().any(|key| key.trim().is_empty())
        || !valid_group(&request.group)
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid certificate keys or group",
        ));
    }
    let keys: HashSet<_> = request.keys.iter().map(String::as_str).collect();
    if keys.len() != request.keys.len() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "duplicate certificate entry key",
        ));
    }
    let mut remaining = keys.clone();
    let mut changed = false;
    for cert in config
        .certs
        .iter_mut()
        .filter(|cert| keys.contains(cert.key.as_str()))
    {
        if !remaining.remove(cert.key.as_str()) {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "certificate configuration contains duplicate entry keys",
            ));
        }
        if cert.group != request.group {
            cert.group.clone_from(&request.group);
            changed = true;
        }
    }
    if !remaining.is_empty() {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "certificate entry not found",
        ));
    }
    if changed {
        save_config(store, raw, &config)?;
    }
    Ok(json!({"ok": true}))
}

fn save_config(
    store: &ConfigStore,
    raw: Option<&[u8]>,
    config: &FileConfig,
) -> Result<(), ApiError> {
    if store
        .save_if_unchanged(CONFIG, raw, config)
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not save certificate configuration",
            )
        })?
        .is_none()
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "certificate configuration changed; read it and retry",
        ));
    }
    Ok(())
}

async fn with_config<T: Send + 'static>(
    store: Arc<ConfigStore>,
    workers: Arc<Semaphore>,
    operation: impl FnOnce(&ConfigStore, Option<&[u8]>, FileConfig) -> Result<T, ApiError>
    + Send
    + 'static,
) -> Result<Json<T>, ApiError> {
    let permit = workers.try_acquire_owned().map_err(|_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "certificate configuration workers are busy",
        )
    })?;
    let read_failed = || {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not read certificate configuration",
        )
    };
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let raw = store.load_raw(CONFIG).map_err(|_| read_failed())?;
        let config = raw
            .as_deref()
            .map(serde_json::from_slice::<FileConfig>)
            .transpose()
            .map_err(|_| read_failed())?
            .unwrap_or_default();
        operation(&store, raw.as_deref(), config).map(Json)
    })
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "certificate configuration operation failed",
        )
    })?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_settings_write_preserves_concurrent_certificate_change() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let store = ConfigStore::open(dir.path())?;
        store.save(CONFIG, &FileConfig::default())?;
        store.enable_history(5, &[]);
        let raw = store
            .load_raw(CONFIG)?
            .expect("saved certificate configuration");
        let mut newer: FileConfig = serde_json::from_slice(&raw)?;
        newer.certs.push(fg_gateway::certs::model::Cert {
            key: "newer".to_owned(),
            remark: "newer".to_owned(),
            ..Default::default()
        });
        store.save(CONFIG, &newer)?;
        let current = store.load_raw(CONFIG)?;

        let stale = serde_json::from_slice(&raw)?;
        let settings = Settings {
            enable: false,
            ..Default::default()
        };
        let error = save_settings(&store, Some(&raw), stale, settings).unwrap_err();
        assert_eq!(error.status, StatusCode::CONFLICT);
        assert_eq!(store.load_raw(CONFIG)?, current);
        assert_eq!(store.versions(CONFIG)?.len(), 1);
        Ok(())
    }
}
