use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::SystemTime,
};

use axum::{
    Json,
    extract::Path,
    http::{HeaderValue, Method, StatusCode},
    response::IntoResponse,
};
use fg_admin::{ApiError, ApiJson, ApiRouter, SECRET_MASK, SettingsState};
use fg_auth::AccountManager;
use fg_config::ConfigStore;
use fg_gateway::certs::{
    index::{activation_preserves_tls, order_preserves_tls},
    model::{Cert, CertSource, FileConfig, Settings},
    routes::list_view,
    validate::{is_valid_remark, normalize_settings, validate_managed_upload},
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Semaphore;

mod local_deployment;
mod rotation;

const CONFIG: &str = "ssl";
const CERTS: &str = "/api/ssl/certs";
const CERT_ENTRY: &str = "/api/ssl/certs/{key}";
const CERT_COPY: &str = "/api/ssl/certs/{key}/copy";
const CERT_RENEW: &str = "/api/ssl/certs/{key}/renew";
const CERT_ACME_CREATE: &str = "/api/ssl/certs/acme";
const CERT_ACME_ENTRY: &str = "/api/ssl/certs/{key}/acme";
const CERT_ENABLE: &str = "/api/ssl/certs/{key}/enable";
const CERT_BATCH_DELETE: &str = "/api/ssl/certs-delete";
const SETTINGS: &str = "/api/ssl/settings";
const MAX_CERT_CONFIG_WORKERS: usize = 2;
const MAX_PEM_BYTES: usize = 1024 * 1024;
const MAX_REMARK_BYTES: usize = 128;
const MAX_BATCH_KEYS: usize = 500;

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

/// WP-31 其他来源写入: an ACME entry's management payload — the
/// parameters ride the same `acme` map the directory issuer reads.
#[derive(Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct AcmeEntry {
    key: String,
    remark: String,
    group: String,
    enable: Option<bool>,
    domains: Vec<String>,
    acme: serde_json::Map<String, Value>,
}

impl Default for AcmeEntry {
    fn default() -> Self {
        Self {
            key: String::new(),
            remark: String::new(),
            group: String::new(),
            enable: None,
            domains: Vec::new(),
            acme: serde_json::Map::new(),
        }
    }
}

/// Mirrors the directory issuer's load-time checks so the API fails
/// fast: key type, challenge shape, directory consistency, EAB pairing
/// and the single-issuer rule.
fn acme_problems(
    config: &FileConfig,
    candidate_key: Option<&str>,
    domains: &[String],
    params: &serde_json::Map<String, Value>,
) -> Vec<String> {
    let string = |field: &str| {
        params
            .get(field)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
    };
    let mut problems = Vec::new();
    match params.get("keyType").and_then(Value::as_str) {
        None | Some("P256") | Some("P384") => {}
        Some(other) => problems.push(format!("keyType 必须是 P256 或 P384（{other}）")),
    }
    if domains.is_empty() {
        problems.push("domains 至少需要一个域名或 IP".to_owned());
    }
    match string("challenge") {
        Some("http") => {
            if let Some(port) = params.get("httpPort")
                && !port
                    .as_u64()
                    .is_some_and(|port| (1..=65535).contains(&port))
            {
                problems.push("httpPort 必须是 1..=65535".to_owned());
            }
        }
        Some("dns") => {
            if params.get("httpPort").is_some() {
                problems.push("httpPort 只属于 HTTP-01".to_owned());
            }
            if params.get("dns01").is_none() {
                problems.push("DNS-01 需要 dns01 提供方配置".to_owned());
            }
        }
        _ => problems.push("challenge 必须是 http 或 dns".to_owned()),
    }
    match (string("directoryUrl"), string("ca").unwrap_or("")) {
        (Some(_), _) => {}
        (None, "letsencrypt" | "letsencrypt-staging") => {}
        (None, "") => problems.push("需要 directoryUrl 或 ca（letsencrypt 系列之外）".to_owned()),
        (None, other) => problems.push(format!("未知 ca：{other}")),
    }
    if string("eabKid").is_some() != string("eabHmac").is_some() {
        problems.push("eabKid 与 eabHmac 必须成对提供".to_owned());
    }
    // 单目录签发者：插入/替换后 opt-in 的条目至多一个。
    let would_opt_in = matches!(
        params.get("challenge").and_then(Value::as_str),
        Some("http" | "dns")
    );
    let others = config
        .certs
        .iter()
        .filter(|cert| cert.key != candidate_key.unwrap_or_default())
        .filter(|cert| fg_gateway::certs::validate::directory_acme_opt_in(cert))
        .count();
    if would_opt_in
        && others > 0
    {
        problems.push(format!(
            "目录签发者只能有一个（已有 {others} 个启用中的 opt-in 条目）"
        ));
    }
    problems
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
struct RenameUpload {
    remark: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CopyUpload {
    remark: String,
    group: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnableUpload {
    enable: bool,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum UpdateUpload {
    Rotate(RotateUpload),
    Rename(RenameUpload),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CertGroup {
    keys: Vec<String>,
    group: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CertOrder {
    keys: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeleteUploads {
    keys: Vec<String>,
}

pub(super) fn mount(
    router: ApiRouter,
    store: Arc<ConfigStore>,
    runtime: Option<fg_gateway::DirectoryCertificates>,
    direct_admin: Option<(Arc<SettingsState>, Arc<AccountManager>)>,
) -> ApiRouter {
    let workers = Arc::new(Semaphore::new(MAX_CERT_CONFIG_WORKERS));
    let (list_store, list_workers) = (store.clone(), workers.clone());
    let (upload_store, upload_workers) = (store.clone(), workers.clone());
    let (entry_store, entry_workers) = (store.clone(), workers.clone());
    let (delete_store, delete_workers) = (store.clone(), workers.clone());
    let (batch_delete_store, batch_delete_workers) = (store.clone(), workers.clone());
    let (copy_store, copy_workers) = (store.clone(), workers.clone());
    let (enable_store, enable_workers) = (store.clone(), workers.clone());
    let (renew_store, renew_workers, renew_runtime) =
        (store.clone(), workers.clone(), runtime.clone());
    let (acme_create_store, acme_create_workers) = (store.clone(), workers.clone());
    let (acme_replace_store, acme_replace_workers) = (store.clone(), workers.clone());
    let (order_store, order_workers) = (store.clone(), workers.clone());
    let (group_store, group_workers) = (store.clone(), workers.clone());
    let (settings_store, settings_workers) = (store.clone(), workers.clone());
    let router = local_deployment::mount(
        router,
        store.clone(),
        workers.clone(),
        runtime.clone(),
        direct_admin,
    );
    rotation::mount(router, store.clone(), workers.clone())
        .route(Method::GET, CERTS, "List certificate entries", move || {
            with_config(list_store, list_workers, move |_, _, config| {
                let now = SystemTime::now();
                Ok(runtime.map_or_else(
                    || list_view(&config, now),
                    |runtime| runtime.list(&config, now),
                ))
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
            Method::POST,
            CERT_COPY,
            "Copy an uploaded certificate as a disabled entry",
            move |Path(key): Path<String>, ApiJson(copy): ApiJson<CopyUpload>| async move {
                let body = with_config(copy_store, copy_workers, move |store, raw, config| {
                    copy_upload(store, raw, config, &key, copy)
                })
                .await?;
                Ok::<_, ApiError>((StatusCode::CREATED, body))
            },
        )
        .route(
            Method::POST,
            CERT_RENEW,
            "Renew an ACME certificate immediately",
            move |Path(key): Path<String>| {
                with_config(renew_store, renew_workers, move |_, _, config| {
                    let cert = config
                        .certs
                        .iter()
                        .find(|cert| cert.key == key)
                        .ok_or_else(|| {
                            ApiError::new(StatusCode::NOT_FOUND, "certificate entry not found")
                        })?;
                    if cert.source != CertSource::Acme {
                        return Err(ApiError::new(
                            StatusCode::BAD_REQUEST,
                            "only ACME entries renew on demand",
                        ));
                    }
                    let Some(runtime) = renew_runtime.as_ref() else {
                        return Err(ApiError::new(
                            StatusCode::CONFLICT,
                            "issuance is not configured",
                        ));
                    };
                    match runtime.request_renew(cert) {
                        Ok(report) => Ok(json!({
                            "ok": true,
                            "requested": true,
                            "issuedProfile": report.issued_profile,
                            "expiresAt": report
                                .not_after
                                .map(|time| {
                                    time.duration_since(SystemTime::UNIX_EPOCH)
                                        .map(|left| left.as_secs())
                                        .unwrap_or(0)
                                }),
                        })),
                        Err(fg_gateway::certs::RenewRequestError::IssuerUnavailable) => {
                            Err(ApiError::new(
                                StatusCode::CONFLICT,
                                "the directory issuer is not ready",
                            ))
                        }
                        Err(fg_gateway::certs::RenewRequestError::NotConfigured) => Err(
                            ApiError::new(StatusCode::CONFLICT, "issuance is not configured"),
                        ),
                    }
                })
            },
        )
        .route(
            Method::POST,
            CERT_ACME_CREATE,
            "Register an ACME certificate entry",
            move |ApiJson(entry): ApiJson<AcmeEntry>| {
                with_config(
                    acme_create_store,
                    acme_create_workers,
                    move |store, raw, config| create_acme_entry(store, raw, config, entry),
                )
            },
        )
        .route(
            Method::PUT,
            CERT_ACME_ENTRY,
            "Replace an ACME certificate entry's parameters",
            move |Path(key): Path<String>, ApiJson(entry): ApiJson<AcmeEntry>| {
                with_config(
                    acme_replace_store,
                    acme_replace_workers,
                    move |store, raw, config| {
                        replace_acme_entry(store, raw, config, &key, entry)
                    },
                )
            },
        )
        .route(
            Method::PUT,
            CERT_ENTRY,
            "Rename an uploaded certificate or rotate its PEM",
            move |Path(key): Path<String>, ApiJson(update): ApiJson<UpdateUpload>| async move {
                let Json(activate) = with_config(
                    entry_store,
                    entry_workers,
                    move |store, raw, config| match update {
                        UpdateUpload::Rotate(upload) => {
                            rotate_upload(store, raw, config, &key, upload)
                        }
                        UpdateUpload::Rename(rename) => {
                            rename_upload(store, raw, config, &key, rename.remark)?;
                            Ok(false)
                        }
                    },
                )
                .await?;
                let mut response = Json(json!({"ok": true})).into_response();
                if activate {
                    response.headers_mut().insert(
                        "x-ferrumgate-activation",
                        HeaderValue::from_static("reload-or-restart"),
                    );
                }
                Ok::<_, ApiError>(response)
            },
        )
        .route(
            Method::DELETE,
            CERT_ENTRY,
            "Delete a disabled uploaded certificate without deployment targets",
            move |Path(key): Path<String>| {
                with_config(delete_store, delete_workers, move |store, raw, config| {
                    delete_upload(store, raw, config, &key)
                })
            },
        )
        .route(
            Method::POST,
            CERT_BATCH_DELETE,
            "Delete disabled uploaded certificates without deployment targets",
            move |ApiJson(request): ApiJson<DeleteUploads>| {
                with_config(
                    batch_delete_store,
                    batch_delete_workers,
                    move |store, raw, config| delete_uploads(store, raw, config, request),
                )
            },
        )
        .route(
            Method::PUT,
            CERT_ENABLE,
            "Stage uploaded certificate activation without replacing a TLS selection",
            move |Path(key): Path<String>, ApiJson(request): ApiJson<EnableUpload>| async move {
                let Json(changed) =
                    with_config(enable_store, enable_workers, move |store, raw, config| {
                        set_upload_enabled(store, raw, config, &key, request.enable)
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
            "/api/ssl/certs-order",
            "Order certificate entries",
            move |ApiJson(order): ApiJson<CertOrder>| {
                with_config(order_store, order_workers, move |store, raw, config| {
                    save_order(store, raw, config, order)
                })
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

/// WP-31 ACME 来源写入: creates an ACME entry from the management
/// payload. The key defaults to the first domain (the file-name
/// convention material); the single-directory-issuer rule and the
/// parameter shapes are validated before the write.
fn create_acme_entry(
    store: &ConfigStore,
    raw: Option<&[u8]>,
    mut config: FileConfig,
    entry: AcmeEntry,
) -> Result<(String, bool), ApiError> {
    let problems = acme_problems(&config, None, &entry.domains, &entry.acme);
    if !problems.is_empty() {
        let message: &'static str = Box::leak(problems.join("；").into_boxed_str());
        return Err(ApiError::new(StatusCode::BAD_REQUEST, message));
    }
    let key = match entry.key.trim() {
        "" => entry
            .domains
            .first()
            .map(|domain| domain.replace('*', "_"))
            .unwrap_or_default(),
        key => key.to_owned(),
    };
    if key.is_empty() || config.certs.iter().any(|cert| cert.key == key) {
        return Err(ApiError::new(StatusCode::CONFLICT, "证书键缺失或已存在"));
    }
    let mut params = entry.acme.clone();
    params.insert(
        "domains".to_owned(),
        serde_json::to_value(&entry.domains).expect("domains serialize"),
    );
    let enable = entry.enable.unwrap_or(true);
    let cert = Cert {
        key: key.clone(),
        remark: entry.remark,
        group: entry.group,
        enable,
        source: CertSource::Acme,
        acme: params,
        ..Cert::default()
    };
    config.certs.push(cert);
    if let Err(error) = fg_gateway::certs::validate::normalize(&mut config) {
        let message: &'static str = Box::leak(error.to_string().into_boxed_str());
        return Err(ApiError::new(StatusCode::BAD_REQUEST, message));
    }
    save_config(store, raw, &config)?;
    Ok((key, true))
}

/// WP-31 ACME 来源写入: replaces an existing ACME entry's remark,
/// domains and parameters; the key and enable state stay unless the
/// payload carries an explicit enable.
fn replace_acme_entry(
    store: &ConfigStore,
    raw: Option<&[u8]>,
    mut config: FileConfig,
    key: &str,
    entry: AcmeEntry,
) -> Result<(String, bool), ApiError> {
    let existing = config
        .certs
        .iter()
        .find(|cert| cert.key == key)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "certificate entry not found"))?;
    if existing.source != CertSource::Acme {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "only ACME entries accept parameter replacement",
        ));
    }
    let problems = acme_problems(&config, Some(key), &entry.domains, &entry.acme);
    if !problems.is_empty() {
        let message: &'static str = Box::leak(problems.join("；").into_boxed_str());
        return Err(ApiError::new(StatusCode::BAD_REQUEST, message));
    }
    let mut params = entry.acme.clone();
    params.insert(
        "domains".to_owned(),
        serde_json::to_value(&entry.domains).expect("domains serialize"),
    );
    {
        let target = config
            .certs
            .iter_mut()
            .find(|cert| cert.key == key)
            .expect("the entry existed a moment ago");
        target.remark = entry.remark;
        target.group = entry.group;
        if let Some(enable) = entry.enable {
            target.enable = enable;
        }
        target.acme = params;
    }
    if let Err(error) = fg_gateway::certs::validate::normalize(&mut config) {
        let message: &'static str = Box::leak(error.to_string().into_boxed_str());
        return Err(ApiError::new(StatusCode::BAD_REQUEST, message));
    }
    save_config(store, raw, &config)?;
    Ok((key.to_owned(), true))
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
    if cert.remark.len() > MAX_REMARK_BYTES || !valid_group(&cert.group) {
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
    let index = upload_entry_index(&config, key)?;
    let cert = &mut config.certs[index];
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

fn rename_upload(
    store: &ConfigStore,
    raw: Option<&[u8]>,
    mut config: FileConfig,
    key: &str,
    remark: String,
) -> Result<(), ApiError> {
    let index = upload_entry_index(&config, key)?;
    let cert = &mut config.certs[index];
    if remark.len() > MAX_REMARK_BYTES || !is_valid_remark(&remark) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid certificate remark",
        ));
    }
    if cert.remark != remark {
        cert.remark = remark;
        save_config(store, raw, &config)?;
    }
    Ok(())
}

fn copy_upload(
    store: &ConfigStore,
    raw: Option<&[u8]>,
    mut config: FileConfig,
    source_key: &str,
    request: CopyUpload,
) -> Result<Value, ApiError> {
    let index = upload_entry_index(&config, source_key)?;
    let source = &config.certs[index];
    let group = request.group.unwrap_or_else(|| source.group.clone());
    if request.remark.len() > MAX_REMARK_BYTES || !valid_group(&group) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid certificate remark or group",
        ));
    }
    let mut draft = Cert {
        remark: request.remark,
        group,
        enable: false,
        source: CertSource::Upload,
        cert_pem: source.cert_pem.clone(),
        key_pem: source.key_pem.clone(),
        issuer_pem: source.issuer_pem.clone(),
        ..Cert::default()
    };
    validate_upload_material(&draft)?;
    draft.key = new_cert_key(&config)?;
    let response = json!({"ok": true, "key": draft.key});
    config.certs.insert(index + 1, draft);
    save_config(store, raw, &config)?;
    Ok(response)
}

fn delete_upload(
    store: &ConfigStore,
    raw: Option<&[u8]>,
    mut config: FileConfig,
    key: &str,
) -> Result<Value, ApiError> {
    let index = upload_entry_index(&config, key)?;
    ensure_upload_deletable(&config.certs[index])?;
    config.certs.remove(index);
    save_config(store, raw, &config)?;
    Ok(json!({"ok": true}))
}

fn delete_uploads(
    store: &ConfigStore,
    raw: Option<&[u8]>,
    mut config: FileConfig,
    request: DeleteUploads,
) -> Result<Value, ApiError> {
    if request.keys.is_empty()
        || request.keys.len() > MAX_BATCH_KEYS
        || request
            .keys
            .iter()
            .any(|key| key.is_empty() || key.trim() != key.as_str())
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid certificate entry keys",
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
    for cert in &config.certs {
        let key = cert.key.trim();
        if !keys.contains(key) {
            continue;
        }
        // Runtime normalization trims keys before assigning unique identities.
        if key != cert.key.as_str() || !remaining.remove(key) {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "certificate configuration contains invalid or duplicate entry keys",
            ));
        }
        ensure_upload_deletable(cert)?;
    }
    if !remaining.is_empty() {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "certificate entry not found",
        ));
    }
    config
        .certs
        .retain(|cert| !keys.contains(cert.key.as_str()));
    save_config(store, raw, &config)?;
    Ok(json!({"ok": true}))
}

fn ensure_upload_deletable(cert: &Cert) -> Result<(), ApiError> {
    if cert.source != CertSource::Upload {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "only the uploaded certificate source is supported",
        ));
    }
    if cert.enable || !cert.deploys.is_empty() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "certificate must be disabled and have no deployment targets",
        ));
    }
    Ok(())
}

fn set_upload_enabled(
    store: &ConfigStore,
    raw: Option<&[u8]>,
    mut config: FileConfig,
    key: &str,
    enable: bool,
) -> Result<bool, ApiError> {
    let index = upload_entry_index(&config, key)?;
    let cert = &config.certs[index];
    if cert.enable == enable {
        return Ok(false);
    }
    // An enabled scheduler can publish on-disk changes before a reload.
    if config.settings.enable || !cert.deploys.is_empty() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "certificate activation requires disabled automatic renewal and no deployment targets",
        ));
    }
    if enable {
        validate_upload_material(cert)?;
    }
    if !activation_preserves_tls(&config.certs, index, enable) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "cannot preserve TLS selection for this certificate activation",
        ));
    }
    config.certs[index].enable = enable;
    save_config(store, raw, &config)?;
    Ok(true)
}

fn upload_entry_index(config: &FileConfig, key: &str) -> Result<usize, ApiError> {
    let index = certificate_entry_index(config, key)?;
    if config.certs[index].source != CertSource::Upload {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "only the uploaded certificate source is supported",
        ));
    }
    Ok(index)
}

fn certificate_entry_index(config: &FileConfig, key: &str) -> Result<usize, ApiError> {
    let mut matches = config
        .certs
        .iter()
        .enumerate()
        .filter(|(_, cert)| cert.key.trim() == key.trim());
    let (index, cert) = matches.next().ok_or(ApiError::new(
        StatusCode::NOT_FOUND,
        "certificate entry not found",
    ))?;
    if cert.key != key.trim() || matches.next().is_some() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "certificate configuration contains invalid or duplicate entry keys",
        ));
    }
    if cert.key != key {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "certificate entry not found",
        ));
    }
    Ok(index)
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

fn save_order(
    store: &ConfigStore,
    raw: Option<&[u8]>,
    mut config: FileConfig,
    order: CertOrder,
) -> Result<Value, ApiError> {
    if order.keys.is_empty()
        || order.keys.len() > MAX_BATCH_KEYS
        || order.keys.iter().any(|key| key.trim().is_empty())
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid certificate order",
        ));
    }
    let requested: HashMap<_, _> = order
        .keys
        .iter()
        .enumerate()
        .map(|(rank, key)| (key.as_str(), rank))
        .collect();
    if requested.len() != order.keys.len() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "duplicate certificate entry key",
        ));
    }
    let mut found = HashSet::with_capacity(config.certs.len());
    let mut prefix = vec![None; requested.len()];
    let mut suffix = Vec::new();
    for (index, cert) in config.certs.iter().enumerate() {
        if cert.key.trim().is_empty() || !found.insert(cert.key.trim()) {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "certificate configuration has missing or duplicate entry keys",
            ));
        }
        if let Some(rank) = requested.get(cert.key.as_str()) {
            prefix[*rank] = Some(index);
        } else {
            suffix.push(index);
        }
    }
    let Some(mut proposed) = prefix.into_iter().collect::<Option<Vec<_>>>() else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "certificate entry not found",
        ));
    };
    proposed.extend(suffix);
    if proposed.iter().copied().eq(0..config.certs.len()) {
        return Ok(json!({"ok": true}));
    }
    if !order_preserves_tls(&config.certs, &proposed) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "cannot preserve TLS selection for this certificate order",
        ));
    }
    config.certs.sort_by_key(|cert| {
        requested
            .get(cert.key.as_str())
            .copied()
            .unwrap_or(usize::MAX)
    });
    save_config(store, raw, &config)?;
    Ok(json!({"ok": true}))
}

fn save_group(
    store: &ConfigStore,
    raw: Option<&[u8]>,
    mut config: FileConfig,
    request: CertGroup,
) -> Result<Value, ApiError> {
    if request.keys.is_empty()
        || request.keys.len() > MAX_BATCH_KEYS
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
    config: &impl serde::Serialize,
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

    /// The stored ssl.json parsed back from the store.
    fn stored_config(store: &ConfigStore) -> FileConfig {
        let raw = store
            .load_raw(CONFIG)
            .expect("load")
            .expect("the file exists");
        serde_json::from_slice(&raw).expect("parse")
    }

    #[test]
    fn acme_problems_enforce_shape_and_single_issuer() {
        let config = FileConfig::default();
        let params = |challenge: &str| {
            let mut map = serde_json::Map::new();
            map.insert("challenge".to_owned(), Value::String(challenge.to_owned()));
            map.insert("acceptTerms".to_owned(), Value::Bool(true));
            map
        };
        // 缺 domains + 缺 directory。
        let problems = acme_problems(&config, None, &[], &params("http"));
        assert!(problems.iter().any(|text| text.contains("domains")));
        assert!(problems.iter().any(|text| text.contains("directoryUrl")));
        // letsencrypt ca 放行。
        let mut fine = params("http");
        fine.insert("ca".to_owned(), Value::String("letsencrypt".into()));
        assert!(acme_problems(&config, None, &["app.test".into()], &fine).is_empty());
        // 单签发者：已有 opt-in 条目时第二个被拒；替换同一键不算冲突。
        let mut occupied = FileConfig::default();
        occupied.certs.push(Cert {
            key: "existing".into(),
            enable: true,
            source: CertSource::Acme,
            acme: params("http"),
            ..Cert::default()
        });
        let problems =
            acme_problems(&occupied, None, &["app.test".into()], &fine);
        assert!(problems.iter().any(|text| text.contains("目录签发者")));
        assert!(acme_problems(
            &occupied,
            Some("existing"),
            &["app.test".into()],
            &fine
        )
        .is_empty());
    }

    #[test]
    fn acme_entry_create_and_replace_persist_through_the_store() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = ConfigStore::open(dir.path()).expect("store");
        let mut params = serde_json::Map::new();
        params.insert("challenge".to_owned(), Value::String("http".into()));
        params.insert("acceptTerms".to_owned(), Value::Bool(true));
        params.insert("ca".to_owned(), Value::String("letsencrypt".into()));
        let entry = AcmeEntry {
            remark: "app.test".into(),
            domains: vec!["app.test".into()],
            acme: params.clone(),
            ..AcmeEntry::default()
        };
        let (key, changed) =
            create_acme_entry(&store, None, FileConfig::default(), entry)
                .expect("create");
        assert_eq!(key, "app.test");
        assert!(changed);
        let stored = stored_config(&store);
        assert_eq!(stored.certs.len(), 1);
        assert_eq!(stored.certs[0].source, CertSource::Acme);
        // 替换参数（换 issuer 域并加一个域名）。
        let mut params2 = params.clone();
        params2.insert(
            "directoryUrl".to_owned(),
            Value::String("https://acme.example.test/dir".into()),
        );
        let entry = AcmeEntry {
            remark: "app.test.v2".into(),
            domains: vec!["app.test".into(), "www.app.test".into()],
            acme: params2,
            ..AcmeEntry::default()
        };
        // 替换需要当前快照做乐观并发校验。
        let raw = store.load_raw(CONFIG).expect("load").expect("exists");
        let stored = stored_config(&store);
        let (key, changed) =
            replace_acme_entry(&store, Some(&raw), stored, &key, entry)
                .expect("replace");
        assert_eq!(key, "app.test");
        assert!(changed);
        let stored = stored_config(&store);
        assert_eq!(stored.certs.len(), 1, "no duplicate entries");
        assert_eq!(
            stored.certs[0]
                .acme
                .get("directoryUrl")
                .and_then(Value::as_str),
            Some("https://acme.example.test/dir")
        );
        // 非 ACME 来源拒绝替换。
        let mut config = stored;
        config.certs[0].source = CertSource::Upload;
        let error = replace_acme_entry(
            &store,
            None,
            config,
            "app.test",
            AcmeEntry::default(),
        )
        .expect_err("upload entries refuse replacement");
        assert_eq!(error.status, StatusCode::BAD_REQUEST);
    }

    #[test]
    fn upload_rename_rejects_a_stale_config_snapshot() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let store = ConfigStore::open(dir.path())?;
        let mut config = json!({"certs": [{
            "key": "target", "remark": "original", "source": "upload"
        }]});
        store.save(CONFIG, &config)?;
        let raw = store.load_raw(CONFIG)?.expect("original config bytes");
        config["certs"][0]["group"] = json!("concurrent");
        store.save(CONFIG, &config)?;
        let current = store.load_raw(CONFIG)?;
        store.enable_history(5, &[]);

        let stale = serde_json::from_slice(&raw)?;
        let error = rename_upload(&store, Some(&raw), stale, "target", "renamed".into())
            .expect_err("stale rename must fail");
        assert_eq!(error.status, StatusCode::CONFLICT);
        assert_eq!(store.load_raw(CONFIG)?, current);
        assert!(store.versions(CONFIG)?.is_empty());
        Ok(())
    }

    #[test]
    fn upload_delete_never_uses_stale_eligibility() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let store = ConfigStore::open(dir.path())?;
        let mut config = json!({"certs": [{
            "key": "target", "source": "upload", "enable": false
        }]});
        store.save(CONFIG, &config)?;
        let raw = store.load_raw(CONFIG)?.expect("original config bytes");
        config["certs"][0]["enable"] = true.into();
        store.save(CONFIG, &config)?;
        let current = store.load_raw(CONFIG)?;
        store.enable_history(5, &[]);

        let stale = serde_json::from_slice(&raw)?;
        let error = delete_upload(&store, Some(&raw), stale, "target")
            .expect_err("stale deletion must fail");
        assert_eq!(error.status, StatusCode::CONFLICT);
        let stale = serde_json::from_slice(&raw)?;
        let error = delete_uploads(
            &store,
            Some(&raw),
            stale,
            DeleteUploads {
                keys: vec!["target".into()],
            },
        )
        .expect_err("stale batch deletion must fail");
        assert_eq!(error.status, StatusCode::CONFLICT);
        assert_eq!(store.load_raw(CONFIG)?, current);
        assert!(store.versions(CONFIG)?.is_empty());
        Ok(())
    }

    #[test]
    fn upload_deletes_reject_a_key_collision_after_normalization() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let store = ConfigStore::open(dir.path())?;
        store.save(
            CONFIG,
            &json!({"certs": [
                {"key": "draft", "source": "upload"},
                {"key": " draft ", "source": "upload", "enable": true}
            ]}),
        )?;
        let raw = store.load_raw(CONFIG)?.expect("saved certificate config");
        let config = serde_json::from_slice(&raw)?;
        let error = delete_upload(&store, Some(&raw), config, "draft")
            .expect_err("single deletion must preserve the normalized key of the remaining entry");
        assert_eq!(error.status, StatusCode::CONFLICT);
        let config = serde_json::from_slice(&raw)?;
        let error = delete_uploads(
            &store,
            Some(&raw),
            config,
            DeleteUploads {
                keys: vec!["draft".into()],
            },
        )
        .expect_err("deletion could reassign the runtime key of the remaining certificate");
        assert_eq!(error.status, StatusCode::CONFLICT);
        assert_eq!(store.load_raw(CONFIG)?, Some(raw));
        Ok(())
    }

    #[test]
    fn upload_toggle_rejects_running_renewal_without_writing() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let store = ConfigStore::open(dir.path())?;
        let config = FileConfig {
            settings: Settings {
                enable: true,
                ..Settings::default()
            },
            certs: vec![Cert {
                key: "target".into(),
                source: CertSource::Upload,
                ..Cert::default()
            }],
            ..FileConfig::default()
        };
        let error = set_upload_enabled(&store, None, config, "target", true)
            .expect_err("renewal would activate a saved change before reload");
        assert_eq!(error.status, StatusCode::CONFLICT);
        assert!(store.load_raw(CONFIG)?.is_none());
        Ok(())
    }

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
