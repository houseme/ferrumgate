//! The instance collection and settings API under `/api/filebrowser`
//! (WP-66 step 5; upstream 25 operations minus the 4 generic log
//! endpoints fg-admin carries). Contract mirrors the fg-cron / fg-guard
//! routes: `{"error":…}` failures, validation `problems`, batch `{"keys"}`
//! up to 500, `{"changed":N}` / `{"removed":N}` / `{"ok":true}`, 12-hex
//! keys, secrets masked in every read and restored on masked submits.
//! Authentication comes from the surrounding management router (domain
//! `filebrowser`).

use std::{
    collections::{HashMap, HashSet},
    num::NonZeroU32,
    path::{Path as FsPath, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime},
};

use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path, rejection::PathRejection},
    http::{HeaderValue, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use fg_admin::{ApiError, ApiJson, ApiRouter, RouteModels};
use fg_config::ConfigStore;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{RwLock, Semaphore};

use crate::{
    instance::RestartError,
    model::{FileConfig, Instance, limits},
    validate,
};

const BATCH_KEYS_ERROR: &str = "expected between 1 and 500 valid keys";
const RUNTIME_POLICY_PATH: &str = "/api/filebrowser/instances/{key}/runtime-policy";

/// Writes the whole [`FileConfig`] to `filebrowser.json`.
pub type PersistFn = Arc<dyn Fn(&FileConfig) -> anyhow::Result<()> + Send + Sync>;

/// Shared state behind the filebrowser management routes.
pub struct RoutesState {
    pub config_dir: PathBuf,
    pub config: Arc<RwLock<FileConfig>>,
    pub runtime: Arc<crate::InstanceRuntime>,
    /// `(installer, fetch)`; `fetch: None` reports 「下载通道未配置」.
    pub installer: Option<(
        Arc<fg_proc::install::Installer>,
        Option<fg_proc::install::HttpGetter>,
    )>,
    pub persist: PersistFn,
}

/// The response projection of one instance: the password masked, plus the
/// effective port and access URL. Card status rides on top in
/// `list_instances`.
pub fn view_instance(instance: &Instance) -> serde_json::Value {
    let effective_url = instance.access_urls.first().cloned().unwrap_or_else(|| {
        format!(
            "http://{}:{}",
            listen_display(instance),
            instance.effective_port()
        )
    });
    json!({
        "key": instance.key,
        "name": instance.name,
        "group": instance.group,
        "enable": instance.enable,
        "listenIp": instance.listen_ip.map(|ip| ip.to_string()).unwrap_or_default(),
        "port": instance.effective_port(),
        "baseUrl": instance.base_url,
        "accessUrls": instance.access_urls,
        "sources": instance.sources,
        "authMethod": instance.auth_method,
        "proxyHeader": instance.proxy_header,
        "adminUser": instance.admin_user,
        "adminPassword": masked(&instance.admin_password),
        "trustProxyHeaders": instance.trust_proxy_headers,
        "disableWebDav": instance.disable_web_dav,
        "locale": instance.locale,
        "tokenHours": instance.effective_token_hours(),
        "remark": instance.remark,
        "effectiveUrl": effective_url,
    })
}

fn listen_display(instance: &Instance) -> String {
    instance
        .listen_ip
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "0.0.0.0".to_string())
}

fn masked(value: &str) -> String {
    if value.is_empty() {
        String::new()
    } else {
        limits::SECRET_MASK.to_string()
    }
}

/// A failed mutation shaped like the fg-admin `ApiError` body.
struct Failure {
    status: StatusCode,
    message: String,
}

impl Failure {
    fn bad_request(message: &'static str) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.to_owned(),
        }
    }

    fn not_found() -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: "item not found".to_owned(),
        }
    }

    fn problems(problems: Vec<validate::Problem>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: serde_json::to_string(&json!({
                "error": "invalid filebrowser configuration",
                "problems": problems
                    .iter()
                    .map(|p| json!({"field": p.field, "reason": p.reason}))
                    .collect::<Vec<_>>(),
            }))
            .unwrap_or_else(|_| "invalid filebrowser configuration".to_string()),
        }
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        // `problems` payloads already carry their own JSON body.
        if self.message.starts_with("{\"error\"") {
            (self.status, self.message).into_response()
        } else {
            (self.status, Json(json!({ "error": self.message }))).into_response()
        }
    }
}

type Change<T> = Result<(T, bool), Failure>;

pub fn mount(router: Router, state: Arc<RoutesState>) -> Router {
    let (list, create, batch_delete) = (state.clone(), state.clone(), state.clone());
    let (replace, remove, copy) = (state.clone(), state.clone(), state.clone());
    let (enable, batch_enable, order) = (state.clone(), state.clone(), state.clone());
    let (group, restart, secrets) = (state.clone(), state.clone(), state.clone());
    let (settings_get, settings_put, reset) = (state.clone(), state.clone(), state.clone());
    let (install_get, install_post, install_check) = (state.clone(), state.clone(), state.clone());
    let (install_rollback, install_delete, backup_delete) = (state.clone(), state.clone(), state);
    router
        .route(
            "/api/filebrowser/instances",
            get(move || async move { list_instances(list, false).await })
                .post(move |body: Bytes| async move { create_instance(create, body).await }),
        )
        .route(
            "/api/filebrowser/instances/{key}",
            put(
                move |path: Result<Path<String>, PathRejection>, body: Bytes| async move {
                    replace_instance(replace, path, body).await
                },
            )
            .delete(
                move |path: Result<Path<String>, PathRejection>| async move {
                    remove_instance(remove, path).await
                },
            ),
        )
        .route(
            "/api/filebrowser/instances/{key}/copy",
            post(
                move |path: Result<Path<String>, PathRejection>| async move {
                    copy_instance(copy, path).await
                },
            ),
        )
        .route(
            "/api/filebrowser/instances/{key}/enable",
            put(
                move |path: Result<Path<String>, PathRejection>, body: Bytes| async move {
                    enable_instance(enable, path, body).await
                },
            ),
        )
        .route(
            "/api/filebrowser/instances/{key}/restart",
            post(
                move |path: Result<Path<String>, PathRejection>| async move {
                    restart_instance(restart, path).await
                },
            ),
        )
        .route(
            "/api/filebrowser/instances/{key}/secrets",
            get(
                move |path: Result<Path<String>, PathRejection>| async move {
                    instance_secrets(secrets, path).await
                },
            ),
        )
        .route(
            "/api/filebrowser/instances-delete",
            post(move |body: Bytes| async move { batch_remove(batch_delete, body).await }),
        )
        .route(
            "/api/filebrowser/instances-enable",
            put(move |body: Bytes| async move { batch_toggle(batch_enable, body).await }),
        )
        .route(
            "/api/filebrowser/instances-order",
            put(move |body: Bytes| async move { reorder(order, body).await }),
        )
        .route(
            "/api/filebrowser/instances-group",
            put(move |body: Bytes| async move { regroup(group, body).await }),
        )
        .route(
            "/api/filebrowser/settings",
            get(move || async move { settings_view(settings_get).await })
                .put(move |body: Bytes| async move { settings_save(settings_put, body).await }),
        )
        .route(
            "/api/filebrowser/install",
            get(move || async move { install_status(install_get).await })
                .post(move |body: Bytes| async move { install_start(install_post, body).await })
                .delete(move || async move { install_uninstall(install_delete).await }),
        )
        .route(
            "/api/filebrowser/install/check",
            post(move || async move { install_check_updates(install_check).await }),
        )
        .route(
            "/api/filebrowser/install/rollback",
            post(
                move |body: Bytes| async move { install_rollback_to(install_rollback, body).await },
            ),
        )
        .route(
            "/api/filebrowser/install/backups/{id}",
            axum::routing::delete(
                move |path: Result<Path<String>, PathRejection>| async move {
                    backup_remove(backup_delete, path).await
                },
            ),
        )
        .route(
            "/api/filebrowser/reset",
            post(move || async move { reset_all(reset).await }),
        )
}

pub(crate) fn mount_admin(
    router: ApiRouter,
    state: Arc<RoutesState>,
    store: Option<Arc<ConfigStore>>,
) -> ApiRouter {
    let instances = state.clone();
    let loaded = state.clone();
    let restart = state.clone();
    let router = router
        .route(
            Method::GET,
            "/api/filebrowser/instances",
            "List File Browser instances and process status",
            move || list_instances(instances, true),
        )
        .route(
            Method::GET,
            "/api/filebrowser/settings",
            "Read File Browser configuration",
            move || async move {
                let config = state.config.read().await;
                Json(json!({
                    "settings": config.settings,
                    "install": { "proxy": masked(&config.install.proxy) },
                }))
            },
        );
    let Some(store) = store else {
        return router;
    };
    let worker = Arc::new(Semaphore::new(1));
    let (enable_store, enable_worker) = (store.clone(), worker.clone());
    let (name_store, name_worker) = (store.clone(), worker.clone());
    let (group_store, group_worker) = (store.clone(), worker.clone());
    let (order_store, order_worker) = (store.clone(), worker.clone());
    let (policy_store, policy_worker) = (store.clone(), worker.clone());
    let (policy_save_store, policy_save_worker) = (store.clone(), worker.clone());
    router
        .modeled_upload_route(
            Method::POST,
            "/api/filebrowser/instances/{key}/restart",
            "Restart the observed File Browser instance from its verified program snapshot",
            1024,
            RouteModels::default()
                .request::<RestartObservation>()
                .response::<RestartReceipt>()
                .error_response(StatusCode::BAD_REQUEST, "Invalid process observation or key")
                .error_response(StatusCode::NOT_FOUND, "Instance is absent from loaded configuration")
                .error_response(StatusCode::CONFLICT, "Process observation is stale or has no running verified program")
                .error_response(StatusCode::INTERNAL_SERVER_ERROR, "Supervisor could not finish the restart")
                .error_response(StatusCode::SERVICE_UNAVAILABLE, "File Browser process operation is busy"),
            move |Path(key): Path<String>, ApiJson(observation): ApiJson<RestartObservation>| {
                restart_managed_instance(restart, key, observation)
            },
        )
        .route(
            Method::GET,
            RUNTIME_POLICY_PATH,
            "Read the saved and loaded File Browser instance runtime policy",
            move |Path(key): Path<String>| async move {
                if !validate::safe_key(&key) {
                    return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid item key"));
                }
                let loaded = loaded
                    .config
                    .read()
                    .await
                    .instances
                    .iter()
                    .find(|instance| instance.key == key)
                    .map(RuntimePolicy::from);
                managed_config_operation(policy_store, policy_worker, move |store| {
                    let raw = load_managed_config(store)?;
                    let config: FileConfig =
                        serde_json::from_slice(&raw).map_err(|_| config_error())?;
                    let index = managed_instance_index(&config, &key)?;
                    let saved = RuntimePolicy::from(&config.instances[index]);
                    Ok((json!({ "saved": saved, "loaded": loaded }), false))
                })
                .await
            },
        )
        .upload_route(
            Method::PUT,
            RUNTIME_POLICY_PATH,
            "Conditionally save the File Browser instance runtime policy for the next restart",
            4 * 1024,
            move |Path(key): Path<String>, ApiJson(update): ApiJson<RuntimePolicyUpdate>| async move {
                if !validate::safe_key(&key) {
                    return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid item key"));
                }
                managed_config_operation(policy_save_store, policy_save_worker, move |store| {
                    stage_runtime_policy(store, &key, update)
                })
                .await
            },
        )
        .route(
            Method::PUT,
            "/api/filebrowser/instances/{key}/enable",
            "Save File Browser instance activation for the next restart",
            move |Path(key): Path<String>, ApiJson(Enable { enable }): ApiJson<Enable>| {
                save_instance_change(
                    enable_store,
                    enable_worker,
                    key,
                    InstanceChange::Enable(enable),
                )
            },
        )
        .upload_route(
            Method::PUT,
            "/api/filebrowser/instances/{key}/name",
            "Save a File Browser instance name for the next restart",
            4 * 1024,
            move |Path(key): Path<String>, ApiJson(Rename { name }): ApiJson<Rename>| async move {
                let name = name.trim();
                if name.is_empty()
                    || name.chars().count() > limits::NAME_MAX_CHARS
                    || name.chars().any(char::is_control)
                {
                    return Err(ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "invalid File Browser instance name",
                    ));
                }
                save_instance_change(
                    name_store,
                    name_worker,
                    key,
                    InstanceChange::Name(name.to_owned()),
                )
                .await
            },
        )
        .route(
            Method::PUT,
            "/api/filebrowser/instances/{key}/remark",
            "Save a File Browser instance remark for the next restart",
            move |Path(key): Path<String>, ApiJson(Remark { remark }): ApiJson<Remark>| async move {
                let remark = remark.trim();
                if remark.chars().count() > limits::REMARK_MAX_CHARS
                    || remark.chars().any(char::is_control)
                {
                    return Err(ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "invalid File Browser remark",
                    ));
                }
                save_instance_change(
                    store,
                    worker,
                    key,
                    InstanceChange::Remark(remark.to_owned()),
                )
                .await
            },
        )
        .route(
            Method::PUT,
            "/api/filebrowser/instances-group",
            "Save File Browser instance groups for the next restart",
            move |ApiJson(Groups { keys, group }): ApiJson<Groups>| async move {
                let keys = batch_keys(keys)
                    .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, BATCH_KEYS_ERROR))?;
                let group = group.trim();
                if group.chars().count() > limits::GROUP_MAX_CHARS
                    || group.chars().any(char::is_control)
                {
                    return Err(ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "invalid File Browser group name",
                    ));
                }
                let group = group.to_owned();
                managed_config_operation(group_store, group_worker, move |store| {
                    stage_instance_groups(store, keys, group)
                })
                .await
            },
        )
        .route(
            Method::PUT,
            "/api/filebrowser/instances-order",
            "Save the File Browser instance order for the next restart",
            move |ApiJson(Keys { keys }): ApiJson<Keys>| async move {
                if keys.len() > limits::INSTANCES_MAX
                    || keys.iter().any(|key| !validate::safe_key(key))
                {
                    return Err(ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "invalid instance keys",
                    ));
                }
                managed_config_operation(order_store, order_worker, move |store| {
                    stage_instance_order(store, &keys)
                })
                .await
            },
        )
}

enum InstanceChange {
    Enable(bool),
    Name(String),
    Remark(String),
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RuntimePolicy {
    disable_web_dav: bool,
    token_hours: u32,
}

impl From<&Instance> for RuntimePolicy {
    fn from(instance: &Instance) -> Self {
        Self {
            disable_web_dav: instance.disable_web_dav,
            token_hours: instance.effective_token_hours(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimePolicyUpdate {
    expected: RuntimePolicy,
    policy: RuntimePolicy,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RestartObservation {
    /// PID of the running child in the instance status.
    expected_pid: NonZeroU32,
    /// UTC start time from the same instance status, including its fractional seconds.
    #[schemars(extend("format" = "date-time"))]
    expected_since: String,
}

#[derive(Serialize, schemars::JsonSchema)]
struct RestartReceipt {
    /// The supervisor has spawned the replacement child.
    ok: bool,
}

async fn restart_managed_instance(
    state: Arc<RoutesState>,
    key: String,
    observation: RestartObservation,
) -> Result<Json<RestartReceipt>, ApiError> {
    if !validate::safe_key(&key) {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid item key"));
    }
    let since = time::OffsetDateTime::parse(
        &observation.expected_since,
        &time::format_description::well_known::Rfc3339,
    )
    .ok()
    .filter(|timestamp| timestamp.offset().is_utc())
    .and_then(|timestamp| {
        let seconds = u64::try_from(timestamp.unix_timestamp()).ok()?;
        SystemTime::UNIX_EPOCH.checked_add(Duration::new(seconds, timestamp.nanosecond()))
    })
    .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "invalid process start time"))?;
    managed_instance_index(&*state.config.read().await, &key)?;

    // Finishing the supervisor transition must not depend on the HTTP client staying connected.
    tokio::spawn(async move {
        state
            .runtime
            .restart_observed(&key, observation.expected_pid, since)
            .await
    })
    .await
    .unwrap_or(Err(RestartError::Failed))
    .map_err(|error| match error {
        RestartError::Busy => ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "File Browser process operation is busy",
        ),
        RestartError::Stale => ApiError::new(
            StatusCode::CONFLICT,
            "File Browser process changed or has no running verified program",
        ),
        RestartError::Failed => ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "File Browser process restart failed",
        ),
    })?;
    Ok(Json(RestartReceipt { ok: true }))
}

async fn save_instance_change(
    store: Arc<ConfigStore>,
    worker: Arc<Semaphore>,
    key: String,
    change: InstanceChange,
) -> Result<Response, ApiError> {
    if !validate::safe_key(&key) {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid item key"));
    }
    managed_config_operation(store, worker, move |store| {
        stage_instance_change(store, &key, change)
    })
    .await
}

async fn managed_config_operation(
    store: Arc<ConfigStore>,
    worker: Arc<Semaphore>,
    change: impl FnOnce(&ConfigStore) -> Result<(Value, bool), ApiError> + Send + 'static,
) -> Result<Response, ApiError> {
    let permit = worker.try_acquire_owned().map_err(|_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "File Browser configuration is busy",
        )
    })?;
    let (payload, changed) = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        change(&store)
    })
    .await
    .map_err(|_| config_error())??;
    let mut response = Json(payload).into_response();
    if changed {
        response.headers_mut().insert(
            "x-ferrumgate-activation",
            HeaderValue::from_static("restart"),
        );
    }
    Ok(response)
}

fn stage_instance_change(
    store: &ConfigStore,
    key: &str,
    change: InstanceChange,
) -> Result<(Value, bool), ApiError> {
    let raw = load_managed_config(store)?;
    let mut candidate: FileConfig = serde_json::from_slice(&raw).map_err(|_| config_error())?;
    let index = managed_instance_index(&candidate, key)?;
    if let InstanceChange::Name(name) = &change
        && candidate.instances[index].name != *name
        && candidate
            .instances
            .iter()
            .any(|instance| instance.key != key && instance.name.trim().eq_ignore_ascii_case(name))
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "File Browser instance name already in use",
        ));
    }
    let instance = &mut candidate.instances[index];
    let validate_program = matches!(change, InstanceChange::Enable(true));
    let (field, previous, value) = match change {
        InstanceChange::Enable(enable) => (
            "enable",
            json!(std::mem::replace(&mut instance.enable, enable)),
            json!(enable),
        ),
        InstanceChange::Name(name) => (
            "name",
            json!(std::mem::replace(&mut instance.name, name.clone())),
            json!(name),
        ),
        InstanceChange::Remark(remark) => (
            "remark",
            json!(std::mem::replace(&mut instance.remark, remark.clone())),
            json!(remark),
        ),
    };
    let payload = json!({ "ok": true, (field): value });
    if previous == value {
        return Ok((payload, false));
    }

    validate_staged_config(store, &mut candidate)?;
    if validate_program {
        let digest = validate::program_digest(&candidate.settings).map_err(|_| config_error())?;
        let path = FsPath::new(&candidate.settings.program_path);
        if let Some(digest) = digest {
            crate::instance::VerifiedProgram::prepare(path, store.dir(), digest).map(|_| ())
        } else {
            crate::instance::trusted_program(Some(path), store.dir()).map(|_| ())
        }
        .map_err(|_| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "File Browser requires a trusted binPath",
            )
        })?;
    }

    let mut disk: Value = serde_json::from_slice(&raw).map_err(|_| config_error())?;
    disk_instance(&mut disk, index)?.insert(field.into(), value);
    let changed = save_managed_config(store, &raw, &disk)?;
    Ok((payload, changed))
}

fn stage_runtime_policy(
    store: &ConfigStore,
    key: &str,
    update: RuntimePolicyUpdate,
) -> Result<(Value, bool), ApiError> {
    let raw = load_managed_config(store)?;
    let mut candidate: FileConfig = serde_json::from_slice(&raw).map_err(|_| config_error())?;
    let index = managed_instance_index(&candidate, key)?;
    let instance = &mut candidate.instances[index];
    let previous = RuntimePolicy::from(&*instance);
    if previous != update.expected {
        return Err(config_conflict());
    }

    instance.disable_web_dav = update.policy.disable_web_dav;
    instance.token_hours = update.policy.token_hours;
    let policy = RuntimePolicy::from(&*instance);
    let payload = json!({ "ok": true, "policy": policy });
    if policy == previous {
        return Ok((payload, false));
    }

    validate_staged_config(store, &mut candidate)?;
    let mut disk: Value = serde_json::from_slice(&raw).map_err(|_| config_error())?;
    let row = disk_instance(&mut disk, index)?;
    if policy.disable_web_dav != previous.disable_web_dav {
        row.insert("disableWebDav".into(), json!(policy.disable_web_dav));
    }
    if policy.token_hours != previous.token_hours {
        row.insert("tokenHours".into(), json!(update.policy.token_hours));
    }
    let changed = save_managed_config(store, &raw, &disk)?;
    Ok((payload, changed))
}

fn managed_instance_index(config: &FileConfig, key: &str) -> Result<usize, ApiError> {
    config
        .instances
        .iter()
        .position(|instance| instance.key == key)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "item not found"))
}

fn stage_instance_groups(
    store: &ConfigStore,
    keys: Vec<String>,
    group: String,
) -> Result<(Value, bool), ApiError> {
    let raw = load_managed_config(store)?;
    let mut candidate: FileConfig = serde_json::from_slice(&raw).map_err(|_| config_error())?;
    let mut keys: HashSet<_> = keys.iter().map(String::as_str).collect();
    let mut changed = Vec::new();
    for (index, instance) in candidate.instances.iter_mut().enumerate() {
        if keys.remove(instance.key.as_str()) && instance.group != group {
            instance.group.clone_from(&group);
            changed.push(index);
        }
    }
    if !keys.is_empty() {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "item not found"));
    }
    if changed.is_empty() {
        return Ok((json!({ "changed": 0 }), false));
    }

    validate_staged_config(store, &mut candidate)?;
    let mut disk: Value = serde_json::from_slice(&raw).map_err(|_| config_error())?;
    for &index in &changed {
        disk_instance(&mut disk, index)?.insert("group".into(), json!(group));
    }
    let saved = save_managed_config(store, &raw, &disk)?;
    Ok((json!({ "changed": changed.len() }), saved))
}

fn stage_instance_order(store: &ConfigStore, keys: &[String]) -> Result<(Value, bool), ApiError> {
    let raw = load_managed_config(store)?;
    let mut candidate: FileConfig = serde_json::from_slice(&raw).map_err(|_| config_error())?;
    let destinations = order_destinations(&candidate.instances, keys)?;
    let payload = json!({ "ok": true });
    if destinations.iter().copied().eq(0..destinations.len()) {
        return Ok((payload, false));
    }

    validate_staged_config(store, &mut candidate)?;
    // Move the persisted rows to retain defaults, credentials and other fields.
    let mut disk: Value = serde_json::from_slice(&raw).map_err(|_| config_error())?;
    let instances = disk
        .get_mut("instances")
        .and_then(Value::as_array_mut)
        .ok_or_else(config_error)?;
    apply_order(instances, destinations);
    let saved = save_managed_config(store, &raw, &disk)?;
    Ok((payload, saved))
}

fn load_managed_config(store: &ConfigStore) -> Result<Vec<u8>, ApiError> {
    store
        .load_raw(crate::CONFIG_NAME)
        .map_err(|_| config_error())?
        .ok_or_else(config_conflict)
}

fn validate_staged_config(store: &ConfigStore, candidate: &mut FileConfig) -> Result<(), ApiError> {
    // Validate the startup representation without normalizing other fields on disk.
    let invalid = || {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid File Browser configuration",
        )
    };
    validate::normalize_managed(candidate).map_err(|_| invalid())?;
    if !validate::validate_overlaps(candidate, store.dir()).is_empty() {
        return Err(invalid());
    }
    Ok(())
}

fn disk_instance(
    disk: &mut Value,
    index: usize,
) -> Result<&mut serde_json::Map<String, Value>, ApiError> {
    disk.get_mut("instances")
        .and_then(|instances| instances.get_mut(index))
        .and_then(Value::as_object_mut)
        .ok_or_else(config_error)
}

fn save_managed_config(store: &ConfigStore, raw: &[u8], disk: &Value) -> Result<bool, ApiError> {
    store
        .save_if_unchanged(crate::CONFIG_NAME, Some(raw), disk)
        .map_err(|_| config_error())?
        .map(|saved| saved.changed)
        .ok_or_else(config_conflict)
}

fn config_conflict() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "File Browser configuration changed; read it and retry",
    )
}

fn config_error() -> ApiError {
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "File Browser configuration operation failed",
    )
}

/// Serializes writers, applies the change to the live config, persists and
/// only then publishes. Mutations restart the owning instance on change.
#[allow(clippy::result_large_err)]
async fn mutate<T>(
    state: &RoutesState,
    change: impl FnOnce(&mut FileConfig) -> Change<T> + Send,
) -> Result<T, Response> {
    let mut guard = state.config.write().await;
    let mut candidate = guard.clone();
    let (value, changed) = change(&mut candidate).map_err(IntoResponse::into_response)?;
    if changed {
        if let Err(problem) = validate::normalize(&mut candidate) {
            return Err(Failure::problems(vec![problem]).into_response());
        }
        let persist = state.persist.clone();
        let saved = candidate.clone();
        tokio::task::spawn_blocking(move || persist(&saved))
            .await
            .map_err(|_| internal())?
            .map_err(|error| {
                tracing::warn!(%error, "persisting filebrowser.json failed");
                internal()
            })?;
        *guard = candidate;
        drop(guard);
        return Ok(value);
    }
    drop(guard);
    Ok(value)
}

fn internal() -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({ "error": "configuration operation failed" })),
    )
        .into_response()
}

async fn list_instances(state: Arc<RoutesState>, managed: bool) -> Response {
    let config = state.config.read().await;
    let views: Vec<serde_json::Value> = config
        .instances
        .iter()
        .map(|instance| {
            let mut view = view_instance(instance);
            let status = state.runtime.status(instance);
            if managed {
                let origins: Vec<String> = instance
                    .access_urls
                    .iter()
                    .filter_map(|url| access_origin(url))
                    .collect();
                let listen = instance
                    .listen_ip
                    .unwrap_or(std::net::Ipv4Addr::LOCALHOST.into());
                let effective_url = origins.first().cloned().unwrap_or_else(|| {
                    format!(
                        "http://{}",
                        std::net::SocketAddr::new(listen, instance.effective_port())
                    )
                });
                view["accessUrls"] = json!(origins);
                view["effectiveUrl"] = json!(effective_url);
                view["programPinConfigured"] = json!(status.program_pin_configured);
                view["runningProgramVerified"] = json!(status.running_program_verified);
                if let Some(exit) = status.last_exit {
                    view["lastExit"] = json!(exit);
                }
            }
            view["running"] = json!(status.running);
            view["pid"] = json!(status.pid);
            view["since"] = json!(status.since);
            view["restarts"] = json!(status.restarts);
            view["failed"] = json!(status.failed);
            view
        })
        .collect();
    Json(json!({ "instances": views })).into_response()
}

fn access_origin(url: &str) -> Option<String> {
    let uri: Uri = url.split('#').next()?.parse().ok()?;
    let scheme = uri.scheme_str()?;
    let authority = uri.authority()?;
    (matches!(scheme, "http" | "https") && !authority.as_str().contains('@'))
        .then(|| format!("{scheme}://{authority}"))
}

async fn create_instance(state: Arc<RoutesState>, body: Bytes) -> Response {
    let Ok(instance) = serde_json::from_slice::<Instance>(&body) else {
        return decode_error();
    };
    let config_dir = state.config_dir.clone();
    match mutate(&state, move |config| {
        validate::validate_instance(&instance).map_err(|p| Failure::problems(vec![p]))?;
        for (index, source) in instance.sources.iter().enumerate() {
            if validate::source_overlaps_config_dir(std::path::Path::new(&source.path), &config_dir)
            {
                return Err(Failure::problems(vec![validate::Problem {
                    field: format!("instances.sources[{index}].path"),
                    reason: "共享目录不能与 Gately 配置目录重叠".to_string(),
                }]));
            }
        }
        config.instances.push(instance);
        validate::normalize(config).map_err(|p| Failure::problems(vec![p]))?;
        let created = config.instances.last().cloned().expect("just pushed");
        Ok((json!({ "key": created.key, "ok": true }), true))
    })
    .await
    {
        Ok(value) => Json(value).into_response(),
        Err(response) => response,
    }
}

async fn replace_instance(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
    body: Bytes,
) -> Response {
    let Ok(submitted) = serde_json::from_slice::<Instance>(&body) else {
        return decode_error();
    };
    let Ok(key) = item_key(path) else {
        return Failure::bad_request("invalid item key").into_response();
    };
    match mutate(&state, move |config| {
        let index = locate(config, &key)?;
        let mut replacement = submitted;
        replacement.key = key.clone();
        validate::validate_instance(&replacement).map_err(|p| Failure::problems(vec![p]))?;
        config.instances[index] = replacement;
        validate::normalize(config).map_err(|p| Failure::problems(vec![p]))?;
        Ok((json!({ "ok": true }), true))
    })
    .await
    {
        Ok(value) => Json(value).into_response(),
        Err(response) => response,
    }
}

async fn copy_instance(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
) -> Response {
    let Ok(key) = item_key(path) else {
        return Failure::bad_request("invalid item key").into_response();
    };
    match mutate(&state, move |config| {
        let index = locate(config, &key)?;
        let mut copy: Instance = serde_json::to_value(&config.instances[index])
            .ok()
            .and_then(|value| serde_json::from_value(value).ok())
            .ok_or(Failure {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                message: "copy failed".to_string(),
            })?;
        copy.key = String::new();
        copy.name = format!("{}-copy", config.instances[index].name);
        // The copy starts disabled and keeps the share layout; the admin
        // password is kept (the operator may want the same access).
        copy.enable = false;
        config.instances.push(copy);
        validate::normalize(config).map_err(|p| Failure::problems(vec![p]))?;
        let created = config.instances.last().cloned().expect("just pushed");
        Ok((json!({ "key": created.key, "ok": true }), true))
    })
    .await
    {
        Ok(value) => Json(value).into_response(),
        Err(response) => response,
    }
}

async fn remove_instance(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
) -> Response {
    let Ok(key) = item_key(path) else {
        return Failure::bad_request("invalid item key").into_response();
    };
    let removed_key = key.clone();
    match mutate(&state, move |config| {
        let index = locate(config, &key)?;
        config.instances.remove(index);
        Ok((json!({ "removed": 1 }), true))
    })
    .await
    {
        Ok(value) => {
            // The data directory goes with the instance.
            state.runtime.reset_data(&[removed_key]);
            Json(value).into_response()
        }
        Err(response) => response,
    }
}

async fn enable_instance(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
    body: Bytes,
) -> Response {
    let Ok(payload) = serde_json::from_slice::<Enable>(&body) else {
        return decode_error();
    };
    let Ok(key) = item_key(path) else {
        return Failure::bad_request("invalid item key").into_response();
    };
    let enabled = payload.enable;
    match mutate(&state, move |config| {
        let index = locate(config, &key)?;
        let instance = &mut config.instances[index];
        let changed = instance.enable != enabled;
        instance.enable = enabled;
        let snapshot = instance.clone();
        Ok((snapshot, changed))
    })
    .await
    {
        Ok(snapshot) => {
            if enabled {
                if let Err(reason) = state.runtime.start(&snapshot).await {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(json!({ "error": reason })),
                    )
                        .into_response();
                }
            } else {
                state.runtime.stop(&snapshot.key).await;
            }
            (StatusCode::OK, Json(json!({ "ok": true }))).into_response()
        }
        Err(response) => response,
    }
}

async fn restart_instance(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
) -> Response {
    let Ok(key) = item_key(path) else {
        return Failure::bad_request("invalid item key").into_response();
    };
    let snapshot = {
        let config = state.config.read().await;
        match config.instances.iter().find(|row| row.key == key) {
            Some(instance) => instance.clone(),
            None => return Failure::not_found().into_response(),
        }
    };
    match state.runtime.restart(&snapshot).await {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true }))).into_response(),
        Err(reason) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": reason })),
        )
            .into_response(),
    }
}

/// The plaintext admin password endpoint (write-scoped via the
/// management router's sensitive-path rules).
async fn instance_secrets(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
) -> Response {
    let Ok(key) = item_key(path) else {
        return Failure::bad_request("invalid item key").into_response();
    };
    let config = state.config.read().await;
    match config.instances.iter().find(|row| row.key == key) {
        Some(instance) => Json(json!({ "adminPassword": instance.admin_password })).into_response(),
        None => Failure::not_found().into_response(),
    }
}

async fn batch_remove(state: Arc<RoutesState>, body: Bytes) -> Response {
    let Ok(Keys { keys }) = serde_json::from_slice::<Keys>(&body) else {
        return decode_error();
    };
    let Ok(keys) = batch_keys(keys) else {
        return Failure::bad_request("expected between 1 and 500 valid keys").into_response();
    };
    let removed_keys = keys.clone();
    match mutate(&state, move |config| {
        for key in &keys {
            locate(config, key)?;
        }
        let removed: std::collections::HashSet<_> = keys.iter().map(String::as_str).collect();
        config
            .instances
            .retain(|instance| !removed.contains(instance.key.as_str()));
        Ok((json!({ "removed": keys.len() }), true))
    })
    .await
    {
        Ok(value) => {
            state.runtime.reset_data(&removed_keys);
            Json(value).into_response()
        }
        Err(response) => response,
    }
}

async fn batch_toggle(state: Arc<RoutesState>, body: Bytes) -> Response {
    let Ok(EnableKeys { keys, enable }) = serde_json::from_slice::<EnableKeys>(&body) else {
        return decode_error();
    };
    let Ok(keys) = batch_keys(keys) else {
        return Failure::bad_request("expected between 1 and 500 valid keys").into_response();
    };
    match mutate(&state, move |config| {
        for key in &keys {
            locate(config, key)?;
        }
        let mut changed = 0;
        for instance in &mut config.instances {
            if keys.contains(&instance.key) && instance.enable != enable {
                instance.enable = enable;
                changed += 1;
            }
        }
        Ok((json!({ "changed": changed }), changed > 0))
    })
    .await
    {
        Ok(value) => Json(value).into_response(),
        Err(response) => response,
    }
}

async fn reorder(state: Arc<RoutesState>, body: Bytes) -> Response {
    let Ok(Keys { keys }) = serde_json::from_slice::<Keys>(&body) else {
        return decode_error();
    };
    match mutate(&state, move |config| {
        let destinations =
            order_destinations(&config.instances, &keys).map_err(|error| Failure {
                status: error.status,
                message: error.message.into(),
            })?;
        if destinations.iter().copied().eq(0..destinations.len()) {
            return Ok((json!({ "ok": true }), false));
        }
        apply_order(&mut config.instances, destinations);
        Ok((json!({ "ok": true }), true))
    })
    .await
    {
        Ok(value) => Json(value).into_response(),
        Err(response) => response,
    }
}

fn order_destinations(instances: &[Instance], keys: &[String]) -> Result<Vec<usize>, ApiError> {
    let invalid = || {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "order must include every item once",
        )
    };
    if keys.len() != instances.len() {
        return Err(invalid());
    }
    let mut positions: HashMap<_, _> = keys
        .iter()
        .enumerate()
        .map(|(index, key)| (key.as_str(), index))
        .collect();
    if positions.len() != keys.len() {
        return Err(invalid());
    }
    instances
        .iter()
        .map(|instance| {
            positions
                .remove(instance.key.as_str())
                .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "item not found"))
        })
        .collect()
}

fn apply_order<T>(items: &mut [T], mut destinations: Vec<usize>) {
    for index in 0..destinations.len() {
        while destinations[index] != index {
            let target = destinations[index];
            items.swap(index, target);
            destinations.swap(index, target);
        }
    }
}

async fn regroup(state: Arc<RoutesState>, body: Bytes) -> Response {
    let Ok(Groups { keys, group }) = serde_json::from_slice::<Groups>(&body) else {
        return decode_error();
    };
    let Ok(keys) = batch_keys(keys) else {
        return Failure::bad_request("expected between 1 and 500 valid keys").into_response();
    };
    match mutate(&state, move |config| {
        for key in &keys {
            locate(config, key)?;
        }
        let mut changed = 0;
        for instance in &mut config.instances {
            if keys.contains(&instance.key) && instance.group != group {
                instance.group = group.clone();
                changed += 1;
            }
        }
        Ok((json!({ "changed": changed }), changed > 0))
    })
    .await
    {
        Ok(value) => Json(value).into_response(),
        Err(response) => response,
    }
}

async fn settings_view(state: Arc<RoutesState>) -> Response {
    let config = state.config.read().await;
    Json(json!({
        "settings": config.settings,
        "install": { "proxy": config.install.proxy },
    }))
    .into_response()
}

async fn settings_save(state: Arc<RoutesState>, body: Bytes) -> Response {
    let Ok(SettingsBody { bin_path, proxy }) = serde_json::from_slice::<SettingsBody>(&body) else {
        return decode_error();
    };
    let bin_path = bin_path.unwrap_or_default();
    let proxy = proxy.unwrap_or_default();
    match mutate(&state, move |config| {
        if config.settings.program_sha256.is_some() && config.settings.program_path != bin_path {
            return Err(Failure::bad_request(
                "A pinned File Browser binPath must be changed together with binSha256 on disk",
            ));
        }
        let changed = config.settings.program_path != bin_path || config.install.proxy != proxy;
        config.settings.program_path = bin_path;
        config.install.proxy = proxy;
        Ok((json!({ "ok": true }), changed))
    })
    .await
    {
        Ok(value) => Json(value).into_response(),
        Err(response) => response,
    }
}

async fn install_status(state: Arc<RoutesState>) -> Response {
    let Some((installer, fetch)) = state.installer.as_ref() else {
        return Json(json!({ "installed": null, "stage": "Idle" })).into_response();
    };
    let stage = stage_name(&installer.stage().borrow().clone());
    Json(json!({
        "installed": installer.installed().map(|installed| json!({
            "version": installed.version,
            "files": installed.files,
        })),
        "stage": stage,
        "fetchConfigured": fetch.is_some(),
        "backups": installer.backups().iter().map(|backup| json!({
            "id": backup.version,
            "version": backup.version,
        })).collect::<Vec<_>>(),
    }))
    .into_response()
}

fn stage_name(stage: &fg_proc::install::Stage) -> &'static str {
    match stage {
        fg_proc::install::Stage::Idle => "Idle",
        fg_proc::install::Stage::Checking => "Checking",
        fg_proc::install::Stage::Downloading { .. } => "Downloading",
        fg_proc::install::Stage::Verifying => "Verifying",
        fg_proc::install::Stage::Extracting => "Extracting",
        fg_proc::install::Stage::Done => "Done",
        fg_proc::install::Stage::UpToDate => "UpToDate",
        fg_proc::install::Stage::Failed(_) => "Failed",
    }
}

async fn install_start(state: Arc<RoutesState>, _body: Bytes) -> Response {
    let Some((installer, fetch)) = state.installer.clone() else {
        return internal();
    };
    let Some(_) = fetch else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "下载通道未配置" })),
        )
            .into_response();
    };
    // Download proxy from the module settings; empty follows the global
    // update proxy (the assembler's getter already applies it).
    let proxy = {
        let config = state.config.read().await;
        crate::InstallConfig {
            proxy: config.install.proxy.clone(),
        }
        .proxy
    };
    let proxy = if proxy.is_empty() {
        None
    } else {
        match fg_proc::install::ProxyUrl::parse(&proxy) {
            Ok(proxy) => Some(proxy),
            Err(reason) => {
                return (StatusCode::BAD_REQUEST, Json(json!({ "error": reason }))).into_response();
            }
        }
    };
    // Kick the install off detached; progress polls via GET /install, and
    // enabled instances restart once the new binary lands (doc §3.3).
    let on_done_state = Arc::clone(&state);
    let on_done: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        let state = Arc::clone(&on_done_state);
        tokio::spawn(async move {
            let enabled: Vec<Instance> = {
                let config = state.config.read().await;
                config
                    .instances
                    .iter()
                    .filter(|instance| instance.enable)
                    .cloned()
                    .collect()
            };
            for instance in enabled {
                let _ = state.runtime.restart(&instance).await;
            }
        });
    });
    tokio::spawn(async move {
        let _ = installer
            .start(
                fg_proc::install::InstallTarget::Latest,
                proxy,
                Some(on_done),
            )
            .await;
    });
    (StatusCode::OK, Json(json!({ "ok": true }))).into_response()
}

async fn install_check_updates(state: Arc<RoutesState>) -> Response {
    let Some((installer, fetch)) = state.installer.clone() else {
        return internal();
    };
    let Some(fetch) = fetch else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "下载通道未配置" })),
        )
            .into_response();
    };
    let installed = installer.installed();
    let latest = fg_proc::install::select_release(
        installer.spec(),
        &fetch,
        None,
        &fg_proc::install::InstallTarget::Latest,
    )
    .await;
    let body = match (&installed, latest) {
        (Some(current), Ok(selected)) => json!({
            "installed": current.version,
            "latest": selected.version,
            "update": selected.version != current.version,
        }),
        (Some(current), Err(error)) => json!({
            "installed": current.version,
            "error": format!("{error:?}"),
        }),
        (None, Ok(selected)) => json!({ "installed": null, "latest": selected.version }),
        (None, Err(error)) => json!({ "installed": null, "error": format!("{error:?}") }),
    };
    (StatusCode::OK, Json(body)).into_response()
}

async fn install_rollback_to(state: Arc<RoutesState>, body: Bytes) -> Response {
    let Ok(payload) = serde_json::from_slice::<RollbackBody>(&body) else {
        return decode_error();
    };
    let Some((installer, _)) = state.installer.clone() else {
        return internal();
    };
    match installer.rollback_to(&payload.version).await {
        Ok(installed) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "version": installed.version })),
        )
            .into_response(),
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": install_error_text(&error) })),
        )
            .into_response(),
    }
}

async fn install_uninstall(state: Arc<RoutesState>) -> Response {
    let Some((installer, _)) = state.installer.clone() else {
        return internal();
    };
    match installer.uninstall().await {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true }))).into_response(),
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": install_error_text(&error) })),
        )
            .into_response(),
    }
}

async fn backup_remove(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
) -> Response {
    let Ok(id) = path.map(|Path(id)| id) else {
        return Failure::bad_request("invalid item key").into_response();
    };
    let Some((installer, _)) = state.installer.as_ref() else {
        return internal();
    };
    // Backup ids are their version strings (fg-proc keeps one directory
    // per version under bin/versions/).
    let known = installer
        .backups()
        .iter()
        .any(|backup| fg_proc::install::swap::version_eq(&backup.version, id.trim()));
    if !known {
        return Failure::not_found().into_response();
    }
    let dir = fg_proc::install::swap::versions_dir(installer.bin_dir(), installer.spec().name)
        .join(id.trim());
    match std::fs::remove_dir_all(&dir) {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true }))).into_response(),
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("删除备份失败：{error}") })),
        )
            .into_response(),
    }
}

/// 「恢复默认配置」: stop everything, delete every instance and its data,
/// keep the installed program.
async fn reset_all(state: Arc<RoutesState>) -> Response {
    let keys: Vec<String> = {
        let config = state.config.read().await;
        config
            .instances
            .iter()
            .map(|instance| instance.key.clone())
            .collect()
    };
    match mutate(&state, move |config| {
        config.instances.clear();
        Ok((json!({ "ok": true }), true))
    })
    .await
    {
        Ok(value) => {
            state.runtime.stop_all().await;
            state.runtime.reset_data(&keys);
            Json(value).into_response()
        }
        Err(response) => response,
    }
}

fn install_error_text(error: &fg_proc::install::InstallError) -> String {
    match error {
        fg_proc::install::InstallError::Busy => "已有安装操作进行中".to_string(),
        fg_proc::install::InstallError::Unsupported(_) => "当前平台不受支持".to_string(),
        other => format!("安装失败：{other:?}"),
    }
}

fn locate(config: &FileConfig, key: &str) -> Result<usize, Failure> {
    config
        .instances
        .iter()
        .position(|instance| instance.key == key)
        .ok_or(Failure::not_found())
}

fn item_key(path: Result<Path<String>, PathRejection>) -> Result<String, Failure> {
    match path {
        Ok(Path(key)) if valid_key(&key) => Ok(key),
        _ => Err(Failure::bad_request("invalid item key")),
    }
}

fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 64
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

fn batch_keys(keys: Vec<String>) -> Result<Vec<String>, Failure> {
    if keys.is_empty() || keys.len() > 500 || !keys.iter().all(|key| valid_key(key)) {
        return Err(Failure::bad_request(BATCH_KEYS_ERROR));
    }
    Ok(keys)
}

fn decode_error() -> Response {
    Failure::bad_request("invalid JSON body").into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Keys {
    keys: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Enable {
    enable: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rename {
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Remark {
    remark: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnableKeys {
    keys: Vec<String>,
    enable: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Groups {
    keys: Vec<String>,
    group: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SettingsBody {
    #[serde(rename = "binPath")]
    bin_path: Option<String>,
    proxy: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RollbackBody {
    version: String,
}
