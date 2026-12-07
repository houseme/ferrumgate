//! DDNS management routes (WP-40 §4): the task collection, record-level
//! operations, sync, settings and the helper endpoints, served with plain
//! axum while mirroring the fg-admin `Collection<T>` contract (JSON
//! shapes, status codes, key handling) against
//! [`crate::model::FileConfig`] like the fg-cron module does.
//! The production management router uses `mount_admin` to expose the
//! redacted reads and restricted writes through fg-admin's permission checks.
//!
//! Endpoints (permission domain `ddns`, 21 of the upstream 25 operations;
//! the 4 generic log endpoints `GET|DELETE /api/ddns/logs`,
//! `GET /api/ddns/logs/export`, `GET /api/ddns/logs/sources` are served
//! by fg-admin and not mounted here):
//!
//! | Method | Path | Request | Response |
//! |---|---|---|---|
//! | GET | `/api/ddns/tasks` | — | `[TaskView]` (normalized, masked `credentials.secret`, read-only `status`) |
//! | POST | `/api/ddns/tasks` | task draft in production, `Task` in the component router | staged `{"key":"…"}` in production, created `TaskView` in the component router |
//! | GET | `/api/ddns/tasks-saved` | optional `offset`, `limit`, and `q` query | page of redacted task metadata in saved order |
//! | GET | `/api/ddns/tasks/{key}/credentials/conditional` | — | provider and opaque revision for a disabled saved task |
//! | PUT | `/api/ddns/tasks/{key}/credentials/conditional` | revision and replacement credentials | conditional staging for the next restart |
//! | GET | `/api/ddns/tasks/{key}/saved` | — | redacted task metadata from the managed configuration file |
//! | GET | `/api/ddns/tasks/{key}/saved/compare` | — | differences in saved and active task metadata |
//! | GET | `/api/ddns/tasks/{key}/saved/records` | — | redacted record inventory in saved order |
//! | GET | `/api/ddns/tasks/{key}/saved/records/compare` | — | differences in saved and active record metadata |
//! | POST | `/api/ddns/tasks/{key}/copy` | `Task` | created `TaskView` (fresh key, secrets filled from the source) |
//! | PUT | `/api/ddns/tasks/{key}` | `Task` | replaced `TaskView` (`********`/empty secret values keep the stored ones) |
//! | DELETE | `/api/ddns/tasks/{key}` | — | `{"removed":1}` — managed staging only supports unused, disabled task drafts |
//! | PUT | `/api/ddns/tasks/{key}/enable` | `{"enable":bool}` | `{"ok":true}` |
//! | GET | `/api/ddns/tasks/{key}/enable-conditional` | — | saved activation, offline enable eligibility, and opaque revision |
//! | PUT | `/api/ddns/tasks/{key}/enable-conditional` | `{"enable":bool,"revision":string}` | revision-bound activation for the next restart |
//! | PUT | `/api/ddns/tasks/{key}/metadata` | `{"name"?:string,"remark"?:string,"expected"?:{"name":string,"remark":string}}` (name or remark required) | `{"ok":true}` — managed staging for the next restart, or `409` when expected metadata differs |
//! | PUT | `/api/ddns/tasks-order` | `{"keys":[…]}` full ordered list | `{"ok":true}` |
//! | PUT | `/api/ddns/tasks-enable` | `{"keys":[…],"enable":bool}` | `{"changed":N}` |
//! | PUT | `/api/ddns/tasks-group` | `{"keys":[…],"group":"…","expected"?:{"name":string,"remark":string,"group":string}}` | `{"ok":true}`; a conditional request must select one key |
//! | POST | `/api/ddns/tasks-delete` | `{"keys":[…]}` | `{"removed":N}` |
//! | DELETE | `/api/ddns/tasks/{key}/records/{rec}` | — | `{"removed":1}` — managed staging only supports disabled records |
//! | POST | `/api/ddns/tasks/{key}/remote-delete` | `{"records":[recKey…]}` | `{"deleted":N}` — validates all destinations before provider calls; local config untouched |
//! | PUT | `/api/ddns/tasks/{key}/records-layout` | `{"keys":[…]}` full record order, optional `{"groups":{recKey:group}}` | `{"ok":true}` |
//! | GET | `/api/ddns/tasks/{key}/records` | — | redacted record inventory from the managed runtime snapshot |
//! | POST | `/api/ddns/tasks/{key}/records` | record draft | `{"key":"…"}` — managed staging of a disabled record for the next restart |
//! | PUT | `/api/ddns/tasks/{key}/records/{record}/enable` | `{"enable":bool,"expected"?: saved record metadata}` | `{"ok":true}` — stage activation for the next restart, or `409` on metadata drift |
//! | PUT | `/api/ddns/tasks/{key}/records/{record}/enable-conditional` | `{"enable":bool,"expected": saved record metadata}` | `{"ok":true}` — stage activation only if the saved record matches |
//! | PUT | `/api/ddns/tasks/{key}/records/{record}/ttl` | `{"expected": saved record metadata, "ttl": integer}` | `{"ok":true}` — stage just the TTL, or `409` on metadata drift |
//! | PUT | `/api/ddns/tasks/{key}/records/{record}/group` | `{"expected": saved record metadata, "group": string}` | `{"ok":true}` — stage just the group, or `409` on metadata drift |
//! | POST | `/api/ddns/tasks/{key}/sync` | — | `{"ok":true,"changed":N,"results":[…]}` or `{"ok":true,"skipped":true}` while a round runs, or `500 {"error":…}` |
//! | GET | `/api/ddns/tasks/{key}/secrets` | — | `{"credentials.id":…, "credentials.secret":…, "credentials.extra.<k>":…}` |
//! | GET | `/api/ddns/settings` | — | normalized `Settings` |
//! | GET | `/api/ddns/settings/compare` | — | saved and active settings with field-level difference flags |
//! | PUT | `/api/ddns/settings` | `Settings` | normalized `Settings` |
//! | GET | `/api/ddns/providers` | — | provider list (`fg_dns::Meta` JSON + `available` flag) |
//! | GET | `/api/ddns/netinterfaces` | — | `{"interfaces":[{"name":…,"ipv4":[…],"ipv6":[…]}]}` |
//! | POST | `/api/ddns/iptest` | `{"family":"ipv4" or "ipv6","source":IpSource,"timeout":sec}` | `{"ip":"…"}` or `400 {"error":…}` |
//! | GET | `/api/ddns/defaults` | — | upstream defaults incl. the public IP query service lists |
//!
//! Every mutation runs normalize → validate → apply → persist →
//! on_change; validation problems are returned as `400` with the
//! collected list (`{"error":…,"problems":[…]}`). Batch bodies carry at
//! most 500 keys and all must exist before anything is saved. Task and
//! record keys are 12 lowercase hex characters generated on create/copy;
//! a client-supplied valid unique key is kept on create and always
//! regenerated on copy. `PUT /api/ddns/tasks/{key}` does not offer remote
//! deletion implicitly: the UI calls `remote-delete` for the removed
//! record keys first and saves only when that succeeded.
//!
//! Managed task summaries include `recordsReferenceStun`. It describes
//! whether configured record templates have a supported STUN variable,
//! including disabled records. A null value means the scan was incomplete.
//! It does not reveal the rule identity or consult the STUN runtime.
//!
//! A conditional metadata update takes both `name` and `remark` from the
//! saved task summary in `expected`. The comparison uses trimmed values and
//! runs before no-op detection. Clients may omit `expected` for an
//! unconditional metadata update.
//!
//! Authentication is NOT performed here: [`mount`] routes are meant to be
//! mounted under the management router built by the assembler, whose
//! per-route `authorize` layer authenticates sessions/tokens and maps the
//! first path segment to the `ddns` domain (GET → `ddns:read`, every
//! mutation → `ddns:write`).

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::IpAddr,
    sync::Arc,
};

use axum::{
    Json,
    body::Bytes,
    extract::{Path, Query, rejection::PathRejection},
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
};
use fg_admin::{ApiError, ApiJson, ApiRouter, RouteModels};
use fg_config::ConfigStore;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::{RwLock, Semaphore};

use crate::{
    ip_source::{self, Family, SourceFilter},
    model::{Credentials, FileConfig, IpSource, Record, RecordType, Settings, Task, limits},
    remote,
    runtime::{RoundOutcome, Scheduler, SyncNow, TaskStatus},
    validate::{self, Problem, merge_credentials},
};

mod activation;
mod credentials;
mod revision;

/// Writes the whole [`FileConfig`] to `ddns.json`.
pub type PersistFn = Arc<dyn Fn(&FileConfig) -> anyhow::Result<()> + Send + Sync>;

/// Remote record deletion hook (see [`crate::runtime::DeleteRemoteFn`]).
pub type DeleteRemoteFn = crate::runtime::DeleteRemoteFn;

/// Shared state behind the DDNS management routes.
pub struct RoutesState {
    /// The live desired snapshot (already normalized once loaded).
    pub config: Arc<RwLock<FileConfig>>,
    pub scheduler: Arc<Scheduler>,
    pub persist: PersistFn,
    pub on_change: Arc<dyn Fn() + Send + Sync>,
    /// Remote deletion capability; `None` = unavailable in this build.
    pub delete_remote: Option<DeleteRemoteFn>,
}

/// A task as listed by the API: the stored task (secret masked) plus its
/// read-only status.
#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskView {
    #[serde(flatten)]
    pub task: Value,
    pub status: Option<TaskStatus>,
}

fn task_view(task: Task, scheduler: &Scheduler) -> TaskView {
    let mut value = serde_json::to_value(&task).expect("task serializes");
    if let Some(credentials) = value.get_mut("credentials").and_then(Value::as_object_mut) {
        credentials.insert("secret".to_owned(), Value::from(validate::SECRET_MASK));
    }
    TaskView {
        task: value,
        status: scheduler.status(&task.key),
    }
}

/// Registers the inventory, catalog, and configuration controls. Task
/// commands, credentials, record values, and raw provider errors stay private.
pub(crate) fn mount_admin(
    router: ApiRouter,
    tasks: Arc<RoutesState>,
    store: Arc<ConfigStore>,
) -> ApiRouter {
    let worker = Arc::new(Semaphore::new(1));
    let router = credentials::mount(router, store.clone(), worker.clone());
    let router = activation::mount(router, store.clone(), worker.clone());
    let read_store = store.clone();
    let read_worker = worker.clone();
    let settings_store = store.clone();
    let settings_worker = worker.clone();
    let compare_settings_store = store.clone();
    let compare_settings_worker = worker.clone();
    let compare_settings_config = tasks.config.clone();
    let task_draft_store = store.clone();
    let task_draft_worker = worker.clone();
    let saved_task_store = store.clone();
    let saved_task_worker = worker.clone();
    let compare_task_store = store.clone();
    let compare_task_worker = worker.clone();
    let compare_task_config = tasks.config.clone();
    let saved_records_store = store.clone();
    let saved_records_worker = worker.clone();
    let compare_records_store = store.clone();
    let compare_records_worker = worker.clone();
    let compare_records_config = tasks.config.clone();
    let saved_tasks_store = store.clone();
    let saved_tasks_worker = worker.clone();
    let task_delete_store = store.clone();
    let task_delete_worker = worker.clone();
    let task_delete_config = tasks.config.clone();
    let timing_store = store.clone();
    let timing_worker = worker.clone();
    let metadata_store = store.clone();
    let metadata_worker = worker.clone();
    let layout_store = store.clone();
    let layout_worker = worker.clone();
    let draft_store = store.clone();
    let draft_worker = worker.clone();
    let credentials_store = store.clone();
    let credentials_worker = worker.clone();
    let record_edit_store = store.clone();
    let record_edit_worker = worker.clone();
    let record_ttl_store = store.clone();
    let record_ttl_worker = worker.clone();
    let record_group_store = store.clone();
    let record_group_worker = worker.clone();
    let record_store = store.clone();
    let record_worker = worker.clone();
    let conditional_record_store = store.clone();
    let conditional_record_worker = worker.clone();
    let delete_store = store.clone();
    let delete_worker = worker.clone();
    let delete_config = tasks.config.clone();
    let group_store = store.clone();
    let group_worker = worker.clone();
    let order_store = store.clone();
    let order_worker = worker.clone();
    let live = tasks.config.clone();
    let records_config = tasks.config.clone();
    router
        .route(
            Method::GET,
            "/api/ddns/tasks",
            "List configured DDNS tasks",
            move || async move {
                let config = tasks.config.read().await;
                let mut stun_budget = STUN_REFERENCE_SCAN_BUDGET;
                let tasks = config
                    .tasks
                    .iter()
                    .map(|task| {
                        let status = tasks.scheduler.status(&task.key).map(|status| json!({
                    "ipv4": status.ipv4,
                    "ipv6": status.ipv6,
                    "lastCheck": status.last_check,
                    "lastSuccess": status.last_success,
                    "nextCheck": status.next_check,
                    "lastError": status.last_error.map(|error| json!({"time": error.time})),
                    "invalidConfig": !status.load_err.is_empty(),
                }));
                        json!({
                            "key": task.key,
                            "name": task.name,
                            "enable": task.enable,
                            "group": task.group,
                            "provider": task.provider,
                            "interval": task.interval,
                            "forceInterval": task.force_interval,
                            "httpTimeout": task.http_timeout,
                            "recordCount": task.records.len(),
                            "recordsReferenceStun": records_reference_stun(&task.records, &mut stun_budget),
                            "status": status,
                        })
                    })
                    .collect::<Vec<_>>();
                Json(tasks)
            },
        )
        .upload_route(
            Method::POST,
            "/api/ddns/tasks",
            "Stage a disabled DDNS task for the next restart",
            8 * 1024,
            move |ApiJson(draft): ApiJson<ManagedTaskDraft>| {
                with_managed_config(
                    task_draft_store,
                    task_draft_worker,
                    move |store, raw, config| {
                        let (key, changed) = stage_task_draft(store, raw, config, draft)?;
                        Ok((json!({"key": key}), changed))
                    },
                )
            },
        )
        .modeled_route(
            Method::GET,
            "/api/ddns/tasks-saved",
            "List saved DDNS task metadata",
            RouteModels::default().query::<SavedTasksPage>(),
            move |uri: Uri| async move {
                let invalid_query =
                    || ApiError::new(StatusCode::BAD_REQUEST, "invalid saved task page");
                if uri
                    .query()
                    .is_some_and(|query| query.len() > SAVED_TASK_QUERY_MAX_BYTES)
                {
                    return Err(invalid_query());
                }
                let Query(SavedTasksPage { offset, limit, q }) =
                    Query::try_from_uri(&uri).map_err(|_| invalid_query())?;
                let limit = limit.unwrap_or(SAVED_TASK_PAGE_DEFAULT);
                if !(1..=SAVED_TASK_PAGE_MAX).contains(&limit)
                    || q.chars().count() > SAVED_TASK_SEARCH_MAX_CHARS
                    || q.chars().any(char::is_control)
                {
                    return Err(invalid_query());
                }
                with_managed_config(
                    saved_tasks_store,
                    saved_tasks_worker,
                    move |_, _, config| {
                        Ok((saved_tasks_page(&config.tasks, offset, limit, q.trim()), false))
                    },
                )
                .await
            },
        )
        .route(
            Method::GET,
            "/api/ddns/tasks/{key}/saved",
            "Get saved DDNS task metadata",
            move |Path(key): Path<String>| async move {
                if !valid_key(&key) {
                    return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid item key"));
                }
                with_managed_config(saved_task_store, saved_task_worker, move |_, _, config| {
                    Ok((saved_task_summary(config.tasks, &key)?, false))
                })
                .await
            },
        )
        .route(
            Method::GET,
            "/api/ddns/tasks/{key}/saved/compare",
            "Compare saved and active DDNS task metadata",
            move |Path(key): Path<String>| async move {
                if !valid_key(&key) {
                    return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid item key"));
                }
                with_managed_config(
                    compare_task_store,
                    compare_task_worker,
                    move |_, _, config| {
                        let (_, saved) = unique_managed_task(config.tasks, &key)?;
                        let active = compare_task_config.blocking_read();
                        let active = active_managed_task(&active.tasks, &key)?;
                        Ok((compare_task_metadata(&saved, active)?, false))
                    },
                )
                .await
            },
        )
        .route(
            Method::GET,
            "/api/ddns/tasks/{key}/saved/records",
            "List saved DDNS record metadata without record values",
            move |Path(key): Path<String>| async move {
                if !valid_key(&key) {
                    return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid item key"));
                }
                with_managed_config(
                    saved_records_store,
                    saved_records_worker,
                    move |_, _, config| Ok((saved_record_inventory(config.tasks, &key)?, false)),
                )
                .await
            },
        )
        .route(
            Method::GET,
            "/api/ddns/tasks/{key}/saved/records/compare",
            "Compare saved and active DDNS record metadata",
            move |Path(key): Path<String>| async move {
                if !valid_key(&key) {
                    return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid item key"));
                }
                with_managed_config(
                    compare_records_store,
                    compare_records_worker,
                    move |_, _, config| {
                        let saved = saved_record_inventory(config.tasks, &key)?;
                        let active = {
                            let config = compare_records_config.blocking_read();
                            managed_record_inventory(&config.tasks, &key)?
                        };
                        Ok((compare_record_inventory(&saved, active.as_deref()), false))
                    },
                )
                .await
            },
        )
        .route(
            Method::DELETE,
            "/api/ddns/tasks/{key}",
            "Remove an unused DDNS task draft locally for the next restart",
            move |Path(key): Path<String>| async move {
                if !valid_key(&key) {
                    return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid item key"));
                }
                with_managed_config(
                    task_delete_store,
                    task_delete_worker,
                    move |store, raw, config| {
                        let changed =
                            stage_task_delete(store, raw, config, &key, &task_delete_config)?;
                        Ok((json!({"removed": 1}), changed))
                    },
                )
                .await
            },
        )
        .route(
            Method::GET,
            "/api/ddns/tasks/{key}/records",
            "List active DDNS record metadata without record values",
            move |Path(key): Path<String>| async move {
                let config = records_config.read().await;
                managed_record_inventory(&config.tasks, &key)?
                    .map(Json)
                    .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "item not found"))
            },
        )
        .upload_route(
            Method::POST,
            "/api/ddns/tasks/{key}/records",
            "Stage a disabled DDNS record for the next restart",
            8 * 1024,
            move |Path(key): Path<String>, ApiJson(draft): ApiJson<ManagedRecordDraft>| async move {
                if !valid_key(&key) {
                    return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid item key"));
                }
                with_managed_config(draft_store, draft_worker, move |store, raw, config| {
                    let (record_key, changed) =
                        stage_record_draft(store, raw, config, &key, draft)?;
                    Ok((json!({"key": record_key}), changed))
                })
                .await
            },
        )
        .upload_route(
            Method::PUT,
            "/api/ddns/tasks/{key}/credentials",
            "Stage replacement DNS credentials for the next restart",
            16 * 1024,
            move |Path(key): Path<String>, ApiJson(edit): ApiJson<ManagedCredentials>| async move {
                if !valid_key(&key) {
                    return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid item key"));
                }
                with_managed_config(credentials_store, credentials_worker, move |store, raw, config| {
                    let (index, task) = unique_managed_task(config.tasks, &key)?;
                    let changed = stage_credentials(store, raw, index, task, edit)?;
                    Ok((json!({"ok": true}), changed))
                }).await
            },
        )
        .upload_route(
            Method::PUT,
            "/api/ddns/tasks/{key}/records/{record}",
            "Stage a DDNS record replacement for the next restart",
            8 * 1024,
            move |Path((key, record_key)): Path<(String, String)>, ApiJson(draft): ApiJson<ManagedRecordDraft>| async move {
                if !valid_key(&key) || !valid_key(&record_key) || draft.key.is_some() {
                    return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid item key"));
                }
                with_managed_config(record_edit_store, record_edit_worker, move |store, raw, config| {
                    let changed = stage_record_edit(store, raw, config, &key, &record_key, draft)?;
                    Ok((json!({"ok": true}), changed))
                }).await
            },
        )
        .modeled_upload_route(
            Method::PUT,
            "/api/ddns/tasks/{key}/records/{record}/ttl",
            "Stage only the TTL of an unchanged saved DDNS record for the next restart",
            4096,
            RouteModels::default().request::<ManagedRecordTtlEdit>(),
            move |Path((key, record)): Path<(String, String)>,
                  ApiJson(edit): ApiJson<ManagedRecordTtlEdit>| async move {
                if !valid_key(&key) || !valid_key(&record) {
                    return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid item key"));
                }
                with_managed_config(record_ttl_store, record_ttl_worker, move |store, raw, config| {
                    let changed = stage_record_ttl(store, raw, config, &key, &record, edit)?;
                    Ok((json!({"ok": true}), changed))
                })
                .await
            },
        )
        .modeled_upload_route(
            Method::PUT,
            "/api/ddns/tasks/{key}/records/{record}/group",
            "Stage only the group of an unchanged saved DDNS record for the next restart",
            4096,
            RouteModels::default()
                .request::<ManagedRecordGroupEdit>()
                .error_response(
                    StatusCode::CONFLICT,
                    "The observed record metadata or saved DDNS configuration has changed",
                ),
            move |Path((key, record)): Path<(String, String)>,
                  ApiJson(edit): ApiJson<ManagedRecordGroupEdit>| async move {
                if !valid_key(&key) || !valid_key(&record) {
                    return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid item key"));
                }
                with_managed_config(record_group_store, record_group_worker, move |store, raw, config| {
                    let changed = stage_record_group(store, raw, config, &key, &record, edit)?;
                    Ok((json!({"ok": true}), changed))
                })
                .await
            },
        )
        .route(
            Method::GET,
            "/api/ddns/settings",
            "Get DDNS settings",
            move || {
                with_managed_config(read_store, read_worker, |_, _, config| {
                    Ok((config.settings, false))
                })
            },
        )
        .route(
            Method::GET,
            "/api/ddns/settings/compare",
            "Compare saved and active DDNS settings",
            move || {
                with_managed_config(
                    compare_settings_store,
                    compare_settings_worker,
                    move |_, _, config| {
                        let active = compare_settings_config.blocking_read().settings.clone();
                        let saved = config.settings;
                        Ok((
                            json!({
                                "active": {"enable": active.enable, "deleteRemote": active.delete_remote},
                                "saved": {"enable": saved.enable, "deleteRemote": saved.delete_remote},
                                "pendingChanges": {
                                    "enable": active.enable != saved.enable,
                                    "deleteRemote": active.delete_remote != saved.delete_remote,
                                },
                            }),
                            false,
                        ))
                    },
                )
            },
        )
        .route(
            Method::PUT,
            "/api/ddns/settings",
            "Save DDNS settings for the next restart",
            move |ApiJson(settings): ApiJson<Settings>| {
                with_managed_config(
                    settings_store,
                    settings_worker,
                    move |store, raw, config| {
                        let changed =
                            config.settings != settings && stage_settings(store, raw, &settings)?;
                        Ok((settings, changed))
                    },
                )
            },
        )
        .route(
            Method::PUT,
            "/api/ddns/tasks/{key}/enable",
            "Save DDNS task activation for the next restart",
            move |Path(key): Path<String>, ApiJson(Enable { enable }): ApiJson<Enable>| async move {
                if !valid_key(&key) {
                    return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid item key"));
                }
                with_managed_config(store, worker, move |store, raw, config| {
                    let changed = stage_task_enable(store, raw, config, &key, enable)?;
                    Ok((json!({"ok": true}), changed))
                })
                .await
            },
        )
        .upload_route(
            Method::PUT,
            "/api/ddns/tasks/{key}/timing",
            "Stage DDNS task timing for the next restart",
            1024,
            move |Path(key): Path<String>, ApiJson(edit): ApiJson<TaskTimingEdit>| async move {
                if !valid_key(&key) {
                    return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid item key"));
                }
                with_managed_config(timing_store, timing_worker, move |store, raw, config| {
                    let changed = stage_task_timing(store, raw, config, &key, edit)?;
                    Ok((json!({"ok": true}), changed))
                })
                .await
            },
        )
        .upload_route(
            Method::PUT,
            "/api/ddns/tasks/{key}/metadata",
            "Save a DDNS task name or remark for the next restart",
            8 * 1024,
            move |Path(key): Path<String>, ApiJson(metadata): ApiJson<TaskMetadata>| async move {
                if !valid_key(&key) {
                    return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid item key"));
                }
                with_managed_config(
                    metadata_store,
                    metadata_worker,
                    move |store, raw, config| {
                        let changed = stage_task_metadata(store, raw, config, &key, metadata)?;
                        Ok((json!({"ok": true}), changed))
                    },
                )
                .await
            },
        )
        .upload_route(
            Method::PUT,
            "/api/ddns/tasks/{key}/records-layout",
            "Save DDNS record order and groups for the next restart",
            512 * 1024,
            move |Path(key): Path<String>, ApiJson(layout): ApiJson<Layout>| async move {
                if !valid_key(&key) {
                    return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid item key"));
                }
                with_managed_config(layout_store, layout_worker, move |store, raw, config| {
                    let changed = stage_records_layout(store, raw, config, &key, layout)?;
                    Ok((json!({"ok": true}), changed))
                })
                .await
            },
        )
        .modeled_upload_route(
            Method::PUT,
            "/api/ddns/tasks/{key}/records/{record}/enable",
            "Save DDNS record activation for the next restart",
            4096,
            RouteModels::default()
                .request::<ManagedRecordEnableEdit>()
                .error_response(
                    StatusCode::CONFLICT,
                    "The observed record metadata or saved DDNS configuration has changed",
                ),
            move |Path(keys): Path<(String, String)>,
                  ApiJson(edit): ApiJson<ManagedRecordEnableEdit>| {
                managed_record_enable(record_store, record_worker, keys, edit.enable, edit.expected)
            },
        )
        .modeled_upload_route(
            Method::PUT,
            "/api/ddns/tasks/{key}/records/{record}/enable-conditional",
            "Stage only the activation of an unchanged saved DDNS record for the next restart",
            4096,
            RouteModels::default()
                .request::<ConditionalRecordEnableEdit>()
                .error_response(
                    StatusCode::CONFLICT,
                    "The observed record metadata or saved DDNS configuration has changed",
                ),
            move |Path(keys): Path<(String, String)>,
                  ApiJson(edit): ApiJson<ConditionalRecordEnableEdit>| {
                managed_record_enable(
                    conditional_record_store, conditional_record_worker, keys, edit.enable,
                    Some(edit.expected),
                )
            },
        )
        .route(
            Method::DELETE,
            "/api/ddns/tasks/{key}/records/{record}",
            "Remove a disabled DDNS record locally for the next restart",
            move |Path((key, record)): Path<(String, String)>| async move {
                if !valid_key(&key) || !valid_key(&record) {
                    return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid item key"));
                }
                with_managed_config(delete_store, delete_worker, move |store, raw, config| {
                    let changed =
                        stage_record_delete(store, raw, config, &key, &record, &delete_config)?;
                    Ok((json!({"removed": 1}), changed))
                })
                .await
            },
        )
        .route(
            Method::PUT,
            "/api/ddns/tasks-order",
            "Save DDNS task order for the next restart",
            move |ApiJson(Keys { keys }): ApiJson<Keys>| {
                with_managed_config(order_store, order_worker, move |store, raw, config| {
                    let changed = stage_task_order(store, raw, config, &keys)?;
                    Ok((json!({"ok": true}), changed))
                })
            },
        )
        .route(
            Method::PUT,
            "/api/ddns/tasks-group",
            "Change DDNS task groups",
            move |ApiJson(ManagedGroup { keys, group, expected }): ApiJson<ManagedGroup>| async move {
                if expected.is_some() && keys.len() != 1 {
                    return Err(ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "expected a single DDNS task key for a conditional group update",
                    ));
                }
                let keys = batch_keys(keys).map_err(|_| {
                    ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "expected between 1 and 500 valid keys",
                    )
                })?;
                let group = group.trim();
                if !valid_task_group(group) {
                    return Err(ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "invalid DDNS group name",
                    ));
                }
                if let Some(ExpectedTaskGroup::Fields { name, remark, group }) = &expected
                    && (!valid_task_name(name.trim())
                        || !valid_task_remark(remark.trim())
                        || !valid_task_group(group.trim()))
                {
                    return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid DDNS group expectation"));
                }
                let group = group.to_owned();
                with_managed_config(group_store, group_worker, move |store, raw, config| {
                    if expected.is_some() {
                        let _ = active_managed_task(&live.blocking_read().tasks, &keys[0])?;
                    }
                    let keys: HashSet<&str> = keys.iter().map(String::as_str).collect();
                    if stage_task_groups(store, raw, config, &keys, &group, expected.as_ref())? {
                        // Publish display metadata after the durable write, even if
                        // the client disconnects. Never signal schedule reconciliation.
                        for task in &mut live.blocking_write().tasks {
                            if keys.contains(task.key.as_str()) {
                                task.group.clone_from(&group);
                            }
                        }
                    }
                    Ok((json!({"ok": true}), false))
                })
                .await
            },
        )
        .route(
            Method::GET,
            "/api/ddns/providers",
            "List DNS providers",
            providers_list,
        )
        .route(
            Method::GET,
            "/api/ddns/defaults",
            "Get default DDNS options",
            defaults,
        )
}

#[derive(PartialEq, Eq, Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ManagedRecord {
    key: String,
    enable: bool,
    zone: String,
    sub: String,
    typ: RecordType,
    ttl: u32,
    group: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ManagedRecordTtlEdit {
    /// The record metadata returned by the saved records endpoint.
    expected: ManagedRecord,
    /// TTL in seconds. Zero retains the provider default.
    ttl: u32,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ManagedRecordGroupEdit {
    /// The record metadata returned by the saved records endpoint.
    expected: ManagedRecord,
    /// The group name. An empty string clears it.
    #[schemars(length(max = 64))]
    group: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ManagedRecordEnableEdit {
    enable: bool,
    /// The record metadata returned by the saved records endpoint.
    #[serde(default, deserialize_with = "metadata_value")]
    #[schemars(with = "ManagedRecord")]
    expected: Option<ManagedRecord>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ConditionalRecordEnableEdit {
    enable: bool,
    /// The record metadata returned by the saved records endpoint.
    expected: ManagedRecord,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagedTaskDraft {
    key: Option<String>,
    name: String,
    provider: String,
    #[serde(default)]
    group: String,
    #[serde(default)]
    remark: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ManagedCredentials {
    provider: String,
    credentials: Credentials,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ManagedRecordDraft {
    key: Option<String>,
    zone: String,
    sub: String,
    typ: RecordType,
    value: String,
    ttl: u32,
    line: String,
    remark: String,
    group: String,
}

const SAVED_TASK_SEARCH_MAX_CHARS: usize = 64;
// Room for a percent-encoded search of 64 four-byte characters and paging.
const SAVED_TASK_QUERY_MAX_BYTES: usize = 1024;
const SAVED_TASK_PAGE_DEFAULT: u16 = 50;
const SAVED_TASK_PAGE_MAX: u16 = 100;

#[derive(Default, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct SavedTasksPage {
    /// Zero-based position in the filtered list.
    offset: u32,
    /// Maximum items per page. Defaults to 50 when omitted.
    #[schemars(range(min = 1, max = 100))]
    limit: Option<u16>,
    /// Match the task key, name, provider or group. Surrounding whitespace is
    /// ignored, ASCII matching is case-insensitive, and control characters are invalid.
    #[schemars(length(max = 64))]
    q: String,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct SavedTaskSummary<'a> {
    key: &'a str,
    name: &'a str,
    provider: &'a str,
    group: &'a str,
    remark: &'a str,
    enable: bool,
    record_count: usize,
    interval: u32,
    force_interval: u32,
    http_timeout: u32,
    records_reference_stun: Option<bool>,
}

// Limit work per response, charging one unit per record as well as each
// template byte examined. A skipped template cannot prove absence.
const STUN_REFERENCE_SCAN_BUDGET: usize = 1024 * 1024;

fn records_reference_stun(records: &[Record], budget: &mut usize) -> Option<bool> {
    if records.len() > limits::RECORDS_MAX {
        return None;
    }
    let mut complete = true;
    for record in records {
        *budget = budget.checked_sub(1)?;
        if let Some(remaining) = budget.checked_sub(record.value.len()) {
            *budget = remaining;
            if crate::vars::references_stun_mapping(&record.value) {
                return Some(true);
            }
        } else {
            complete = false;
        }
    }
    complete.then_some(false)
}

fn project_saved_task(task: &Task) -> Option<SavedTaskSummary<'_>> {
    let key = task.key.trim();
    let name = task.name.trim();
    let provider = task.provider.trim();
    let group = task.group.trim();
    let remark = task.remark.trim();
    if !valid_key(key)
        || name.len() > 4 * limits::NAME_MAX_CHARS
        || !valid_task_name(name)
        || remark.len() > 4 * limits::REMARK_FIELD_MAX_CHARS
        || !valid_task_remark(remark)
        || group.len() > 4 * limits::GROUP_MAX_CHARS
        || group.chars().count() > limits::GROUP_MAX_CHARS
        || group.chars().any(char::is_control)
        || !fg_dns::ALL_NAMES.contains(&provider)
    {
        return None;
    }
    // Report stored timing options, including zero for automatic defaults.
    Some(SavedTaskSummary {
        key,
        name,
        provider,
        group,
        remark,
        enable: task.enable,
        record_count: task.records.len(),
        interval: task.interval,
        force_interval: task.force_interval,
        http_timeout: task.http_timeout,
        records_reference_stun: None,
    })
}

fn saved_task_summary(tasks: Vec<Task>, key: &str) -> Result<Value, ApiError> {
    let (_, task) = unique_managed_task(tasks, key)?;
    let mut summary = checked_saved_task_summary(&task)?;
    let mut budget = STUN_REFERENCE_SCAN_BUDGET;
    summary.records_reference_stun = records_reference_stun(&task.records, &mut budget);
    Ok(json!(summary))
}

fn checked_saved_task_summary(task: &Task) -> Result<SavedTaskSummary<'_>, ApiError> {
    project_saved_task(task)
        .ok_or_else(|| ApiError::new(StatusCode::CONFLICT, "invalid DDNS task metadata"))
}

fn compare_task_metadata(saved: &Task, active: Option<&Task>) -> Result<Value, ApiError> {
    let saved = checked_saved_task_summary(saved)?;
    let Some(active) = active else {
        return Ok(json!({"activeTask": false, "pendingChanges": null}));
    };
    let active = checked_saved_task_summary(active)?;
    let (saved_interval, saved_timeout) =
        validate::normalized_task_timing(saved.interval, saved.http_timeout);
    let (active_interval, active_timeout) =
        validate::normalized_task_timing(active.interval, active.http_timeout);
    Ok(json!({
        "activeTask": true,
        "pendingChanges": {
            "name": saved.name != active.name,
            "provider": saved.provider != active.provider,
            "group": saved.group != active.group,
            "remark": saved.remark != active.remark,
            "enable": saved.enable != active.enable,
            "interval": saved_interval != active_interval,
            "forceInterval": saved.force_interval != active.force_interval,
            "httpTimeout": saved_timeout != active_timeout,
            "recordCount": saved.record_count != active.record_count,
        },
    }))
}

fn saved_tasks_page(tasks: &[Task], offset: u32, limit: u16, query: &str) -> Value {
    let mut unique = HashMap::new();
    for task in tasks {
        let key = task.key.trim();
        if valid_key(key) {
            unique
                .entry(key)
                .and_modify(|unique| *unique = false)
                .or_insert(true);
        }
    }

    let mut total = 0;
    let mut omitted = 0;
    let mut items = Vec::with_capacity(usize::from(limit).min(tasks.len()));
    let mut stun_budget = STUN_REFERENCE_SCAN_BUDGET;
    for task in tasks {
        if unique.get(task.key.trim()) == Some(&true)
            && let Some(mut summary) = project_saved_task(task)
        {
            if !query.is_empty()
                && ![summary.key, summary.name, summary.provider, summary.group]
                    .iter()
                    .any(|field| {
                        field
                            .as_bytes()
                            .windows(query.len())
                            .any(|window| window.eq_ignore_ascii_case(query.as_bytes()))
                    })
            {
                continue;
            }
            if total >= offset as usize && items.len() < usize::from(limit) {
                summary.records_reference_stun =
                    records_reference_stun(&task.records, &mut stun_budget);
                items.push(summary);
            }
            total += 1;
        } else {
            omitted += 1;
        }
    }
    json!({
        "items": items,
        "offset": offset,
        "limit": limit,
        "total": total,
        "omitted": omitted,
    })
}

fn saved_record_inventory(tasks: Vec<Task>, key: &str) -> Result<Vec<ManagedRecord>, ApiError> {
    let (_, task) = unique_managed_task(tasks, key)?;
    redacted_record_inventory(&task.records, true)
}

fn managed_record_inventory(
    tasks: &[Task],
    key: &str,
) -> Result<Option<Vec<ManagedRecord>>, ApiError> {
    if !valid_key(key) {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid item key"));
    }
    active_managed_task(tasks, key)?
        .map(|task| redacted_record_inventory(&task.records, false))
        .transpose()
}

fn active_managed_task<'a>(tasks: &'a [Task], key: &str) -> Result<Option<&'a Task>, ApiError> {
    let mut matching = tasks.iter().filter(|task| task.key == key);
    let task = matching.next();
    if matching.next().is_some() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "ambiguous DDNS task key",
        ));
    }
    Ok(task)
}

fn compare_record_inventory(saved: &[ManagedRecord], active: Option<&[ManagedRecord]>) -> Value {
    let active_task = active.is_some();
    let active = active.unwrap_or_default();
    let active_by_key: HashMap<_, _> = active
        .iter()
        .map(|record| (record.key.as_str(), record))
        .collect();
    let saved_keys: HashSet<_> = saved.iter().map(|record| record.key.as_str()).collect();

    let mut added = Vec::new();
    let mut changed = Vec::new();
    for record in saved {
        let key = record.key.as_str();
        match active_by_key.get(key) {
            None => added.push(key),
            Some(active) if *active != record => changed.push(key),
            Some(_) => {}
        }
    }
    let removed: Vec<_> = active
        .iter()
        .map(|record| record.key.as_str())
        .filter(|key| !saved_keys.contains(key))
        .collect();
    let order_changed = !saved
        .iter()
        .map(|record| record.key.as_str())
        .filter(|key| active_by_key.contains_key(key))
        .eq(active
            .iter()
            .map(|record| record.key.as_str())
            .filter(|key| saved_keys.contains(key)));
    json!({
        "activeTask": active_task,
        "added": added,
        "removed": removed,
        "changed": changed,
        "orderChanged": order_changed,
    })
}

fn redacted_record_inventory(
    configured: &[Record],
    normalize_saved: bool,
) -> Result<Vec<ManagedRecord>, ApiError> {
    if configured.len() > limits::RECORDS_MAX {
        return Err(ApiError::new(StatusCode::CONFLICT, "too many DDNS records"));
    }

    let mut seen = HashSet::with_capacity(configured.len());
    let mut records = Vec::with_capacity(configured.len());
    for record in configured {
        let (key, zone, sub, group) = if normalize_saved {
            // Match the runtime display without copying non-display fields.
            (
                record.key.trim(),
                record.zone.trim().trim_end_matches('.'),
                record.sub.trim().trim_end_matches('.').trim(),
                record.group.trim(),
            )
        } else {
            (
                record.key.as_str(),
                record.zone.as_str(),
                record.sub.as_str(),
                record.group.as_str(),
            )
        };
        // Saved files may retain invalid records so the task can be inspected.
        // Bound the inventory separately and only expose addressable keys.
        if !valid_key(key)
            || !seen.insert(key)
            || zone.len() > 253
            || zone.chars().any(char::is_control)
            || sub.len() > 253
            || sub.chars().any(char::is_control)
            || group.len() > 4 * limits::GROUP_MAX_CHARS
            || group.chars().count() > limits::GROUP_MAX_CHARS
            || group.chars().any(char::is_control)
        {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "invalid DDNS record metadata",
            ));
        }
        records.push(ManagedRecord {
            key: key.to_owned(),
            enable: record.enable,
            zone: zone.to_owned(),
            sub: if normalize_saved {
                crate::remote::normalized_sub(sub)
            } else {
                sub.to_owned()
            },
            typ: record.typ,
            ttl: record.ttl,
            group: group.to_owned(),
        });
    }
    Ok(records)
}

/// Runs a bounded configuration transaction returning its response and
/// whether a restart is needed.
async fn with_managed_config<T: Send + 'static>(
    store: Arc<ConfigStore>,
    worker: Arc<Semaphore>,
    apply: impl FnOnce(&ConfigStore, &[u8], FileConfig) -> Result<(T, bool), ApiError> + Send + 'static,
) -> Result<(HeaderMap, Json<T>), ApiError> {
    let permit = worker.try_acquire_owned().map_err(|_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "DDNS configuration worker is busy",
        )
    })?;
    let (value, restart) = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let raw = store
            .load_raw(crate::CONFIG_NAME)
            .map_err(|_| config_error())?
            .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "DDNS configuration is missing"))?;
        let config = serde_json::from_slice(&raw).map_err(|_| config_error())?;
        apply(&store, &raw, config)
    })
    .await
    .map_err(|_| config_error())??;

    let mut headers = HeaderMap::new();
    if restart {
        headers.insert(
            "x-ferrumgate-activation",
            HeaderValue::from_static("restart"),
        );
    }
    Ok((headers, Json(value)))
}

fn stage_settings(store: &ConfigStore, raw: &[u8], settings: &Settings) -> Result<bool, ApiError> {
    update_managed_document(store, raw, |document| {
        document.insert("settings".to_owned(), json!(settings));
        Ok(())
    })
}

fn stage_task_draft(
    store: &ConfigStore,
    raw: &[u8],
    config: FileConfig,
    draft: ManagedTaskDraft,
) -> Result<(String, bool), ApiError> {
    let name = draft.name.trim();
    let provider = draft.provider.trim();
    let group = draft.group.trim();
    let remark = draft.remark.trim();
    if !valid_task_name(name)
        || !valid_task_remark(remark)
        || group.chars().count() > limits::GROUP_MAX_CHARS
        || group.chars().any(char::is_control)
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid DDNS task draft metadata",
        ));
    }
    if !fg_dns::ALL_NAMES.contains(&provider) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "unknown DDNS provider",
        ));
    }
    let key = match draft.key {
        Some(key) if valid_key(&key) => key,
        Some(_) => return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid item key")),
        None => (0..8)
            .map(|_| crate::model::new_key())
            .find(|key| {
                config
                    .tasks
                    .iter()
                    .all(|task| task.key.trim() != key.as_str())
            })
            .ok_or_else(config_error)?,
    };
    let entry = json!({
        "key": key, "enable": false, "name": name, "provider": provider,
        "group": group, "remark": remark,
    });
    let mut matching = config
        .tasks
        .iter()
        .filter(|task| task.key.trim() == key.as_str());
    if let Some(existing) = matching.next() {
        let requested: Task = serde_json::from_value(entry).map_err(|_| config_error())?;
        if matching.next().is_none() && *existing == requested {
            return Ok((key, false));
        }
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "DDNS task key already exists",
        ));
    }
    let changed = update_managed_document(store, raw, |document| {
        document
            .entry("tasks")
            .or_insert_with(|| Value::Array(Vec::new()))
            .as_array_mut()
            .ok_or_else(config_error)?
            .push(entry);
        Ok(())
    })?;
    Ok((key, changed))
}

fn valid_task_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().count() <= limits::NAME_MAX_CHARS
        && !name.chars().any(char::is_control)
}

fn stage_task_delete(
    store: &ConfigStore,
    raw: &[u8],
    config: FileConfig,
    key: &str,
    live: &RwLock<FileConfig>,
) -> Result<bool, ApiError> {
    let (index, saved) = unique_managed_task(config.tasks, key)?;
    let unavailable = || {
        ApiError::new(
            StatusCode::CONFLICT,
            "only unused disabled DDNS task drafts can be removed",
        )
    };
    if saved.enable {
        return Err(unavailable());
    }
    {
        let active = live.blocking_read();
        let mut matching = active.tasks.iter().filter(|task| task.key.trim() == key);
        if let Some(task) = matching.next()
            && (matching.next().is_some() || !active_task_is_draft(task))
        {
            return Err(unavailable());
        }
    }
    update_managed_document(store, raw, |document| {
        let tasks = document
            .get_mut("tasks")
            .and_then(Value::as_array_mut)
            .ok_or_else(config_error)?;
        let task = tasks
            .get(index)
            .and_then(Value::as_object)
            .ok_or_else(config_error)?;
        // The managed create endpoint writes this sparse shape. The parsed
        // model alone cannot distinguish omitted fields from explicit defaults.
        if task.keys().any(|field| {
            !matches!(
                field.as_str(),
                "key" | "name" | "provider" | "group" | "remark" | "enable"
            )
        }) {
            return Err(unavailable());
        }
        tasks.remove(index);
        Ok(())
    })
}

fn active_task_is_draft(task: &Task) -> bool {
    // Startup normalizes the sparse draft's timing defaults. Preserve the
    // display fields while comparing every other field to a normalized draft.
    let draft = Task {
        key: task.key.clone(),
        name: task.name.clone(),
        provider: task.provider.clone(),
        group: task.group.clone(),
        remark: task.remark.clone(),
        ..Task::default()
    };
    let normalized = validate::normalize(FileConfig {
        tasks: vec![draft],
        ..FileConfig::default()
    });
    normalized.tasks.first() == Some(task)
}

fn valid_task_remark(remark: &str) -> bool {
    remark.chars().count() <= limits::REMARK_FIELD_MAX_CHARS
        && !remark.chars().any(char::is_control)
}

fn stage_task_enable(
    store: &ConfigStore,
    raw: &[u8],
    config: FileConfig,
    key: &str,
    enable: bool,
) -> Result<bool, ApiError> {
    let (index, mut task) = unique_managed_task(config.tasks, key)?;
    if task.enable == enable {
        return Ok(false);
    }
    if enable {
        task.enable = true;
        validate_staged_task(config.settings, task)?;
    }

    save_task_enable(store, raw, index, enable)
}

fn save_task_enable(
    store: &ConfigStore,
    raw: &[u8],
    index: usize,
    enable: bool,
) -> Result<bool, ApiError> {
    update_managed_document(store, raw, |document| {
        let entry = document
            .get_mut("tasks")
            .and_then(|tasks| tasks.get_mut(index))
            .and_then(Value::as_object_mut)
            .ok_or_else(config_error)?;
        entry.insert("enable".to_owned(), Value::from(enable));
        Ok(())
    })
}

async fn managed_record_enable(
    store: Arc<ConfigStore>,
    worker: Arc<Semaphore>,
    (key, record): (String, String),
    enable: bool,
    expected: Option<ManagedRecord>,
) -> Result<(HeaderMap, Json<Value>), ApiError> {
    if !valid_key(&key) || !valid_key(&record) {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid item key"));
    }
    with_managed_config(store, worker, move |store, raw, config| {
        let changed =
            stage_record_enable(store, raw, config, &key, &record, enable, expected.as_ref())?;
        Ok((json!({"ok": true}), changed))
    })
    .await
}

fn stage_record_enable(
    store: &ConfigStore,
    raw: &[u8],
    config: FileConfig,
    key: &str,
    record_key: &str,
    enable: bool,
    expected: Option<&ManagedRecord>,
) -> Result<bool, ApiError> {
    let (task_index, mut task) = unique_managed_task(config.tasks, key)?;
    let record_index = unique_managed_record_index(&task.records, record_key)?;
    let record = &mut task.records[record_index];
    if let Some(expected) = expected {
        check_saved_record_metadata(record, expected)?;
    }
    if record.enable == enable {
        return Ok(false);
    }
    if enable {
        record.enable = true;
        validate_staged_task(config.settings, task)?;
    }
    update_managed_record_field(
        store,
        raw,
        task_index,
        record_index,
        "enable",
        enable.into(),
    )
}

fn stage_record_ttl(
    store: &ConfigStore,
    raw: &[u8],
    config: FileConfig,
    task_key: &str,
    record_key: &str,
    edit: ManagedRecordTtlEdit,
) -> Result<bool, ApiError> {
    let (task_index, task) = unique_managed_task(config.tasks, task_key)?;
    let record_index = unique_managed_record_index(&task.records, record_key)?;
    let record = &task.records[record_index];
    check_saved_record_metadata(record, &edit.expected)?;
    if record.ttl == edit.ttl {
        return Ok(false);
    }
    update_managed_record_field(store, raw, task_index, record_index, "ttl", edit.ttl.into())
}

fn stage_record_group(
    store: &ConfigStore,
    raw: &[u8],
    config: FileConfig,
    task_key: &str,
    record_key: &str,
    edit: ManagedRecordGroupEdit,
) -> Result<bool, ApiError> {
    if !valid_task_group(&edit.group) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid DDNS record group name",
        ));
    }
    let group = edit.group.trim();
    let (task_index, task) = unique_managed_task(config.tasks, task_key)?;
    let record_index = unique_managed_record_index(&task.records, record_key)?;
    let record = &task.records[record_index];
    check_saved_record_metadata(record, &edit.expected)?;
    if record.group.trim() == group {
        return Ok(false);
    }
    update_managed_record_field(store, raw, task_index, record_index, "group", group.into())
}

fn update_managed_record_field(
    store: &ConfigStore,
    raw: &[u8],
    task_index: usize,
    record_index: usize,
    field: &str,
    value: Value,
) -> Result<bool, ApiError> {
    update_managed_document(store, raw, |document| {
        let entry = document
            .get_mut("tasks")
            .and_then(|tasks| tasks.get_mut(task_index))
            .and_then(|task| task.get_mut("records"))
            .and_then(|records| records.get_mut(record_index))
            .and_then(Value::as_object_mut)
            .ok_or_else(config_error)?;
        entry.insert(field.to_owned(), value);
        Ok(())
    })
}

fn check_saved_record_metadata(record: &Record, expected: &ManagedRecord) -> Result<(), ApiError> {
    let current = redacted_record_inventory(std::slice::from_ref(record), true)?;
    if current.first() == Some(expected) {
        Ok(())
    } else {
        Err(ApiError::new(
            StatusCode::CONFLICT,
            "DDNS record metadata changed; read the saved record again",
        ))
    }
}

fn stage_record_delete(
    store: &ConfigStore,
    raw: &[u8],
    config: FileConfig,
    key: &str,
    record_key: &str,
    live: &RwLock<FileConfig>,
) -> Result<bool, ApiError> {
    let (task_index, task) = unique_managed_task(config.tasks, key)?;
    let record_index = unique_managed_record_index(&task.records, record_key)?;
    if task.records[record_index].enable
        || live
            .blocking_read()
            .tasks
            .iter()
            .filter(|task| task.key.trim() == key)
            .flat_map(|task| &task.records)
            .any(|record| record.key.trim() == record_key && record.enable)
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "DDNS record must be disabled in saved and active configuration",
        ));
    }
    update_managed_document(store, raw, |document| {
        let records = document
            .get_mut("tasks")
            .and_then(|tasks| tasks.get_mut(task_index))
            .and_then(|task| task.get_mut("records"))
            .and_then(Value::as_array_mut)
            .filter(|records| record_index < records.len())
            .ok_or_else(config_error)?;
        records.remove(record_index);
        Ok(())
    })
}

fn unique_managed_record_index(records: &[Record], key: &str) -> Result<usize, ApiError> {
    let mut matching = records
        .iter()
        .enumerate()
        .filter(|(_, record)| record.key.trim() == key);
    let (index, _) = matching
        .next()
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "record not found"))?;
    if matching.next().is_some() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "ambiguous DDNS record key",
        ));
    }
    Ok(index)
}

fn validate_staged_task(settings: Settings, task: Task) -> Result<(), ApiError> {
    let candidate = validate::normalize(FileConfig {
        settings,
        tasks: vec![task],
    });
    if !validate::validate(&candidate).is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid DDNS task configuration",
        ));
    }
    Ok(())
}

fn stage_credentials(
    store: &ConfigStore,
    raw: &[u8],
    index: usize,
    task: Task,
    edit: ManagedCredentials,
) -> Result<bool, ApiError> {
    let provider = task.provider.trim();
    if provider != edit.provider {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "DDNS task provider changed",
        ));
    }
    let mut credentials = edit.credentials;
    if remote::meta_for(provider).is_none()
        || credentials.extra.len() > 32
        || [&credentials.id, &credentials.secret]
            .into_iter()
            .chain(credentials.extra.keys())
            .chain(credentials.extra.values())
            .any(|value| {
                value.trim() == validate::SECRET_MASK
                    || value.len() > 4096
                    || value.chars().any(char::is_control)
            })
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid DNS credentials",
        ));
    }
    validate::normalize_credentials(&mut credentials);
    if task.credentials == credentials {
        return Ok(false);
    }
    // Validate provider requirements even for a disabled task draft.
    if !validate::credentials_valid(provider, &credentials) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid DNS credentials",
        ));
    }
    let credentials = serde_json::to_value(credentials).map_err(|_| config_error())?;
    update_managed_document(store, raw, |document| {
        let task = document
            .get_mut("tasks")
            .and_then(|tasks| tasks.get_mut(index))
            .and_then(Value::as_object_mut)
            .ok_or_else(config_error)?;
        task.insert("credentials".into(), credentials);
        Ok(())
    })
}

fn stage_record_edit(
    store: &ConfigStore,
    raw: &[u8],
    config: FileConfig,
    task_key: &str,
    key: &str,
    draft: ManagedRecordDraft,
) -> Result<bool, ApiError> {
    let (task_index, mut task) = unique_managed_task(config.tasks, task_key)?;
    let index = unique_managed_record_index(&task.records, key)?;
    let original = &task.records[index];
    let record = normalize_managed_record(original.key.clone(), original.enable, draft)?;
    if validate::normalize_record(original) == record {
        return Ok(false);
    }
    let value = serde_json::to_value(&record).map_err(|_| config_error())?;
    task.records[index] = record;
    validate_staged_task(config.settings, task)?;
    update_managed_document(store, raw, |document| {
        let entry = document
            .get_mut("tasks")
            .and_then(|tasks| tasks.get_mut(task_index))
            .and_then(|task| task.get_mut("records"))
            .and_then(|records| records.get_mut(index))
            .ok_or_else(config_error)?;
        *entry = value;
        Ok(())
    })
}

fn normalize_managed_record(
    key: String,
    enable: bool,
    draft: ManagedRecordDraft,
) -> Result<Record, ApiError> {
    let record = validate::normalize_record(&Record {
        key,
        enable,
        zone: draft.zone,
        sub: draft.sub,
        typ: draft.typ,
        value: draft.value,
        ttl: draft.ttl,
        line: draft.line,
        remark: draft.remark,
        group: draft.group,
    });
    if record.zone.len() > 253
        || record.sub.len() > 253
        || record.group.chars().count() > limits::GROUP_MAX_CHARS
        || record.remark.chars().count() > limits::REMARK_FIELD_MAX_CHARS
        || [
            &record.zone,
            &record.sub,
            &record.line,
            &record.remark,
            &record.group,
        ]
        .iter()
        .any(|field| field.chars().any(char::is_control))
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid DDNS record metadata",
        ));
    }

    Ok(record)
}

fn stage_record_draft(
    store: &ConfigStore,
    raw: &[u8],
    config: FileConfig,
    task_key: &str,
    mut draft: ManagedRecordDraft,
) -> Result<(String, bool), ApiError> {
    let (task_index, mut task) = unique_managed_task(config.tasks, task_key)?;
    let key = match draft.key.take() {
        Some(key) if valid_key(&key) => key,
        Some(_) => return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid record key")),
        None => (0..8)
            .map(|_| crate::model::new_key())
            .find(|key| {
                task.records
                    .iter()
                    .all(|record| record.key.trim() != key.as_str())
            })
            .ok_or_else(config_error)?,
    };
    let record = normalize_managed_record(key.clone(), false, draft)?;

    let mut matching = task
        .records
        .iter()
        .filter(|entry| entry.key.trim() == key.as_str());
    if let Some(existing) = matching.next() {
        if matching.next().is_none() && validate::normalize_record(existing) == record {
            return Ok((key, false));
        }
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "DDNS record key already exists",
        ));
    }
    if task.records.len() >= limits::RECORDS_MAX {
        return Err(ApiError::new(StatusCode::CONFLICT, "too many DDNS records"));
    }
    let entry = serde_json::to_value(&record).map_err(|_| config_error())?;
    task.records.push(record);
    validate_staged_task(config.settings, task)?;
    let changed = update_managed_document(store, raw, |document| {
        let task = document
            .get_mut("tasks")
            .and_then(|tasks| tasks.get_mut(task_index))
            .and_then(Value::as_object_mut)
            .ok_or_else(config_error)?;
        task.entry("records")
            .or_insert_with(|| Value::Array(Vec::new()))
            .as_array_mut()
            .ok_or_else(config_error)?
            .push(entry);
        Ok(())
    })?;
    Ok((key, changed))
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TaskTiming {
    interval: u32,
    force_interval: u32,
    http_timeout: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskTimingEdit {
    expected: TaskTiming,
    timing: TaskTiming,
}

fn stage_task_timing(
    store: &ConfigStore,
    raw: &[u8],
    config: FileConfig,
    key: &str,
    edit: TaskTimingEdit,
) -> Result<bool, ApiError> {
    let timing = edit.timing;
    if timing.interval != 0 && timing.interval < limits::INTERVAL_MIN
        || timing.force_interval != 0 && timing.force_interval < limits::INTERVAL_MIN
        || timing.http_timeout > limits::HTTP_TIMEOUT_MAX
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid DDNS task timing",
        ));
    }
    let (index, task) = unique_managed_task(config.tasks, key)?;
    let current = TaskTiming {
        interval: task.interval,
        force_interval: task.force_interval,
        http_timeout: task.http_timeout,
    };
    if timing == current {
        return Ok(false);
    }
    if edit.expected != current {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "DDNS task timing changed; read the saved task again",
        ));
    }
    let Value::Object(timing) = serde_json::to_value(timing).map_err(|_| config_error())? else {
        return Err(config_error());
    };
    update_managed_document(store, raw, |document| {
        let entry = document
            .get_mut("tasks")
            .and_then(|tasks| tasks.get_mut(index))
            .and_then(Value::as_object_mut)
            .ok_or_else(config_error)?;
        entry.extend(timing);
        Ok(())
    })
}

fn stage_task_metadata(
    store: &ConfigStore,
    raw: &[u8],
    config: FileConfig,
    key: &str,
    metadata: TaskMetadata,
) -> Result<bool, ApiError> {
    let name = metadata.name.as_deref().map(str::trim);
    let remark = metadata.remark.as_deref().map(str::trim);
    let expected = metadata
        .expected
        .as_ref()
        .map(|ExpectedTaskMetadata::Fields { name, remark }| (name.trim(), remark.trim()));
    if name.is_none() && remark.is_none() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "expected a DDNS task name or remark",
        ));
    }
    if name.is_some_and(|name| !valid_task_name(name))
        || remark.is_some_and(|remark| !valid_task_remark(remark))
        || expected
            .is_some_and(|(name, remark)| !valid_task_name(name) || !valid_task_remark(remark))
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid DDNS task name or remark",
        ));
    }
    let (index, task) = unique_managed_task(config.tasks, key)?;
    if expected
        .is_some_and(|(name, remark)| task.name.trim() != name || task.remark.trim() != remark)
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "DDNS task metadata changed; read the saved task again",
        ));
    }
    if name.is_none_or(|name| task.name.trim() == name)
        && remark.is_none_or(|remark| task.remark.trim() == remark)
    {
        return Ok(false);
    }
    update_managed_document(store, raw, |document| {
        let entry = document
            .get_mut("tasks")
            .and_then(|tasks| tasks.get_mut(index))
            .and_then(Value::as_object_mut)
            .ok_or_else(config_error)?;
        if let Some(name) = name {
            entry.insert("name".to_owned(), Value::from(name));
        }
        if let Some(remark) = remark {
            entry.insert("remark".to_owned(), Value::from(remark));
        }
        Ok(())
    })
}

fn stage_records_layout(
    store: &ConfigStore,
    raw: &[u8],
    config: FileConfig,
    key: &str,
    Layout { keys, groups }: Layout,
) -> Result<bool, ApiError> {
    let (task_index, task) = unique_managed_task(config.tasks, key)?;
    if keys.len() != task.records.len()
        || keys.len() > limits::RECORDS_MAX
        || keys.iter().any(String::is_empty)
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "layout must include every valid record once",
        ));
    }
    let indices = find_record_indices(task.records.iter().map(|record| record.key.trim()), &keys)
        .ok_or_else(|| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "layout contains an unknown or duplicate record key",
        )
    })?;
    let mut groups = groups.unwrap_or_default();
    let mut changed_groups = Vec::new();
    for (key, &index) in keys.iter().zip(&indices) {
        if let Some(group) = groups.remove(key) {
            let group = group.trim();
            if group.chars().count() > limits::GROUP_MAX_CHARS
                || group.chars().any(char::is_control)
            {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid DDNS record group name",
                ));
            }
            if task.records[index].group.trim() != group {
                changed_groups.push((index, group.to_owned()));
            }
        }
    }
    if !groups.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "layout contains a group for an unknown record",
        ));
    }
    if changed_groups.is_empty() && indices.iter().copied().eq(0..indices.len()) {
        return Ok(false);
    }

    update_managed_document(store, raw, |document| {
        let records = document
            .get_mut("tasks")
            .and_then(|tasks| tasks.get_mut(task_index))
            .and_then(|task| task.get_mut("records"))
            .and_then(Value::as_array_mut)
            .ok_or_else(config_error)?;
        for (index, group) in changed_groups {
            records[index]
                .as_object_mut()
                .ok_or_else(config_error)?
                .insert("group".to_owned(), Value::from(group));
        }
        reorder(records, indices);
        Ok(())
    })
}

fn unique_managed_task(tasks: Vec<Task>, key: &str) -> Result<(usize, Task), ApiError> {
    // Match the key shown by the normalized runtime inventory.
    let mut matching = tasks
        .into_iter()
        .enumerate()
        .filter(|(_, task)| task.key.trim() == key);
    let found = matching
        .next()
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "item not found"))?;
    if matching.next().is_some() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "ambiguous DDNS task key",
        ));
    }
    Ok(found)
}

fn stage_task_groups(
    store: &ConfigStore,
    raw: &[u8],
    config: FileConfig,
    keys: &HashSet<&str>,
    group: &str,
    expected: Option<&ExpectedTaskGroup>,
) -> Result<bool, ApiError> {
    let mut remaining = keys.clone();
    let mut changed = Vec::new();
    for (index, task) in config.tasks.into_iter().enumerate() {
        let key = task.key.trim();
        if keys.contains(key) {
            if !remaining.remove(key) {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "ambiguous DDNS task key",
                ));
            }
            if let Some(ExpectedTaskGroup::Fields {
                name,
                remark,
                group,
            }) = expected
                && (task.name.trim() != name.trim()
                    || task.remark.trim() != remark.trim()
                    || task.group.trim() != group.trim())
            {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "DDNS task metadata changed; read the saved task again",
                ));
            }
            if task.group.trim() != group {
                changed.push(index);
            }
        }
    }
    if !remaining.is_empty() {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "item not found"));
    }
    if changed.is_empty() {
        return Ok(false);
    }
    update_managed_document(store, raw, |document| {
        let tasks = document
            .get_mut("tasks")
            .and_then(Value::as_array_mut)
            .ok_or_else(config_error)?;
        for index in changed {
            let task = tasks
                .get_mut(index)
                .and_then(Value::as_object_mut)
                .ok_or_else(config_error)?;
            task.insert("group".to_owned(), Value::from(group));
        }
        Ok(())
    })
}

fn valid_task_group(group: &str) -> bool {
    group.chars().count() <= limits::GROUP_MAX_CHARS && !group.chars().any(char::is_control)
}

fn stage_task_order(
    store: &ConfigStore,
    raw: &[u8],
    config: FileConfig,
    keys: &[String],
) -> Result<bool, ApiError> {
    if keys.len() != config.tasks.len() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "order must include every item once",
        ));
    }
    let indices = find_indices(&config.tasks, keys).ok_or_else(|| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "order contains an unknown or duplicate key",
        )
    })?;
    if indices.iter().copied().eq(0..indices.len()) {
        return Ok(false);
    }
    update_managed_document(store, raw, |document| {
        let tasks = document
            .get_mut("tasks")
            .and_then(Value::as_array_mut)
            .ok_or_else(config_error)?;
        reorder(tasks, indices);
        Ok(())
    })
}

fn update_managed_document(
    store: &ConfigStore,
    raw: &[u8],
    update: impl FnOnce(&mut serde_json::Map<String, Value>) -> Result<(), ApiError>,
) -> Result<bool, ApiError> {
    // Keep unrelated task JSON fields unchanged when serializing.
    let mut document: serde_json::Map<String, Value> =
        serde_json::from_slice(raw).map_err(|_| config_error())?;
    update(&mut document)?;
    store
        .save_if_unchanged(crate::CONFIG_NAME, Some(raw), &document)
        .map_err(|_| config_error())?
        .map(|saved| saved.changed)
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::CONFLICT,
                "DDNS configuration changed; read it and retry",
            )
        })
}

fn config_error() -> ApiError {
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "DDNS configuration operation failed",
    )
}

/// Adds the DDNS collection, record-level, sync, settings and helper
/// routes to `router`. See the module docs for the endpoint contract and
/// the authentication assumption.
pub fn mount(router: axum::Router, state: Arc<RoutesState>) -> axum::Router {
    let (list, create) = (state.clone(), state.clone());
    let (replace, remove) = (state.clone(), state.clone());
    let (copy, enable) = (state.clone(), state.clone());
    let (order, batch_enable) = (state.clone(), state.clone());
    let (group, batch_delete) = (state.clone(), state.clone());
    let (record_remove, remote_delete_state) = (state.clone(), state.clone());
    let (layout, sync) = (state.clone(), state.clone());
    let (secrets, settings_get) = (state.clone(), state.clone());
    let settings_put = state.clone();
    let (interfaces, iptest_state) = (state.clone(), state);
    router
        .route(
            "/api/ddns/tasks",
            get(move || async move { tasks_list(list).await })
                .post(move |body: Bytes| async move { tasks_create(create, body).await }),
        )
        .route(
            "/api/ddns/tasks/{key}",
            put(
                move |path: Result<Path<String>, PathRejection>, body: Bytes| async move {
                    tasks_update(replace, path, body).await
                },
            )
            .delete(
                move |path: Result<Path<String>, PathRejection>| async move {
                    tasks_delete(remove, path).await
                },
            ),
        )
        .route(
            "/api/ddns/tasks/{key}/copy",
            post(
                move |path: Result<Path<String>, PathRejection>, body: Bytes| async move {
                    tasks_copy(copy, path, body).await
                },
            ),
        )
        .route(
            "/api/ddns/tasks/{key}/enable",
            put(
                move |path: Result<Path<String>, PathRejection>, body: Bytes| async move {
                    tasks_enable(enable, path, body).await
                },
            ),
        )
        .route(
            "/api/ddns/tasks/{key}/records/{rec}",
            delete(
                move |path: Result<Path<(String, String)>, PathRejection>| async move {
                    record_delete(record_remove, path).await
                },
            ),
        )
        .route(
            "/api/ddns/tasks/{key}/remote-delete",
            post(
                move |path: Result<Path<String>, PathRejection>, body: Bytes| async move {
                    remote_delete(remote_delete_state, path, body).await
                },
            ),
        )
        .route(
            "/api/ddns/tasks/{key}/records-layout",
            put(
                move |path: Result<Path<String>, PathRejection>, body: Bytes| async move {
                    records_layout(layout, path, body).await
                },
            ),
        )
        .route(
            "/api/ddns/tasks/{key}/sync",
            post(
                move |path: Result<Path<String>, PathRejection>| async move {
                    tasks_sync(sync, path).await
                },
            ),
        )
        .route(
            "/api/ddns/tasks/{key}/secrets",
            get(
                move |path: Result<Path<String>, PathRejection>| async move {
                    task_secrets(secrets, path).await
                },
            ),
        )
        .route(
            "/api/ddns/tasks-order",
            put(move |body: Bytes| async move { tasks_order(order, body).await }),
        )
        .route(
            "/api/ddns/tasks-enable",
            put(move |body: Bytes| async move { tasks_batch_enable(batch_enable, body).await }),
        )
        .route(
            "/api/ddns/tasks-group",
            put(move |body: Bytes| async move { tasks_group(group, body).await }),
        )
        .route(
            "/api/ddns/tasks-delete",
            post(move |body: Bytes| async move { tasks_batch_delete(batch_delete, body).await }),
        )
        .route(
            "/api/ddns/settings",
            get(move || async move { settings_view(settings_get).await })
                .put(move |body: Bytes| async move { settings_save(settings_put, body).await }),
        )
        .route("/api/ddns/providers", get(providers_list))
        .route(
            "/api/ddns/netinterfaces",
            get(move || async move { netinterfaces(interfaces).await }),
        )
        .route(
            "/api/ddns/iptest",
            post(move |body: Bytes| async move { iptest(iptest_state, body).await }),
        )
        .route("/api/ddns/defaults", get(defaults))
}

/// A failed mutation: either a plain status/message pair shaped like the
/// fg-admin `ApiError` body, or the collected validation problems.
enum Failure {
    Api(StatusCode, String),
    Problems(Vec<Problem>),
}

impl From<Failure> for Response {
    fn from(failure: Failure) -> Response {
        match failure {
            Failure::Api(status, message) => {
                (status, Json(json!({ "error": message }))).into_response()
            }
            Failure::Problems(problems) => (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": "invalid ddns configuration",
                    "problems": problems
                        .iter()
                        .map(|problem| json!({"field": problem.field, "reason": problem.reason}))
                        .collect::<Vec<_>>(),
                })),
            )
                .into_response(),
        }
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        self.into()
    }
}

type Change<T> = Result<(T, bool), Failure>;

/// Serializes writers, applies the change to a candidate, persists the
/// normalized candidate before publishing it, and notifies afterwards.
///
/// Mirrors the fg-admin `Collection::change` commit order: the file is
/// written first and the in-memory snapshot only advances once the persist
/// hook succeeded, so a failed write leaves the desired state untouched.
#[allow(clippy::result_large_err)]
async fn mutate<T>(
    state: &RoutesState,
    change: impl FnOnce(&mut FileConfig) -> Change<T> + Send + 'static,
) -> Result<T, Response> {
    let mut guard = state.config.write().await;
    let mut candidate = guard.clone();
    let (value, changed) = change(&mut candidate).map_err(Response::from)?;
    if changed {
        let persist = state.persist.clone();
        let saved = candidate.clone();
        tokio::task::spawn_blocking(move || persist(&saved))
            .await
            .map_err(|_| internal())?
            .map_err(|error| {
                tracing::warn!(%error, "persisting ddns.json failed");
                internal()
            })?;
        *guard = candidate;
        drop(guard);
        (state.on_change)();
        return Ok(value);
    }
    drop(guard);
    Ok(value)
}

fn internal() -> Response {
    Failure::Api(
        StatusCode::INTERNAL_SERVER_ERROR,
        "configuration operation failed".into(),
    )
    .into_response()
}

/// Applies defaults and collects every validation problem.
fn settle(config: &mut FileConfig) -> Result<(), Failure> {
    *config = validate::normalize(std::mem::take(config));
    let problems = validate::validate(config);
    if problems.is_empty() {
        Ok(())
    } else {
        Err(Failure::Problems(problems))
    }
}

fn item_key(path: Result<Path<String>, PathRejection>) -> Result<String, Failure> {
    match path {
        Ok(Path(key)) if valid_key(&key) => Ok(key),
        _ => Err(Failure::Api(
            StatusCode::BAD_REQUEST,
            "invalid item key".into(),
        )),
    }
}

/// Same key contract as the fg-admin collections: short, URL-safe, and
/// not colliding with batch-style path suffixes.
fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key != "batch-delete"
        && key.len() <= 64
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

fn batch_keys(mut keys: Vec<String>) -> Result<Vec<String>, Failure> {
    if keys.is_empty() || keys.len() > 500 || !keys.iter().all(|key| valid_key(key)) {
        return Err(Failure::Api(
            StatusCode::BAD_REQUEST,
            "expected between 1 and 500 valid keys".into(),
        ));
    }
    let mut seen = HashSet::new();
    keys.retain(|key| seen.insert(key.clone()));
    Ok(keys)
}

fn locate(tasks: &[Task], key: &str) -> Result<usize, Failure> {
    tasks
        .iter()
        .position(|task| task.key == key)
        .ok_or_else(|| Failure::Api(StatusCode::NOT_FOUND, "item not found".into()))
}

fn missing_item() -> Failure {
    Failure::Api(StatusCode::NOT_FOUND, "item not found".into())
}

/// Maps requested keys (each once) onto task positions; `None` when a key
/// is unknown or duplicated.
fn find_indices(tasks: &[Task], keys: &[String]) -> Option<Vec<usize>> {
    let mut slots: HashMap<_, _> = keys
        .iter()
        .enumerate()
        .map(|(slot, key)| (key.as_str(), slot))
        .collect();
    if slots.len() != keys.len() {
        return None;
    }
    let mut indices = vec![0; keys.len()];
    for (index, task) in tasks.iter().enumerate() {
        if let Some(slot) = slots.remove(task.key.trim()) {
            indices[slot] = index;
            if slots.is_empty() {
                break;
            }
        }
    }
    slots.is_empty().then_some(indices)
}

fn reorder<T>(items: &mut [T], indices: Vec<usize>) {
    let mut destination = vec![0; indices.len()];
    for (new, old) in indices.into_iter().enumerate() {
        destination[old] = new;
    }
    for index in 0..destination.len() {
        while destination[index] != index {
            let new = destination[index];
            items.swap(index, new);
            destination.swap(index, new);
        }
    }
}

/// A generated key, unique within the collection (fg-admin collection
/// behavior).
fn random_key(tasks: &[Task]) -> Result<String, Failure> {
    for _ in 0..8 {
        let key = crate::model::new_key();
        if !tasks.iter().any(|task| task.key == key) {
            return Ok(key);
        }
    }
    Err(Failure::Api(
        StatusCode::INTERNAL_SERVER_ERROR,
        "unable to generate a unique task key".into(),
    ))
}

async fn tasks_list(state: Arc<RoutesState>) -> Response {
    let guard = state.config.read().await;
    let config = validate::normalize(guard.clone());
    let views: Vec<TaskView> = config
        .tasks
        .iter()
        .map(|task| task_view(task.clone(), &state.scheduler))
        .collect();
    Json(views).into_response()
}

async fn tasks_create(state: Arc<RoutesState>, body: Bytes) -> Response {
    let Ok(task) = serde_json::from_slice::<Task>(&body) else {
        return decode_error();
    };
    let scheduler = Arc::clone(&state.scheduler);
    match mutate(&state, move |config| {
        let mut task = task;
        // A client-supplied valid unique key is kept; anything else gets a
        // generated one (fg-admin collection behavior on create).
        if !valid_key(&task.key) || config.tasks.iter().any(|row| row.key == task.key) {
            task.key = random_key(&config.tasks)?;
        }
        config.tasks.push(task);
        settle(config)?;
        let created = config.tasks.last().cloned().expect("just pushed");
        let view = task_view(created, &scheduler);
        Ok((Json(view), true))
    })
    .await
    {
        Ok(created) => created.into_response(),
        Err(response) => response,
    }
}

async fn tasks_copy(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
    body: Bytes,
) -> Response {
    let Ok(mut task) = serde_json::from_slice::<Task>(&body) else {
        return decode_error();
    };
    let Ok(source) = item_key(path) else {
        return Failure::Api(StatusCode::BAD_REQUEST, "invalid item key".into()).into();
    };
    let scheduler = Arc::clone(&state.scheduler);
    match mutate(&state, move |config| {
        let index = locate(&config.tasks, &source)?;
        // Copies always receive a generated key; masked secret values are
        // filled from the source task.
        task.key = random_key(&config.tasks)?;
        merge_credentials(&config.tasks[index].credentials, &mut task.credentials);
        config.tasks.insert(index + 1, task);
        settle(config)?;
        let created = config.tasks[index + 1].clone();
        let view = task_view(created, &scheduler);
        Ok((Json(view), true))
    })
    .await
    {
        Ok(created) => created.into_response(),
        Err(response) => response,
    }
}

async fn tasks_update(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
    body: Bytes,
) -> Response {
    let Ok(mut task) = serde_json::from_slice::<Task>(&body) else {
        return decode_error();
    };
    let Ok(key) = item_key(path) else {
        return Failure::Api(StatusCode::BAD_REQUEST, "invalid item key".into()).into();
    };
    let scheduler = Arc::clone(&state.scheduler);
    match mutate(&state, move |config| {
        let index = locate(&config.tasks, &key)?;
        task.key = key.clone();
        // Masked or empty secret values keep the stored ones.
        merge_credentials(&config.tasks[index].credentials, &mut task.credentials);
        config.tasks[index] = task;
        settle(config)?;
        let replaced = config.tasks[index].clone();
        let view = task_view(replaced, &scheduler);
        Ok((Json(view), true))
    })
    .await
    {
        Ok(replaced) => replaced.into_response(),
        Err(response) => response,
    }
}

async fn tasks_delete(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
) -> Response {
    let Ok(key) = item_key(path) else {
        return Failure::Api(StatusCode::BAD_REQUEST, "invalid item key".into()).into();
    };
    let scheduler = Arc::clone(&state.scheduler);
    match mutate(&state, move |config| {
        let index = locate(&config.tasks, &key)?;
        config.tasks.remove(index);
        scheduler.forget(&key);
        Ok((Json(json!({ "removed": 1 })), true))
    })
    .await
    {
        Ok(removed) => removed.into_response(),
        Err(response) => response,
    }
}

async fn tasks_enable(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
    body: Bytes,
) -> Response {
    let Ok(Enable { enable }) = serde_json::from_slice::<Enable>(&body) else {
        return decode_error();
    };
    let Ok(key) = item_key(path) else {
        return Failure::Api(StatusCode::BAD_REQUEST, "invalid item key".into()).into();
    };
    match mutate(&state, move |config| {
        let index = locate(&config.tasks, &key)?;
        let task = &mut config.tasks[index];
        let changed = task.enable != enable;
        task.enable = enable;
        Ok((Json(json!({ "ok": true })), changed))
    })
    .await
    {
        Ok(ok) => ok.into_response(),
        Err(response) => response,
    }
}

async fn tasks_order(state: Arc<RoutesState>, body: Bytes) -> Response {
    let Ok(Keys { keys }) = serde_json::from_slice::<Keys>(&body) else {
        return decode_error();
    };
    match mutate(&state, move |config| {
        if keys.len() != config.tasks.len() {
            return Err(Failure::Api(
                StatusCode::BAD_REQUEST,
                "order must include every item once".into(),
            ));
        }
        let Some(indices) = find_indices(&config.tasks, &keys) else {
            return Err(Failure::Api(
                StatusCode::BAD_REQUEST,
                "order contains an unknown or duplicate key".into(),
            ));
        };
        if indices.iter().copied().eq(0..indices.len()) {
            return Ok((Json(json!({ "ok": true })), false));
        }
        reorder(&mut config.tasks, indices);
        Ok((Json(json!({ "ok": true })), true))
    })
    .await
    {
        Ok(ok) => ok.into_response(),
        Err(response) => response,
    }
}

async fn tasks_batch_enable(state: Arc<RoutesState>, body: Bytes) -> Response {
    let Ok(BatchEnable { keys, enable }) = serde_json::from_slice::<BatchEnable>(&body) else {
        return decode_error();
    };
    let Ok(keys) = batch_keys(keys) else {
        return Failure::Api(
            StatusCode::BAD_REQUEST,
            "expected between 1 and 500 valid keys".into(),
        )
        .into();
    };
    match mutate(&state, move |config| {
        let indices = find_indices(&config.tasks, &keys).ok_or_else(missing_item)?;
        let mut changed = 0;
        for index in indices {
            let task = &mut config.tasks[index];
            if task.enable != enable {
                task.enable = enable;
                changed += 1;
            }
        }
        Ok((Json(json!({ "changed": changed })), changed > 0))
    })
    .await
    {
        Ok(changed) => changed.into_response(),
        Err(response) => response,
    }
}

async fn tasks_group(state: Arc<RoutesState>, body: Bytes) -> Response {
    let Ok(Group { keys, group }) = serde_json::from_slice::<Group>(&body) else {
        return decode_error();
    };
    let Ok(keys) = batch_keys(keys) else {
        return Failure::Api(
            StatusCode::BAD_REQUEST,
            "expected between 1 and 500 valid keys".into(),
        )
        .into();
    };
    let name = group.trim().to_owned();
    if name.chars().count() > limits::GROUP_MAX_CHARS {
        return Failure::Api(
            StatusCode::BAD_REQUEST,
            format!(
                "group name must have at most {} characters",
                limits::GROUP_MAX_CHARS
            ),
        )
        .into();
    }
    match mutate(&state, move |config| {
        let indices = find_indices(&config.tasks, &keys).ok_or_else(missing_item)?;
        let mut changed = false;
        for index in indices {
            let field = &mut config.tasks[index].group;
            if *field != name {
                field.clone_from(&name);
                changed = true;
            }
        }
        Ok((Json(json!({ "ok": true })), changed))
    })
    .await
    {
        Ok(ok) => ok.into_response(),
        Err(response) => response,
    }
}

async fn tasks_batch_delete(state: Arc<RoutesState>, body: Bytes) -> Response {
    let Ok(Keys { keys }) = serde_json::from_slice::<Keys>(&body) else {
        return decode_error();
    };
    let Ok(keys) = batch_keys(keys) else {
        return Failure::Api(
            StatusCode::BAD_REQUEST,
            "expected between 1 and 500 valid keys".into(),
        )
        .into();
    };
    let scheduler = Arc::clone(&state.scheduler);
    match mutate(&state, move |config| {
        // Every requested key must exist, mirroring the fg-admin batch
        // delete: no partial removals.
        find_indices(&config.tasks, &keys).ok_or_else(missing_item)?;
        let removed: HashSet<_> = keys.iter().map(String::as_str).collect();
        config
            .tasks
            .retain(|task| !removed.contains(task.key.as_str()));
        for key in &keys {
            scheduler.forget(key);
        }
        let count = keys.len();
        Ok((Json(json!({ "removed": count })), true))
    })
    .await
    {
        Ok(removed) => removed.into_response(),
        Err(response) => response,
    }
}

async fn record_delete(
    state: Arc<RoutesState>,
    path: Result<Path<(String, String)>, PathRejection>,
) -> Response {
    let Ok(Path((task_key, rec_key))) = path else {
        return Failure::Api(StatusCode::BAD_REQUEST, "invalid item key".into()).into();
    };
    if !valid_key(&task_key) || !valid_key(&rec_key) {
        return Failure::Api(StatusCode::BAD_REQUEST, "invalid item key".into()).into();
    }
    match mutate(&state, move |config| {
        let index = locate(&config.tasks, &task_key)?;
        let records = &mut config.tasks[index].records;
        let at = records
            .iter()
            .position(|record| record.key == rec_key)
            .ok_or_else(missing_item)?;
        records.remove(at);
        Ok((Json(json!({ "removed": 1 })), true))
    })
    .await
    {
        Ok(removed) => removed.into_response(),
        Err(response) => response,
    }
}

async fn records_layout(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
    body: Bytes,
) -> Response {
    let Ok(Layout { keys, groups }) = serde_json::from_slice::<Layout>(&body) else {
        return decode_error();
    };
    let Ok(task_key) = item_key(path) else {
        return Failure::Api(StatusCode::BAD_REQUEST, "invalid item key".into()).into();
    };
    match mutate(&state, move |config| {
        let index = locate(&config.tasks, &task_key)?;
        let task = &mut config.tasks[index];
        // The full ordered list of the task's record keys.
        if keys.len() != task.records.len() {
            return Err(Failure::Api(
                StatusCode::BAD_REQUEST,
                "layout must include every record once".into(),
            ));
        }
        let Some(indices) =
            find_record_indices(task.records.iter().map(|record| record.key.as_str()), &keys)
        else {
            return Err(Failure::Api(
                StatusCode::BAD_REQUEST,
                "layout contains an unknown or duplicate record key".into(),
            ));
        };
        let mut reordered = Vec::with_capacity(task.records.len());
        for position in indices {
            reordered.push(task.records[position].clone());
        }
        task.records = reordered;
        if let Some(groups) = &groups {
            for record in &mut task.records {
                if let Some(group) = groups.get(&record.key) {
                    record.group = group.trim().to_owned();
                }
            }
        }
        settle(config)?;
        Ok((Json(json!({ "ok": true })), true))
    })
    .await
    {
        Ok(ok) => ok.into_response(),
        Err(response) => response,
    }
}

/// Maps requested record keys (each once) onto positions; `None` when a
/// key is unknown or duplicated.
fn find_record_indices<'a>(
    records: impl Iterator<Item = &'a str>,
    keys: &[String],
) -> Option<Vec<usize>> {
    let mut slots: HashMap<_, _> = keys
        .iter()
        .enumerate()
        .map(|(slot, key)| (key.as_str(), slot))
        .collect();
    if slots.len() != keys.len() {
        return None;
    }
    let mut indices = vec![0; keys.len()];
    for (index, key) in records.enumerate() {
        if let Some(slot) = slots.remove(key) {
            indices[slot] = index;
            if slots.is_empty() {
                break;
            }
        }
    }
    slots.is_empty().then_some(indices)
}

/// Validates the full batch against synced destinations before deleting
/// provider records. This operation leaves the local configuration untouched.
async fn remote_delete(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
    body: Bytes,
) -> Response {
    let Ok(RecordKeys { records }) = serde_json::from_slice::<RecordKeys>(&body) else {
        return decode_error();
    };
    let Ok(task_key) = item_key(path) else {
        return Failure::Api(StatusCode::BAD_REQUEST, "invalid item key".into()).into();
    };
    if records.is_empty() {
        return Failure::Api(StatusCode::BAD_REQUEST, "records 不能为空".into()).into();
    }
    if records.len() > limits::RECORDS_MAX {
        return Failure::Api(StatusCode::BAD_REQUEST, "删除的解析记录过多".into()).into();
    }
    let Some(hook) = state.delete_remote.clone() else {
        return Failure::Api(
            StatusCode::INTERNAL_SERVER_ERROR,
            "此构建未包含 DNS 服务商删除能力".into(),
        )
        .into();
    };
    let (task, deleted_values) = {
        let config = state.config.read().await;
        let Some(task) = config
            .tasks
            .iter()
            .find(|task| task.key == task_key)
            .cloned()
        else {
            return missing_item().into();
        };
        let values = state.scheduler.synced_values(&task);
        (task, values)
    };
    let meta = remote::meta_for(&task.provider);
    let Some(meta) = meta.filter(|meta| meta.supports_delete) else {
        return Failure::Api(
            StatusCode::BAD_REQUEST,
            format!("DNS 服务商 {} 不支持删除解析", task.provider),
        )
        .into();
    };
    let mut targets = Vec::with_capacity(records.len());
    for rec_key in &records {
        let Some(record) = task.records.iter().find(|record| &record.key == rec_key) else {
            return missing_item().into();
        };
        let Some(value) = deleted_values.get(rec_key) else {
            return Failure::Api(
                StatusCode::BAD_REQUEST,
                format!(
                    "{} {} 还没有同步过，无法确认服务商处的记录由本程序写入，未删除",
                    record.typ.as_str(),
                    remote::fqdn_of(record)
                ),
            )
            .into();
        };
        targets.push(remote::build_record(Some(meta), &task, record, value));
    }
    let mut deleted = 0;
    for dns_record in targets {
        match hook(
            task.provider.clone(),
            to_dns_creds(&task.credentials),
            dns_record,
        )
        .await
        {
            Ok(count) => deleted += count,
            Err(error) => {
                tracing::warn!(task = %task.name, provider = %task.provider, %error, "删除服务商解析失败");
                return Failure::Api(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()).into();
            }
        }
    }
    Json(json!({ "deleted": deleted })).into_response()
}

fn to_dns_creds(creds: &crate::model::Credentials) -> fg_dns::Credentials {
    fg_dns::Credentials {
        id: creds.id.clone(),
        secret: creds.secret.clone(),
        extra: creds.extra.clone(),
    }
}

async fn tasks_sync(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
) -> Response {
    let Ok(key) = item_key(path) else {
        return Failure::Api(StatusCode::BAD_REQUEST, "invalid item key".into()).into();
    };
    // The stored (normalized) config decides existence.
    if !state
        .config
        .read()
        .await
        .tasks
        .iter()
        .any(|task| task.key == key)
    {
        return missing_item().into();
    }
    match state.scheduler.sync_now(&key).await {
        SyncNow::NotFound => missing_item().into(),
        SyncNow::Disabled => Failure::Api(StatusCode::CONFLICT, "DDNS 模块已停用".into()).into(),
        SyncNow::LoadError(errors) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "任务配置校验未通过，不会运行", "loadErr": errors })),
        )
            .into_response(),
        SyncNow::Busy => Json(json!({ "ok": true, "skipped": true })).into_response(),
        SyncNow::Done(outcome) => sync_response(outcome),
    }
}

fn sync_response(outcome: RoundOutcome) -> Response {
    let results: Vec<Value> = outcome
        .records
        .iter()
        .map(|record| {
            json!({
                "key": record.key,
                "fqdn": record.fqdn,
                "action": record.action.map(|action| action.as_str()).unwrap_or("none"),
                "skipReason": record.skip_reason,
                "error": record.error,
                "value": record.value,
            })
        })
        .collect();
    if outcome.failed {
        let message = outcome.failure.clone().unwrap_or_else(|| {
            outcome
                .records
                .iter()
                .find_map(|record| record.error.clone())
                .unwrap_or_else(|| "同步失败".to_owned())
        });
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": message, "results": results })),
        )
            .into_response();
    }
    let changed = outcome
        .records
        .iter()
        .filter(|record| {
            matches!(
                record.action,
                Some(fg_dns::UpsertAction::Created | fg_dns::UpsertAction::Updated)
            )
        })
        .count();
    Json(json!({ "ok": true, "changed": changed, "results": results })).into_response()
}

async fn task_secrets(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
) -> Response {
    let Ok(key) = item_key(path) else {
        return Failure::Api(StatusCode::BAD_REQUEST, "invalid item key".into()).into();
    };
    let config = state.config.read().await;
    let Some(task) = config.tasks.iter().find(|task| task.key == key) else {
        return missing_item().into();
    };
    let mut secrets = BTreeMap::new();
    secrets.insert("credentials.id".to_owned(), task.credentials.id.clone());
    secrets.insert(
        "credentials.secret".to_owned(),
        task.credentials.secret.clone(),
    );
    for (extra_key, value) in &task.credentials.extra {
        secrets.insert(format!("credentials.extra.{extra_key}"), value.clone());
    }
    Json(secrets).into_response()
}

async fn settings_view(state: Arc<RoutesState>) -> Response {
    let config = state.config.read().await;
    Json(validate::normalize(config.clone()).settings).into_response()
}

async fn settings_save(state: Arc<RoutesState>, body: Bytes) -> Response {
    let Ok(settings) = serde_json::from_slice::<Settings>(&body) else {
        return decode_error();
    };
    match mutate(&state, move |config| {
        let changed = config.settings != settings;
        config.settings = settings;
        settle(config)?;
        let saved = config.settings.clone();
        Ok((Json(saved), changed))
    })
    .await
    {
        Ok(saved) => saved.into_response(),
        Err(response) => response,
    }
}

async fn providers_list() -> Response {
    let registry = fg_dns::registry();
    let mut providers = Vec::new();
    for name in fg_dns::ALL_NAMES {
        let compiled = registry.iter().find(|(meta, _)| meta.name == *name);
        let Some((meta, _)) = compiled else {
            providers.push(json!({
                "name": name,
                "available": false,
            }));
            continue;
        };
        providers.push(json!({
            "name": meta.name,
            "title": meta.title,
            "idLabel": meta.id_label,
            "secretLabel": meta.secret_label,
            "extra": meta
                .extra
                .iter()
                .map(|field| json!({
                    "key": field.key,
                    "label": field.label,
                    "placeholder": field.placeholder,
                    "multiline": field.multiline,
                    "required": field.required,
                }))
                .collect::<Vec<_>>(),
            "supportsLine": meta.supports_line,
            "docUrl": meta.doc_url,
            "supportsAcme": meta.supports_acme,
            "supportsRemark": meta.supports_remark,
            "supportsDelete": meta.supports_delete,
            "available": true,
        }));
    }
    Json(providers).into_response()
}

async fn netinterfaces(_state: Arc<RoutesState>) -> Response {
    let mut interfaces: BTreeMap<String, (Vec<String>, Vec<String>)> = BTreeMap::new();
    match if_addrs::get_if_addrs() {
        Ok(list) => {
            for iface in list {
                let name = iface.name.clone();
                let entry = interfaces.entry(name).or_default();
                match iface.ip() {
                    IpAddr::V4(v4) => entry.0.push(v4.to_string()),
                    IpAddr::V6(v6) => entry.1.push(v6.to_string()),
                }
            }
        }
        Err(error) => {
            return Failure::Api(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("读取网卡列表失败：{error}"),
            )
            .into();
        }
    }
    let list: Vec<Value> = interfaces
        .into_iter()
        .map(|(name, (ipv4, ipv6))| json!({ "name": name, "ipv4": ipv4, "ipv6": ipv6 }))
        .collect();
    Json(json!({ "interfaces": list })).into_response()
}

async fn iptest(_state: Arc<RoutesState>, body: Bytes) -> Response {
    let Ok(IpTest {
        family,
        source,
        timeout,
    }) = serde_json::from_slice::<IpTest>(&body)
    else {
        return decode_error();
    };
    let Some(family) = (match family.as_str() {
        "ipv4" => Some(Family::V4),
        "ipv6" => Some(Family::V6),
        _ => None,
    }) else {
        return Failure::Api(StatusCode::BAD_REQUEST, "family 只支持 ipv4 / ipv6".into()).into();
    };
    let timeout = std::time::Duration::from_secs(u64::from(if timeout == 0 {
        limits::HTTP_TIMEOUT_DEFAULT
    } else {
        timeout.min(limits::HTTP_TIMEOUT_MAX)
    }));
    let filter = match SourceFilter::new(&source) {
        Ok(filter) => filter,
        Err(error) => {
            return Failure::Api(StatusCode::BAD_REQUEST, error.to_string()).into();
        }
    };
    match ip_source::get(&source, family, timeout, &filter).await {
        Ok(ip) => Json(json!({ "ip": ip.to_string() })).into_response(),
        Err(error) => Failure::Api(StatusCode::BAD_REQUEST, error.to_string()).into(),
    }
}

async fn defaults() -> Response {
    Json(json!({
        "interval": limits::INTERVAL_DEFAULT,
        "intervalMin": limits::INTERVAL_MIN,
        "forceInterval": limits::FORCE_INTERVAL_DEFAULT,
        "httpTimeout": limits::HTTP_TIMEOUT_DEFAULT,
        "webhookTimeout": limits::WEBHOOK_TIMEOUT_DEFAULT,
        "remarkMaxChars": limits::REMARK_MAX_CHARS,
        "deleteRemote": false,
        "ipv4Urls": ip_source::DEFAULT_IPV4_URLS,
        "ipv6Urls": ip_source::DEFAULT_IPV6_URLS,
    }))
    .into_response()
}

fn decode_error() -> Response {
    Failure::Api(StatusCode::BAD_REQUEST, "invalid JSON body".into()).into_response()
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
struct TaskMetadata {
    #[serde(default, deserialize_with = "metadata_value")]
    name: Option<String>,
    #[serde(default, deserialize_with = "metadata_value")]
    remark: Option<String>,
    #[serde(default, deserialize_with = "metadata_value")]
    expected: Option<ExpectedTaskMetadata>,
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum ExpectedTaskMetadata {
    Fields { name: String, remark: String },
}

fn metadata_value<'de, D, T>(value: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(value).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchEnable {
    keys: Vec<String>,
    enable: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Group {
    keys: Vec<String>,
    group: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagedGroup {
    keys: Vec<String>,
    group: String,
    #[serde(default, deserialize_with = "metadata_value")]
    expected: Option<ExpectedTaskGroup>,
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum ExpectedTaskGroup {
    Fields {
        name: String,
        remark: String,
        group: String,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Layout {
    keys: Vec<String>,
    #[serde(default)]
    groups: Option<BTreeMap<String, String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordKeys {
    records: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IpTest {
    family: String,
    source: IpSource,
    #[serde(default)]
    timeout: u32,
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    use super::*;
    use axum::body::Body;
    use http_body_util::BodyExt;
    use hyper::header::CONTENT_TYPE;
    use hyper_util::rt::TokioIo;

    #[tokio::test]
    async fn managed_settings_leave_live_scheduler_unchanged_until_reload() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        store.save(crate::CONFIG_NAME, &FileConfig::default())?;
        let module = crate::Module::new(store.clone(), crate::Deps::default())?;
        let settings = Settings {
            enable: true,
            delete_remote: true,
        };
        let requested = settings.clone();
        let (headers, Json(saved)) = with_managed_config(
            store.clone(),
            Arc::new(Semaphore::new(1)),
            move |store, raw, _| {
                let changed = stage_settings(store, raw, &requested)?;
                Ok((requested, changed))
            },
        )
        .await
        .expect("staged settings");
        assert_eq!(headers["x-ferrumgate-activation"], "restart");
        assert_eq!(saved, settings);
        assert_eq!(module.config().read().await.settings, Settings::default());
        let restarted = crate::Module::configured(store, crate::Deps::default())?
            .expect("settings still configured");
        assert_eq!(restarted.config().read().await.settings, settings);
        Ok(())
    }

    #[test]
    fn managed_settings_reject_write_after_configuration_changes() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        store.enable_history(5, &[]);
        store.save(crate::CONFIG_NAME, &FileConfig::default())?;
        let original = store.load_raw(crate::CONFIG_NAME)?.expect("configuration");
        let edited = json!({"tasks": [{"key": "012345abcdef", "name": "added"}]});
        store.save(crate::CONFIG_NAME, &edited)?;
        let current = store.load_raw(crate::CONFIG_NAME)?;
        let changed = stage_settings(
            &store,
            &original,
            &Settings {
                enable: true,
                ..Settings::default()
            },
        );
        assert_eq!(
            changed.expect_err("lost update").status,
            StatusCode::CONFLICT
        );
        assert_eq!(store.load_raw(crate::CONFIG_NAME)?, current);
        assert_eq!(store.versions(crate::CONFIG_NAME)?.len(), 1);
        Ok(())
    }

    #[test]
    fn managed_task_enable_preserves_raw_task_and_rejects_stale_bytes() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        let original = json!({"tasks": [{
            "key": " 012345abcdef ", "name": "home", "provider": "cloudflare",
            "credentials": {"id": "fixture-id", "secret": "fixture-secret"}
        }]});
        store.save(crate::CONFIG_NAME, &original)?;
        let raw = store.load_raw(crate::CONFIG_NAME)?.expect("configuration");
        let config = serde_json::from_slice(&raw)?;
        assert!(
            stage_task_enable(&store, &raw, config, "012345abcdef", true)
                .expect("stage the selected task")
        );

        let saved = store
            .load_raw(crate::CONFIG_NAME)?
            .expect("saved configuration");
        let mut expected = original;
        expected["tasks"][0]["enable"] = json!(true);
        assert_eq!(serde_json::from_slice::<Value>(&saved)?, expected);
        let module = crate::Module::configured(store.clone(), crate::Deps::default())?
            .expect("staged configuration is still present");
        assert!(module.config().try_read()?.tasks[0].enable);

        let stale = serde_json::from_slice(&raw)?;
        let error = stage_task_enable(&store, &raw, stale, "012345abcdef", true)
            .expect_err("must not overwrite newer task edits");
        assert_eq!(error.status, StatusCode::CONFLICT);
        assert_eq!(
            store.load_raw(crate::CONFIG_NAME)?.as_deref(),
            Some(saved.as_slice())
        );
        Ok(())
    }

    #[test]
    fn managed_task_enable_refuses_invalid_configuration_without_leaking_values()
    -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        let original = json!({"tasks": [{
            "key": "012345abcdef", "name": "home", "provider": "fixture-invalid-provider"
        }]});
        store.save(crate::CONFIG_NAME, &original)?;
        let raw = store.load_raw(crate::CONFIG_NAME)?.expect("configuration");
        let config = serde_json::from_slice(&raw)?;
        let error = stage_task_enable(&store, &raw, config, "012345abcdef", true)
            .expect_err("enable requires valid task configuration");
        assert_eq!(error.status, StatusCode::BAD_REQUEST);
        assert!(!error.message.contains("fixture-invalid-provider"));
        assert_eq!(
            store.load_raw(crate::CONFIG_NAME)?.as_deref(),
            Some(raw.as_slice())
        );
        Ok(())
    }

    #[test]
    fn saved_task_summary_bounds_metadata_and_rejects_ambiguous_keys() {
        let task = Task {
            key: " home ".into(),
            name: " Home ".into(),
            provider: " cloudflare ".into(),
            ..Task::default()
        };
        let summary = saved_task_summary(vec![task.clone()], "home").expect("legacy task key");
        assert_eq!(summary["key"], "home");
        assert_eq!(summary["name"], "Home");
        assert_eq!(summary["provider"], "cloudflare");
        for tasks in [
            vec![
                task.clone(),
                Task {
                    key: "home".into(),
                    ..task.clone()
                },
            ],
            vec![Task {
                group: "界".repeat(limits::GROUP_MAX_CHARS + 1),
                ..task.clone()
            }],
            vec![Task {
                remark: "first\nsecond".into(),
                ..task.clone()
            }],
            vec![Task {
                provider: "invalid-provider".into(),
                ..task
            }],
        ] {
            assert!(matches!(
                saved_task_summary(tasks, "home"),
                Err(error) if error.status == StatusCode::CONFLICT
            ));
        }
    }

    #[test]
    fn task_comparison_uses_effective_timing_and_ignores_private_fields() {
        let saved = Task {
            key: " home ".into(),
            name: " Home ".into(),
            provider: "cloudflare".into(),
            interval: 1,
            force_interval: 0,
            http_timeout: u32::MAX,
            records: vec![Record {
                value: "fixture-private-record-value".into(),
                ..Record::default()
            }],
            ..Task::default()
        };
        let mut active = Task {
            key: "home".into(),
            name: "Home".into(),
            interval: limits::INTERVAL_MIN,
            force_interval: limits::FORCE_INTERVAL_DEFAULT,
            http_timeout: limits::HTTP_TIMEOUT_MAX,
            records: vec![Record::default()],
            ..saved.clone()
        };
        active.credentials.secret = "fixture-private-secret".into();
        assert_eq!(
            compare_task_metadata(&saved, Some(&active)).expect("task comparison"),
            json!({"activeTask":true,"pendingChanges":{
                "name":false,"provider":false,"group":false,"remark":false,"enable":false,
                "interval":false,"forceInterval":true,"httpTimeout":false,"recordCount":false,
            }})
        );

        active.provider = "dynv6".into();
        active.group = "ops".into();
        active.interval = 120;
        active.http_timeout = 40;
        active.records.clear();
        let flags = compare_task_metadata(&saved, Some(&active)).expect("compared updated task");
        assert_eq!(
            flags["pendingChanges"],
            json!({
                "name":false,"provider":true,"group":true,"remark":false,"enable":false,
                "interval":true,"forceInterval":true,"httpTimeout":true,"recordCount":true,
            })
        );
    }

    #[test]
    fn managed_stun_summary_distinguishes_absence_from_unexamined_templates() {
        let record = |value: &str| Record {
            value: value.into(),
            ..Record::default()
        };
        let supported = "{STUN_example_IP}";
        let mut budget = supported.len() + 1;
        assert_eq!(
            records_reference_stun(&[record(supported)], &mut budget),
            Some(true)
        );
        assert_eq!(budget, 0);
        assert_eq!(
            records_reference_stun(&[record(supported)], &mut budget),
            None
        );
        assert_eq!(records_reference_stun(&[], &mut budget), Some(false));

        let mut budget = 64;
        assert_eq!(
            records_reference_stun(&[record("{STUN_example_HOST}")], &mut budget),
            Some(false)
        );
        assert_eq!(
            records_reference_stun(&[record(&"x".repeat(64))], &mut budget),
            None
        );

        let mut budget = supported.len() + 2;
        assert_eq!(
            records_reference_stun(&[record(&"x".repeat(64)), record(supported)], &mut budget),
            Some(true)
        );
        assert_eq!(
            records_reference_stun(
                &vec![Record::default(); limits::RECORDS_MAX + 1],
                &mut budget
            ),
            None
        );
    }

    #[test]
    fn saved_tasks_page_counts_only_valid_unique_tasks_in_saved_order() {
        let tasks: Vec<Task> = (0..105)
            .map(|index| Task {
                key: format!("task-{index}"),
                name: "Home".into(),
                provider: "cloudflare".into(),
                ..Task::default()
            })
            .chain([
                Task {
                    key: " task-1 ".into(),
                    ..Task::default()
                },
                Task {
                    key: "task-invalid".into(),
                    provider: "unknown-provider".into(),
                    ..Task::default()
                },
                Task::default(),
            ])
            .collect();
        let page = saved_tasks_page(&tasks, 1, SAVED_TASK_PAGE_MAX, "");
        assert_eq!(page["total"], 104);
        assert_eq!(page["omitted"], 4);
        assert_eq!(page["items"].as_array().map(Vec::len), Some(100));
        assert_eq!(page["items"][0]["key"], "task-2");
        assert_eq!(page["items"][99]["key"], "task-101");
        assert_eq!(
            saved_tasks_page(&tasks, u32::MAX, 1, "")["items"],
            json!([])
        );

        let page = saved_tasks_page(&tasks, 1, 2, "TASK-10");
        assert_eq!(page["total"], 6);
        assert_eq!(page["omitted"], 4);
        assert_eq!(page["items"].as_array().map(Vec::len), Some(2));
        assert_eq!(page["items"][0]["key"], "task-100");
        assert_eq!(page["items"][1]["key"], "task-101");
    }

    #[test]
    fn managed_record_inventory_bounds_the_view_and_rejects_ambiguous_keys() {
        let record = crate::model::Record {
            key: "record1".into(),
            zone: "example.test".into(),
            ..crate::model::Record::default()
        };
        for records in [
            vec![record.clone(), record.clone()],
            vec![crate::model::Record {
                zone: "x".repeat(254),
                ..record.clone()
            }],
            vec![record; limits::RECORDS_MAX + 1],
        ] {
            assert!(matches!(
                redacted_record_inventory(&records, true),
                Err(error) if error.status == StatusCode::CONFLICT
            ));
            let task = Task {
                key: "home".into(),
                records,
                ..Task::default()
            };
            assert!(matches!(
                managed_record_inventory(&[task], "home"),
                Err(error) if error.status == StatusCode::CONFLICT
            ));
        }
        let task = Task {
            key: "home".into(),
            ..Task::default()
        };
        assert!(matches!(
            managed_record_inventory(&[task.clone(), task], "home"),
            Err(error) if error.status == StatusCode::CONFLICT
        ));
    }

    #[test]
    fn saved_record_inventory_rejects_duplicate_trimmed_keys() {
        let records = [
            Record {
                key: "record1".into(),
                ..Record::default()
            },
            Record {
                key: " record1 ".into(),
                ..Record::default()
            },
        ];
        assert!(matches!(
            redacted_record_inventory(&records, true),
            Err(error) if error.status == StatusCode::CONFLICT
        ));
    }

    #[test]
    fn record_comparison_ignores_private_fields_and_preserves_shared_order() {
        let record = |key: &str| Record {
            key: key.into(),
            zone: "example.test".into(),
            sub: "@".into(),
            ..Record::default()
        };
        let active = [
            record("drop-z"),
            record("keep-a"),
            record("drop-a"),
            record("keep-b"),
        ];
        let saved = [
            record("new-z"),
            Record {
                value: "fixture-private-value".into(),
                line: "fixture-private-line".into(),
                remark: "fixture-private-remark".into(),
                ..record("keep-a")
            },
            record("new-a"),
            record("keep-b"),
        ];
        let active = redacted_record_inventory(&active, false).expect("active records");
        let saved = redacted_record_inventory(&saved, true).expect("saved records");
        assert_eq!(
            compare_record_inventory(&saved, Some(&active)),
            json!({
                "activeTask":true, "added":["new-z","new-a"], "removed":["drop-z","drop-a"],
                "changed":[], "orderChanged":false,
            })
        );
        assert_eq!(
            compare_record_inventory(&saved, None),
            json!({
                "activeTask":false, "added":["new-z","keep-a","new-a","keep-b"], "removed":[],
                "changed":[], "orderChanged":false,
            })
        );
    }

    #[test]
    fn managed_record_draft_rejects_stale_config_and_a_full_task() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        store.enable_history(5, &[]);
        let task = Task {
            key: "home".into(),
            name: "home".into(),
            provider: "cloudflare".into(),
            credentials: serde_json::from_value(
                json!({"id":"fixture-id", "secret":"fixture-secret"}),
            )?,
            ..Task::default()
        };
        let mut config = FileConfig {
            tasks: vec![task],
            ..FileConfig::default()
        };
        store.save(crate::CONFIG_NAME, &config)?;
        let raw = store
            .load_raw(crate::CONFIG_NAME)?
            .expect("old configuration");
        config.tasks[0].remark = "newer".into();
        store.save(crate::CONFIG_NAME, &config)?;
        let saved = store
            .load_raw(crate::CONFIG_NAME)?
            .expect("new configuration");
        let draft = || ManagedRecordDraft {
            key: Some("draft".into()),
            zone: "example.test".into(),
            ..ManagedRecordDraft::default()
        };
        let conflict =
            stage_record_draft(&store, &raw, serde_json::from_slice(&raw)?, "home", draft())
                .expect_err("stale draft must not overwrite a newer configuration");
        assert_eq!(conflict.status, StatusCode::CONFLICT);
        assert_eq!(
            store.load_raw(crate::CONFIG_NAME)?.as_deref(),
            Some(saved.as_slice())
        );
        assert_eq!(store.versions(crate::CONFIG_NAME)?.len(), 1);

        config.tasks[0].records = vec![Record::default(); limits::RECORDS_MAX];
        let full = stage_record_draft(&store, &saved, config, "home", draft())
            .expect_err("draft must not exceed the record limit");
        assert_eq!(full.status, StatusCode::CONFLICT);
        assert_eq!(full.message, "too many DDNS records");
        assert_eq!(
            store.load_raw(crate::CONFIG_NAME)?.as_deref(),
            Some(saved.as_slice())
        );
        assert_eq!(store.versions(crate::CONFIG_NAME)?.len(), 1);
        Ok(())
    }

    #[test]
    fn managed_record_delete_rejects_active_or_stale_drafts() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        store.enable_history(5, &[]);
        let original = json!({"tasks": [{
            "key":" home ","records":[{"key":" draft ","enable":false}]
        }]});
        store.save(crate::CONFIG_NAME, &original)?;
        let raw = store.load_raw(crate::CONFIG_NAME)?.expect("configuration");
        let mut active: FileConfig = serde_json::from_slice(&raw)?;
        active.tasks[0].records[0].enable = true;
        let mut live = RwLock::new(active);
        let error = stage_record_delete(
            &store,
            &raw,
            serde_json::from_slice(&raw)?,
            "home",
            "draft",
            &live,
        )
        .expect_err("an active record remains protected even after staging a disable");
        assert_eq!(error.status, StatusCode::CONFLICT);
        assert_eq!(
            store.load_raw(crate::CONFIG_NAME)?.as_deref(),
            Some(raw.as_slice())
        );
        assert!(store.versions(crate::CONFIG_NAME)?.is_empty());

        live.get_mut().tasks[0].records[0].enable = false;
        let mut newer = original;
        newer["tasks"][0]["records"][0]["enable"] = json!(true);
        store.save(crate::CONFIG_NAME, &newer)?;
        let saved = store.load_raw(crate::CONFIG_NAME)?;
        let error = stage_record_delete(
            &store,
            &raw,
            serde_json::from_slice(&raw)?,
            "home",
            "draft",
            &live,
        )
        .expect_err("deleting a draft must not overwrite a newer enable");
        assert_eq!(error.status, StatusCode::CONFLICT);
        assert_eq!(store.load_raw(crate::CONFIG_NAME)?, saved);
        assert_eq!(store.versions(crate::CONFIG_NAME)?.len(), 1);
        Ok(())
    }

    #[test]
    fn managed_record_activation_uses_saved_keys_and_versions() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        store.enable_history(5, &[]);
        let original = json!({"tasks": [{
            "key": " home ", "name": "home", "provider": "cloudflare",
            "credentials": {"id": "fixture-id", "secret": "fixture-secret"},
            "records": [{"key": " addr ", "zone": "example.test", "value": "192.0.2.17"}]
        }]});
        store.save(crate::CONFIG_NAME, &original)?;
        let raw = store.load_raw(crate::CONFIG_NAME)?.expect("configuration");
        let config: FileConfig = serde_json::from_slice(&raw)?;
        let observed = redacted_record_inventory(&config.tasks[0].records, true)
            .expect("saved record metadata")
            .remove(0);
        assert!(
            stage_record_enable(&store, &raw, config, "home", "addr", true, Some(&observed))
                .expect("stage selected record")
        );

        let saved = store
            .load_raw(crate::CONFIG_NAME)?
            .expect("saved configuration");
        let mut expected = original;
        expected["tasks"][0]["records"][0]["enable"] = json!(true);
        assert_eq!(serde_json::from_slice::<Value>(&saved)?, expected);
        let error = stage_record_enable(
            &store,
            &raw,
            serde_json::from_slice(&raw)?,
            "home",
            "addr",
            true,
            Some(&observed),
        )
        .expect_err("stale activation must not overwrite a newer version");
        assert_eq!(error.status, StatusCode::CONFLICT);
        assert_eq!(
            store.load_raw(crate::CONFIG_NAME)?.as_deref(),
            Some(saved.as_slice())
        );
        assert_eq!(store.versions(crate::CONFIG_NAME)?.len(), 1);
        assert!(
            stage_record_enable(
                &store,
                &saved,
                serde_json::from_slice(&saved)?,
                "home",
                "addr",
                false,
                None,
            )
            .expect("stage record disable")
        );
        expected["tasks"][0]["records"][0]["enable"] = json!(false);
        let disabled = store.load_raw(crate::CONFIG_NAME)?.expect("saved disable");
        assert_eq!(serde_json::from_slice::<Value>(&disabled)?, expected);
        assert_eq!(store.versions(crate::CONFIG_NAME)?.len(), 2);
        Ok(())
    }

    #[test]
    fn managed_record_activation_checks_key_ambiguity_and_candidate_validity() -> anyhow::Result<()>
    {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        for (records, expected) in [
            (json!([{"key":"addr", "zone":" "}]), StatusCode::BAD_REQUEST),
            (
                json!([{"key":"addr", "zone":"example.test"}, {"key":" addr ", "zone":"example.test"}]),
                StatusCode::CONFLICT,
            ),
        ] {
            store.save(
                crate::CONFIG_NAME,
                &json!({"tasks": [{
                    "key":"home", "name":"home", "provider":"cloudflare",
                    "credentials":{"id":"fixture-id", "secret":"fixture-secret"},
                    "records":records
                }]}),
            )?;
            let raw = store.load_raw(crate::CONFIG_NAME)?.expect("configuration");
            let versions = store.versions(crate::CONFIG_NAME)?.len();
            let error = stage_record_enable(
                &store,
                &raw,
                serde_json::from_slice(&raw)?,
                "home",
                "addr",
                true,
                None,
            )
            .expect_err("invalid candidate must not be staged");
            assert_eq!(error.status, expected);
            assert_eq!(
                store.load_raw(crate::CONFIG_NAME)?.as_deref(),
                Some(raw.as_slice())
            );
            assert_eq!(store.versions(crate::CONFIG_NAME)?.len(), versions);
        }
        Ok(())
    }

    #[test]
    fn managed_task_delete_rejects_business_state_and_stale_versions() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        store.enable_history(5, &[]);
        let draft = json!({"tasks":[{"key":"draft","enable":false,
            "name":"Draft","provider":"cloudflare"}]});
        store.save(crate::CONFIG_NAME, &draft)?;
        let raw = store.load_raw(crate::CONFIG_NAME)?.expect("saved draft");
        for active_task in [
            json!({"key":"draft","enable":true}),
            json!({"key":"draft","credentials":{"secret":"fixture-previous-secret"}}),
            json!({"key":"draft","records":[{"key":"record","zone":"example.test"}]}),
        ] {
            let active =
                validate::normalize(serde_json::from_value(json!({"tasks":[active_task]}))?);
            let live = RwLock::new(active);
            let error =
                stage_task_delete(&store, &raw, serde_json::from_slice(&raw)?, "draft", &live)
                    .expect_err("a sparse saved draft must not hide active business state");
            assert_eq!(error.status, StatusCode::CONFLICT);
        }
        assert_eq!(
            store.load_raw(crate::CONFIG_NAME)?.as_deref(),
            Some(raw.as_slice())
        );
        assert!(store.versions(crate::CONFIG_NAME)?.is_empty());

        let active = validate::normalize(serde_json::from_slice(&raw)?);
        assert!(active_task_is_draft(&active.tasks[0]));
        let live = RwLock::new(active);
        let mut configured = draft;
        configured["tasks"][0]["credentials"] = json!({});
        store.save(crate::CONFIG_NAME, &configured)?;
        let saved = store
            .load_raw(crate::CONFIG_NAME)?
            .expect("new configuration");
        let stale = stage_task_delete(&store, &raw, serde_json::from_slice(&raw)?, "draft", &live)
            .expect_err("a stale draft must not overwrite a newer configuration");
        assert_eq!(stale.status, StatusCode::CONFLICT);
        assert_eq!(
            stale.message,
            "DDNS configuration changed; read it and retry"
        );
        let occupied = stage_task_delete(
            &store,
            &saved,
            serde_json::from_slice(&saved)?,
            "draft",
            &live,
        )
        .expect_err("even empty credential fields must be preserved");
        assert_eq!(occupied.status, StatusCode::CONFLICT);
        assert_eq!(
            store.load_raw(crate::CONFIG_NAME)?.as_deref(),
            Some(saved.as_slice())
        );
        assert_eq!(store.versions(crate::CONFIG_NAME)?.len(), 1);
        Ok(())
    }

    #[test]
    fn managed_task_draft_rejects_stale_config_and_appends_to_a_settings_only_file()
    -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        store.enable_history(5, &[]);
        store.save(crate::CONFIG_NAME, &json!({"settings":{"enable":false}}))?;
        let raw = store
            .load_raw(crate::CONFIG_NAME)?
            .expect("old configuration");
        let mut expected = json!({"settings":{"enable":false,"deleteRemote":true}});
        store.save(crate::CONFIG_NAME, &expected)?;
        let saved = store
            .load_raw(crate::CONFIG_NAME)?
            .expect("new configuration");
        let draft = || ManagedTaskDraft {
            key: None,
            name: "draft".into(),
            provider: "cloudflare".into(),
            group: String::new(),
            remark: String::new(),
        };
        let conflict = stage_task_draft(&store, &raw, serde_json::from_slice(&raw)?, draft())
            .expect_err("stale task creation must preserve the newer settings");
        assert_eq!(conflict.status, StatusCode::CONFLICT);
        assert_eq!(
            store.load_raw(crate::CONFIG_NAME)?.as_deref(),
            Some(saved.as_slice())
        );
        assert_eq!(store.versions(crate::CONFIG_NAME)?.len(), 1);

        let (key, changed) =
            stage_task_draft(&store, &saved, serde_json::from_slice(&saved)?, draft())
                .expect("stage task with a generated key");
        assert!(changed);
        assert!(is_generated_key(&key));
        expected["tasks"] = json!([{
            "key":key,"name":"draft","provider":"cloudflare","enable":false,
            "group":"","remark":""
        }]);
        let created = store.load_raw(crate::CONFIG_NAME)?.expect("saved draft");
        assert_eq!(serde_json::from_slice::<Value>(&created)?, expected);
        assert_eq!(store.versions(crate::CONFIG_NAME)?.len(), 2);
        Ok(())
    }

    #[test]
    fn managed_task_metadata_matches_legacy_and_conflicting_keys() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        let original = json!({"tasks": [{"key": " home ", "name": "before"}]});
        store.save(crate::CONFIG_NAME, &original)?;
        let raw = store.load_raw(crate::CONFIG_NAME)?.expect("configuration");
        let metadata = || TaskMetadata {
            name: Some("after".to_owned()),
            remark: Some("  note  ".to_owned()),
            expected: None,
        };
        assert!(
            stage_task_metadata(
                &store,
                &raw,
                serde_json::from_slice(&raw)?,
                "home",
                metadata()
            )
            .expect("stage the selected task")
        );
        let module = crate::Module::configured(store.clone(), crate::Deps::default())?
            .expect("staged configuration is still present");
        let config = module.config();
        let snapshot = config.try_read()?;
        assert_eq!(snapshot.tasks[0].name, "after");
        assert_eq!(snapshot.tasks[0].remark, "note");

        let committed = store.load_raw(crate::CONFIG_NAME)?;
        let error = stage_task_metadata(
            &store,
            &raw,
            serde_json::from_slice(&raw)?,
            "home",
            metadata(),
        )
        .expect_err("must not overwrite a newer version");
        assert_eq!(error.status, StatusCode::CONFLICT);
        assert_eq!(store.load_raw(crate::CONFIG_NAME)?, committed);

        let duplicate = json!({"tasks": [{"key":"home"},{"key":" home "} ]});
        store.save(crate::CONFIG_NAME, &duplicate)?;
        let raw = store.load_raw(crate::CONFIG_NAME)?.expect("configuration");
        let error = stage_task_metadata(
            &store,
            &raw,
            serde_json::from_slice(&raw)?,
            "home",
            metadata(),
        )
        .expect_err("ambiguous task key");
        assert_eq!(error.status, StatusCode::CONFLICT);
        assert_eq!(
            store.load_raw(crate::CONFIG_NAME)?.as_deref(),
            Some(raw.as_slice())
        );
        Ok(())
    }

    #[test]
    fn managed_task_groups_reject_ambiguous_or_stale_configuration() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        store.enable_history(5, &[]);
        let keys = HashSet::from(["first", "second"]);
        let original = json!({"tasks": [{"key": "first"}, {"key": "second"}]});
        store.save(crate::CONFIG_NAME, &original)?;
        let raw = store.load_raw(crate::CONFIG_NAME)?.expect("configuration");
        let duplicate = json!({"tasks": [
            {"key": "first"}, {"key": "second"}, {"key": " second "}
        ]});
        store.save(crate::CONFIG_NAME, &duplicate)?;
        let current = store
            .load_raw(crate::CONFIG_NAME)?
            .expect("newer configuration");
        for snapshot in [&raw, &current] {
            let error = stage_task_groups(
                &store,
                snapshot,
                serde_json::from_slice(snapshot)?,
                &keys,
                "ops",
                None,
            )
            .expect_err("must not update any task");
            assert_eq!(error.status, StatusCode::CONFLICT);
            assert_eq!(
                store.load_raw(crate::CONFIG_NAME)?.as_deref(),
                Some(current.as_slice())
            );
            assert_eq!(store.versions(crate::CONFIG_NAME)?.len(), 1);
        }
        Ok(())
    }

    #[test]
    fn managed_task_order_preserves_rows_and_rejects_stale_configuration() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        store.enable_history(5, &[]);
        let original = json!({"tasks": [
            {"key": " first ", "credentials": {"secret": "fixture-secret"}},
            {"key": "second", "remark": "sample"},
            {"key": "third"},
        ]});
        store.save(crate::CONFIG_NAME, &original)?;
        let raw = store.load_raw(crate::CONFIG_NAME)?.expect("configuration");
        let keys = ["third".into(), "first".into(), "second".into()];
        assert!(
            stage_task_order(&store, &raw, serde_json::from_slice(&raw)?, &keys)
                .expect("stage task order")
        );
        let current = store
            .load_raw(crate::CONFIG_NAME)?
            .expect("ordered configuration");
        let expected =
            json!({"tasks": [original["tasks"][2], original["tasks"][0], original["tasks"][1]]});
        assert_eq!(serde_json::from_slice::<Value>(&current)?, expected);
        let reloaded = crate::Module::configured(store.clone(), crate::Deps::default())?
            .expect("ordered configuration is still present");
        let loaded_config = reloaded.config();
        let live = loaded_config.try_read()?;
        assert!(live.tasks.iter().map(|task| &task.key).eq(&keys));

        let error = stage_task_order(&store, &raw, serde_json::from_slice(&raw)?, &keys)
            .expect_err("stale snapshot must not replace current state");
        assert_eq!(error.status, StatusCode::CONFLICT);
        assert_eq!(store.load_raw(crate::CONFIG_NAME)?, Some(current));
        assert_eq!(store.versions(crate::CONFIG_NAME)?.len(), 1);
        Ok(())
    }

    /// A mounted router over an in-memory store, counting persist calls
    /// and recording a fake provider's upserts.
    struct Harness {
        addr: std::net::SocketAddr,
        persists: Arc<AtomicUsize>,
        last_saved: Arc<Mutex<Option<FileConfig>>>,
        calls: Arc<Mutex<Vec<String>>>,
    }

    async fn harness() -> Harness {
        let (provider_new, calls) = fake_provider_new();
        let deps = crate::runtime::Deps {
            provider_new,
            ..crate::runtime::Deps::default()
        };
        harness_with(deps, None, calls).await
    }

    async fn harness_with(
        deps: crate::runtime::Deps,
        delete_remote: Option<DeleteRemoteFn>,
        calls: Arc<Mutex<Vec<String>>>,
    ) -> Harness {
        let persists = Arc::new(AtomicUsize::new(0));
        let last_saved: Arc<Mutex<Option<FileConfig>>> = Arc::new(Mutex::new(None));
        let config = Arc::new(RwLock::new(FileConfig {
            settings: Settings {
                enable: true,
                ..Settings::default()
            },
            tasks: Vec::new(),
        }));
        let scheduler = Arc::new(Scheduler::new(config.clone(), deps));
        let (count_persist, slot) = (persists.clone(), last_saved.clone());
        let persist: PersistFn = Arc::new(move |config: &FileConfig| {
            serde_json::to_vec_pretty(config)?;
            *slot.lock().expect("slot") = Some(config.clone());
            count_persist.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });
        let on_change = scheduler.on_change_handle();
        let state = Arc::new(RoutesState {
            config,
            scheduler,
            persist,
            on_change,
            delete_remote,
        });
        let app = mount(axum::Router::new(), state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve");
        });
        Harness {
            addr,
            persists,
            last_saved,
            calls,
        }
    }

    /// A fake provider whose `upsert` returns Created for the first value
    /// and Unchanged afterwards.
    fn fake_provider_new() -> (crate::runtime::ProviderNew, Arc<Mutex<Vec<String>>>) {
        let calls: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let provider_new: crate::runtime::ProviderNew = {
            let calls = Arc::clone(&calls);
            let seen = Arc::clone(&seen);
            Arc::new(move |_name, _creds, _timeout| {
                struct Fake {
                    calls: Arc<Mutex<Vec<String>>>,
                    seen: Arc<Mutex<Vec<String>>>,
                }
                static META: fg_dns::Meta = fg_dns::Meta::new("fake", "Fake");
                impl fg_dns::DnsProvider for Fake {
                    fn meta(&self) -> &'static fg_dns::Meta {
                        &META
                    }
                    fn upsert<'a>(
                        &'a self,
                        rec: &'a fg_dns::Record,
                    ) -> fg_dns::BoxFut<'a, Result<fg_dns::UpsertAction, fg_dns::ProviderError>>
                    {
                        Box::pin(async move {
                            let fingerprint =
                                format!("{} {} {}", rec.rr(), rec.typ.as_str(), rec.value);
                            let mut seen = self.seen.lock().expect("seen");
                            let action = if seen.contains(&fingerprint) {
                                fg_dns::UpsertAction::Unchanged
                            } else if seen.is_empty() {
                                fg_dns::UpsertAction::Created
                            } else {
                                fg_dns::UpsertAction::Updated
                            };
                            seen.push(fingerprint.clone());
                            self.calls.lock().expect("calls").push(fingerprint);
                            Ok(action)
                        })
                    }
                }
                Ok(Box::new(Fake {
                    calls: Arc::clone(&calls),
                    seen: Arc::clone(&seen),
                }))
            })
        };
        (provider_new, calls)
    }

    impl Harness {
        async fn send(
            &self,
            method: &str,
            path: &str,
            body: Option<serde_json::Value>,
        ) -> (StatusCode, serde_json::Value) {
            let stream = tokio::net::TcpStream::connect(self.addr)
                .await
                .expect("connect");
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(stream))
                    .await
                    .expect("handshake");
            tokio::spawn(async move {
                let _ = connection.await;
            });
            let builder = hyper::Request::builder()
                .method(method)
                .uri(path)
                .header(CONTENT_TYPE, "application/json");
            let request = match body {
                Some(body) => builder.body(Body::from(body.to_string())).expect("body"),
                None => builder.body(Body::empty()).expect("body"),
            };
            let response = sender.send_request(request).await.expect("send");
            let status = response.status();
            let bytes = BodyExt::collect(response.into_body())
                .await
                .expect("collect")
                .to_bytes();
            (
                status,
                serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
            )
        }

        async fn create(&self, task: serde_json::Value) -> serde_json::Value {
            let (status, body) = self.send("POST", "/api/ddns/tasks", Some(task)).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            body
        }

        async fn keys(&self) -> Vec<String> {
            let (_, body) = self.send("GET", "/api/ddns/tasks", None).await;
            body.as_array()
                .expect("tasks array")
                .iter()
                .map(|task| task["key"].as_str().expect("key").to_owned())
                .collect()
        }
    }

    fn base_task(key: &str) -> serde_json::Value {
        json!({
            "key": key,
            "name": if key.is_empty() { "generated" } else { key },
            "group": "",
            "enable": false,
            "provider": "cloudflare",
            "credentials": {"id": "user@example.com", "secret": "token"},
            "ipv4": {"enable": true, "kind": "command", "command": "echo 1.2.3.4"},
            "ipv6": {"enable": false},
            "records": [
                {"key": "rec000000001", "enable": true, "zone": "example.com", "sub": "Home", "typ": "A"}
            ],
            "interval": 0,
            "httpTimeout": 0,
            "webhook": {"enable": false},
            "remark": ""
        })
    }

    fn is_generated_key(key: &str) -> bool {
        key.len() == 12
            && key
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    }

    #[tokio::test]
    async fn create_normalizes_masks_and_lists() {
        let app = harness().await;
        let created = app.create(base_task("")).await;
        assert!(
            is_generated_key(created["key"].as_str().expect("key")),
            "{created}"
        );
        // Defaults are applied on save and the secret is masked in views.
        assert_eq!(created["interval"], 300);
        assert_eq!(created["forceInterval"], 3600);
        assert_eq!(created["httpTimeout"], 20);
        assert_eq!(created["records"][0]["sub"], "home");
        assert_eq!(created["credentials"]["secret"], validate::SECRET_MASK);
        assert_eq!(created["status"], serde_json::json!(null));
        let (status, tasks) = app.send("GET", "/api/ddns/tasks", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(tasks.as_array().expect("array").len(), 1);
        assert_eq!(tasks[0]["credentials"]["secret"], validate::SECRET_MASK);
        assert_eq!(tasks[0]["ipv4"]["kind"], "command");

        // A valid unique client key is kept; a duplicate one is regenerated.
        let mut zero_force = base_task("web");
        zero_force["forceInterval"] = json!(0);
        let kept = app.create(zero_force).await;
        assert_eq!(kept["key"], "web");
        assert_eq!(kept["forceInterval"], 0);
        let clash = app.create(base_task("web")).await;
        assert!(is_generated_key(clash["key"].as_str().expect("key")));
        // The persist hook received the normalized candidate.
        let saved = app
            .last_saved
            .lock()
            .expect("slot")
            .clone()
            .expect("persisted");
        assert_eq!(saved.tasks.len(), 3);
        assert_eq!(saved.tasks[0].interval, 300);
        assert_eq!(saved.tasks[0].credentials.secret, "token");
        assert_eq!(saved.tasks[1].force_interval, 0);
    }

    #[tokio::test]
    async fn update_merges_masked_secret_and_missing_key_is_404() {
        let app = harness().await;
        app.create(base_task("task1")).await;
        let mut replacement = base_task("ignored");
        replacement["credentials"]["secret"] = validate::SECRET_MASK.into();
        replacement["name"] = "renamed".into();
        let (status, body) = app
            .send("PUT", "/api/ddns/tasks/task1", Some(replacement))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["key"], "task1", "the path key wins over the body key");
        assert_eq!(body["name"], "renamed");
        // The stored secret survives the mask.
        let saved = app
            .last_saved
            .lock()
            .expect("slot")
            .clone()
            .expect("persisted");
        assert_eq!(saved.tasks[0].credentials.secret, "token");
        let (status, body) = app
            .send("PUT", "/api/ddns/tasks/nope", Some(base_task("nope")))
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body["error"], "item not found");
    }

    #[tokio::test]
    async fn copy_assigns_fresh_key_and_fills_secrets() {
        let app = harness().await;
        app.create(base_task("first")).await;
        let mut template = base_task("first");
        template["credentials"]["secret"] = validate::SECRET_MASK.into();
        let (status, copied) = app
            .send("POST", "/api/ddns/tasks/first/copy", Some(template))
            .await;
        assert_eq!(status, StatusCode::OK, "{copied}");
        assert!(is_generated_key(copied["key"].as_str().expect("key")));
        let saved = app
            .last_saved
            .lock()
            .expect("slot")
            .clone()
            .expect("persisted");
        assert_eq!(
            saved.tasks[1].credentials.secret, "token",
            "the copy keeps the source's secret"
        );
        assert_eq!(app.keys().await[0], "first");
    }

    #[tokio::test]
    async fn enable_single_ok_and_batch_reports_changed() {
        let app = harness().await;
        app.create(base_task("a")).await;
        app.create(base_task("b")).await;
        let (status, body) = app
            .send(
                "PUT",
                "/api/ddns/tasks/a/enable",
                Some(json!({ "enable": true })),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], true);
        // No-op enable: still ok, no persist.
        let persists_before = app.persists.load(Ordering::SeqCst);
        let (_, body) = app
            .send(
                "PUT",
                "/api/ddns/tasks/a/enable",
                Some(json!({ "enable": true })),
            )
            .await;
        assert_eq!(body["ok"], true);
        assert_eq!(app.persists.load(Ordering::SeqCst), persists_before);
        let (status, body) = app
            .send(
                "PUT",
                "/api/ddns/tasks-enable",
                Some(json!({ "keys": ["a", "b"], "enable": true })),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["changed"], 1, "a was already on, b flipped");
        let (status, body) = app
            .send(
                "PUT",
                "/api/ddns/tasks-enable",
                Some(json!({ "keys": ["ghost"], "enable": true })),
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body["error"], "item not found");
    }

    #[tokio::test]
    async fn order_requires_every_item_once() {
        let app = harness().await;
        app.create(base_task("a")).await;
        app.create(base_task("b")).await;
        let (status, body) = app
            .send(
                "PUT",
                "/api/ddns/tasks-order",
                Some(json!({ "keys": ["b"] })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "order must include every item once");
        let (status, _) = app
            .send(
                "PUT",
                "/api/ddns/tasks-order",
                Some(json!({ "keys": ["b", "ghost"] })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = app
            .send(
                "PUT",
                "/api/ddns/tasks-order",
                Some(json!({ "keys": ["b", "a"] })),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(app.keys().await, ["b", "a"]);
    }

    #[tokio::test]
    async fn group_and_batch_delete_follow_contract() {
        let app = harness().await;
        app.create(base_task("a")).await;
        app.create(base_task("b")).await;
        let (status, body) = app
            .send(
                "PUT",
                "/api/ddns/tasks-group",
                Some(json!({ "keys": ["a", "b"], "group": "夜间" })),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], true);
        let (status, _) = app
            .send(
                "POST",
                "/api/ddns/tasks-delete",
                Some(json!({ "keys": ["a", "ghost"] })),
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "no partial removals");
        let (status, body) = app
            .send(
                "POST",
                "/api/ddns/tasks-delete",
                Some(json!({ "keys": ["a"] })),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["removed"], 1);
        assert_eq!(app.keys().await, ["b"]);
        // Batch bodies over 500 keys are rejected.
        let many: Vec<String> = (0..501).map(|index| format!("k{index}")).collect();
        let (status, body) = app
            .send(
                "POST",
                "/api/ddns/tasks-delete",
                Some(json!({ "keys": many })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "expected between 1 and 500 valid keys");
    }

    #[tokio::test]
    async fn record_delete_and_layout_follow_contract() {
        let app = harness().await;
        app.create(base_task("task1")).await;
        // Layout reorders the records and sets groups.
        let with_two = json!({
            "key": "task1",
            "name": "task1",
            "enable": false,
            "provider": "cloudflare",
            "credentials": {"id": "user@example.com", "secret": "token"},
            "ipv4": {"enable": true, "kind": "command", "command": "echo 1.2.3.4"},
            "ipv6": {"enable": false},
            "records": [
                {"key": "rec000000001", "enable": true, "zone": "example.com", "sub": "Home", "typ": "A"},
                {"key": "rec000000002", "enable": true, "zone": "example.com", "sub": "www", "typ": "A"}
            ],
            "interval": 300,
            "forceInterval": 3600,
            "httpTimeout": 20,
            "webhook": {"enable": false},
            "remark": ""
        });
        let (status, _) = app
            .send("PUT", "/api/ddns/tasks/task1", Some(with_two))
            .await;
        assert_eq!(status, StatusCode::OK);
        let (status, body) = app
            .send(
                "PUT",
                "/api/ddns/tasks/task1/records-layout",
                Some(json!({
                    "keys": ["rec000000002", "rec000000001"],
                    "groups": {"rec000000002": "内网"}
                })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (_, tasks) = app.send("GET", "/api/ddns/tasks", None).await;
        let records = tasks[0]["records"].as_array().expect("records");
        assert_eq!(records[0]["key"], "rec000000002");
        assert_eq!(records[0]["group"], "内网");
        // An incomplete layout list is rejected.
        let (status, _) = app
            .send(
                "PUT",
                "/api/ddns/tasks/task1/records-layout",
                Some(json!({ "keys": ["rec000000001"] })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        // Record delete.
        let (status, body) = app
            .send("DELETE", "/api/ddns/tasks/task1/records/rec000000001", None)
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["removed"], 1);
        let (status, _) = app
            .send("DELETE", "/api/ddns/tasks/task1/records/rec000000001", None)
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn sync_runs_round_and_records_status() {
        let app = harness().await;
        let created = app.create(base_task("task1")).await;
        let key = created["key"].as_str().expect("key").to_owned();
        let (status, body) = app
            .send("POST", &format!("/api/ddns/tasks/{key}/sync"), None)
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["ok"], true);
        assert_eq!(body["changed"], 1);
        assert_eq!(body["results"][0]["action"], "created");
        assert_eq!(body["results"][0]["value"], "1.2.3.4");
        // The status shows the synced value and the round timestamps.
        let (_, tasks) = app.send("GET", "/api/ddns/tasks", None).await;
        let status_view = &tasks[0]["status"];
        assert_eq!(status_view["records"]["rec000000001"]["value"], "1.2.3.4");
        assert_eq!(status_view["records"]["rec000000001"]["action"], "created");
        assert!(status_view["ipv4"].as_str().is_some());
        assert!(status_view["lastCheck"].as_str().is_some());
        assert!(status_view["nextCheck"].as_str().is_some());
        // A second sync skips the provider call (value unchanged).
        let (status, body) = app
            .send("POST", &format!("/api/ddns/tasks/{key}/sync"), None)
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["changed"], 0);
        assert_eq!(
            body["results"][0]["action"], "none",
            "no provider call this round"
        );
        assert_eq!(app.calls.lock().expect("calls").len(), 1);
        // Unknown task: 404.
        let (status, body) = app.send("POST", "/api/ddns/tasks/ghost/sync", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body["error"], "item not found");
    }

    #[tokio::test]
    async fn secrets_endpoint_returns_plaintext() {
        let app = harness().await;
        app.create(base_task("task1")).await;
        let (status, secrets) = app.send("GET", "/api/ddns/tasks/task1/secrets", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(secrets["credentials.secret"], "token");
        assert_eq!(secrets["credentials.id"], "user@example.com");
        let (status, _) = app.send("GET", "/api/ddns/tasks/ghost/secrets", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn remote_delete_refuses_without_sync_or_delete_support() {
        // The fake hook records every call; the local config must stay
        // untouched on failures.
        let hook_calls: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let hook: DeleteRemoteFn = {
            let hook_calls = Arc::clone(&hook_calls);
            Arc::new(move |_provider, _creds, rec| {
                let hook_calls = Arc::clone(&hook_calls);
                Box::pin(async move {
                    // Mirror fg_dns::delete::pick_targets: refuse when the
                    // record set has other values, else delete.
                    hook_calls.lock().expect("hook").push(rec.fqdn());
                    if rec.value == "9.9.9.9" {
                        return Err(fg_dns::ProviderError::invalid_input(
                            "fake",
                            "服务商处的记录值与最近同步的不一致，未删除",
                        ));
                    }
                    Ok(1)
                })
            })
        };
        // The sync in this test must not leave the test registry: use the
        // fake provider factory (the default factory would call the real
        // Cloudflare API for the configured credentials).
        let (provider_new, provider_calls) = fake_provider_new();
        let deps = crate::runtime::Deps {
            provider_new,
            ..crate::runtime::Deps::default()
        };
        let app = harness_with(deps, Some(hook), provider_calls).await;
        app.create(base_task("task1")).await;
        // Never synced: refused before any provider call.
        let (status, body) = app
            .send(
                "POST",
                "/api/ddns/tasks/task1/remote-delete",
                Some(json!({ "records": ["rec000000001"] })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body["error"].as_str().unwrap().contains("还没有同步过"));
        assert!(hook_calls.lock().expect("hook").is_empty());

        // Sync once, then delete succeeds and reports the count.
        let (_, body) = app.send("POST", "/api/ddns/tasks/task1/sync", None).await;
        assert_eq!(body["ok"], true);
        let (status, body) = app
            .send(
                "POST",
                "/api/ddns/tasks/task1/remote-delete",
                Some(json!({ "records": ["rec000000001"] })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["deleted"], 1);
        assert_eq!(hook_calls.lock().expect("hook").len(), 1);
        // The provider refuses a changed value; the endpoint surfaces the
        // reason and the local config stays unchanged.
        let mut override_value = base_task("task1");
        override_value["ipv4"]["command"] = "echo 9.9.9.9".into();
        let (status, _) = app
            .send("PUT", "/api/ddns/tasks/task1", Some(override_value))
            .await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = app.send("POST", "/api/ddns/tasks/task1/sync", None).await;
        assert_eq!(status, StatusCode::OK);
        let saved_before = app.last_saved.lock().expect("slot").clone().expect("saved");
        let (status, body) = app
            .send(
                "POST",
                "/api/ddns/tasks/task1/remote-delete",
                Some(json!({ "records": ["rec000000001"] })),
            )
            .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(body["error"].as_str().unwrap().contains("未删除"));
        let saved_after = app.last_saved.lock().expect("slot").clone().expect("saved");
        assert_eq!(
            saved_before, saved_after,
            "remote delete never touches ddns.json"
        );

        // Providers without delete support are refused up front.
        let mut no_delete = base_task("task1");
        no_delete["provider"] = "duckdns".into();
        no_delete["credentials"] = json!({"id": "", "secret": "duck-token"});
        let (status, body) = app
            .send("PUT", "/api/ddns/tasks/task1", Some(no_delete))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, body) = app
            .send(
                "POST",
                "/api/ddns/tasks/task1/remote-delete",
                Some(json!({ "records": ["rec000000001"] })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body["error"].as_str().unwrap().contains("不支持删除"));
    }

    #[tokio::test]
    async fn remote_delete_requires_a_sync_of_the_current_destination() {
        const TASK_PATH: &str = "/api/ddns/tasks/task1";
        const SYNC_PATH: &str = "/api/ddns/tasks/task1/sync";
        const DELETE_PATH: &str = "/api/ddns/tasks/task1/remote-delete";
        let deleted = Arc::new(Mutex::new(Vec::new()));
        let hook: DeleteRemoteFn = {
            let deleted = Arc::clone(&deleted);
            Arc::new(move |_provider, _creds, record| {
                let deleted = Arc::clone(&deleted);
                Box::pin(async move {
                    deleted.lock().expect("delete log").push(record.fqdn());
                    Ok(1)
                })
            })
        };
        let (provider_new, calls) = fake_provider_new();
        let app = harness_with(
            crate::runtime::Deps {
                provider_new,
                ..Default::default()
            },
            Some(hook),
            Arc::clone(&calls),
        )
        .await;
        let mut draft = base_task("task1");
        draft["forceInterval"] = json!(0);
        draft["records"].as_array_mut().unwrap().push(json!({
            "key": "rec000000002", "enable": true,
            "zone": "example.com", "sub": "second", "typ": "A"
        }));
        app.create(draft.clone()).await;
        assert_eq!(app.send("POST", SYNC_PATH, None).await.0, StatusCode::OK);
        assert_eq!(calls.lock().unwrap().len(), 2);
        let oversized = vec!["rec000000001"; limits::RECORDS_MAX + 1];
        let (status, body) = app
            .send("POST", DELETE_PATH, Some(json!({"records": oversized})))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(deleted.lock().unwrap().is_empty());

        // Preserve the record key and IP while editing its destination.
        draft["records"][1]["sub"] = "renamed".into();
        assert_eq!(
            app.send("PUT", TASK_PATH, Some(draft.clone())).await.0,
            StatusCode::OK
        );
        let both = json!({"records": ["rec000000001", "rec000000002"]});
        let (status, body) = app.send("POST", DELETE_PATH, Some(both.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(deleted.lock().unwrap().is_empty(), "reject the full batch");

        assert_eq!(app.send("POST", SYNC_PATH, None).await.0, StatusCode::OK);
        assert_eq!(
            calls.lock().unwrap().as_slice(),
            ["home A 1.2.3.4", "second A 1.2.3.4", "renamed A 1.2.3.4"]
        );

        // Changing provider credentials also requires a sync under the new
        // configuration, even though both record values are unchanged.
        draft["credentials"]["secret"] = "new-fixture-token".into();
        assert_eq!(
            app.send("PUT", TASK_PATH, Some(draft)).await.0,
            StatusCode::OK
        );
        let (status, body) = app.send("POST", DELETE_PATH, Some(both.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(deleted.lock().unwrap().is_empty());
        assert_eq!(app.send("POST", SYNC_PATH, None).await.0, StatusCode::OK);
        assert_eq!(calls.lock().unwrap().len(), 5);

        assert_eq!(
            app.send("POST", DELETE_PATH, Some(both)).await,
            (StatusCode::OK, json!({"deleted": 2}))
        );
        assert_eq!(
            deleted.lock().unwrap().as_slice(),
            ["home.example.com", "renamed.example.com"]
        );
    }

    #[tokio::test]
    async fn remote_delete_without_capability_is_500() {
        let app = harness().await;
        app.create(base_task("task1")).await;
        let (status, body) = app
            .send(
                "POST",
                "/api/ddns/tasks/task1/remote-delete",
                Some(json!({ "records": ["rec000000001"] })),
            )
            .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(body["error"].as_str().unwrap().contains("删除能力"));
    }

    #[tokio::test]
    async fn settings_roundtrip() {
        let app = harness().await;
        let (status, settings) = app.send("GET", "/api/ddns/settings", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(settings["enable"], true);
        assert_eq!(settings["deleteRemote"], false);
        let (status, saved) = app
            .send(
                "PUT",
                "/api/ddns/settings",
                Some(json!({"enable": true, "deleteRemote": true})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{saved}");
        assert_eq!(saved["deleteRemote"], true);
        let (status, body) = app
            .send(
                "PUT",
                "/api/ddns/settings",
                Some(json!({"enable": true, "nope": 1})),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid JSON body");
    }

    #[tokio::test]
    async fn providers_defaults_netinterfaces_and_iptest() {
        let app = harness().await;
        let (_, providers) = app.send("GET", "/api/ddns/providers", None).await;
        let providers = providers.as_array().expect("providers");
        assert!(!providers.is_empty());
        let cloudflare = providers
            .iter()
            .find(|provider| provider["name"] == "cloudflare")
            .expect("cloudflare listed");
        assert_eq!(cloudflare["available"], true);
        assert_eq!(cloudflare["supportsDelete"], true);
        assert_eq!(cloudflare["supportsRemark"], true);
        let duckdns = providers
            .iter()
            .find(|provider| provider["name"] == "duckdns")
            .expect("duckdns listed");
        assert_eq!(duckdns["supportsDelete"], false);
        // Every upstream provider is listed exactly once; `available`
        // mirrors registry membership, which depends on the enabled
        // `dns-*` features — workspace-wide test runs unify features, so
        // do not assume any specific provider is unavailable here.
        assert_eq!(providers.len(), fg_dns::ALL_NAMES.len());
        let registry_names: std::collections::HashSet<&str> = fg_dns::registry()
            .iter()
            .map(|(meta, _)| meta.name)
            .collect();
        for provider in providers {
            let name = provider["name"].as_str().expect("name");
            let expected = registry_names.contains(name);
            assert_eq!(
                provider["available"], expected,
                "availability must match the compiled registry for {name}"
            );
        }

        let (_, defaults) = app.send("GET", "/api/ddns/defaults", None).await;
        assert_eq!(defaults["interval"], 300);
        assert_eq!(defaults["forceInterval"], 3600);
        assert_eq!(defaults["httpTimeout"], 20);
        assert!(defaults["ipv4Urls"].as_array().expect("urls").len() >= 3);
        assert!(defaults["ipv6Urls"].as_array().expect("urls").len() >= 3);

        let (_, interfaces) = app.send("GET", "/api/ddns/netinterfaces", None).await;
        let list = interfaces["interfaces"].as_array().expect("interfaces");
        assert!(!list.is_empty(), "at least the loopback interface exists");

        // iptest runs a command source without touching the network.
        let (status, body) = app
            .send(
                "POST",
                "/api/ddns/iptest",
                Some(json!({
                    "family": "ipv4",
                    "source": {"enable": true, "kind": "command", "command": "echo 4.4.4.4"}
                })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["ip"], "4.4.4.4");
        let (status, body) = app
            .send(
                "POST",
                "/api/ddns/iptest",
                Some(json!({
                    "family": "ipv4",
                    "source": {"enable": true, "kind": "command", "command": "echo nope"}
                })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(!body["error"].as_str().unwrap().is_empty());
    }

    #[tokio::test]
    async fn invalid_json_and_validation_problems() {
        let app = harness().await;
        let (status, body) = app
            .send("POST", "/api/ddns/tasks", Some(json!({ "nope": true })))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid JSON body");
        // Missing provider credentials surface as problems.
        let mut broken = base_task("bad");
        broken["credentials"]["secret"] = "".into();
        broken["records"][0]["zone"] = "".into();
        let (status, body) = app.send("POST", "/api/ddns/tasks", Some(broken)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid ddns configuration");
        let problems = body["problems"].as_array().expect("problems");
        assert!(problems.iter().any(|problem| {
            problem["field"]
                .as_str()
                .unwrap()
                .ends_with("credentials.secret")
        }));
        assert!(
            problems
                .iter()
                .any(|problem| problem["field"].as_str().unwrap().ends_with(".zone"))
        );
        // Invalid item keys (path shape) are rejected before lookup.
        let (status, body) = app
            .send("DELETE", "/api/ddns/tasks/batch-delete", None)
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid item key");
    }
}
