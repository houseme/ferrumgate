//! Cron management routes (WP-62 §4): the task collection, run-now and the
//! spec parser. The task collection uses [`crate::model::FileConfig`]
//! and shares handlers between the standalone and authenticated routers.
//!
//! Endpoints (permission domain `cron`; the 4 generic log endpoints
//! `GET|DELETE /api/cron/logs`, `GET /api/cron/logs/export`,
//! `GET /api/cron/logs/sources` are served by fg-admin and not mounted
//! here):
//!
//! | Method | Path | Request | Response |
//! |---|---|---|---|
//! | GET | `/api/cron/tasks` | — | `[TaskView]` (normalized with `nextRun` and `history`) |
//! | GET | `/api/cron/tasks/{key}/history` | `?limit=1..=20` (default 5), optional `outcome`: `cancelled`, `skipped`, `succeeded` or `failed` | `{total,history}` with newest matching retained run metadata first |
//! | POST | `/api/cron/tasks` | `Task` | created `TaskView` |
//! | POST | `/api/cron/tasks/{key}/copy` | `Task` | created `TaskView` (fresh key, inserted after the source) |
//! | PUT | `/api/cron/tasks/{key}` | `Task` | replaced `TaskView` |
//! | PUT | `/api/cron/tasks/{key}/remark` | `{"remark":"…"}` | `{"ok":true}` |
//! | DELETE | `/api/cron/tasks/{key}` | — | `{"removed":1}` |
//! | PUT | `/api/cron/tasks/{key}/enable` | `{"enable":bool,"expectedEnable"?:bool}` | `{"ok":true}` or `409` on a stale enabled state |
//! | PUT | `/api/cron/tasks/{key}/schedule` | `{"spec":"…","expectedSpec":"…"}` | `{"ok":true}` or `409` on a stale expression or disk configuration |
//! | GET / PUT | `/api/cron/tasks/{key}/command-timeout` | PUT `{"timeout":1..=600,"expectedTimeout":1..=600}` | `{"timeout":…}` in seconds. A save applies at the next admission, with `409` on a stale observation or disk configuration. |
//! | GET | `/api/cron/tasks/{key}/http-timeout` | — | `{"timeout":seconds}` for an HTTP task |
//! | PUT | `/api/cron/tasks/{key}/http-timeout` | `{"timeout":seconds,"expectedTimeout":seconds}` | `{"timeout":seconds}` or `409` on a stale timeout or disk configuration |
//! | PUT | `/api/cron/tasks-order` | `{"keys":[…]}` full ordered list | `{"ok":true}` |
//! | PUT | `/api/cron/tasks-enable` | `{"keys":[…],"enable":bool}` | `{"changed":N}` |
//! | PUT | `/api/cron/tasks-group` | `{"keys":[…],"group":"…"}` | `{"ok":true}` |
//! | POST | `/api/cron/tasks-delete` | `{"keys":[…]}` | `{"removed":N}` |
//! | POST | `/api/cron/tasks/{key}/run` | — | run `RecordView`, or `{"ok":true,"skipped":true}` when the previous run is still going, or `500 {"error":…}` on failure |
//! | GET | `/api/cron/tasks/{key}/http-execution` | — | `{"execution":null}` or metadata for the active HTTP execution |
//! | POST | `/api/cron/tasks/{key}/http-execution/start` (managed API) | — | `202` with the admitted execution metadata, or `409` when the task is busy or is not an HTTP task |
//! | POST | `/api/cron/tasks/{key}/http-execution/cancel` | `{"id":"…"}` | `{"cancelled":true}` when accepted, or `409` if the execution ended or changed |
//! | GET | `/api/cron/tasks/{key}/command-execution` | — | `{"execution":null}` or metadata for the active Unix command execution |
//! | POST | `/api/cron/tasks/{key}/command-execution/cancel` | `{"id":"…"}` | `{"cancelled":true}` when accepted, or `409` if the execution ended or changed |
//! | POST | `/api/cron/parse` | `{"spec":"…","after"?:"…","count"?:1..=5,"timeZone"?:"…"}` | `{"ok":true,"description":"…"}` plus `nextRun` (UTC RFC 3339 or null) when `after` is supplied, and `nextRuns` with up to `count` timestamps when both are supplied. An explicit IANA `timeZone` applies only to this preview and requires `after`. |
//!
//! The task list includes the existing `history` field with execution output.
//! The per-task history endpoint projects `started` in UTC RFC 3339,
//! `durationMs`, `success`, `manual`, and `skipped` for every caller. Operator
//! cancellations also carry `cancelled: true`.
//! Mutations validate and persist before publishing
//! the new snapshot. Schedule edits rearm only the changed enabled task.
//! Changes to remarks preserve armed timers. Validation
//! problems return `400` with `{"error":…,"problems":[{"field":…,"reason":…}]}`.
//! Batch bodies carry at most 500 keys and all must exist before anything
//! is saved. Task keys follow the fg-admin collection convention: 12
//! lowercase hex characters generated on create/copy; a client-supplied
//! valid unique key is kept on create and always regenerated on copy.
//!
//! [`mount_admin`] installs these handlers with session/token permissions
//! (GET → `cron:read`, mutations → `cron:write`) and auditing.

pub(crate) mod cleanup;

use std::{collections::HashMap, sync::Arc};

use axum::{
    Extension, Json,
    body::Bytes,
    extract::{
        DefaultBodyLimit, Path, Query,
        rejection::{PathRejection, QueryRejection},
    },
    http::{Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use fg_admin::{ApiRouter, ReadOnly, RouteModels, SECRET_MASK};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::json;
use time::{OffsetDateTime, UtcOffset, format_description::well_known::Rfc3339};
use tokio::sync::RwLock;

use crate::{
    history::{HistoryOutcome, RunRecord, RunSummary},
    model::{FileConfig, Task, TaskKind, limits},
    runtime::{Execution, RunNow, Scheduler, StartHttpError, embedded_time_zone},
    schedule,
    validate::{normalize, validate, validate_spec},
};

/// Writes a candidate if the stored file matches the current [`FileConfig`].
/// Returns false if the stored configuration has changed.
pub type PersistFn = Arc<dyn Fn(&FileConfig, &FileConfig) -> anyhow::Result<bool> + Send + Sync>;

const SPEC_BODY_MAX_BYTES: u64 = 4096;
const TASK_TIMEOUT_BODY_MAX_BYTES: u64 = 1024;
const CANCEL_BODY_MAX_BYTES: u64 = 1024;
const PREVIEW_MAX_OCCURRENCES: u8 = 5;

/// Shared state behind the cron management routes.
///
/// `config` is the live desired snapshot (already normalized once loaded);
/// `persist` writes it and is invoked with the normalized candidate before
/// the snapshot advances; `on_change` tells the scheduler to restart the
/// per-task loops; `scheduler` answers run-now and history reads.
pub struct RoutesState {
    pub config: Arc<RwLock<FileConfig>>,
    pub on_change: Arc<dyn Fn() + Send + Sync>,
    pub persist: PersistFn,
    pub scheduler: Arc<Scheduler>,
}

/// A task as listed by the API, including its armed timer and run history.
#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskView {
    #[serde(flatten)]
    pub task: Task,
    /// The next armed trigger in UTC RFC 3339, or null while unarmed.
    pub next_run: Option<String>,
    pub history: Vec<RecordView>,
}

/// One run-history entry (`started` in UTC RFC 3339).
#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordView {
    pub started: String,
    pub duration_ms: u64,
    pub success: bool,
    pub manual: bool,
    pub skipped: bool,
    /// Present when an operator cancelled the execution.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub cancelled: bool,
    pub output: String,
}

fn record_view(record: &RunRecord) -> RecordView {
    let RunSummary {
        started,
        duration_ms,
        success,
        manual,
        skipped,
        cancelled,
    } = RunSummary::from(record);
    RecordView {
        started,
        duration_ms,
        success,
        manual,
        skipped,
        cancelled,
        output: record.output.clone(),
    }
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct HistoryQuery {
    /// Maximum number of records to return. Defaults to 5.
    #[serde(default = "default_history_limit")]
    #[schemars(range(min = 1, max = 20))]
    limit: usize,
    /// Restricts results to the selected execution outcome.
    #[serde(default)]
    #[schemars(with = "HistoryOutcome")]
    outcome: Option<HistoryOutcome>,
}

fn default_history_limit() -> usize {
    5
}

#[derive(serde::Serialize, JsonSchema)]
struct HistoryView {
    /// Number of matching records currently retained for the task, before applying the limit.
    total: usize,
    /// Latest retained records, newest insertion first.
    history: Vec<RunSummary>,
}

fn task_view(task: Task, scheduler: &Scheduler) -> TaskView {
    let history = scheduler
        .history(&task.key)
        .iter()
        .map(record_view)
        .collect();
    let next_run = scheduler
        .next_run(&task)
        .and_then(|next| next.format(&Rfc3339).ok());
    TaskView {
        task,
        next_run,
        history,
    }
}

/// Adds the cron collection, run-now and parser routes to `router`.
///
/// This standalone router requires authorization from its caller. Use
/// [`mount_admin`] for the management API.
pub fn mount(router: axum::Router, state: Arc<RoutesState>) -> axum::Router {
    let (list, create) = (state.clone(), state.clone());
    let history = state.clone();
    let (replace, remove) = (state.clone(), state.clone());
    let (copy, enable) = (state.clone(), state.clone());
    let remark = state.clone();
    let set_schedule = state.clone();
    let (http_timeout, set_http_timeout) = (state.clone(), state.clone());
    let (command_timeout, set_command_timeout) = (state.clone(), state.clone());
    let (run, order) = (state.clone(), state.clone());
    let (batch_enable, group) = (state.clone(), state.clone());
    let scheduler = state.scheduler.clone();
    let batch_delete = state;
    router
        .route(
            "/api/cron/tasks",
            get(move || async move { tasks_list(list, false).await })
                .post(move |body: Bytes| async move { tasks_create(create, body).await }),
        )
        .route(
            "/api/cron/tasks/{key}/history",
            get(move |path, query| tasks_history(history, path, query)),
        )
        .route(
            "/api/cron/tasks/{key}",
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
            "/api/cron/tasks/{key}/copy",
            post(
                move |path: Result<Path<String>, PathRejection>, body: Bytes| async move {
                    tasks_copy(copy, path, body).await
                },
            ),
        )
        .route(
            "/api/cron/tasks/{key}/enable",
            put(
                move |path: Result<Path<String>, PathRejection>, body: Bytes| async move {
                    tasks_enable(enable, path, body).await
                },
            ),
        )
        .route(
            "/api/cron/tasks/{key}/remark",
            put(
                move |path: Result<Path<String>, PathRejection>, body: Bytes| {
                    tasks_remark(remark, path, body)
                },
            ),
        )
        .route(
            "/api/cron/tasks/{key}/schedule",
            put(
                move |path: Result<Path<String>, PathRejection>, body: Bytes| {
                    tasks_schedule(set_schedule, path, body)
                },
            )
            .layer(DefaultBodyLimit::max(SPEC_BODY_MAX_BYTES as usize)),
        )
        .route(
            "/api/cron/tasks/{key}/http-timeout",
            get(move |path| tasks_timeout(http_timeout, path, TaskKind::Http))
                .put(move |path, body: Bytes| {
                    tasks_set_timeout(set_http_timeout, path, body, TaskKind::Http)
                })
                .layer(DefaultBodyLimit::max(TASK_TIMEOUT_BODY_MAX_BYTES as usize)),
        )
        .route(
            "/api/cron/tasks/{key}/command-timeout",
            get(move |path| tasks_timeout(command_timeout, path, TaskKind::Command))
                .put(move |path, body: Bytes| {
                    tasks_set_timeout(set_command_timeout, path, body, TaskKind::Command)
                })
                .layer(DefaultBodyLimit::max(TASK_TIMEOUT_BODY_MAX_BYTES as usize)),
        )
        .route(
            "/api/cron/tasks/{key}/run",
            post(
                move |path: Result<Path<String>, PathRejection>| async move {
                    tasks_run(run, path).await
                },
            ),
        )
        .route(
            "/api/cron/tasks-order",
            put(move |body: Bytes| async move { tasks_order(order, body).await }),
        )
        .route(
            "/api/cron/tasks-enable",
            put(move |body: Bytes| async move { tasks_batch_enable(batch_enable, body).await }),
        )
        .route(
            "/api/cron/tasks-group",
            put(move |body: Bytes| async move { tasks_group(group, body).await }),
        )
        .route(
            "/api/cron/tasks-delete",
            post(move |body: Bytes| async move { tasks_batch_delete(batch_delete, body).await }),
        )
        .route(
            "/api/cron/parse",
            post(move |body: Bytes| async move { parse_spec(&scheduler, body) })
                .layer(DefaultBodyLimit::max(SPEC_BODY_MAX_BYTES as usize)),
        )
}

/// Adds cron operations to the authenticated management API and its OpenAPI document.
pub fn mount_admin(router: ApiRouter, state: Arc<RoutesState>) -> ApiRouter {
    let (list, create) = (state.clone(), state.clone());
    let history = state.clone();
    let (replace, remove) = (state.clone(), state.clone());
    let (copy, enable) = (state.clone(), state.clone());
    let remark = state.clone();
    let set_schedule = state.clone();
    let (http_timeout, set_http_timeout) = (state.clone(), state.clone());
    let (command_timeout, set_command_timeout) = (state.clone(), state.clone());
    let (http_execution, cancel_http_execution) = (state.clone(), state.clone());
    let start_http_execution = state.scheduler.clone();
    let (command_execution, cancel_command_execution) = (state.clone(), state.clone());
    let (run, order) = (state.clone(), state.clone());
    let (batch_enable, group) = (state.clone(), state.clone());
    let scheduler = state.scheduler.clone();
    router
        .route(
            Method::GET,
            "/api/cron/tasks",
            "List scheduled tasks",
            move |Extension(ReadOnly(read_only)): Extension<ReadOnly>| tasks_list(list, read_only),
        )
        .modeled_route(
            Method::GET,
            "/api/cron/tasks/{key}/history",
            "Read retained run metadata for one scheduled task",
            RouteModels::default()
                .query::<HistoryQuery>()
                .response::<HistoryView>(),
            move |path, query| tasks_history(history, path, query),
        )
        .route(
            Method::POST,
            "/api/cron/tasks",
            "Create a scheduled task",
            move |body: Bytes| tasks_create(create, body),
        )
        .route(
            Method::PUT,
            "/api/cron/tasks/{key}",
            "Update a scheduled task",
            move |path: Result<Path<String>, PathRejection>, body: Bytes| {
                tasks_update(replace, path, body)
            },
        )
        .route(
            Method::DELETE,
            "/api/cron/tasks/{key}",
            "Delete a scheduled task",
            move |path: Result<Path<String>, PathRejection>| tasks_delete(remove, path),
        )
        .route(
            Method::POST,
            "/api/cron/tasks/{key}/copy",
            "Copy a scheduled task",
            move |path: Result<Path<String>, PathRejection>, body: Bytes| {
                tasks_copy(copy, path, body)
            },
        )
        .route(
            Method::PUT,
            "/api/cron/tasks/{key}/enable",
            "Enable or disable a scheduled task",
            move |path: Result<Path<String>, PathRejection>, body: Bytes| {
                tasks_enable(enable, path, body)
            },
        )
        .route(
            Method::PUT,
            "/api/cron/tasks/{key}/remark",
            "Update a scheduled task remark without rearming its timer",
            move |path: Result<Path<String>, PathRejection>, body: Bytes| {
                tasks_remark(remark, path, body)
            },
        )
        .modeled_upload_route(
            Method::PUT,
            "/api/cron/tasks/{key}/schedule",
            "Change the cron expression of one scheduled task if it still matches the observed expression",
            SPEC_BODY_MAX_BYTES,
            RouteModels::default()
                .request::<ScheduleChange>()
                .error_response(StatusCode::CONFLICT, "The observed expression or stored cron configuration has changed"),
            move |path: Result<Path<String>, PathRejection>, body: Bytes| {
                tasks_schedule(set_schedule, path, body)
            },
        )
        .modeled_route(
            Method::GET,
            "/api/cron/tasks/{key}/http-timeout",
            "Read the timeout in seconds of one scheduled HTTP task",
            RouteModels::default()
                .response::<TimeoutView>()
                .error_response(StatusCode::CONFLICT, "The task is not an HTTP task"),
            move |path| tasks_timeout(http_timeout, path, TaskKind::Http),
        )
        .modeled_upload_route(
            Method::PUT,
            "/api/cron/tasks/{key}/http-timeout",
            "Change the timeout for future runs of one scheduled HTTP task if its observed timeout still matches",
            TASK_TIMEOUT_BODY_MAX_BYTES,
            RouteModels::default()
                .request::<TimeoutChange>()
                .response::<TimeoutView>()
                .error_response(StatusCode::CONFLICT, "The task type, observed timeout, or stored cron configuration has changed"),
            move |path, body: Bytes| tasks_set_timeout(set_http_timeout, path, body, TaskKind::Http),
        )
        .modeled_route(
            Method::GET,
            "/api/cron/tasks/{key}/command-timeout",
            "Read the timeout in seconds of one scheduled command task",
            RouteModels::default()
                .response::<TimeoutView>()
                .error_response(StatusCode::CONFLICT, "The task is not a command task"),
            move |path| tasks_timeout(command_timeout, path, TaskKind::Command),
        )
        .modeled_upload_route(
            Method::PUT,
            "/api/cron/tasks/{key}/command-timeout",
            "Change the timeout for future command runs if its observed timeout still matches",
            TASK_TIMEOUT_BODY_MAX_BYTES,
            RouteModels::default()
                .request::<TimeoutChange>()
                .response::<TimeoutView>()
                .error_response(StatusCode::CONFLICT, "The task type, observed timeout, or stored cron configuration has changed"),
            move |path, body: Bytes| tasks_set_timeout(set_command_timeout, path, body, TaskKind::Command),
        )
        .modeled_route(
            Method::GET,
            "/api/cron/tasks/{key}/http-execution",
            "Read the admitted HTTP execution of one scheduled task",
            RouteModels::default().response::<ExecutionView>(),
            move |path| tasks_execution(http_execution, path, TaskKind::Http),
        )
        .modeled_upload_route(
            Method::POST,
            "/api/cron/tasks/{key}/http-execution/cancel",
            "Request cancellation of only the observed HTTP execution",
            CANCEL_BODY_MAX_BYTES,
            RouteModels::default()
                .request::<CancelExecution>()
                .response::<CancellationReceipt>()
                .error_response(StatusCode::CONFLICT, "The observed HTTP execution ended or changed"),
            move |path, body: Bytes| tasks_cancel_execution(cancel_http_execution, path, TaskKind::Http, body),
        )
        .modeled_route(
            Method::POST,
            "/api/cron/tasks/{key}/http-execution/start",
            "Admit a manual scheduled HTTP task and return its execution metadata",
            RouteModels::default()
                .response::<Execution>()
                .response_status(StatusCode::ACCEPTED)
                .error_response(StatusCode::CONFLICT, "The task is busy or has a different type")
                .error_response(StatusCode::SERVICE_UNAVAILABLE, "The scheduler cannot admit a run"),
            move |path| tasks_start_http_execution(start_http_execution, path),
        )
        .modeled_route(
            Method::GET,
            "/api/cron/tasks/{key}/command-execution",
            "Read the admitted Unix command execution of one scheduled task",
            RouteModels::default()
                .response::<ExecutionView>()
                .error_response(StatusCode::NOT_IMPLEMENTED, "Command cancellation requires Unix process groups"),
            move |path| tasks_execution(command_execution, path, TaskKind::Command),
        )
        .modeled_upload_route(
            Method::POST,
            "/api/cron/tasks/{key}/command-execution/cancel",
            "Request cancellation of only the observed Unix command execution",
            CANCEL_BODY_MAX_BYTES,
            RouteModels::default()
                .request::<CancelExecution>()
                .response::<CancellationReceipt>()
                .error_response(StatusCode::CONFLICT, "The observed command execution ended or changed")
                .error_response(StatusCode::NOT_IMPLEMENTED, "Command cancellation requires Unix process groups"),
            move |path, body: Bytes| tasks_cancel_execution(cancel_command_execution, path, TaskKind::Command, body),
        )
        .route(
            Method::POST,
            "/api/cron/tasks/{key}/run",
            "Run a scheduled task now",
            move |path: Result<Path<String>, PathRejection>| tasks_run(run, path),
        )
        .route(
            Method::PUT,
            "/api/cron/tasks-order",
            "Reorder scheduled tasks",
            move |body: Bytes| tasks_order(order, body),
        )
        .route(
            Method::PUT,
            "/api/cron/tasks-enable",
            "Enable or disable multiple scheduled tasks",
            move |body: Bytes| tasks_batch_enable(batch_enable, body),
        )
        .route(
            Method::PUT,
            "/api/cron/tasks-group",
            "Change the group of scheduled tasks",
            move |body: Bytes| tasks_group(group, body),
        )
        .route(
            Method::POST,
            "/api/cron/tasks-delete",
            "Delete multiple scheduled tasks",
            move |body: Bytes| tasks_batch_delete(state, body),
        )
        .upload_route(
            Method::POST,
            "/api/cron/parse",
            "Validate a cron expression",
            SPEC_BODY_MAX_BYTES,
            move |body: Bytes| async move { parse_spec(&scheduler, body) },
        )
}

/// A failed mutation: either a plain status/message pair shaped like the
/// fg-admin `ApiError` body, or the collected validation problems.
enum Failure {
    Api(StatusCode, String),
    Problems(Vec<crate::validate::Problem>),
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
                    "error": "invalid cron configuration",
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

/// Serializes writers and persists the candidate before publishing it.
///
/// Mirrors the fg-admin `Collection::change` commit order: the file is
/// written first and the in-memory snapshot only advances once the persist
/// hook succeeded, so a failed write leaves the desired state untouched.
#[allow(clippy::result_large_err)]
async fn mutate<T>(
    state: &RoutesState,
    change: impl FnOnce(&mut FileConfig) -> Change<T> + Send + 'static,
) -> Result<T, Response> {
    persist_change(state, Some(&state.on_change), Vec::new(), change).await
}

#[allow(clippy::result_large_err)]
async fn persist_change<T>(
    state: &RoutesState,
    on_saved: Option<&Arc<dyn Fn() + Send + Sync>>,
    removed: Vec<String>,
    change: impl FnOnce(&mut FileConfig) -> Change<T> + Send + 'static,
) -> Result<T, Response> {
    let mut guard = Arc::clone(&state.config).write_owned().await;
    let mut candidate = guard.clone();
    let (value, changed) = change(&mut candidate).map_err(Response::from)?;
    if changed {
        let persist = state.persist.clone();
        let notify = on_saved.cloned();
        let scheduler = (!removed.is_empty()).then(|| state.scheduler.clone());
        // Keep the transaction serialized through publication even if the request disconnects.
        let saved = tokio::task::spawn_blocking(move || {
            if !persist(&guard, &candidate)? {
                return Ok(false);
            }
            *guard = candidate;
            if let Some(scheduler) = scheduler {
                for key in removed {
                    scheduler.forget(&key);
                }
            }
            drop(guard);
            if let Some(notify) = notify {
                notify();
            }
            Ok::<bool, anyhow::Error>(true)
        })
        .await
        .map_err(|_| internal())?
        .map_err(|error| {
            tracing::warn!(%error, "persisting cron.json failed");
            internal()
        })?;
        if !saved {
            return Err(Failure::Api(
                StatusCode::CONFLICT,
                "cron configuration changed on disk; reload before saving".into(),
            )
            .into_response());
        }
    }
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
    *config = normalize(std::mem::take(config));
    let problems = validate(config);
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

/// Same key contract as the fg-admin collections: short, URL-safe, and not
/// colliding with batch-style path suffixes.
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
    let mut seen = std::collections::HashSet::new();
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
        if let Some(slot) = slots.remove(task.key.as_str()) {
            indices[slot] = index;
            if slots.is_empty() {
                break;
            }
        }
    }
    slots.is_empty().then_some(indices)
}

/// 12 lowercase hex characters, unique within the collection — the same
/// shape the fg-admin collections generate.
fn random_key(tasks: &[Task]) -> Result<String, Failure> {
    for _ in 0..8 {
        let mut bytes = [0; 8];
        getrandom::fill(&mut bytes[2..]).map_err(|_| {
            Failure::Api(
                StatusCode::INTERNAL_SERVER_ERROR,
                "key generation failed".into(),
            )
        })?;
        let key = format!("{:012x}", u64::from_be_bytes(bytes));
        if !tasks.iter().any(|task| task.key == key) {
            return Ok(key);
        }
    }
    Err(Failure::Api(
        StatusCode::INTERNAL_SERVER_ERROR,
        "unable to generate a unique task key".into(),
    ))
}

async fn tasks_list(state: Arc<RoutesState>, read_only: bool) -> Response {
    let guard = state.config.read().await;
    let config = normalize(guard.clone());
    let views: Vec<TaskView> = config
        .tasks
        .into_iter()
        .map(|task| {
            let mut view = task_view(task, &state.scheduler);
            if read_only {
                for record in &mut view.history {
                    record.output = SECRET_MASK.to_owned();
                }
            }
            view
        })
        .collect();
    Json(views).into_response()
}

async fn tasks_history(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<HistoryQuery>, QueryRejection>,
) -> Response {
    let key = match item_key(path) {
        Ok(key) => key,
        Err(error) => return error.into_response(),
    };
    let Ok(Query(HistoryQuery { limit, outcome })) = query else {
        return Failure::Api(StatusCode::BAD_REQUEST, "invalid history query".into())
            .into_response();
    };
    if !(1..=limits::HISTORY_PER_TASK).contains(&limit) {
        return Failure::Api(
            StatusCode::BAD_REQUEST,
            format!("limit must be between 1 and {}", limits::HISTORY_PER_TASK),
        )
        .into_response();
    }
    let config = state.config.read().await;
    if let Err(error) = locate(&config.tasks, &key) {
        return error.into_response();
    }
    let (total, history) = state.scheduler.history_summary(&key, limit, outcome);
    drop(config);
    Json(HistoryView { total, history }).into_response()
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
        // Copies always receive a generated key (fg-admin collection
        // behavior): the template only determines the insertion position.
        task.key = random_key(&config.tasks)?;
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

async fn tasks_remark(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
    body: Bytes,
) -> Response {
    let Ok(Remark { remark }) = serde_json::from_slice::<Remark>(&body) else {
        return decode_error();
    };
    let Ok(key) = item_key(path) else {
        return Failure::Api(StatusCode::BAD_REQUEST, "invalid item key".into()).into();
    };
    let remark = remark.trim();
    if remark.chars().count() > limits::REMARK_MAX_CHARS {
        return Failure::Api(
            StatusCode::BAD_REQUEST,
            format!(
                "remark must have at most {} characters",
                limits::REMARK_MAX_CHARS
            ),
        )
        .into();
    }
    let remark = remark.to_owned();
    let result = persist_change(&state, None, Vec::new(), move |config| {
        let index = locate(&config.tasks, &key)?;
        let field = &mut config.tasks[index].remark;
        if *field == remark {
            return Ok(((), false));
        }
        *field = remark;
        Ok(((), true))
    })
    .await;
    match result {
        Ok(_) => Json(json!({"ok": true})).into_response(),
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
    match persist_change(
        &state,
        Some(&state.on_change),
        vec![key.clone()],
        move |config| {
            let index = locate(&config.tasks, &key)?;
            config.tasks.remove(index);
            Ok((Json(json!({ "removed": 1 })), true))
        },
    )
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
    let Ok(Enable {
        enable,
        expected_enable,
    }) = serde_json::from_slice::<Enable>(&body)
    else {
        return decode_error();
    };
    let Ok(key) = item_key(path) else {
        return Failure::Api(StatusCode::BAD_REQUEST, "invalid item key".into()).into();
    };
    match mutate(&state, move |config| {
        let index = locate(&config.tasks, &key)?;
        let task = &mut config.tasks[index];
        if expected_enable.is_some_and(|expected| task.enable != expected) {
            return Err(Failure::Api(
                StatusCode::CONFLICT,
                "scheduled task enabled state has changed".into(),
            ));
        }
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

async fn tasks_schedule(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
    body: Bytes,
) -> Response {
    let Ok(ScheduleChange {
        spec,
        expected_spec,
    }) = serde_json::from_slice(&body)
    else {
        return decode_error();
    };
    let key = match item_key(path) {
        Ok(key) => key,
        Err(failure) => return failure.into(),
    };
    match mutate(&state, move |config| {
        let index = locate(&config.tasks, &key)?;
        let task = &mut config.tasks[index];
        if task.spec != expected_spec {
            return Err(Failure::Api(
                StatusCode::CONFLICT,
                "scheduled task expression has changed".into(),
            ));
        }
        let spec = spec.trim();
        validate_spec(&key, spec).map_err(|problem| Failure::Problems(vec![problem]))?;
        if task.spec == spec {
            return Ok(((), false));
        }
        task.spec = spec.to_owned();
        Ok(((), true))
    })
    .await
    {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(response) => response,
    }
}

async fn tasks_timeout(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
    kind: TaskKind,
) -> Result<Json<TimeoutView>, Failure> {
    let key = item_key(path)?;
    let config = state.config.read().await;
    let task = &config.tasks[locate(&config.tasks, &key)?];
    Ok(Json(TimeoutView {
        timeout: task_timeout(task, kind)?,
    }))
}

async fn tasks_set_timeout(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
    body: Bytes,
    kind: TaskKind,
) -> Response {
    let Ok(TimeoutChange {
        timeout,
        expected_timeout,
    }) = serde_json::from_slice(&body)
    else {
        return decode_error();
    };
    let (label, max) = match kind {
        TaskKind::Http => ("HTTP", limits::HTTP_TIMEOUT_MAX),
        TaskKind::Command => ("command", limits::COMMAND_TIMEOUT_MAX),
    };
    let range = 1..=max;
    if !range.contains(&timeout) || !range.contains(&expected_timeout) {
        return Failure::Api(
            StatusCode::BAD_REQUEST,
            format!("{label} timeout must be between 1 and {max} seconds"),
        )
        .into_response();
    }
    let key = match item_key(path) {
        Ok(key) => key,
        Err(failure) => return failure.into_response(),
    };
    // Timers read the task snapshot when admitting a run, so a timeout edit
    // does not need to rearm them or affect an execution already in progress.
    match persist_change(&state, None, Vec::new(), move |config| {
        let index = locate(&config.tasks, &key)?;
        let task = &mut config.tasks[index];
        let current = task_timeout(task, kind)?;
        if current != expected_timeout {
            return Err(Failure::Api(
                StatusCode::CONFLICT,
                format!("scheduled task {label} timeout has changed"),
            ));
        }
        let changed = current != timeout;
        if changed {
            match kind {
                TaskKind::Http => {
                    if let Some(http) = &mut task.http {
                        http.timeout = timeout;
                    }
                }
                TaskKind::Command => {
                    task.command_timeout =
                        (timeout != limits::COMMAND_TIMEOUT_MAX).then_some(timeout);
                }
            }
        }
        Ok((TimeoutView { timeout }, changed))
    })
    .await
    {
        Ok(view) => Json(view).into_response(),
        Err(response) => response,
    }
}

fn task_timeout(task: &Task, kind: TaskKind) -> Result<u32, Failure> {
    let timeout = match (kind, task.kind) {
        (TaskKind::Command, TaskKind::Command) => Some(task.command_timeout_seconds()),
        (TaskKind::Http, TaskKind::Http) => task.http.as_ref().map(|http| http.timeout),
        _ => None,
    };
    timeout.ok_or_else(|| {
        Failure::Api(
            StatusCode::CONFLICT,
            match kind {
                TaskKind::Http => "scheduled task is not an HTTP task",
                TaskKind::Command => "scheduled task is not a command task",
            }
            .into(),
        )
    })
}

#[derive(serde::Serialize, JsonSchema)]
struct ExecutionView {
    execution: Option<Execution>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct CancelExecution {
    /// ID read from the corresponding active execution endpoint.
    #[schemars(length(min = 32, max = 32), regex(pattern = "^[0-9a-f]{32}$"))]
    id: String,
}

#[derive(serde::Serialize, JsonSchema)]
struct CancellationReceipt {
    /// The cancellation request was accepted by the still-active execution.
    cancelled: bool,
}

async fn tasks_start_http_execution(
    scheduler: Arc<Scheduler>,
    path: Result<Path<String>, PathRejection>,
) -> Response {
    let key = match item_key(path) {
        Ok(key) => key,
        Err(failure) => return failure.into(),
    };
    let (status, message) = match scheduler.start_http_execution(&key).await {
        Ok(execution) => {
            return (
                StatusCode::ACCEPTED,
                [(axum::http::header::CACHE_CONTROL, "no-store")],
                Json(execution),
            )
                .into_response();
        }
        Err(StartHttpError::NotFound) => return missing_item().into(),
        Err(StartHttpError::WrongKind) => {
            (StatusCode::CONFLICT, "scheduled task is not an HTTP task")
        }
        Err(StartHttpError::Busy) => (
            StatusCode::CONFLICT,
            "scheduled task already has an active execution",
        ),
        Err(StartHttpError::Unavailable) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "scheduler cannot admit an execution",
        ),
    };
    Failure::Api(status, message.into()).into()
}

async fn tasks_execution(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
    kind: TaskKind,
) -> Response {
    let key = match item_key(path) {
        Ok(key) => key,
        Err(failure) => return failure.into(),
    };
    let config = state.config.read().await;
    if !config.tasks.iter().any(|task| task.key == key) {
        return missing_item().into();
    }
    if !cfg!(unix) && kind == TaskKind::Command {
        return command_cancellation_unavailable().into();
    }
    Json(ExecutionView {
        execution: state.scheduler.execution(&key, kind),
    })
    .into_response()
}

async fn tasks_cancel_execution(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
    kind: TaskKind,
    body: Bytes,
) -> Response {
    let key = match item_key(path) {
        Ok(key) => key,
        Err(failure) => return failure.into(),
    };
    let Ok(CancelExecution { id }) = serde_json::from_slice(&body) else {
        return decode_error();
    };
    if id.len() != 32
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Failure::Api(StatusCode::BAD_REQUEST, "invalid execution ID".into()).into();
    }
    let config = state.config.read().await;
    if !config.tasks.iter().any(|task| task.key == key) {
        return missing_item().into();
    }
    if !cfg!(unix) && kind == TaskKind::Command {
        return command_cancellation_unavailable().into();
    }
    if !state.scheduler.cancel_execution(&key, kind, &id) {
        return Failure::Api(
            StatusCode::CONFLICT,
            match kind {
                TaskKind::Http => "the observed HTTP execution ended or changed",
                TaskKind::Command => "the observed command execution ended or changed",
            }
            .into(),
        )
        .into();
    }
    Json(CancellationReceipt { cancelled: true }).into_response()
}

fn command_cancellation_unavailable() -> Failure {
    Failure::Api(
        StatusCode::NOT_IMPLEMENTED,
        "command cancellation requires Unix process groups".into(),
    )
}

async fn tasks_run(state: Arc<RoutesState>, path: Result<Path<String>, PathRejection>) -> Response {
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
    match state.scheduler.run_now(&key).await {
        RunNow::NotFound => missing_item().into(),
        RunNow::Busy => Json(json!({ "ok": true, "skipped": true })).into_response(),
        RunNow::Record(record) => {
            let view = record_view(&record);
            if record.success {
                Json(view).into_response()
            } else {
                let message = if record.output.is_empty() {
                    "任务执行失败".to_owned()
                } else {
                    record.output
                };
                Failure::Api(StatusCode::INTERNAL_SERVER_ERROR, message).into_response()
            }
        }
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
    match persist_change(
        &state,
        Some(&state.on_change),
        keys.clone(),
        move |config| {
            // Every requested key must exist; no partial removals.
            find_indices(&config.tasks, &keys).ok_or_else(missing_item)?;
            let removed: std::collections::HashSet<_> = keys.iter().map(String::as_str).collect();
            config
                .tasks
                .retain(|task| !removed.contains(task.key.as_str()));
            let count = keys.len();
            Ok((Json(json!({ "removed": count })), true))
        },
    )
    .await
    {
        Ok(removed) => removed.into_response(),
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
        let unchanged = indices.iter().enumerate().all(|(index, &old)| index == old);
        if unchanged {
            return Ok((Json(json!({ "ok": true })), false));
        }
        let mut destination = vec![0; indices.len()];
        for (new, old) in indices.into_iter().enumerate() {
            destination[old] = new;
        }
        for index in 0..destination.len() {
            while destination[index] != index {
                let new = destination[index];
                config.tasks.swap(index, new);
                destination.swap(index, new);
            }
        }
        Ok((Json(json!({ "ok": true })), true))
    })
    .await
    {
        Ok(ok) => ok.into_response(),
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

fn parse_spec(scheduler: &Scheduler, body: Bytes) -> Response {
    let Ok(ParseRequest {
        spec,
        after,
        count,
        time_zone,
    }) = serde_json::from_slice::<ParseRequest>(&body)
    else {
        return decode_error();
    };
    if count.is_some_and(|count| !(1..=PREVIEW_MAX_OCCURRENCES).contains(&count)) {
        return Failure::Api(
            StatusCode::BAD_REQUEST,
            format!("count must be between 1 and {PREVIEW_MAX_OCCURRENCES}"),
        )
        .into_response();
    }
    let parsed = match schedule::parse(&spec) {
        Ok(parsed) => parsed,
        Err(error) => return Failure::Api(StatusCode::BAD_REQUEST, error.0).into_response(),
    };
    let Some(after) = after else {
        if count.is_some() {
            return Failure::Api(StatusCode::BAD_REQUEST, "count requires after".into())
                .into_response();
        }
        if time_zone.is_some() {
            return Failure::Api(StatusCode::BAD_REQUEST, "timeZone requires after".into())
                .into_response();
        }
        return Json(json!({ "ok": true, "description": parsed.describe() })).into_response();
    };
    let Some(after) = OffsetDateTime::parse(&after, &Rfc3339)
        .ok()
        .and_then(|after| after.checked_to_offset(UtcOffset::UTC))
    else {
        return Failure::Api(
            StatusCode::BAD_REQUEST,
            "after must be an RFC 3339 timestamp".into(),
        )
        .into_response();
    };
    let zone = match time_zone {
        Some(name) => embedded_time_zone(&name).ok_or_else(|| {
            Failure::Api(StatusCode::BAD_REQUEST, "unrecognized IANA timeZone".into())
        }),
        None => scheduler.effective_zone().ok_or_else(|| {
            Failure::Api(
                StatusCode::SERVICE_UNAVAILABLE,
                "cron time zone is not ready".into(),
            )
        }),
    };
    let zone = match zone {
        Ok(zone) => zone,
        Err(error) => return error.into_response(),
    };
    let mut cursor = after;
    let mut occurrences = std::iter::from_fn(|| {
        cursor = parsed
            .next_in_zone(cursor, &zone)?
            .checked_to_offset(UtcOffset::UTC)?;
        cursor.format(&Rfc3339).ok()
    });
    let description = parsed.describe();
    if let Some(count) = count {
        let runs = occurrences.take(usize::from(count)).collect::<Vec<_>>();
        Json(json!({
            "ok": true, "description": description, "nextRun": runs.first(), "nextRuns": runs,
        }))
        .into_response()
    } else {
        Json(json!({ "ok": true, "description": description, "nextRun": occurrences.next() }))
            .into_response()
    }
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
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Enable {
    enable: bool,
    #[serde(default, deserialize_with = "expected_enable")]
    expected_enable: Option<bool>,
}

fn expected_enable<'de, D: serde::Deserializer<'de>>(value: D) -> Result<Option<bool>, D::Error> {
    bool::deserialize(value).map(Some)
}

#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ScheduleChange {
    /// New expression accepted by the scheduler. Surrounding whitespace is trimmed.
    spec: String,
    /// Exact expression last read from the task list.
    expected_spec: String,
}

#[derive(serde::Serialize, JsonSchema)]
struct TimeoutView {
    /// Execution timeout in seconds.
    timeout: u32,
}

#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TimeoutChange {
    /// Execution timeout in seconds for future runs.
    #[schemars(range(min = 1, max = 600))]
    timeout: u32,
    /// Exact timeout last read from the task.
    #[schemars(range(min = 1, max = 600))]
    expected_timeout: u32,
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
struct Remark {
    remark: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ParseRequest {
    spec: String,
    after: Option<String>,
    count: Option<u8>,
    time_zone: Option<String>,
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

    /// A mounted router over an in-memory store, counting persist calls.
    struct Harness {
        addr: std::net::SocketAddr,
        persists: Arc<AtomicUsize>,
        notifications: Arc<AtomicUsize>,
        last_saved: Arc<Mutex<Option<FileConfig>>>,
    }

    async fn harness() -> Harness {
        let persists = Arc::new(AtomicUsize::new(0));
        let last_saved: Arc<Mutex<Option<FileConfig>>> = Arc::new(Mutex::new(None));
        let config = Arc::new(RwLock::new(FileConfig::default()));
        let scheduler = Arc::new(Scheduler::new(config.clone(), None));
        let (count_persist, slot) = (persists.clone(), last_saved.clone());
        let persist: PersistFn = Arc::new(move |_, config: &FileConfig| {
            serde_json::to_vec_pretty(config)?;
            *slot.lock().expect("slot") = Some(config.clone());
            count_persist.fetch_add(1, Ordering::SeqCst);
            Ok(true)
        });
        let notifications = Arc::new(AtomicUsize::new(0));
        let count_notify = notifications.clone();
        let notify = scheduler.on_change_handle();
        let state = Arc::new(RoutesState {
            config,
            on_change: Arc::new(move || {
                count_notify.fetch_add(1, Ordering::SeqCst);
                notify();
            }),
            persist,
            scheduler,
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
            notifications,
            last_saved,
        }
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
            let (status, body) = self.send("POST", "/api/cron/tasks", Some(task)).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            body
        }

        async fn keys(&self) -> Vec<String> {
            let (_, body) = self.send("GET", "/api/cron/tasks", None).await;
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
            "spec": "@daily",
            "type": "command",
            "command": "echo ok",
            "remark": ""
        })
    }

    fn base_http_task(key: &str) -> serde_json::Value {
        json!({
            "key": key,
            "name": if key.is_empty() { "http task" } else { key },
            "group": "",
            "enable": false,
            "spec": "*/5 * * * *",
            "type": "http",
            "command": "",
            "http": {
                "url": "https://example.com/hook",
                "method": "POST",
                "headers": ["X-Token: abc"],
                "body": "",
                "successContent": ["ok"],
                "timeout": 0,
                "insecureSkipVerify": false
            },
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
    async fn remark_updates_only_metadata_without_notifying_the_scheduler() {
        let app = harness().await;
        app.create(base_http_task("web")).await;
        let original = app.last_saved.lock().unwrap().clone().unwrap();
        let route = "/api/cron/tasks/web/remark";
        let request = json!({"remark": "  Primary callback  "});
        let (status, response) = app.send("PUT", route, Some(request.clone())).await;
        assert_eq!(status, StatusCode::OK, "{response}");
        let (status, response) = app.send("PUT", route, Some(request)).await;
        assert_eq!(status, StatusCode::OK, "{response}");
        assert_eq!(app.persists.load(Ordering::SeqCst), 2);
        assert_eq!(app.notifications.load(Ordering::SeqCst), 1);
        let mut expected = original;
        expected.tasks[0].remark = "Primary callback".into();
        assert_eq!(app.last_saved.lock().unwrap().as_ref(), Some(&expected));
        let (status, _) = app
            .send(
                "PUT",
                route,
                Some(json!({"remark": "超".repeat(limits::REMARK_MAX_CHARS + 1)})),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = app
            .send(
                "PUT",
                route,
                Some(json!({"remark": "valid", "enable": true})),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(app.persists.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn create_keeps_valid_unique_key_and_lists_with_history() {
        let app = harness().await;
        let created = app.create(base_task("")).await;
        assert!(
            is_generated_key(created["key"].as_str().expect("key")),
            "{created}"
        );
        // The view carries the read-only history field.
        assert_eq!(created["history"], serde_json::json!([]));
        assert_eq!(created["spec"], "@daily");
        let (status, tasks) = app.send("GET", "/api/cron/tasks", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(tasks.as_array().expect("array").len(), 1);
        assert_eq!(tasks[0]["key"], created["key"]);
        // A valid unique client key is kept; a duplicate one is regenerated.
        let kept = app.create(base_task("web")).await;
        assert_eq!(kept["key"], "web");
        let clash = app.create(base_task("web")).await;
        assert!(is_generated_key(clash["key"].as_str().expect("key")));
        // The persist hook received the normalized candidate (three tasks).
        let saved = app
            .last_saved
            .lock()
            .expect("slot")
            .clone()
            .expect("persisted");
        assert_eq!(saved.tasks.len(), 3);
        let app = harness().await;
        let created = app.create(base_http_task("")).await;
        assert_eq!(created["http"]["timeout"], 30, "timeout: 0 normalizes");
        assert_eq!(created["http"]["successContent"], serde_json::json!(["ok"]));
    }

    #[tokio::test]
    async fn update_replaces_and_missing_key_is_404() {
        let app = harness().await;
        let created = app.create(base_task("job")).await;
        let mut replacement = base_task("ignored");
        replacement["name"] = "renamed".into();
        replacement["spec"] = "0 9 * * *".into();
        let (status, body) = app
            .send("PUT", "/api/cron/tasks/job", Some(replacement))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["key"], "job", "the path key wins over the body key");
        assert_eq!(body["name"], "renamed");
        let (status, body) = app
            .send("PUT", "/api/cron/tasks/nope", Some(base_task("nope")))
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body["error"], "item not found");
        drop(created);
    }

    #[tokio::test]
    async fn copy_assigns_fresh_key_after_source() {
        let app = harness().await;
        app.create(base_task("first")).await;
        app.create(base_task("second")).await;
        let (status, copied) = app
            .send(
                "POST",
                "/api/cron/tasks/first/copy",
                Some(base_task("first")),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{copied}");
        assert!(is_generated_key(copied["key"].as_str().expect("key")));
        assert_eq!(
            app.keys().await,
            ["first", copied["key"].as_str().unwrap(), "second"]
        );
    }

    #[tokio::test]
    async fn enable_single_ok_and_batch_reports_changed() {
        let app = harness().await;
        app.create(base_task("a")).await;
        app.create(base_task("b")).await;
        let (status, body) = app
            .send(
                "PUT",
                "/api/cron/tasks/a/enable",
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
                "/api/cron/tasks/a/enable",
                Some(json!({ "enable": true })),
            )
            .await;
        assert_eq!(body["ok"], true);
        assert_eq!(app.persists.load(Ordering::SeqCst), persists_before);
        let (status, body) = app
            .send(
                "PUT",
                "/api/cron/tasks-enable",
                Some(json!({ "keys": ["a", "b"], "enable": true })),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["changed"], 1, "a was already on, b flipped");
        let (_, body) = app
            .send(
                "PUT",
                "/api/cron/tasks-enable",
                Some(json!({ "keys": ["a", "b"], "enable": true })),
            )
            .await;
        assert_eq!(body["changed"], 0);
        let (status, body) = app
            .send(
                "PUT",
                "/api/cron/tasks-enable",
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
                "/api/cron/tasks-order",
                Some(json!({ "keys": ["b"] })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "order must include every item once");
        let (status, _) = app
            .send(
                "PUT",
                "/api/cron/tasks-order",
                Some(json!({ "keys": ["b", "ghost"] })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = app
            .send(
                "PUT",
                "/api/cron/tasks-order",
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
                "/api/cron/tasks-group",
                Some(json!({ "keys": ["a", "b"], "group": "夜间" })),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], true);
        let (_, tasks) = app.send("GET", "/api/cron/tasks", None).await;
        assert!(
            tasks
                .as_array()
                .unwrap()
                .iter()
                .all(|task| task["group"] == "夜间")
        );
        let (status, _) = app
            .send(
                "POST",
                "/api/cron/tasks-delete",
                Some(json!({ "keys": ["a", "ghost"] })),
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "no partial removals");
        let (status, body) = app
            .send(
                "POST",
                "/api/cron/tasks-delete",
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
                "/api/cron/tasks-delete",
                Some(json!({ "keys": many })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "expected between 1 and 500 valid keys");
    }

    #[tokio::test]
    async fn parse_endpoint_returns_description_or_error() {
        let app = harness().await;
        let (status, body) = app
            .send(
                "POST",
                "/api/cron/parse",
                Some(json!({ "spec": "*/10 * * * *" })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body, json!({ "ok": true, "description": "每 10 分钟" }));
        let (status, body) = app
            .send(
                "POST",
                "/api/cron/parse",
                Some(json!({ "spec": "@every 10m", "after": "2026-06-01T00:00:00+05:45" })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["nextRun"], "2026-05-31T18:25:00Z");
        assert!(body.get("nextRuns").is_none());
        let (status, body) = app
            .send(
                "POST",
                "/api/cron/parse",
                Some(json!({
                    "spec": "0 0 31 2 *", "after": "2026-06-01T00:00:00Z", "count": 5,
                })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body.get("nextRun"), Some(&serde_json::Value::Null));
        assert_eq!(body["nextRuns"], json!([]));
        let (status, body) = app
            .send(
                "POST",
                "/api/cron/parse",
                Some(json!({ "spec": "61 * * * *" })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body["error"].as_str().expect("error").contains("范围"));
        let (status, _) = app
            .send("POST", "/api/cron/parse", Some(json!({ "nope": 1 })))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn parse_endpoint_bounds_occurrence_count() {
        let app = harness().await;
        let (status, body) = app
            .send(
                "POST",
                "/api/cron/parse",
                Some(json!({
                    "spec": "@every 10m", "after": "2026-06-01T00:00:00+05:45", "count": 5,
                })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["nextRun"], "2026-05-31T18:25:00Z");
        assert_eq!(
            body["nextRuns"],
            json!([
                "2026-05-31T18:25:00Z",
                "2026-05-31T18:35:00Z",
                "2026-05-31T18:45:00Z",
                "2026-05-31T18:55:00Z",
                "2026-05-31T19:05:00Z",
            ])
        );

        for body in [
            json!({ "spec": "@daily", "after": "2026-06-01T00:00:00Z", "count": 0 }),
            json!({ "spec": "@daily", "after": "2026-06-01T00:00:00Z", "count": 6 }),
            json!({ "spec": "@daily", "count": 1 }),
        ] {
            let (status, body) = app.send("POST", "/api/cron/parse", Some(body)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        }
    }

    #[tokio::test]
    async fn parse_endpoint_accepts_an_explicit_calendar_zone() {
        let app = harness().await;
        let path = "/api/cron/parse";
        let after = "2026-03-28T22:00:00Z";
        let (status, body) = app
            .send(
                "POST",
                path,
                Some(json!({
                    "spec": "30 2 * * *", "after": after, "count": 2, "timeZone": "Europe/Berlin",
                })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        // The first matching local time falls in the spring-forward gap.
        assert_eq!(body["nextRun"], "2026-03-30T00:30:00Z");
        assert_eq!(
            body["nextRuns"],
            json!(["2026-03-30T00:30:00Z", "2026-03-31T00:30:00Z"])
        );

        for (request, message) in [
            (
                json!({ "spec": "@daily", "timeZone": "Europe/Berlin" }),
                "timeZone requires after",
            ),
            (
                json!({ "spec": "@daily", "after": after, "timeZone": "Mars/Olympus" }),
                "unrecognized IANA timeZone",
            ),
            (
                json!({ "spec": "@daily", "after": after, "timeZone": "" }),
                "unrecognized IANA timeZone",
            ),
        ] {
            let (status, body) = app.send("POST", path, Some(request)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
            assert_eq!(body["error"], message);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn run_now_returns_record_and_records_history() {
        let app = harness().await;
        let mut task = base_task("");
        task["enable"] = true.into();
        task["spec"] = "@daily".into();
        let created = app.create(task).await;
        let key = created["key"].as_str().expect("key").to_owned();
        let (status, body) = app
            .send("POST", &format!("/api/cron/tasks/{key}/run"), None)
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["manual"], true);
        assert_eq!(body["success"], true);
        assert_eq!(body["output"].as_str().expect("output").trim_end(), "ok");
        // The history is served with the task list.
        let (_, tasks) = app.send("GET", "/api/cron/tasks", None).await;
        assert_eq!(tasks[0]["history"].as_array().expect("history").len(), 1);
        assert_eq!(tasks[0]["history"][0]["manual"], true);
        assert_eq!(tasks[0]["history"][0]["skipped"], false);
        // Failures surface as errors but are recorded too.
        let mut failing = base_task("");
        failing["command"] = "exit 3".into();
        let failing = app.create(failing).await;
        let failing_key = failing["key"].as_str().expect("key").to_owned();
        let (status, _) = app
            .send("POST", &format!("/api/cron/tasks/{failing_key}/run"), None)
            .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        let (_, tasks) = app.send("GET", "/api/cron/tasks", None).await;
        let failed = tasks
            .as_array()
            .unwrap()
            .iter()
            .find(|task| task["key"] == failing_key.as_str())
            .expect("task");
        assert_eq!(failed["history"][0]["success"], false);
        // Missing task: 404.
        let (status, body) = app.send("POST", "/api/cron/tasks/ghost/run", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body["error"], "item not found");
    }

    #[tokio::test]
    async fn invalid_json_and_unknown_fields_are_rejected() {
        let app = harness().await;
        let (status, body) = app
            .send("POST", "/api/cron/tasks", Some(json!({ "nope": true })))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid JSON body");
        let (status, body) = app
            .send(
                "PUT",
                "/api/cron/tasks-order",
                Some(json!({ "keys": [], "extra": 1 })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid JSON body");
        let (status, _) = app
            .send(
                "PUT",
                "/api/cron/tasks/a/enable",
                Some(json!({ "enable": "yes" })),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        // Invalid item keys (path shape) are rejected before lookup.
        let (status, body) = app
            .send("DELETE", "/api/cron/tasks/batch-delete", None)
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid item key");
    }

    #[tokio::test]
    async fn invalid_spec_is_rejected_with_problems() {
        let app = harness().await;
        let mut task = base_task("bad");
        task["spec"] = "* * * *".into();
        let (status, body) = app.send("POST", "/api/cron/tasks", Some(task)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid cron configuration");
        let problems = body["problems"].as_array().expect("problems");
        assert!(
            problems
                .iter()
                .any(|problem| problem["field"].as_str().unwrap().ends_with(".spec"))
        );
    }
}
