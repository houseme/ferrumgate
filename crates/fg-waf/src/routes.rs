//! WAF management HTTP routes (WP-55 §4).
//!
//! Endpoints (permission domain `waf`; the 4 generic log endpoints
//! `GET|DELETE /api/waf/logs`, `GET /api/waf/logs/export`,
//! `GET /api/waf/logs/sources` are wired by fg-admin, while a read-only
//! in-memory hit-log endpoint is also provided at `/api/waf/hits` for direct
//! querying):
//!
//! | Method | Path | Request | Response |
//! |---|---|---|---|
//! | GET | `/api/waf/instances` | — | `[InstanceView]` |
//! | POST | `/api/waf/instances` | `Instance` | created `InstanceView` |
//! | POST | `/api/waf/instances/{key}/copy` | `Instance` (or `{}`) | copied `InstanceView` |
//! | PUT | `/api/waf/instances/{key}` | `Instance` | updated `InstanceView` |
//! | DELETE | `/api/waf/instances/{key}` | — | `{"removed":1}` |
//! | PUT | `/api/waf/instances/{key}/enable` | `{"enable":bool}` | `{"ok":true}` |
//! | PUT | `/api/waf/instances-order` | `{"keys":[…]}` | `{"ok":true}` |
//! | PUT | `/api/waf/instances-enable` | `{"keys":[…],"enable":bool}` | `{"changed":N}` |
//! | PUT | `/api/waf/instances-group` | `{"keys":[…],"group":"…"}` | `{"ok":true}` |
//! | POST | `/api/waf/instances-delete` | `{"keys":[…]}` | `{"removed":N}` |
//! | POST | `/api/waf/safeline/test` | `SafeLineTestRequest` | `SafeLineTestResult` |
//! | GET | `/api/waf/crs` | — | `{"version":…,"files":[…]}` |
//! | GET | `/api/waf/crs/{file}` | — | `{"name":…,"version":…,"content":…}` |

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use axum::{
    Json,
    body::Bytes,
    extract::{Path, rejection::PathRejection},
    http::{StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::RwLock;

use crate::{
    crs,
    model::{FileConfig, Instance, SafeLine, limits},
    provider::{InstanceStatus, LogFilter, WafManager},
    safeline::SafeLineClient,
    validate::{Problem, generate_key, is_valid_key, normalize, validate, validate_safeline},
};

/// Callback persisting `waf.json` atomically through `ConfigStore`.
pub type PersistFn = Arc<dyn Fn(&FileConfig) -> anyhow::Result<()> + Send + Sync>;

/// Shared state backing the WAF management routes.
pub struct RoutesState {
    pub config: Arc<RwLock<FileConfig>>,
    pub manager: Arc<WafManager>,
    pub persist: PersistFn,
}

/// One WAF instance returned by the management API, combining persisted fields
/// with read-only runtime display fields (WP-55 §4).
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstanceView {
    #[serde(flatten)]
    pub instance: Instance,
    #[serde(flatten)]
    pub status: InstanceStatus,
}

fn instance_view(instance: Instance, manager: &WafManager) -> InstanceView {
    let status = manager.instance_status(&instance.key);
    InstanceView { instance, status }
}

/// Mounts all WAF management routes onto `router`.
pub fn mount(router: axum::Router, state: Arc<RoutesState>) -> axum::Router {
    let (list, create) = (state.clone(), state.clone());
    let (update, remove) = (state.clone(), state.clone());
    let (copy, enable) = (state.clone(), state.clone());
    let (order, batch_enable) = (state.clone(), state.clone());
    let (group, batch_delete) = (state.clone(), state.clone());
    let (safeline_test, hits) = (state.clone(), state);

    router
        .route(
            "/api/waf/instances",
            get(move || async move { instances_list(list).await })
                .post(move |body: Bytes| async move { instances_create(create, body).await }),
        )
        .route(
            "/api/waf/instances/{key}",
            put(
                move |path: Result<Path<String>, PathRejection>, body: Bytes| async move {
                    instances_update(update, path, body).await
                },
            )
            .delete(
                move |path: Result<Path<String>, PathRejection>| async move {
                    instances_delete(remove, path).await
                },
            ),
        )
        .route(
            "/api/waf/instances/{key}/copy",
            post(
                move |path: Result<Path<String>, PathRejection>, body: Bytes| async move {
                    instances_copy(copy, path, body).await
                },
            ),
        )
        .route(
            "/api/waf/instances/{key}/enable",
            put(
                move |path: Result<Path<String>, PathRejection>, body: Bytes| async move {
                    instances_enable(enable, path, body).await
                },
            ),
        )
        .route(
            "/api/waf/instances-order",
            put(move |body: Bytes| async move { instances_order(order, body).await }),
        )
        .route(
            "/api/waf/instances-enable",
            put(move |body: Bytes| async move { instances_batch_enable(batch_enable, body).await }),
        )
        .route(
            "/api/waf/instances-group",
            put(move |body: Bytes| async move { instances_group(group, body).await }),
        )
        .route(
            "/api/waf/instances-delete",
            post(
                move |body: Bytes| async move { instances_batch_delete(batch_delete, body).await },
            ),
        )
        .route(
            "/api/waf/safeline/test",
            post(move |body: Bytes| async move { test_safeline(safeline_test, body).await }),
        )
        .route("/api/waf/crs", get(crs_list))
        .route("/api/waf/crs/{file}", get(crs_get))
        .route(
            "/api/waf/hits",
            get(move |uri: Uri| async move { query_hits(hits, uri).await }),
        )
}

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
                    "error": "invalid waf configuration",
                    "problems": problems,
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

fn decode_json<T: serde::de::DeserializeOwned>(body: &Bytes) -> Result<T, Failure> {
    if body.is_empty() {
        return Err(Failure::Api(
            StatusCode::BAD_REQUEST,
            "request body must not be empty".into(),
        ));
    }
    if body.len() > limits::MAX_ADMIN_BODY_BYTES {
        return Err(Failure::Api(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body exceeds 4 MiB limit".into(),
        ));
    }
    serde_json::from_slice(body)
        .map_err(|err| Failure::Api(StatusCode::BAD_REQUEST, format!("invalid JSON body: {err}")))
}

fn internal() -> Response {
    Failure::Api(
        StatusCode::INTERNAL_SERVER_ERROR,
        "configuration operation failed".into(),
    )
    .into_response()
}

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
        Ok(Path(key)) if is_valid_key(&key) => Ok(key),
        _ => Err(Failure::Api(
            StatusCode::BAD_REQUEST,
            "invalid instance key".into(),
        )),
    }
}

fn batch_keys(mut keys: Vec<String>) -> Result<Vec<String>, Failure> {
    if keys.is_empty()
        || keys.len() > limits::MAX_BATCH_KEYS
        || !keys.iter().all(|k| is_valid_key(k))
    {
        return Err(Failure::Api(
            StatusCode::BAD_REQUEST,
            format!(
                "expected between 1 and {} valid keys",
                limits::MAX_BATCH_KEYS
            ),
        ));
    }
    let mut seen = HashSet::new();
    keys.retain(|k| seen.insert(k.clone()));
    Ok(keys)
}

fn locate(instances: &[Instance], key: &str) -> Result<usize, Failure> {
    instances
        .iter()
        .position(|inst| inst.key == key)
        .ok_or_else(|| Failure::Api(StatusCode::NOT_FOUND, "instance not found".into()))
}

fn find_indices(instances: &[Instance], keys: &[String]) -> Option<Vec<usize>> {
    let mut slots: HashMap<&str, usize> = keys
        .iter()
        .enumerate()
        .map(|(slot, key)| (key.as_str(), slot))
        .collect();
    if slots.len() != keys.len() {
        return None;
    }
    let mut indices = vec![0; keys.len()];
    for (idx, inst) in instances.iter().enumerate() {
        if let Some(slot) = slots.remove(inst.key.as_str()) {
            indices[slot] = idx;
            if slots.is_empty() {
                break;
            }
        }
    }
    slots.is_empty().then_some(indices)
}

fn unique_key(instances: &[Instance]) -> String {
    loop {
        let candidate = generate_key();
        if !instances.iter().any(|i| i.key == candidate) {
            return candidate;
        }
    }
}

#[allow(clippy::result_large_err)]
async fn mutate<T>(
    state: &RoutesState,
    change: impl FnOnce(&mut FileConfig) -> Change<T> + Send + 'static,
) -> Result<T, Response> {
    let mut guard = state.config.write().await;
    let mut candidate = guard.clone();
    let (value, changed) = change(&mut candidate).map_err(Response::from)?;
    if changed {
        let persist = Arc::clone(&state.persist);
        let saved = candidate.clone();
        tokio::task::spawn_blocking(move || persist(&saved))
            .await
            .map_err(|_| internal())?
            .map_err(|error| {
                tracing::warn!(%error, "persisting waf.json failed");
                internal()
            })?;
        state.manager.reload(&candidate);
        *guard = candidate;
    }
    drop(guard);
    Ok(value)
}

async fn instances_list(state: Arc<RoutesState>) -> Response {
    let guard = state.config.read().await;
    let views: Vec<InstanceView> = guard
        .instances
        .iter()
        .cloned()
        .map(|inst| instance_view(inst, &state.manager))
        .collect();
    Json(views).into_response()
}

async fn instances_create(state: Arc<RoutesState>, body: Bytes) -> Response {
    let mut inst: Instance = match decode_json(&body) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let created = match mutate(&state, move |cfg| {
        inst.key = inst.key.trim().to_owned();
        if inst.key.is_empty() {
            inst.key = unique_key(&cfg.instances);
        } else if !is_valid_key(&inst.key) {
            return Err(Failure::Api(
                StatusCode::BAD_REQUEST,
                "invalid instance key".into(),
            ));
        } else if cfg
            .instances
            .iter()
            .any(|existing| existing.key == inst.key)
        {
            return Err(Failure::Api(
                StatusCode::CONFLICT,
                format!("instance key {:?} already exists", inst.key),
            ));
        }
        let key = inst.key.clone();
        cfg.instances.push(inst);
        settle(cfg)?;
        let stored = cfg
            .instances
            .iter()
            .find(|i| i.key == key)
            .cloned()
            .expect("inserted instance present");
        Ok((stored, true))
    })
    .await
    {
        Ok(inst) => inst,
        Err(resp) => return resp,
    };

    (
        StatusCode::CREATED,
        Json(instance_view(created, &state.manager)),
    )
        .into_response()
}

async fn instances_update(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
    body: Bytes,
) -> Response {
    let key = match item_key(path) {
        Ok(k) => k,
        Err(e) => return e.into_response(),
    };
    let mut inst: Instance = match decode_json(&body) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let updated = match mutate(&state, move |cfg| {
        let idx = locate(&cfg.instances, &key)?;
        inst.key = key.clone();
        cfg.instances[idx] = inst;
        settle(cfg)?;
        Ok((cfg.instances[idx].clone(), true))
    })
    .await
    {
        Ok(inst) => inst,
        Err(resp) => return resp,
    };

    Json(instance_view(updated, &state.manager)).into_response()
}

async fn instances_delete(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
) -> Response {
    let key = match item_key(path) {
        Ok(k) => k,
        Err(e) => return e.into_response(),
    };
    match mutate(&state, move |cfg| {
        let idx = locate(&cfg.instances, &key)?;
        cfg.instances.remove(idx);
        Ok(((), true))
    })
    .await
    {
        Ok(()) => Json(json!({ "removed": 1 })).into_response(),
        Err(resp) => resp,
    }
}

async fn instances_copy(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
    body: Bytes,
) -> Response {
    let source_key = match item_key(path) {
        Ok(k) => k,
        Err(e) => return e.into_response(),
    };
    // Optional override payload: empty body or `{}` clones the source as-is.
    let override_inst: Option<Instance> = if body.is_empty() || body.as_ref() == b"{}" {
        None
    } else {
        match decode_json::<Instance>(&body) {
            Ok(v) => Some(v),
            Err(e) => return e.into_response(),
        }
    };

    let copied = match mutate(&state, move |cfg| {
        let idx = locate(&cfg.instances, &source_key)?;
        let mut copy = override_inst.unwrap_or_else(|| cfg.instances[idx].clone());
        copy.key = unique_key(&cfg.instances);
        let new_key = copy.key.clone();
        cfg.instances.insert(idx + 1, copy);
        settle(cfg)?;
        let stored = cfg
            .instances
            .iter()
            .find(|i| i.key == new_key)
            .cloned()
            .expect("copied instance present");
        Ok((stored, true))
    })
    .await
    {
        Ok(inst) => inst,
        Err(resp) => return resp,
    };

    (
        StatusCode::CREATED,
        Json(instance_view(copied, &state.manager)),
    )
        .into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EnableBody {
    enable: bool,
}

async fn instances_enable(
    state: Arc<RoutesState>,
    path: Result<Path<String>, PathRejection>,
    body: Bytes,
) -> Response {
    let key = match item_key(path) {
        Ok(k) => k,
        Err(e) => return e.into_response(),
    };
    let req: EnableBody = match decode_json(&body) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    match mutate(&state, move |cfg| {
        let idx = locate(&cfg.instances, &key)?;
        let changed = cfg.instances[idx].enable != req.enable;
        cfg.instances[idx].enable = req.enable;
        Ok(((), changed))
    })
    .await
    {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(resp) => resp,
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OrderBody {
    keys: Vec<String>,
}

async fn instances_order(state: Arc<RoutesState>, body: Bytes) -> Response {
    let req: OrderBody = match decode_json(&body) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    match mutate(&state, move |cfg| {
        if req.keys.len() != cfg.instances.len() {
            return Err(Failure::Api(
                StatusCode::BAD_REQUEST,
                "keys must list every instance exactly once".into(),
            ));
        }
        let Some(indices) = find_indices(&cfg.instances, &req.keys) else {
            return Err(Failure::Api(
                StatusCode::BAD_REQUEST,
                "keys must list every instance exactly once".into(),
            ));
        };
        let reordered: Vec<Instance> = indices
            .into_iter()
            .map(|i| cfg.instances[i].clone())
            .collect();
        let changed = reordered != cfg.instances;
        cfg.instances = reordered;
        Ok(((), changed))
    })
    .await
    {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(resp) => resp,
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BatchEnableBody {
    keys: Vec<String>,
    enable: bool,
}

async fn instances_batch_enable(state: Arc<RoutesState>, body: Bytes) -> Response {
    let req: BatchEnableBody = match decode_json(&body) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let keys = match batch_keys(req.keys) {
        Ok(k) => k,
        Err(e) => return e.into_response(),
    };
    match mutate(&state, move |cfg| {
        let Some(indices) = find_indices(&cfg.instances, &keys) else {
            return Err(Failure::Api(
                StatusCode::NOT_FOUND,
                "one or more instance keys not found".into(),
            ));
        };
        let mut changed_count = 0usize;
        for idx in indices {
            if cfg.instances[idx].enable != req.enable {
                cfg.instances[idx].enable = req.enable;
                changed_count += 1;
            }
        }
        Ok((changed_count, changed_count > 0))
    })
    .await
    {
        Ok(changed) => Json(json!({ "changed": changed })).into_response(),
        Err(resp) => resp,
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GroupBody {
    keys: Vec<String>,
    group: String,
}

async fn instances_group(state: Arc<RoutesState>, body: Bytes) -> Response {
    let req: GroupBody = match decode_json(&body) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let keys = match batch_keys(req.keys) {
        Ok(k) => k,
        Err(e) => return e.into_response(),
    };
    let group = req.group.trim().to_owned();
    match mutate(&state, move |cfg| {
        let Some(indices) = find_indices(&cfg.instances, &keys) else {
            return Err(Failure::Api(
                StatusCode::NOT_FOUND,
                "one or more instance keys not found".into(),
            ));
        };
        let mut any_changed = false;
        for idx in indices {
            if cfg.instances[idx].group != group {
                cfg.instances[idx].group = group.clone();
                any_changed = true;
            }
        }
        Ok(((), any_changed))
    })
    .await
    {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(resp) => resp,
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BatchDeleteBody {
    keys: Vec<String>,
}

async fn instances_batch_delete(state: Arc<RoutesState>, body: Bytes) -> Response {
    let req: BatchDeleteBody = match decode_json(&body) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let keys = match batch_keys(req.keys) {
        Ok(k) => k,
        Err(e) => return e.into_response(),
    };
    match mutate(&state, move |cfg| {
        if find_indices(&cfg.instances, &keys).is_none() {
            return Err(Failure::Api(
                StatusCode::NOT_FOUND,
                "one or more instance keys not found".into(),
            ));
        }
        let remove_set: HashSet<&str> = keys.iter().map(String::as_str).collect();
        let before = cfg.instances.len();
        cfg.instances
            .retain(|inst| !remove_set.contains(inst.key.as_str()));
        let removed = before - cfg.instances.len();
        Ok((removed, removed > 0))
    })
    .await
    {
        Ok(removed) => Json(json!({ "removed": removed })).into_response(),
        Err(resp) => resp,
    }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
struct SafeLineTestRequest {
    addr: String,
    timeout_ms: u32,
    body_limit_kb: u32,
    fail_closed: bool,
}

async fn test_safeline(state: Arc<RoutesState>, body: Bytes) -> Response {
    let req: SafeLineTestRequest = match decode_json(&body) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let sl = SafeLine {
        enable: true,
        addr: req.addr.trim().to_owned(),
        timeout_ms: req.timeout_ms,
        body_limit_kb: req.body_limit_kb,
        fail_closed: req.fail_closed,
    };
    let mut problems = Vec::new();
    validate_safeline(&sl, "safeline", &mut problems);
    if !problems.is_empty() {
        return Failure::Problems(problems).into_response();
    }

    let client = match SafeLineClient::with_transport(&sl, state.manager.transport()) {
        Ok(c) => c,
        Err(err) => {
            return Failure::Api(StatusCode::BAD_REQUEST, err.to_string()).into_response();
        }
    };

    let result = client.test_connection().await;
    Json(result).into_response()
}

async fn crs_list() -> Response {
    Json(json!({
        "version": crs::CRS_VERSION,
        "files": crs::list_files(),
    }))
    .into_response()
}

async fn crs_get(path: Result<Path<String>, PathRejection>) -> Response {
    let Ok(Path(file_name)) = path else {
        return Failure::Api(StatusCode::BAD_REQUEST, "invalid CRS file name".into())
            .into_response();
    };
    let Some(file) = crs::get_file(&file_name) else {
        return Failure::Api(
            StatusCode::NOT_FOUND,
            format!("CRS file {file_name:?} not found"),
        )
        .into_response();
    };
    Json(json!({
        "name": file.name,
        "version": crs::CRS_VERSION,
        "description": file.description,
        "category": file.category,
        "content": file.content,
    }))
    .into_response()
}

async fn query_hits(state: Arc<RoutesState>, uri: Uri) -> Response {
    let mut filter = LogFilter::default();
    if let Some(query) = uri.query() {
        for pair in query.split('&') {
            let Some((raw_k, raw_v)) = pair.split_once('=') else {
                continue;
            };
            let val = percent_decode(raw_v);
            if val.is_empty() {
                continue;
            }
            match raw_k {
                "instance" => filter.instance = Some(val),
                "host" => filter.host = Some(val),
                "ip" => filter.client_ip = Some(val),
                "q" => filter.keyword = Some(val),
                _ => {}
            }
        }
    }
    let entries = state.manager.query_logs(&filter);
    Json(entries).into_response()
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
