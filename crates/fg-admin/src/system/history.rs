//! Administrator-only configuration history metadata and comparison counts.

use std::sync::Arc;

use axum::{
    Json,
    extract::{Query, rejection::QueryRejection},
    http::{Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use fg_config::{ConfigStore, VersionId};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use time::format_description::well_known::Rfc3339;
use tokio::sync::Semaphore;

use crate::{ApiError, ApiRouter, RouteModels, http::run_blocking};

const BUSY: ApiError = ApiError::new(
    StatusCode::SERVICE_UNAVAILABLE,
    "configuration history scan is busy",
);
const UNAVAILABLE: ApiError = ApiError::new(
    StatusCode::SERVICE_UNAVAILABLE,
    "configuration history is unavailable",
);
const INVALID_QUERY: ApiError = ApiError::new(
    StatusCode::BAD_REQUEST,
    "invalid configuration history query",
);
const HISTORY_NOT_FOUND: ApiError = ApiError::new(
    StatusCode::NOT_FOUND,
    "configuration history version not found",
);
const INVALID_OBJECT: ApiError = ApiError::new(
    StatusCode::UNPROCESSABLE_ENTITY,
    "configuration history comparison requires JSON objects",
);

#[derive(JsonSchema, Serialize)]
struct Catalog {
    configs: Vec<ConfigName>,
}

#[derive(JsonSchema, Serialize)]
struct ConfigName {
    name: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct VersionQuery {
    name: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct CompareQuery {
    name: String,
    version: String,
}

#[derive(JsonSchema, Serialize)]
struct Versions {
    versions: Vec<Version>,
    truncated: bool,
}

#[derive(JsonSchema, Serialize)]
struct Version {
    id: String,
    /// The version timestamp in RFC 3339 format.
    time: String,
    size: u64,
}

#[derive(JsonSchema, Serialize)]
#[serde(rename_all = "camelCase")]
struct Comparison {
    current_exists: bool,
    added: u64,
    removed: u64,
    changed: u64,
    unchanged: u64,
}

pub(super) fn mount(router: ApiRouter, store: Arc<ConfigStore>) -> ApiRouter {
    let worker = Arc::new(Semaphore::new(1));
    let catalog_worker = worker.clone();
    let catalog_store = store.clone();
    let versions_worker = worker.clone();
    let versions_store = store.clone();

    router
        .modeled_route(
            Method::GET,
            "/api/history",
            "List configurations with retained versions",
            RouteModels::default().response::<Catalog>(),
            move || async move {
                read_history(&catalog_worker, move || {
                    let configs = catalog_store
                        .history_catalog()
                        .map_err(|_| UNAVAILABLE)?
                        .into_iter()
                        .map(|name| ConfigName { name })
                        .collect();
                    Ok(Catalog { configs })
                })
                .await
            },
        )
        .modeled_route(
            Method::GET,
            "/api/history/versions",
            "List retained configuration version metadata",
            RouteModels::default()
                .query::<VersionQuery>()
                .response::<Versions>(),
            move |query: Result<Query<VersionQuery>, QueryRejection>| async move {
                let Query(VersionQuery { name }) = query.map_err(|_| INVALID_QUERY)?;
                // data_dir validates the same logical name without accessing the disk.
                versions_store.data_dir(&name).map_err(|_| INVALID_QUERY)?;
                read_history(&versions_worker, move || {
                    let (versions, truncated) = versions_store
                        .recent_history_versions(&name)
                        .map_err(|_| UNAVAILABLE)?;
                    let versions = versions
                        .into_iter()
                        .map(|version| {
                            Ok(Version {
                                id: version.id.to_string(),
                                time: version.time.format(&Rfc3339)?,
                                size: version.size,
                            })
                        })
                        .collect::<Result<_, time::error::Format>>()
                        .map_err(|_| UNAVAILABLE)?;
                    Ok(Versions {
                        versions,
                        truncated,
                    })
                })
                .await
            },
        )
        .modeled_route(
            Method::GET,
            "/api/history/compare",
            "Count top-level changes from a retained version to the current configuration",
            RouteModels::default()
                .query::<CompareQuery>()
                .response::<Comparison>(),
            move |query: Result<Query<CompareQuery>, QueryRejection>| async move {
                let Query(CompareQuery { name, version }) = query.map_err(|_| INVALID_QUERY)?;
                let version = version.parse::<VersionId>().map_err(|_| INVALID_QUERY)?;
                store.data_dir(&name).map_err(|_| INVALID_QUERY)?;
                read_history(&worker, move || {
                    let inputs = store
                        .history_comparison_inputs(&name, &version)
                        .map_err(|_| UNAVAILABLE)?
                        .ok_or(HISTORY_NOT_FOUND)?;
                    compare(&inputs.archived, inputs.current.as_deref())
                })
                .await
            },
        )
}

fn compare(previous: &[u8], current: Option<&[u8]>) -> Result<Comparison, ApiError> {
    let previous =
        serde_json::from_slice::<Map<String, Value>>(previous).map_err(|_| INVALID_OBJECT)?;
    let current_exists = current.is_some();
    let current = current
        .map(serde_json::from_slice::<Map<String, Value>>)
        .transpose()
        .map_err(|_| INVALID_OBJECT)?
        .unwrap_or_default();
    let (mut removed, mut changed, mut unchanged) = (0, 0, 0);
    for (name, previous) in &previous {
        match current.get(name) {
            None => removed += 1,
            Some(value) if value == previous => unchanged += 1,
            Some(_) => changed += 1,
        }
    }
    Ok(Comparison {
        current_exists,
        added: current.len() as u64 - changed - unchanged,
        removed,
        changed,
        unchanged,
    })
}

async fn read_history<T: Serialize + Send + 'static>(
    worker: &Arc<Semaphore>,
    read: impl FnOnce() -> Result<T, ApiError> + Send + 'static,
) -> Result<Response, ApiError> {
    run_blocking(worker, BUSY, read)
        .await?
        .map(|value| ([(header::CACHE_CONTROL, "no-store")], Json(value)).into_response())
}
