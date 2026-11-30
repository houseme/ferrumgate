//! Administrator-only configuration history metadata.

use std::sync::Arc;

use axum::{
    Json,
    extract::{Query, rejection::QueryRejection},
    http::{Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use fg_config::ConfigStore;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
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

pub(super) fn mount(router: ApiRouter, store: Arc<ConfigStore>) -> ApiRouter {
    let worker = Arc::new(Semaphore::new(1));
    let catalog_worker = worker.clone();
    let catalog_store = store.clone();

    router
        .modeled_route(
            Method::GET,
            "/api/history",
            "List configurations with retained versions",
            RouteModels::default().response::<Catalog>(),
            move || async move {
                read_history(&catalog_worker, move || {
                    let configs = catalog_store
                        .history_catalog()?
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
                store.data_dir(&name).map_err(|_| INVALID_QUERY)?;
                read_history(&worker, move || {
                    let (versions, truncated) = store.recent_history_versions(&name)?;
                    let versions = versions
                        .into_iter()
                        .map(|version| {
                            Ok(Version {
                                id: version.id.to_string(),
                                time: version.time.format(&Rfc3339)?,
                                size: version.size,
                            })
                        })
                        .collect::<Result<_, time::error::Format>>()?;
                    Ok(Versions {
                        versions,
                        truncated,
                    })
                })
                .await
            },
        )
}

async fn read_history<T: Serialize + Send + 'static>(
    worker: &Arc<Semaphore>,
    read: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
) -> Result<Response, ApiError> {
    run_blocking(worker, BUSY, read)
        .await?
        .map(|value| ([(header::CACHE_CONTROL, "no-store")], Json(value)).into_response())
        .map_err(|_| UNAVAILABLE)
}
