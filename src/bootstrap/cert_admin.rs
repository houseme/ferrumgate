use std::{sync::Arc, time::SystemTime};

use axum::{
    Json,
    http::{Method, StatusCode},
};
use fg_admin::{ApiError, ApiRouter};
use fg_config::{ConfigStore, Loaded};
use fg_gateway::certs::{model::FileConfig, routes::list_view, validate::normalize_settings};
use tokio::sync::Semaphore;

const MAX_CERT_CONFIG_READS: usize = 2;

pub(super) fn mount(router: ApiRouter, store: Arc<ConfigStore>) -> ApiRouter {
    let reads = Arc::new(Semaphore::new(MAX_CERT_CONFIG_READS));
    let (list_store, list_reads) = (store.clone(), reads.clone());
    router
        .route(
            Method::GET,
            "/api/ssl/certs",
            "List certificate entries",
            move || {
                read_config(list_store, list_reads, |config| {
                    list_view(&config, SystemTime::now())
                })
            },
        )
        .route(
            Method::GET,
            "/api/ssl/settings",
            "Get certificate renewal settings",
            move || {
                read_config(store, reads, |mut config| {
                    normalize_settings(&mut config.settings);
                    config.settings
                })
            },
        )
}

async fn read_config<T: Send + 'static>(
    store: Arc<ConfigStore>,
    reads: Arc<Semaphore>,
    view: impl FnOnce(FileConfig) -> T + Send + 'static,
) -> Result<Json<T>, ApiError> {
    let permit = reads.try_acquire_owned().map_err(|_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "certificate configuration reads are busy",
        )
    })?;
    let value = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        store.load::<FileConfig>("ssl").map(|config| {
            view(match config {
                Loaded::Found(config) => config,
                Loaded::Missing => FileConfig::default(),
            })
        })
    })
    .await
    .ok()
    .and_then(Result::ok)
    .ok_or_else(|| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not read certificate configuration",
        )
    })?;
    Ok(Json(value))
}
