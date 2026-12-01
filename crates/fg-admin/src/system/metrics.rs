//! `GET /api/metrics`: the global Prometheus endpoint. Module providers
//! plug in as their work packages land; today it serves the global
//! process/runtime metrics with the `ferrumgate_` prefix (decision D12).

use std::sync::Arc;

use axum::{
    http::{Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use fg_core::metrics::{Sample, write_text};
use tokio::sync::Semaphore;

use super::Uptime;
use crate::{ApiError, ApiRouter, RouteModels, http::run_blocking};

const MAX_INFLIGHT: usize = 2;
const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

pub(super) fn mount(router: ApiRouter, uptime: Uptime) -> ApiRouter {
    let workers = Arc::new(Semaphore::new(MAX_INFLIGHT));
    router.modeled_route(
        Method::GET,
        "/api/metrics",
        "Export Prometheus metrics",
        RouteModels::default().stream(crate::StreamPolicy::ReadOnlySafe, &[CONTENT_TYPE]),
        move || {
            let workers = workers.clone();
            async move { scrape(&workers, uptime).await }
        },
    )
}

async fn scrape(workers: &Arc<Semaphore>, uptime: Uptime) -> Result<Response, ApiError> {
    let text = run_blocking(
        workers,
        ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "metrics busy"),
        move || write_text(&global_samples(uptime.seconds())),
    )
    .await?;
    Ok(([(header::CONTENT_TYPE, CONTENT_TYPE)], text).into_response())
}

fn global_samples(uptime: u64) -> Vec<Sample> {
    use fg_core::sysstat::{Procfs, Sysstat};
    let proc = Procfs.proc();
    let mut samples = vec![
        Sample::gauge(
            "ferrumgate_uptime_seconds",
            "Seconds since the management process started",
            uptime as f64,
        ),
        Sample::gauge(
            "ferrumgate_proc_rss_bytes",
            "Resident memory of the management process",
            proc.rss_bytes as f64,
        ),
        Sample::gauge(
            "ferrumgate_proc_threads",
            "Live threads in the management process",
            proc.threads as f64,
        ),
    ];
    if let Some(fds) = proc.open_fds {
        samples.push(Sample::gauge(
            "ferrumgate_proc_open_fds",
            "Open file descriptors",
            fds as f64,
        ));
    }
    samples.push(build_info());
    samples
}

fn build_info() -> Sample {
    Sample::gauge("ferrumgate_build_info", "Build metadata as labels", 1.0)
        .label("version", env!("CARGO_PKG_VERSION"))
        .label("os", std::env::consts::OS)
        .label("arch", std::env::consts::ARCH)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;

    #[tokio::test]
    async fn metrics_scrape_fails_fast_when_the_sampler_is_full() {
        let uptime = Uptime {
            start: Instant::now(),
            offset: Duration::ZERO,
        };
        let workers = Arc::new(Semaphore::new(MAX_INFLIGHT));
        let first = workers.try_acquire().unwrap();
        let second = workers.try_acquire().unwrap();

        let error = tokio::time::timeout(Duration::from_secs(1), scrape(&workers, uptime))
            .await
            .expect("saturated scrapes must not wait for a worker")
            .unwrap_err();
        assert_eq!(error.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(error.message, "metrics busy");

        drop(first);
        let response = scrape(&workers, uptime).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CONTENT_TYPE], CONTENT_TYPE);
        assert_eq!(workers.available_permits(), 1);
        drop(second);
    }
}
