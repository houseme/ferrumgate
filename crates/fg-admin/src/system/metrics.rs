//! `GET /api/metrics`: process and module Prometheus samples (decision D12).

use std::sync::Arc;

use axum::{http::Method, response::IntoResponse};
use fg_core::metrics::{Sample, write_text};

use super::Uptime;
use crate::{ApiRouter, RouteModels};

/// Read-only module observations collected only on a scrape.
pub type ModuleSamples = Arc<dyn Fn() -> Vec<Sample> + Send + Sync>;

pub(super) fn mount(
    router: ApiRouter,
    uptime: Uptime,
    module_samples: Option<ModuleSamples>,
) -> ApiRouter {
    router.modeled_route(
        Method::GET,
        "/api/metrics",
        "Export Prometheus metrics",
        RouteModels::default().stream(
            crate::StreamPolicy::ReadOnlySafe,
            &["text/plain; version=0.0.4; charset=utf-8"],
        ),
        move || async move {
            let mut samples = global_samples(uptime.seconds());
            if let Some(module_samples) = module_samples {
                samples.extend(module_samples());
            }
            (
                [(
                    axum::http::header::CONTENT_TYPE,
                    "text/plain; version=0.0.4; charset=utf-8",
                )],
                write_text(&samples),
            )
                .into_response()
        },
    )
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
