//! `GET /api/status`: runtime state the overview page polls.

use std::sync::Arc;

use axum::{
    Json,
    http::{Method, StatusCode},
};
use fg_core::sysstat::resident_bytes;
use schemars::JsonSchema;
use serde::Serialize;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::sync::Semaphore;

use super::{ModuleState, SummarySource, Uptime};
use crate::{ApiError, ApiRouter, RouteModels, http::run_blocking};

pub(super) fn mount(router: ApiRouter, source: &Arc<SummarySource>, uptime: Uptime) -> ApiRouter {
    let status = source.clone();
    let samplers = Arc::new(Semaphore::new(2));
    router.modeled_route(
        Method::GET,
        "/api/status",
        "Get runtime status",
        RouteModels::default().response::<StatusView>(),
        move || {
            let source = status.clone();
            let samplers = samplers.clone();
            async move {
                let sample = if cfg!(target_os = "linux") {
                    run_blocking(
                        &samplers,
                        ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "process stats busy"),
                        resident_bytes,
                    )
                    .await?
                } else {
                    0
                };
                Ok::<_, ApiError>(Json(source.status_view(sample, uptime.seconds())))
            }
        },
    )
}

#[derive(Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct StatusView {
    pub version: &'static str,
    /// RFC 3339 process start time.
    pub started_at: String,
    pub uptime_seconds: u64,
    pub os: &'static str,
    pub arch: &'static str,
    pub config_dir: String,
    pub proc_rss_bytes: u64,
    pub timezone: String,
    pub modules: Vec<ModuleState>,
}

impl SummarySource {
    pub(super) fn started_at_rfc3339(&self) -> String {
        OffsetDateTime::from(self.started_at)
            .format(&Rfc3339)
            .unwrap_or_default()
    }

    pub(super) fn status_view(&self, rss_sample: u64, uptime_seconds: u64) -> StatusView {
        StatusView {
            version: env!("CARGO_PKG_VERSION"),
            started_at: self.started_at_rfc3339(),
            uptime_seconds,
            os: std::env::consts::OS,
            arch: std::env::consts::ARCH,
            config_dir: self.config_dir.display().to_string(),
            proc_rss_bytes: if rss_sample == 0 {
                self.proc_rss_bytes
            } else {
                rss_sample
            },
            timezone: self.settings.time_zone.clone(),
            modules: self.module_states(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use fg_core::{registry::Registry, settings::Settings};

    use super::*;

    #[test]
    fn current_resident_memory_overrides_startup_value_when_available() {
        let registry = Registry::new(&[]);
        let snapshot = SummarySource {
            config_dir: "fixture-data".into(),
            modules: Arc::new((registry, registry.resolve_enabled(&[], false))),
            started_at: SystemTime::UNIX_EPOCH,
            proc_rss_bytes: 2 << 20,
            settings: Arc::new(Settings::default()),
        };
        assert_eq!(snapshot.status_view(3 << 20, 0).proc_rss_bytes, 3 << 20);
        assert_eq!(snapshot.status_view(0, 0).proc_rss_bytes, 2 << 20);
    }
}
