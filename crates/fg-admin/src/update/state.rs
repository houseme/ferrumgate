//! Redacted management status and explicit release checks.

use std::{future::ready, sync::Arc};

use axum::{
    Json,
    http::{Method, StatusCode},
};
use tokio::sync::watch;

use super::{
    DEFAULT_REPO_BASE, ReleaseBrief, SecurityAdvisory, UpdateCache, UpdateChecker, UpdateView,
    UpgradeSupport, compute_view, parse_version,
};
use crate::{ApiError, ApiRouter, RouteModels};

/// Publishes an immutable update-cache snapshot through the `status:read`
/// endpoint. This entry point does not check for releases or install upgrades.
pub fn mount_cached_state(
    router: ApiRouter,
    cache: UpdateCache,
    current_version: &'static str,
) -> ApiRouter {
    let view = Arc::new(cached_view(cache, current_version, false));
    router.modeled_route(
        Method::GET,
        "/api/system/update/state",
        "Get cached update status",
        RouteModels::default().response::<UpdateView>(),
        move || ready(Json(view)),
    )
}

/// Mounts manual checks and the read-only projection of their shared cache.
/// Automatic scheduling and installation remain independent.
pub fn mount_manual_check(
    router: ApiRouter,
    checker: Arc<UpdateChecker>,
    drain: watch::Receiver<bool>,
) -> ApiRouter {
    let state = checker.clone();
    router
        .modeled_route(
            Method::GET,
            "/api/system/update/state",
            "Get cached update status",
            RouteModels::default().response::<UpdateView>(),
            move || ready(Json(state.display_view())),
        )
        .modeled_route(
            Method::POST,
            "/api/system/update",
            "Check the official release source",
            RouteModels::default().response::<UpdateView>(),
            move || async move {
                let settings = checker.settings();
                if *drain.borrow()
                    || settings.restrict_outbound
                    || !settings.update_proxy.trim().is_empty()
                {
                    return Err(ApiError::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "release checks are unavailable under the current outbound policy",
                    ));
                }
                checker.check_now_with_cancel(true, drain).await;
                Ok(Json(checker.display_view()))
            },
        )
}

pub(super) fn cached_view(
    mut cache: UpdateCache,
    current_version: &str,
    auto_check: bool,
) -> UpdateView {
    cache.latest = cache.latest.and_then(release_summary);
    cache.security_releases = cache
        .security_releases
        .into_iter()
        .filter_map(release_summary)
        .collect();
    cache.advisories.retain(|advisory| {
        advisory.ghsa_id.starts_with("GHSA-") && valid_slug(&advisory.ghsa_id, 64)
    });
    cache.error = None;
    cache.notes.clear();
    cache.programs.clear();

    let mut view = compute_view(
        &cache,
        current_version,
        auto_check,
        UpgradeSupport {
            supported: false,
            reason: None,
            executable: None,
            custom: option_env!("FERRUMGATE_CUSTOM_BUILD")
                .is_some_and(|value| value == "1" || value.eq_ignore_ascii_case("true")),
        },
    );
    view.advisories.iter_mut().for_each(advisory_summary);
    view
}

fn release_summary(mut release: ReleaseBrief) -> Option<ReleaseBrief> {
    if !valid_slug(&release.tag, 128) || parse_version(&release.tag).is_none() {
        return None;
    }
    release.url = format!("{DEFAULT_REPO_BASE}/releases/tag/{}", release.tag);
    release.notes.clear();
    Some(release)
}

fn advisory_summary(advisory: &mut SecurityAdvisory) {
    advisory.url = format!(
        "{DEFAULT_REPO_BASE}/security/advisories/{}",
        advisory.ghsa_id
    );
    advisory.summary = String::new();
    advisory.severity = advisory
        .severity
        .take()
        .filter(|value| matches!(value.as_str(), "low" | "moderate" | "high" | "critical"));
    advisory.vulnerable_version_range = String::new();
    advisory.patched_versions = String::new();
}

fn valid_slug(value: &str, limit: usize) -> bool {
    !value.is_empty()
        && value.len() <= limit
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'+'))
}
