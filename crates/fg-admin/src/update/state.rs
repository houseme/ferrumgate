//! Read-only update status for a process without a release fetcher or installer.

use std::{future::ready, sync::Arc};

use axum::{Json, http::Method};

use super::{
    DEFAULT_REPO_BASE, ReleaseBrief, SecurityAdvisory, UpdateCache, UpdateView, UpgradeSupport,
    compute_view, parse_version,
};
use crate::{ApiRouter, RouteModels};

/// Publishes an immutable update-cache snapshot through the `status:read`
/// endpoint. This entry point does not check for releases or install upgrades.
pub fn mount_cached_state(
    router: ApiRouter,
    cache: UpdateCache,
    current_version: &'static str,
) -> ApiRouter {
    let view = Arc::new(cached_view(cache, current_version));
    router.modeled_route(
        Method::GET,
        "/api/system/update/state",
        "Get cached update status",
        RouteModels::default().response::<UpdateView>(),
        move || ready(Json(view)),
    )
}

fn cached_view(mut cache: UpdateCache, current_version: &str) -> UpdateView {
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
        false,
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
