use std::{sync::Arc, sync::atomic::Ordering};

use anyhow::Result;
use axum::{
    Json,
    extract::{Query, rejection::QueryRejection},
    http::{Method, StatusCode},
    response::IntoResponse,
};
use fg_admin::{ApiError, ApiJson, ApiRouter, RouteModels, SettingsState};
use fg_config::ConfigStore;
use fg_core::{check::CheckResult, events::EventBus};
use fg_guard::{
    ManagedGuard,
    bans::GuardBanError,
    routes::{BansQuery, ban_error_status, bans_view},
    selfcheck::GuardCheck,
    validate::{MANUAL_DEFAULT_SECONDS, parse_net},
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::Semaphore;

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct UnbanQuery {
    /// A host IP or a CIDR containing all entries to remove.
    target: String,
}

#[derive(Serialize, JsonSchema)]
struct UnbanResult {
    removed: usize,
}

#[derive(Serialize, JsonSchema)]
struct GuardCheckReport {
    results: Vec<CheckResult>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ManualBan {
    /// An IP address or CIDR network.
    target: String,
    /// Defaults to 86400. Use -1 for permanent or 3600 through 2592000 seconds.
    seconds: Option<i64>,
}

pub(super) fn prepare(
    store: &ConfigStore,
    settings: &SettingsState,
    events: EventBus,
    demo: bool,
) -> Result<Option<ManagedGuard>> {
    if demo
        || settings
            .snapshot()
            .disabled_modules
            .iter()
            .any(|module| module == "guard")
    {
        return Ok(None);
    }
    ManagedGuard::configured_with_protected(store, events, &settings.snapshot().trusted_proxies)
}

pub(super) fn mount(
    router: ApiRouter,
    guard: &ManagedGuard,
    portforward_bans_active: bool,
    web_bans_active: bool,
    protoroute_bans_active: bool,
    trusted_proxies: &[String],
) -> ApiRouter {
    let settings = guard.config();
    let jails = guard.config();
    let configured = guard.config();
    let engine = guard.engine();
    let jail_engine = engine.clone();
    let service = guard.engine().service().clone();
    let ban = service.clone();
    let unban = service.clone();
    let check_service = service.clone();
    let readers = Arc::new(Semaphore::new(2));
    let check_readers = readers.clone();
    let writer = Arc::new(Semaphore::new(1));
    let ban_writer = writer.clone();
    let protected: Arc<[_]> = trusted_proxies
        .iter()
        .filter_map(|target| parse_net(target))
        .collect();

    router
        .route(
            Method::GET,
            "/api/guard/settings",
            "Get guard configuration",
            move || async move { Json(settings.settings.clone()) },
        )
        .route(
            Method::GET,
            "/api/guard/status",
            "Get guard state",
            move || async move {
                let counts = engine.service().counts();
                let firewall = engine.service().firewall().map(|sync| sync.status());
                let firewall_active = firewall.as_ref().is_some_and(|sync| sync.rules_present && sync.last_error.is_none());
                Json(json!({
                    "enable": true,
                    "firewall": firewall_active,
                    "firewallConfigured": configured.settings.firewall,
                    "firewallSync": firewall,
                    "trafficEnforcement": firewall_active || portforward_bans_active || web_bans_active || protoroute_bans_active,
                    "portForwardEnforcement": portforward_bans_active,
                    "webEnforcement": web_bans_active,
                    "protorouteEnforcement": protoroute_bans_active,
                    "persistent": configured.settings.persist_bans,
                    "bans": counts.bans,
                    "limit": engine.service().limit(),
                    "jails": {
                        "total": configured.jails.len(),
                        "enabled": configured.jails.iter().filter(|rule| rule.enable).count(),
                        "bans": engine.stats().bans.load(Ordering::Relaxed),
                        "eventsMatched": engine.stats().events_matched.load(Ordering::Relaxed),
                    },
                }))
            },
        )
        .route(
            Method::GET,
            "/api/guard/jails",
            "List guard jail metadata and event rule counters",
            move || async move {
                Json(
                    jails
                        .jails
                        .iter()
                        .map(|jail| {
                            let stats = jail_engine.event_jail_stats(&jail.key);
                            json!({
                                "key": jail.key,
                                "name": jail.name,
                                "enable": jail.enable,
                                "source": jail.source,
                                "maxRetry": jail.max_retry,
                                "findTime": jail.find_time,
                                "banTime": jail.ban_time,
                                "compiled": stats.is_some(),
                                "event": stats.map(|_| &jail.target),
                                "eventsMatched": stats.map(|stats| stats.events_matched),
                                "bans": stats.map(|stats| stats.bans),
                            })
                        })
                        .collect::<Vec<_>>(),
                )
            },
        )
        .modeled_route(
            Method::GET,
            "/api/guard/selfcheck",
            "Inspect guard policy, capacity and persistence counters",
            RouteModels::default().response::<GuardCheckReport>(),
            move || async move {
                let permit = check_readers.try_acquire_owned().map_err(|_| {
                    ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "guard query is busy")
                })?;
                let results = tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    GuardCheck {
                        service: check_service,
                    }
                    .findings()
                })
                .await
                .map_err(|_| {
                    ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "guard query failed")
                })?;
                Ok::<_, ApiError>(Json(GuardCheckReport { results }))
            },
        )
        .route(
            Method::GET,
            "/api/guard/bans",
            "List ban entries",
            move |query: Result<Query<BansQuery>, QueryRejection>| async move {
                let Ok(permit) = readers.try_acquire_owned() else {
                    return ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "guard query is busy")
                        .into_response();
                };
                match tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    bans_view(&service, query)
                })
                .await
                {
                    Ok(response) => response,
                    Err(_) => {
                        ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "guard query failed")
                            .into_response()
                    }
                }
            },
        )
        .modeled_route(
            Method::POST,
            "/api/guard/bans",
            "Create a manual ban for an IP or CIDR",
            RouteModels::default().request::<ManualBan>(),
            move |ApiJson(input): ApiJson<ManualBan>| async move {
                write_guard(ban_writer, move || {
                    ban.ban_manual_with_protected_ranges(
                        &input.target,
                        input.seconds.unwrap_or(MANUAL_DEFAULT_SECONDS),
                        &protected,
                    )
                })
                .await
                .map(Json)
            },
        )
        .modeled_route(
            Method::DELETE,
            "/api/guard/bans",
            "Remove bans covered by the specified IP or CIDR",
            RouteModels::default()
                .query::<UnbanQuery>()
                .response::<UnbanResult>(),
            move |query: Result<Query<UnbanQuery>, QueryRejection>| async move {
                let Query(query) =
                    query.map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid query"))?;
                let removed = write_guard(writer, move || unban.unban(&query.target)).await?;
                Ok::<_, ApiError>(Json(UnbanResult { removed }))
            },
        )
}

async fn write_guard<T: Send + 'static>(
    writer: Arc<Semaphore>,
    operation: impl FnOnce() -> Result<T, GuardBanError> + Send + 'static,
) -> Result<T, ApiError> {
    let permit = writer
        .try_acquire_owned()
        .map_err(|_| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "guard updates are busy"))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        operation()
    })
    .await
    .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "guard update failed"))?
    .map_err(|error| ApiError::new(ban_error_status(error), error.message()))
}
