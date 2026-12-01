use std::{sync::Arc, sync::atomic::Ordering};

use anyhow::Result;
use axum::{
    Json,
    extract::{Query, rejection::QueryRejection},
    http::{Method, StatusCode},
    response::IntoResponse,
};
use fg_admin::{ApiError, ApiRouter, SettingsState};
use fg_config::ConfigStore;
use fg_core::events::EventBus;
use fg_guard::{
    ManagedGuard,
    routes::{BansQuery, bans_view},
};
use serde_json::json;
use tokio::sync::Semaphore;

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
    ManagedGuard::configured(store, events)
}

pub(super) fn mount(
    router: ApiRouter,
    guard: &ManagedGuard,
    portforward_bans_active: bool,
    web_bans_active: bool,
) -> ApiRouter {
    let settings = guard.config();
    let jails = guard.config();
    let configured = guard.config();
    let engine = guard.engine();
    let service = guard.engine().service().clone();
    let readers = Arc::new(Semaphore::new(2));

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
                Json(json!({
                    "enable": true,
                    "firewall": false,
                    "trafficEnforcement": portforward_bans_active || web_bans_active,
                    "portForwardEnforcement": portforward_bans_active,
                    "webEnforcement": web_bans_active,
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
            "List configured guard jail metadata",
            move || async move {
                Json(
                    jails
                        .jails
                        .iter()
                        .map(|jail| {
                            json!({
                                "key": jail.key,
                                "name": jail.name,
                                "enable": jail.enable,
                                "source": jail.source,
                                "maxRetry": jail.max_retry,
                                "findTime": jail.find_time,
                                "banTime": jail.ban_time,
                            })
                        })
                        .collect::<Vec<_>>(),
                )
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
}
