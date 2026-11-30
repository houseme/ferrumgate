//! Save-confirmation status and WebSocket confirmation, both admin-session
//! only. The state machine lives in
//! `fg_config::confirm`; this module wires it to HTTP.

use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, SystemTime},
};

use axum::{
    Extension, Json,
    extract::{WebSocketUpgrade, ws::Message},
    http::{HeaderMap, Method, StatusCode, Uri, header},
};
use schemars::JsonSchema;
use serde::Serialize;
use time::OffsetDateTime;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::{
    ApiError, ApiRouter, RouteModels,
    access::listener::TcpAcceptedAt,
    http::{confirmation_origin_matches, confirmation_page_origin, run_blocking},
    login::{COOKIE_NAME, cookie},
};
use fg_auth::{AccountManager, Role};
use fg_config::{ConfigStore, confirm as confirm_state};

/// Configuration names whose saves participate in confirmation.
pub const CONFIRM_MODULES: [&str; 3] = ["portforward", "protoroute", "webservice"];
pub const CONFIRM_HEADER: &str = "x-gately-confirm";

#[derive(Clone)]
pub struct ConfirmState {
    pub store: Arc<ConfigStore>,
    pub accounts: Arc<AccountManager>,
}

#[derive(Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ConfirmView {
    /// Whether a pending change exists.
    pub active: bool,
    pub id: String,
    /// The waiting deadline, or an empty string when no timer is running.
    pub deadline: String,
    /// Whole seconds left before the waiting deadline.
    pub seconds_left: u64,
    /// Expired snapshots remain active until the pending state is resolved.
    pub status: &'static str,
    pub modules: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    /// The direct browser origin eligible to request cancellation before restart.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rollback_origin: Option<String>,
}

/// Mounts the read-only lifecycle view. Authentication and authorization
/// follow the management router's existing administrator-session policy.
fn mount_status(router: ApiRouter, state: ConfirmState, external_admin_origin: bool) -> ApiRouter {
    let workers = Arc::new(Semaphore::new(1));
    router.modeled_route(
        Method::GET,
        "/api/system/confirm",
        "Get the pending save confirmation",
        RouteModels::default().response::<ConfirmView>(),
        move |accepted: Option<Extension<TcpAcceptedAt>>,
              source: Option<Extension<fg_net::ClientAddr>>,
              uri: Uri,
              headers: HeaderMap| async move {
            run_blocking(
                &workers,
                ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "confirmation status busy"),
                move || {
                    let pending = confirm_state::read_status(state.store.dir()).map_err(|_| {
                        ApiError::new(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "confirmation status unavailable",
                        )
                    })?;
                    let Some(pending) = pending else {
                        return Ok::<_, ApiError>(Json(inactive_view()));
                    };
                    let mut view = status_view(
                        pending.deadline,
                        SystemTime::now(),
                        pending.rollback,
                        pending.hold,
                        pending.wait_restart,
                        pending.modules().map(str::to_owned).collect(),
                    );
                    if !external_admin_origin
                        && !crate::demo::enabled()
                        && let Some(id) = pending.guarded_restart_id()
                        && let Some(Extension(accepted)) = accepted
                        && !forwarded_request(&headers, source.map(|Extension(source)| source))
                        && !headers.contains_key(header::AUTHORIZATION)
                        && cookie(&headers, COOKIE_NAME)
                            .is_some_and(|session| writable_session(&state.accounts, session))
                        && let Some(origin) =
                            confirmation_page_origin(&headers, &uri, accepted.listener())
                    {
                        view.id = id.to_owned();
                        view.rollback_origin = Some(origin);
                    }
                    Ok(Json(view))
                },
            )
            .await?
        },
    )
}

/// Mounts status and confirmation of the pending state observed at upgrade.
pub(super) fn mount(
    router: ApiRouter,
    state: ConfirmState,
    listener: SocketAddr,
    external_admin_origin: bool,
) -> ApiRouter {
    let socket_workers = Arc::new(Semaphore::new(1));
    mount_status(router, state.clone(), external_admin_origin).route(
        Method::GET,
        "/api/system/confirm/connect",
        "Confirm the pending change over a fresh management TCP connection",
        move |accepted: Option<Extension<TcpAcceptedAt>>,
              source: Option<Extension<fg_net::ClientAddr>>,
              uri: Uri,
              headers: HeaderMap,
              upgrade: WebSocketUpgrade| async move {
            if crate::demo::enabled() {
                return Err(ApiError::new(StatusCode::FORBIDDEN, crate::demo::MESSAGE));
            }
            let accepted = accepted
                .map(|Extension(accepted)| accepted)
                .ok_or_else(|| {
                    ApiError::new(
                        StatusCode::FORBIDDEN,
                        "fresh management TCP connection required",
                    )
                })?;
            if external_admin_origin
                || forwarded_request(&headers, source.map(|Extension(source)| source))
                || !confirmation_origin_matches(&headers, &uri, listener)
            {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "same-origin loopback management WebSocket required",
                ));
            }
            let session = cookie(&headers, COOKIE_NAME)
                .filter(|token| {
                    !headers.contains_key(header::AUTHORIZATION)
                        && writable_session(&state.accounts, token)
                })
                .ok_or_else(|| {
                    ApiError::new(StatusCode::FORBIDDEN, "administrator session required")
                })?
                .to_owned();
            let permit = socket_workers
                .try_acquire_owned()
                .map_err(|_| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "confirmation busy"))?;
            Ok::<_, ApiError>(
                upgrade
                    .max_message_size(32)
                    .max_frame_size(32)
                    .on_upgrade(move |socket| {
                        handle_socket(state, socket, accepted, session, permit)
                    }),
            )
        },
    )
}

fn status_view(
    deadline: SystemTime,
    now: SystemTime,
    rollback: bool,
    hold: bool,
    wait_restart: bool,
    modules: Vec<String>,
) -> ConfirmView {
    let (status, deadline) = if rollback {
        ("rollingBack", None)
    } else if hold {
        ("hold", None)
    } else if wait_restart {
        ("waitRestart", None)
    } else if now >= deadline {
        ("expired", Some(deadline))
    } else {
        ("applying", Some(deadline))
    };
    let seconds_left = deadline
        .and_then(|deadline| deadline.duration_since(now).ok())
        .map_or(0, |left| left.as_secs());
    let deadline = deadline
        .and_then(|deadline| deadline.duration_since(SystemTime::UNIX_EPOCH).ok())
        .and_then(|duration| {
            OffsetDateTime::from_unix_timestamp_nanos(duration.as_nanos() as i128).ok()
        })
        .and_then(|deadline| {
            deadline
                .format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_default();
    let seconds_left = if deadline.is_empty() { 0 } else { seconds_left };
    ConfirmView {
        active: true,
        id: String::new(),
        deadline,
        seconds_left,
        status,
        modules,
        errors: None,
        rollback_origin: None,
    }
}

fn inactive_view() -> ConfirmView {
    ConfirmView {
        active: false,
        id: String::new(),
        deadline: String::new(),
        seconds_left: 0,
        status: "none",
        modules: Vec::new(),
        errors: None,
        rollback_origin: None,
    }
}

pub(super) fn forwarded_request(headers: &HeaderMap, source: Option<fg_net::ClientAddr>) -> bool {
    source.is_some_and(|source| source.verified)
        || [
            "forwarded",
            "x-forwarded-for",
            "x-forwarded-host",
            "x-forwarded-port",
            "x-forwarded-prefix",
            "x-forwarded-proto",
            "x-real-ip",
        ]
        .iter()
        .any(|name| headers.contains_key(*name))
}

pub(super) fn writable_session(accounts: &AccountManager, session: &str) -> bool {
    accounts.identify(session).is_some_and(|identity| {
        identity.role == Role::Admin && identity.password_issue().is_empty()
    })
}

async fn handle_socket(
    state: ConfirmState,
    mut socket: axum::extract::ws::WebSocket,
    accepted: TcpAcceptedAt,
    session: String,
    permit: OwnedSemaphorePermit,
) {
    let accepted_at = accepted.system_time();
    let Some(remaining) = SystemTime::now()
        .duration_since(accepted_at)
        .ok()
        .and_then(|age| confirm_state::CONFIRM_WINDOW.checked_sub(age))
    else {
        return;
    };
    let _ = tokio::time::timeout(remaining, async move {
        let store = state.store.clone();
        let Ok(Ok((generation, permit))) = tokio::task::spawn_blocking(move || {
            store
                .pending_generation()
                .map(|generation| (generation, permit))
        })
        .await
        else {
            return;
        };
        let Some(Ok(Message::Text(proof))) = socket.recv().await else {
            return;
        };
        if proof.as_str() != "confirm" {
            return;
        }
        let Ok(Ok(result)) = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            anyhow::ensure!(
                writable_session(&state.accounts, &session),
                "administrator session required"
            );
            match generation {
                Some(expected) => state.store.confirm_pending(&expected, accepted_at),
                None => Ok(confirm_state::ConfirmResult::None),
            }
        })
        .await
        else {
            return;
        };
        let payload = serde_json::json!({"result": result.as_str()});
        let _ = socket.send(Message::text(payload.to_string())).await;
    })
    .await;
}

/// Registers a save through the confirm workflow: reads the involved
/// configuration files before the handler runs and registers only when the
/// contents changed afterwards. Returns the pre-save snapshot for tests.
pub fn capture_before(store: &ConfigStore, paths: &[&str]) -> BTreeMap<String, Option<String>> {
    let mut before = BTreeMap::new();
    for name in paths {
        let contents = store
            .load_raw(name)
            .ok()
            .flatten()
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned());
        before.insert((*name).to_owned(), contents);
    }
    before
}

/// Compares after-save contents and registers the change when they differ.
pub fn register_after(
    store: &ConfigStore,
    before: BTreeMap<String, Option<String>>,
    timeout: Duration,
) -> Result<bool, anyhow::Error> {
    let mut files = BTreeMap::new();
    for (name, previous) in &before {
        let current = store
            .load_raw(name)
            .ok()
            .flatten()
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned());
        if current != *previous {
            files.insert(name.clone(), previous.clone());
        }
    }
    if files.is_empty() {
        return Ok(false);
    }
    confirm_state::begin(store.dir(), files, timeout, std::time::SystemTime::now())?;
    Ok(true)
}

/// Session-only check mirroring login::admin_token, kept local so the
/// confirm endpoints do not depend on login module plumbing.
pub fn has_admin_session(headers: &HeaderMap) -> bool {
    cookie(headers, COOKIE_NAME).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deadline_boundary_expires_without_overriding_nonwaiting_phases() {
        let deadline = SystemTime::UNIX_EPOCH + Duration::from_secs(120);
        let waiting = status_view(
            deadline,
            deadline - Duration::from_secs(1),
            false,
            false,
            false,
            Vec::new(),
        );
        assert_eq!((waiting.status, waiting.seconds_left), ("applying", 1));
        let expired = status_view(deadline, deadline, false, false, false, Vec::new());
        assert_eq!((expired.status, expired.seconds_left), ("expired", 0));
        assert!(!expired.deadline.is_empty());

        for (rollback, hold, wait_restart, expected) in [
            (false, false, true, "waitRestart"),
            (false, true, true, "hold"),
            (true, true, true, "rollingBack"),
        ] {
            let view = status_view(
                deadline,
                deadline + Duration::from_secs(1),
                rollback,
                hold,
                wait_restart,
                Vec::new(),
            );
            assert_eq!((view.status, view.seconds_left), (expected, 0));
            assert!(view.deadline.is_empty());
        }
    }
}
