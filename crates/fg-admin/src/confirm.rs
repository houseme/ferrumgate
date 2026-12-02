//! Save-confirmation status and WebSocket confirmation, both admin-session
//! only. The state machine lives in
//! `fg_config::confirm`; this module wires it to HTTP.

use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, SystemTime},
};

use anyhow::Context;
use axum::{
    Extension, Json,
    extract::{ConnectInfo, WebSocketUpgrade, ws::Message},
    http::{HeaderMap, Method, StatusCode, Uri, header},
};
use data_encoding::HEXLOWER;
use schemars::JsonSchema;
use serde::Serialize;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::{
    ApiError, ApiRouter, RouteModels,
    access::listener::TcpAcceptedAt,
    audit::{AuditLog, Category, Entry},
    http::{confirmation_origin_matches, confirmation_page_origin, run_blocking},
    login::{COOKIE_NAME, cookie},
};
use fg_auth::{AccountManager, Identity, Role};
use fg_config::{ConfigStore, confirm as confirm_state};

/// Configuration names whose saves participate in confirmation.
pub const CONFIRM_MODULES: [&str; 3] = ["portforward", "protoroute", "webservice"];
pub const CONFIRM_HEADER: &str = "x-gately-confirm";

/// Decode the opt-in shared by settings and guarded configuration routes.
pub fn confirmation_requested(headers: &HeaderMap) -> Result<bool, ApiError> {
    let mut flags = headers.get_all(CONFIRM_HEADER).iter();
    match (flags.next(), flags.next()) {
        (None, None) => Ok(false),
        (Some(flag), None) if flag == "0" => Ok(false),
        (Some(flag), None) if flag == "1" => Ok(true),
        _ => Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid save confirmation header",
        )),
    }
}

const PROOF_BYTES: usize = 32;
const PROOF_PREFIX: &str = "confirm:";
pub(super) const ACTIVE_ROLLBACK_PREFIX: &str = "active-";
const VERSIONED_MESSAGE_BYTES: usize = PROOF_PREFIX.len() + PROOF_BYTES * 2;
const STATUS_BUSY: ApiError =
    ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "confirmation status busy");
const STATUS_UNAVAILABLE: ApiError = ApiError::new(
    StatusCode::SERVICE_UNAVAILABLE,
    "confirmation status unavailable",
);
const OFFER_FORBIDDEN: ApiError = ApiError::new(
    StatusCode::FORBIDDEN,
    "direct administrator confirmation session required",
);
const OFFER_INACTIVE: ApiError =
    ApiError::new(StatusCode::CONFLICT, "no applicable confirmation offer");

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
    /// The direct browser origin eligible to request a guarded rollback.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rollback_origin: Option<String>,
    /// The direct browser origin eligible to open a versioned confirmation socket.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confirmation_origin: Option<String>,
    /// A session-bound proof for this exact pending generation, provided only by the offer route.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confirmation_proof: Option<String>,
}

/// Mounts the lifecycle view and the direct-session versioned offer.
fn mount_status(router: ApiRouter, state: ConfirmState, external_admin_origin: bool) -> ApiRouter {
    let workers = Arc::new(Semaphore::new(1));
    let offer_workers = workers.clone();
    let offer_state = state.clone();
    router
        .modeled_route(
            Method::GET,
            "/api/system/confirm",
            "Get the pending save confirmation",
            RouteModels::default().response::<ConfirmView>(),
            move |accepted: Option<Extension<TcpAcceptedAt>>,
                  source: Option<Extension<fg_net::ClientAddr>>,
                  uri: Uri,
                  headers: HeaderMap| async move {
                run_blocking(&workers, STATUS_BUSY, move || {
                    let pending = state
                        .store
                        .confirmation_status()
                        .map_err(|_| STATUS_UNAVAILABLE)?;
                    let Some(pending) = pending else {
                        return Ok::<_, ApiError>(Json(inactive_view()));
                    };
                    let now = SystemTime::now();
                    let mut view = pending_view(&pending, now);
                    let rollback_id = pending.guarded_restart_id();
                    let active_rollback_id = if cfg!(unix) {
                        pending.active_rollback_id()
                    } else {
                        None
                    };
                    let can_confirm = pending.can_offer_confirmation(now);
                    if (rollback_id.is_some() || active_rollback_id.is_some() || can_confirm)
                        && let Some((_, origin)) = confirmation_page_session(
                            &state.accounts,
                            external_admin_origin,
                            accepted,
                            source,
                            &uri,
                            &headers,
                        )
                    {
                        let version = rollback_id.map(str::to_owned).or_else(|| {
                            active_rollback_id.map(|id| format!("{ACTIVE_ROLLBACK_PREFIX}{id}"))
                        });
                        if let Some(version) = version {
                            view.id = version;
                            view.rollback_origin = Some(origin.clone());
                        }
                        if can_confirm {
                            view.confirmation_origin = Some(origin);
                        }
                    }
                    Ok(Json(view))
                })
                .await?
            },
        )
        .modeled_route(
            Method::GET,
            "/api/system/confirm/offer",
            "Get a direct-session proof for the applicable pending change",
            RouteModels::default().response::<ConfirmView>(),
            move |accepted: Option<Extension<TcpAcceptedAt>>,
                  source: Option<Extension<fg_net::ClientAddr>>,
                  uri: Uri,
                  headers: HeaderMap| async move {
                let (session, origin) = confirmation_page_session(
                    &offer_state.accounts,
                    external_admin_origin,
                    accepted,
                    source,
                    &uri,
                    &headers,
                )
                .ok_or(OFFER_FORBIDDEN)?;
                let session = session.to_owned();
                run_blocking(&offer_workers, STATUS_BUSY, move || {
                    let (pending, generation) = offer_state
                        .store
                        .pending_confirmation_offer(SystemTime::now())
                        .map_err(|_| STATUS_UNAVAILABLE)?
                        .ok_or(OFFER_INACTIVE)?;
                    let proof = generation.proof(session.as_bytes());
                    if !writable_session(&offer_state.accounts, &session) {
                        return Err(OFFER_FORBIDDEN);
                    }
                    let now = SystemTime::now();
                    if !pending.can_offer_confirmation(now) {
                        return Err(OFFER_INACTIVE);
                    }
                    let mut view = pending_view(&pending, now);
                    view.confirmation_origin = Some(origin);
                    view.confirmation_proof = Some(HEXLOWER.encode(&proof));
                    Ok(Json(view))
                })
                .await?
            },
        )
}

fn confirmation_page_session<'a>(
    accounts: &AccountManager,
    external_admin_origin: bool,
    accepted: Option<Extension<TcpAcceptedAt>>,
    source: Option<Extension<fg_net::ClientAddr>>,
    uri: &Uri,
    headers: &'a HeaderMap,
) -> Option<(&'a str, String)> {
    if external_admin_origin
        || crate::demo::enabled()
        || forwarded_request(headers, source.map(|Extension(source)| source))
        || headers.contains_key(header::AUTHORIZATION)
    {
        return None;
    }
    let Extension(accepted) = accepted?;
    let origin = confirmation_page_origin(headers, uri, accepted.listener())?;
    let session =
        cookie(headers, COOKIE_NAME).filter(|session| writable_session(accounts, session))?;
    Some((session, origin))
}

fn pending_view(pending: &confirm_state::PendingStatus, now: SystemTime) -> ConfirmView {
    status_view(
        pending.deadline,
        now,
        pending.rollback,
        pending.hold,
        pending.wait_restart,
        pending.modules().map(str::to_owned).collect(),
    )
}

#[derive(Clone, Copy)]
enum SocketProtocol {
    Legacy,
    Versioned,
}

/// Mounts status and confirmation of the pending state observed at upgrade.
pub(super) fn mount(
    router: ApiRouter,
    state: ConfirmState,
    listener: SocketAddr,
    external_admin_origin: bool,
) -> ApiRouter {
    let socket_workers = Arc::new(Semaphore::new(1));
    let router = mount_status(router, state.clone(), external_admin_origin);
    let router = mount_socket(
        router,
        state.clone(),
        listener,
        external_admin_origin,
        socket_workers.clone(),
        SocketProtocol::Legacy,
    );
    mount_socket(
        router,
        state,
        listener,
        external_admin_origin,
        socket_workers,
        SocketProtocol::Versioned,
    )
}

fn mount_socket(
    router: ApiRouter,
    state: ConfirmState,
    listener: SocketAddr,
    external_admin_origin: bool,
    socket_workers: Arc<Semaphore>,
    protocol: SocketProtocol,
) -> ApiRouter {
    let audit = router.audit_log().cloned();
    let (path, summary, max_bytes) = match protocol {
        SocketProtocol::Legacy => (
            "/api/system/confirm/connect",
            "Confirm the pending change over a fresh management TCP connection",
            32,
        ),
        SocketProtocol::Versioned => (
            "/api/system/confirm/connect-versioned",
            "Confirm the exact offered change over a fresh management TCP connection",
            VERSIONED_MESSAGE_BYTES,
        ),
    };
    router.route(
        Method::GET,
        path,
        summary,
        move |accepted: Option<Extension<TcpAcceptedAt>>,
              source: Option<Extension<fg_net::ClientAddr>>,
              peer: Option<Extension<ConnectInfo<SocketAddr>>>,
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
            let audit = audit
                .zip(peer)
                .map(|(log, Extension(ConnectInfo(peer)))| SocketAudit {
                    log,
                    ip: peer.ip(),
                    path,
                });
            Ok::<_, ApiError>(
                upgrade
                    .max_message_size(max_bytes)
                    .max_frame_size(max_bytes)
                    .on_upgrade(move |socket| {
                        handle_socket(state, socket, accepted, session, permit, protocol, audit)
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
        .and_then(|deadline| deadline.format(&Rfc3339).ok())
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
        confirmation_origin: None,
        confirmation_proof: None,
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
        confirmation_origin: None,
        confirmation_proof: None,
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
    writable_identity(accounts, session).is_some()
}

fn writable_identity(accounts: &AccountManager, session: &str) -> Option<Identity> {
    accounts
        .identify(session)
        .filter(|identity| identity.role == Role::Admin && identity.password_issue().is_empty())
}

struct SocketAudit {
    log: Arc<AuditLog>,
    ip: IpAddr,
    path: &'static str,
}

impl SocketAudit {
    fn record(&self, actor: String) {
        let Ok(time) = OffsetDateTime::now_utc().format(&Rfc3339) else {
            return;
        };
        self.log.record(Entry {
            time,
            actor,
            ip: self.ip,
            via: None,
            category: Category::Change,
            module: "system".to_owned(),
            method: Method::GET.as_str().to_owned(),
            path: self.path.to_owned(),
            status: StatusCode::SWITCHING_PROTOCOLS.as_u16(),
            detail: "confirmation.confirmed".to_owned(),
        });
    }
}

async fn handle_socket(
    state: ConfirmState,
    mut socket: axum::extract::ws::WebSocket,
    accepted: TcpAcceptedAt,
    session: String,
    permit: OwnedSemaphorePermit,
    protocol: SocketProtocol,
    audit: Option<SocketAudit>,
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
        let Some(Ok(Message::Text(command))) = socket.recv().await else {
            return;
        };
        let proof = match protocol {
            SocketProtocol::Legacy if command.as_str() == "confirm" => None,
            SocketProtocol::Legacy => return,
            SocketProtocol::Versioned => match parse_proof(command.as_str()) {
                Some(proof) => Some(proof),
                None => return,
            },
        };
        let Ok(Ok(result)) = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let matches = proof.is_none_or(|proof| {
                generation
                    .as_ref()
                    .is_some_and(|generation| generation.matches_proof(session.as_bytes(), &proof))
            });
            let identity = writable_identity(&state.accounts, &session)
                .context("administrator session required")?;
            if !matches {
                return Ok(confirm_state::ConfirmResult::Applying);
            }
            let result = match generation {
                Some(expected) => state.store.confirm_pending(&expected, accepted_at),
                None => Ok(confirm_state::ConfirmResult::None),
            }?;
            // An upgrade can disconnect or time out while the blocking
            // transaction finishes. Audit the commit before returning to it.
            if result == confirm_state::ConfirmResult::Confirmed
                && let Some(audit) = audit
            {
                audit.record(identity.username);
            }
            Ok::<_, anyhow::Error>(result)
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

fn parse_proof(command: &str) -> Option<[u8; PROOF_BYTES]> {
    let encoded = command.strip_prefix(PROOF_PREFIX)?;
    if encoded.len() != PROOF_BYTES * 2 {
        return None;
    }
    let mut proof = [0; PROOF_BYTES];
    HEXLOWER.decode_mut(encoded.as_bytes(), &mut proof).ok()?;
    Some(proof)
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
    fn versioned_confirm_command_requires_exact_lowercase_proof() {
        let bytes = [0xab; PROOF_BYTES];
        let encoded = HEXLOWER.encode(&bytes);
        let command = format!("{PROOF_PREFIX}{encoded}");
        assert_eq!(command.len(), VERSIONED_MESSAGE_BYTES);
        assert_eq!(parse_proof(&command), Some(bytes));
        assert!(parse_proof(&format!("{PROOF_PREFIX}{}", encoded.to_ascii_uppercase())).is_none());
        assert!(parse_proof(&command[..command.len() - 1]).is_none());
        assert!(parse_proof(&format!("{command} ")).is_none());
        assert!(parse_proof(&format!("invalid:{encoded}")).is_none());
        assert!(parse_proof("confirm").is_none());
    }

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
