//! Batch-change endpoints (`/api/system/changeset/*`) and the access-path
//! check endpoints (`/api/system/access-path*`), all admin-session only.
//! The hold queue and risk analysis live in `fg_core`; here they meet the
//! store, the settings snapshot and WP-04's confirmation state.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use axum::{
    Extension, Json,
    extract::ConnectInfo,
    http::{HeaderValue, Method, StatusCode},
    response::IntoResponse,
};
use fg_core::access_path::{self, AccessPath, Change, HopRegistry, PathRisk, SavedConfig};
use fg_core::apply_hold::{AlreadyPending, ApplyHold};
use fg_net::{ClientAddr, client_addr::is_internal};
use percent_encoding::percent_decode_str;
use schemars::JsonSchema;
use serde::Serialize;
use tokio::sync::Semaphore;

use crate::{
    ApiError, ApiJson, ApiRouter, RouteModels, confirm::ConfirmState, gateway::ViaGateway,
    http::run_blocking,
};

/// How long apply waits before running the queued actions, so the response
/// leaves first.
pub const APPLY_DELAY: Duration = Duration::from_millis(300);

const CHANGESET_BUSY: ApiError =
    ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "batch change in progress");
const CHECK_UNAVAILABLE: ApiError = ApiError::new(
    StatusCode::SERVICE_UNAVAILABLE,
    "batch listener preflight unavailable",
);
const PATH_CHECK_BUSY: ApiError =
    ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "candidate preview is busy");
const LISTENER_PREFLIGHT_BODY_LIMIT: u64 = 32 * 1024;
const LISTENER_PREFLIGHT_CANDIDATES: usize = 2;

pub const WEB_LISTENER_PREVIEW: &str = "x-ferrumgate-web-listener-preview";
pub const PORTFORWARD_LISTENER_PREVIEW: &str = "x-ferrumgate-portforward-preview";
const PORTFORWARD_BATCH_ENABLE: &str = "/api/portforward/rules-enable";

type PathCheck = (Vec<PathRisk>, Option<HeaderValue>);

pub type ListenerBatchCheck =
    fn(&fg_config::ConfigStore, &serde_json::Value, &[u8]) -> Result<PathCheck, ApiError>;

#[derive(Debug, PartialEq, Eq)]
pub enum PortforwardListenerCandidate {
    BatchEnable,
    EnableRule(String),
    ReplaceRule(String),
}

impl PortforwardListenerCandidate {
    fn from_change(method: &str, path: &str) -> Option<Self> {
        if path == PORTFORWARD_BATCH_ENABLE {
            return Some(Self::BatchEnable);
        }
        let rule = path.strip_prefix("/api/portforward/rules/")?;
        if let Some(key) = rule.strip_suffix("/enable") {
            return (!key.is_empty() && !key.contains('/'))
                .then(|| Self::EnableRule(key.to_owned()));
        }
        // The same resource also has a DELETE operation with its own access-path checks.
        (method == "PUT" && !rule.is_empty() && !rule.contains('/'))
            .then(|| Self::ReplaceRule(rule.to_owned()))
    }
}

pub type PortforwardListenerCheck = fn(
    &fg_config::ConfigStore,
    PortforwardListenerCandidate,
    &serde_json::Value,
    &[u8],
) -> Result<PathCheck, ApiError>;

/// Each result belongs to the candidate at the same position in the request.
pub type CombinedListenerCheck = fn(
    &fg_config::ConfigStore,
    &[ListenerPreflightCandidate; 2],
) -> Result<[Result<Vec<PathRisk>, ApiError>; 2], ApiError>;

#[derive(Default)]
pub struct ListenerBatchChecks {
    pub portforward: Option<PortforwardListenerCheck>,
    pub webservice: Option<ListenerBatchCheck>,
    pub combined: Option<CombinedListenerCheck>,
}

pub struct ChangesetState {
    pub hold: Arc<ApplyHold>,
    pub confirm: ConfirmState,
    /// The management listener this process started with.
    pub admin_listen: SocketAddr,
    /// Reads the effective settings snapshot for risk comparisons.
    pub settings: Arc<fg_core::settings::Settings>,
    /// Tracing inputs for the access-path endpoint.
    pub hops: Arc<HopRegistry>,
    /// Signing key for path headers (owned by the Web service handoff).
    pub signing_key: Arc<Vec<u8>>,
    pub listener_batch_checks: ListenerBatchChecks,
}

#[derive(Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct HoldView {
    pub active: bool,
    pub pending: Vec<String>,
}

impl HoldView {
    fn new(active: bool, pending: AlreadyPending) -> Self {
        Self {
            active,
            pending: pending
                .into_iter()
                .map(|(module, key)| format!("{module}/{key}"))
                .collect(),
        }
    }
}

#[derive(Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ApplyView {
    pub applied: usize,
    /// Whether a save confirmation was started with the applied changes.
    pub confirm: bool,
    pub timeout_seconds: u64,
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ListenerPreflightRequest {
    #[schemars(length(min = 1, max = "LISTENER_PREFLIGHT_CANDIDATES"))]
    candidates: Vec<ListenerPreflightCandidate>,
    /// Combined checks hold new binds together and issue no save receipts.
    #[serde(default)]
    scope: ListenerPreflightScope,
}

#[derive(Debug, serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListenerPreflightCandidate {
    pub module: ListenerPreflightModule,
    pub keys: Vec<String>,
    pub enable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ListenerPreflightModule {
    Webservice,
    Portforward,
}

#[derive(Clone, Copy, Default, PartialEq, Eq, serde::Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
enum ListenerPreflightScope {
    #[default]
    IndividualCandidates,
    CombinedCandidates,
}

#[derive(Serialize, JsonSchema)]
struct ListenerPreflightView {
    scope: ListenerPreflightScope,
    results: Vec<ListenerPreflightResult>,
}

#[derive(Serialize, JsonSchema)]
struct ListenerPreflightResult {
    module: ListenerPreflightModule,
    #[serde(flatten)]
    outcome: ListenerPreflightOutcome,
}

#[derive(Serialize, JsonSchema)]
#[serde(
    tag = "status",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
enum ListenerPreflightOutcome {
    /// A combined preflight checked this candidate's new bindings.
    Checked,
    Ready {
        receipt_header: &'static str,
        receipt: String,
    },
    Findings {
        risks: Vec<RiskView>,
    },
    Missing,
    ConfigurationChanged,
    Invalid,
    Unavailable,
}

impl ListenerPreflightOutcome {
    fn from_check(check: Result<PathCheck, ApiError>, receipt_header: &'static str) -> Self {
        match check {
            Ok((findings, _)) if !findings.is_empty() => Self::findings(&findings),
            Ok((_, Some(receipt))) => match receipt.to_str() {
                Ok(value) => Self::Ready {
                    receipt_header,
                    receipt: value.to_owned(),
                },
                Err(_) => Self::Unavailable,
            },
            Ok((_, None)) => Self::Unavailable,
            Err(error) => Self::from_error(error),
        }
    }

    fn from_combined(check: Result<Vec<PathRisk>, ApiError>) -> Self {
        match check {
            Ok(risks) if risks.is_empty() => Self::Checked,
            Ok(risks) => Self::findings(&risks),
            Err(error) => Self::from_error(error),
        }
    }

    fn findings(risks: &[PathRisk]) -> Self {
        Self::Findings {
            risks: risks.iter().map(RiskView::from).collect(),
        }
    }

    fn from_error(error: ApiError) -> Self {
        match error.status {
            StatusCode::NOT_FOUND => Self::Missing,
            StatusCode::CONFLICT => Self::ConfigurationChanged,
            StatusCode::BAD_REQUEST => Self::Invalid,
            _ => Self::Unavailable,
        }
    }
}

/// The response view for one access-path finding; mirrors
/// `fg_core::access_path::PathRisk`, which does not implement
/// `JsonSchema` itself. `RiskKind::as_str` matches serde's camelCase
/// rendering of every variant, so the JSON is unchanged.
#[derive(Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct RiskView {
    pub kind: &'static str,
    pub hop: i32,
    pub module: String,
    pub fields: Vec<String>,
    pub addr: String,
    pub error: String,
}

impl From<&PathRisk> for RiskView {
    fn from(risk: &PathRisk) -> Self {
        Self {
            kind: risk.kind.as_str(),
            hop: risk.hop,
            module: risk.module.clone(),
            fields: risk.fields.clone(),
            addr: risk.addr.clone(),
            error: risk.error.clone(),
        }
    }
}

pub(super) fn mount(router: ApiRouter, state: Arc<ChangesetState>) -> ApiRouter {
    let begin = state.clone();
    let check = state.hold.clone();
    let apply = state.clone();
    let discard = state.clone();
    let path_view = state.clone();
    let grouped_preflight = state.clone();
    let path_check = state;
    let path_checks = Arc::new(Semaphore::new(1));
    let grouped_checks = path_checks.clone();
    let operations = Arc::new(Semaphore::new(1));
    let begin_gate = operations.clone();
    let check_gate = operations.clone();
    let apply_gate = operations.clone();
    router
        .modeled_route(
            Method::POST,
            "/api/system/changeset/begin",
            "Start a batch change; saves take effect only on apply",
            RouteModels::default().response::<HoldView>(),
            move || {
                let state = begin.clone();
                let gate = begin_gate.clone();
                async move {
                    let _operation = gate.try_acquire().map_err(|_| CHANGESET_BUSY)?;
                    let pending = state.hold.begin();
                    Ok::<_, ApiError>(Json(HoldView::new(true, pending)))
                }
            },
        )
        .modeled_route(
            Method::POST,
            "/api/system/changeset/check",
            "Report whether the held listener batch can be verified",
            RouteModels::default().response::<Vec<String>>(),
            move || async move {
                let _operation = check_gate.try_acquire().map_err(|_| CHANGESET_BUSY)?;
                if check.pending_count() == 0 {
                    Ok(Json(Vec::<String>::new()))
                } else {
                    // The hold has actions but no associated listener snapshot.
                    Err(CHECK_UNAVAILABLE)
                }
            },
        )
        .modeled_route(
            Method::POST,
            "/api/system/changeset/apply",
            "Apply every held change in save order",
            RouteModels::default().response::<ApplyView>(),
            move || {
                let state = apply.clone();
                let gate = apply_gate.clone();
                async move {
                    let operation = gate.try_acquire_owned().map_err(|_| CHANGESET_BUSY)?;
                    let timeout = confirm_timeout(&state.settings);
                    let applied = state.hold.pending_count();
                    // Leave time for the response to reach the client. Keep
                    // the permit through the delayed release so a discard or
                    // another apply cannot overtake it.
                    let release = state.hold.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(APPLY_DELAY).await;
                        release.release();
                        drop(operation);
                    });
                    Ok::<_, ApiError>(Json(ApplyView {
                        applied,
                        // Releasing runtime actions does not start a persisted
                        // confirmation. Any existing candidate is independent.
                        confirm: false,
                        timeout_seconds: timeout.as_secs(),
                    }))
                }
            },
        )
        .modeled_upload_route(
            Method::POST,
            "/api/system/changeset/listeners/preflight",
            "Preflight Web and port forwarding listener candidates",
            LISTENER_PREFLIGHT_BODY_LIMIT,
            RouteModels::default()
                .request::<ListenerPreflightRequest>()
                .response::<ListenerPreflightView>()
                .error_response(StatusCode::BAD_REQUEST, "Provide distinct module candidates. Combined checks require both modules.")
                .error_response(StatusCode::CONFLICT, "A saved listener configuration changed during combined preflight")
                .error_response(StatusCode::PAYLOAD_TOO_LARGE, "Listener preflight request exceeds 32 KiB")
                .error_response(StatusCode::SERVICE_UNAVAILABLE, "The listener probe slot is busy"),
            move |ApiJson(request): ApiJson<ListenerPreflightRequest>| async move {
                let ListenerPreflightRequest { candidates, scope } = request;
                if !(1..=LISTENER_PREFLIGHT_CANDIDATES).contains(&candidates.len())
                    || (candidates.len() == 2 && candidates[0].module == candidates[1].module)
                {
                    return Err(ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "listener preflight requires one or two distinct module candidates",
                    ));
                }
                if scope == ListenerPreflightScope::CombinedCandidates {
                    let candidates: [ListenerPreflightCandidate; 2] = candidates.try_into()
                        .map_err(|_| ApiError::new(
                            StatusCode::BAD_REQUEST,
                            "combined listener preflight requires both modules",
                        ))?;
                    let check = grouped_preflight.listener_batch_checks.combined.ok_or(CHECK_UNAVAILABLE)?;
                    return run_blocking(&grouped_checks, PATH_CHECK_BUSY, move || {
                        let findings = check(&grouped_preflight.confirm.store, &candidates)?;
                        let results = candidates.into_iter().zip(findings)
                            .map(|(candidate, finding)| ListenerPreflightResult {
                                module: candidate.module,
                                outcome: ListenerPreflightOutcome::from_combined(finding),
                            }).collect();
                        Ok(Json(ListenerPreflightView { scope, results }))
                    }).await?;
                }
                run_blocking(&grouped_checks, PATH_CHECK_BUSY, move || Json(ListenerPreflightView {
                    scope,
                    results: candidates.into_iter()
                        .map(|candidate| check_listener_candidate(&grouped_preflight, candidate))
                        .collect(),
                })).await
            },
        )
        .modeled_route(
            Method::POST,
            "/api/system/changeset/discard",
            "Discard the batch and drop every held action",
            RouteModels::default().response::<HoldView>(),
            move || {
                let state = discard.clone();
                let gate = operations.clone();
                async move {
                    let operation = gate.try_acquire_owned().map_err(|_| CHANGESET_BUSY)?;
                    tokio::task::spawn_blocking(move || {
                        let _operation = operation;
                        fg_config::confirm::request_hold_rollback(state.confirm.store.dir())
                            .map_err(|_| {
                                ApiError::new(
                                    StatusCode::SERVICE_UNAVAILABLE,
                                    "batch rollback state unavailable",
                                )
                            })?;
                        state.hold.drop_all();
                        Ok::<_, ApiError>(())
                    })
                    .await
                    .map_err(|_| ApiError::internal())??;
                    Ok::<_, ApiError>(Json(HoldView {
                        active: false,
                        pending: Vec::new(),
                    }))
                }
            },
        )
        .modeled_route(
            Method::GET,
            "/api/system/access-path",
            "Get the current access path and held items",
            RouteModels::default().response::<HoldView>(),
            move || {
                let state = path_view.clone();
                async move {
                    let (active, pending) = state.hold.snapshot();
                    Ok::<_, ApiError>(Json(HoldView::new(active, pending)))
                }
            },
        )
        .modeled_route(
            Method::POST,
            "/api/system/access-path/check",
            "Check a candidate change against the access path",
            RouteModels::default()
                .response::<Vec<RiskView>>()
                .response_header(WEB_LISTENER_PREVIEW, "Receipt for the Web listener batch candidate when preflight produced no findings")
                .response_header(PORTFORWARD_LISTENER_PREVIEW, "Receipt for an eligible port forwarding batch enable or secondary TCP or UDP listener append when preflight produced no findings"),
            move |source: Option<Extension<ClientAddr>>,
                  peer: Option<Extension<ConnectInfo<SocketAddr>>>,
                  gateway: Option<Extension<ViaGateway>>,
                  ApiJson(request): ApiJson<AccessCheckRequest>| async move {
                let method = change_method(&request.method)?;
                if request.path == "/api/system/settings" {
                    let body = &request.body;
                    if !body.is_null() && !body.is_object() {
                        return Err(ApiError::new(
                            StatusCode::BAD_REQUEST,
                            "system settings candidate body must be an object",
                        ));
                    }
                    for (field, message) in [
                        ("lanOnly", "lanOnly must be a boolean"),
                        ("forceHTTPS", "forceHTTPS must be a boolean"),
                    ] {
                        if body.get(field).is_some_and(|value| !value.is_boolean()) {
                            return Err(ApiError::new(StatusCode::BAD_REQUEST, message));
                        }
                    }
                    if body.get("httpsListen").is_some_and(|value| {
                        value
                            .as_str()
                            .is_none_or(|address| !address.trim().is_empty())
                    }) {
                        return Err(ApiError::new(
                            StatusCode::BAD_REQUEST,
                            "HTTPS listener preflight is unavailable",
                        ));
                    }
                }
                let client_is_lan = candidate_client_is_lan(
                    source.as_ref().map(|Extension(source)| source),
                    peer.map(|Extension(ConnectInfo(peer))| peer),
                    gateway.is_some(),
                );
                let header = if matches!(
                    PortforwardListenerCandidate::from_change(method, &request.path),
                    Some(PortforwardListenerCandidate::BatchEnable | PortforwardListenerCandidate::ReplaceRule(_))
                ) {
                    PORTFORWARD_LISTENER_PREVIEW
                } else {
                    WEB_LISTENER_PREVIEW
                };
                let (risks, preview) =
                    check_change(path_check, &path_checks, request, method, client_is_lan).await?;
                let mut response =
                    Json(risks.iter().map(RiskView::from).collect::<Vec<_>>()).into_response();
                if let Some(preview) = preview {
                    response.headers_mut().insert(header, preview);
                }
                Ok::<_, ApiError>(response)
            },
        )
}

fn check_listener_candidate(
    state: &ChangesetState,
    candidate: ListenerPreflightCandidate,
) -> ListenerPreflightResult {
    let body = serde_json::json!({"keys": candidate.keys, "enable": candidate.enable});
    let store = &state.confirm.store;
    let signing_key = &state.signing_key;
    let (result, header) = match candidate.module {
        ListenerPreflightModule::Webservice => (
            state
                .listener_batch_checks
                .webservice
                .map(|check| check(store, &body, signing_key)),
            WEB_LISTENER_PREVIEW,
        ),
        ListenerPreflightModule::Portforward => (
            state.listener_batch_checks.portforward.map(|check| {
                check(
                    store,
                    PortforwardListenerCandidate::BatchEnable,
                    &body,
                    signing_key,
                )
            }),
            PORTFORWARD_LISTENER_PREVIEW,
        ),
    };
    ListenerPreflightResult {
        module: candidate.module,
        outcome: ListenerPreflightOutcome::from_check(
            result.unwrap_or(Err(CHECK_UNAVAILABLE)),
            header,
        ),
    }
}

fn confirm_timeout(settings: &fg_core::settings::Settings) -> Duration {
    let seconds = settings.confirm_timeout;
    if seconds < 0 {
        // Disabled confirmations still need a number for the response.
        Duration::from_secs(fg_core::settings::DEFAULT_CONFIRM_TIMEOUT_SECONDS)
    } else if seconds == 0 {
        Duration::from_secs(fg_core::settings::DEFAULT_CONFIRM_TIMEOUT_SECONDS)
    } else {
        Duration::from_secs(seconds as u64)
    }
}

#[derive(serde::Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessCheckRequest {
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub body: serde_json::Value,
}

async fn check_change(
    state: Arc<ChangesetState>,
    path_checks: &Arc<Semaphore>,
    request: AccessCheckRequest,
    method: &'static str,
    client_is_lan: bool,
) -> Result<PathCheck, ApiError> {
    let change = Change {
        method,
        path: request.path,
        body: request.body,
    };
    let web_listener = change
        .path
        .strip_prefix("/api/webservice/listeners/")
        .and_then(|path| path.strip_suffix("/enable"))
        .filter(|key| !key.is_empty() && !key.contains('/'));
    if change.path == "/api/webservice/listeners-enable" || web_listener.is_some() {
        if change.method != "PUT" {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                if web_listener.is_some() {
                    "single-listener preflight requires PUT"
                } else {
                    "batch listener preflight requires PUT"
                },
            ));
        }
        let check = state
            .listener_batch_checks
            .webservice
            .ok_or(CHECK_UNAVAILABLE)?;
        let body = if let Some(key) = web_listener {
            let key = percent_decode_str(key)
                .decode_utf8()
                .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid item key"))?;
            let enable = change
                .body
                .as_object()
                .filter(|body| body.len() == 1)
                .and_then(|body| body.get("enable"))
                .and_then(serde_json::Value::as_bool)
                .ok_or_else(|| {
                    ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "invalid Web listener enable candidate",
                    )
                })?;
            serde_json::json!({"keys": [key], "enable": enable})
        } else {
            change.body
        };
        return run_blocking(path_checks, PATH_CHECK_BUSY, move || {
            check(&state.confirm.store, &body, &state.signing_key)
        })
        .await?;
    }
    if let Some(mut target) = PortforwardListenerCandidate::from_change(change.method, &change.path)
    {
        if change.method != "PUT" {
            let message = match target {
                PortforwardListenerCandidate::BatchEnable => {
                    "batch listener preflight requires PUT"
                }
                PortforwardListenerCandidate::EnableRule(_) => {
                    "single-rule listener preflight requires PUT"
                }
                PortforwardListenerCandidate::ReplaceRule(_) => {
                    "rule replacement preflight requires PUT"
                }
            };
            return Err(ApiError::new(StatusCode::BAD_REQUEST, message));
        }
        if let PortforwardListenerCandidate::EnableRule(key)
        | PortforwardListenerCandidate::ReplaceRule(key) = &mut target
            && key.contains('%')
        {
            *key = percent_decode_str(key)
                .decode_utf8()
                .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid item key"))?
                .into_owned();
        }
        let single_enable = matches!(target, PortforwardListenerCandidate::EnableRule(_));
        let check = state
            .listener_batch_checks
            .portforward
            .ok_or(CHECK_UNAVAILABLE)?;
        return run_blocking(path_checks, PATH_CHECK_BUSY, move || {
            let (mut findings, receipt) = check(
                &state.confirm.store,
                target,
                &change.body,
                &state.signing_key,
            )?;
            if single_enable {
                findings.extend(traced_risks(&state, &change, client_is_lan));
            }
            let receipt = findings.is_empty().then_some(receipt).flatten();
            Ok((findings, receipt))
        })
        .await?;
    }
    if is_policy_preview(&change) {
        // These settings flags have no rule key, enable switch or listener.
        // Their risks do not depend on any hop or on a socket probe.
        let saved = saved_config(&state.settings, &state.admin_listen);
        return Ok((
            access_path::risks(
                &AccessPath::default(),
                &change,
                &saved,
                client_is_lan,
                false,
                &|_| Err("candidate has no listener probe".to_owned()),
            ),
            None,
        ));
    }
    run_blocking(path_checks, PATH_CHECK_BUSY, move || {
        (traced_risks(&state, &change, client_is_lan), None)
    })
    .await
}

fn traced_risks(state: &ChangesetState, change: &Change, client_is_lan: bool) -> Vec<PathRisk> {
    let saved = saved_config(&state.settings, &state.admin_listen);
    // Keep the listener projection until this request has a traced hop chain.
    let path = access_path::trace(&state.hops, None, 0, state.admin_listen, &state.signing_key);
    // Neither the listener projection nor the request extensions prove TLS.
    access_path::risks(&path, change, &saved, client_is_lan, false, &bind_probe)
}

fn is_policy_preview(change: &Change) -> bool {
    change.method == "PUT"
        && change.path == "/api/system/settings"
        && (change.body.is_null()
            || change.body.as_object().is_some_and(|body| {
                body.keys()
                    .all(|field| matches!(field.as_str(), "lanOnly" | "forceHTTPS"))
            }))
}

fn candidate_client_is_lan(
    source: Option<&ClientAddr>,
    peer: Option<SocketAddr>,
    via_gateway: bool,
) -> bool {
    let ip = match source.filter(|source| source.verified) {
        Some(source) => Some(source.ip),
        // The Unix gateway can reconstruct ConnectInfo from forwarded data.
        None if !via_gateway => peer.map(|peer| peer.ip()),
        None => None,
    };
    ip.is_some_and(|ip| is_internal(ip.to_canonical()))
}

fn change_method(name: &str) -> Result<&'static str, ApiError> {
    match name {
        "POST" => Ok("POST"),
        "PUT" => Ok("PUT"),
        "DELETE" => Ok("DELETE"),
        "PATCH" => Ok("PATCH"),
        _ => Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "candidate method must be POST, PUT, PATCH or DELETE",
        )),
    }
}

fn bind_probe(address: SocketAddr) -> Result<(), String> {
    fg_net::bind::bind_tcp_candidate(address)
        .map(drop)
        .map_err(|error| error.to_string())
}

fn saved_config(settings: &fg_core::settings::Settings, admin: &SocketAddr) -> SavedConfig {
    let mut enabled = std::collections::HashMap::new();
    for module in ["portforward", "protoroute", "webservice"] {
        enabled.insert(module.to_owned(), true);
    }
    let _ = settings;
    SavedConfig {
        listens: std::collections::HashMap::new(),
        enabled,
        admin_listen: *admin,
        lan_only: false,
        force_https: false,
        sites: std::collections::HashMap::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grouped_listener_preflight_reports_configuration_drift_without_a_receipt() {
        let check = Err(ApiError::new(
            StatusCode::CONFLICT,
            "Web configuration changed during preflight",
        ));
        assert_eq!(
            serde_json::to_value(ListenerPreflightOutcome::from_check(
                check,
                WEB_LISTENER_PREVIEW
            ))
            .unwrap(),
            serde_json::json!({"status":"configurationChanged"})
        );
    }

    #[tokio::test]
    async fn policy_preview_does_not_spend_the_listener_probe_budget() -> anyhow::Result<()> {
        use serde_json::json;

        let dir = tempfile::tempdir()?;
        let store = fg_config::ConfigStore::open(dir.path())?;
        let (accounts, _) = fg_auth::AccountManager::open(store.clone(), None)?;
        let state = Arc::new(ChangesetState {
            hold: Arc::new(ApplyHold::new()),
            confirm: ConfirmState {
                store,
                accounts: Arc::new(accounts),
            },
            admin_listen: "127.0.0.1:16680".parse()?,
            settings: Arc::default(),
            hops: Arc::default(),
            signing_key: Arc::default(),
            listener_batch_checks: ListenerBatchChecks::default(),
        });
        let request = |body| AccessCheckRequest {
            method: "PUT".to_owned(),
            path: "/api/system/settings".to_owned(),
            body,
        };
        let budget = Arc::new(Semaphore::new(1));
        let _occupied = budget.clone().try_acquire_owned()?;
        let (risks, preview) = check_change(
            state.clone(),
            &budget,
            request(json!({"lanOnly":true, "forceHTTPS":true})),
            "PUT",
            false,
        )
        .await
        .unwrap();
        assert!(preview.is_none());
        let kinds: Vec<_> = risks.iter().map(|risk| risk.kind.as_str()).collect();
        assert_eq!(kinds, ["lanOnly", "forceHttps"]);

        for body in [json!({"listen":":16681"}), json!({"listen":null})] {
            let rejected = check_change(state.clone(), &budget, request(body), "PUT", true)
                .await
                .unwrap_err();
            assert_eq!(rejected.status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(rejected.message, PATH_CHECK_BUSY.message);
        }
        assert_eq!(budget.available_permits(), 0);
        Ok(())
    }

    #[test]
    fn portforward_preflight_matches_only_its_candidate_operations() {
        use PortforwardListenerCandidate::{BatchEnable, EnableRule, ReplaceRule};

        assert_eq!(
            PortforwardListenerCandidate::from_change("POST", "/api/portforward/rules-enable"),
            Some(BatchEnable)
        );
        assert_eq!(
            PortforwardListenerCandidate::from_change(
                "PATCH",
                "/api/portforward/rules/check_1/enable"
            ),
            Some(EnableRule("check_1".to_owned()))
        );
        assert_eq!(
            PortforwardListenerCandidate::from_change("PUT", "/api/portforward/rules/check_1"),
            Some(ReplaceRule("check_1".to_owned()))
        );
        assert_eq!(
            PortforwardListenerCandidate::from_change("DELETE", "/api/portforward/rules/check_1"),
            None
        );
        for other in [
            "/api/portforward/rules/",
            "/api/portforward/rules//enable",
            "/api/portforward/rules/check/1/enable",
            "/api/portforward/rules/check_1/enable/extra",
            "/api/portforward/rules/check_1/enable?next=true",
            "/api/portforward/rules-enable/extra",
            "/api/protoroute/rules/check_1/enable",
        ] {
            assert_eq!(
                PortforwardListenerCandidate::from_change("PUT", other),
                None
            );
        }
    }

    #[test]
    fn candidate_lan_requires_verified_source_or_actual_tcp_peer() {
        let local: SocketAddr = "[::ffff:192.168.1.2]:8000".parse().unwrap();
        let public: SocketAddr = "198.51.100.2:8000".parse().unwrap();
        let forwarded_public = ClientAddr {
            ip: public.ip(),
            via: Some(local),
            verified: true,
        };
        let forwarded_local = ClientAddr {
            ip: local.ip(),
            via: Some(public),
            verified: true,
        };
        let unverified_local = ClientAddr {
            verified: false,
            ..forwarded_local.clone()
        };
        assert!(candidate_client_is_lan(None, Some(local), false));
        assert!(!candidate_client_is_lan(None, Some(public), false));
        assert!(!candidate_client_is_lan(
            Some(&unverified_local),
            Some(public),
            false,
        ));
        assert!(!candidate_client_is_lan(
            Some(&unverified_local),
            Some(local),
            true,
        ));
        assert!(!candidate_client_is_lan(
            Some(&forwarded_public),
            Some(local),
            false,
        ));
        assert!(candidate_client_is_lan(
            Some(&forwarded_local),
            Some(public),
            true,
        ));
        assert!(!candidate_client_is_lan(None, None, false));
    }
}
