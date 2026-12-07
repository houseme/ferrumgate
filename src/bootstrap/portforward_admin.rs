use std::{net::SocketAddr, sync::Arc, time::Duration};

use axum::{
    Extension, Json,
    extract::{Path, rejection::PathRejection},
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use fg_admin::{
    ApiError, ApiJson, ApiRouter, PORTFORWARD_LISTENER_PREVIEW, PortforwardListenerCandidate,
    RouteModels, SettingsState,
    access::listener::TcpAcceptedAt,
    confirm::{CONFIRM_HEADER, confirmation_requested},
};
use fg_auth::AccountManager;
use fg_config::{ConfigStore, confirm::GuardedConfig};
use fg_core::access_path::{PathRisk, RiskKind};
use fg_gateway::l4::StartupListenerCounts;
use fg_gateway::l4::portforward::{
    FileConfig, Protocol as ForwardProtocol, Rule, Settings, SharedSessionBudget, TcpRelayUsage,
    normalize,
    routes::{self, BatchEnable, Change, Enable, Failure, Group, Keys},
    startup_udp_session_limit,
};
use hmac::Mac;
use serde::Deserialize;
use serde_json::{Value, json};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::sync::Semaphore;

use super::listener_preflight::{preview_header, preview_mac, receipt};

const CONFIG: &str = "portforward";
const PREVIEW_DOMAIN: &[u8] = b"ferrumgate:portforward-batch-enable:v1\0";
const TCP_APPEND_PREVIEW_DOMAIN: &[u8] = b"ferrumgate:portforward-tcp-append:v1\0";
const UDP_APPEND_PREVIEW_DOMAIN: &[u8] = b"ferrumgate:portforward-udp-append:v1\0";
const ACTIVATION: &str = "x-ferrumgate-activation";
const UDP_SESSION_USAGE: &str = "x-ferrumgate-udp-session-usage";
const TCP_ACTIVE_CONNECTIONS: &str = "x-ferrumgate-tcp-active-connections";
const TCP_STARTUP_LISTENERS: &str = "x-ferrumgate-tcp-startup-listeners";
const UDP_STARTUP_LISTENERS: &str = "x-ferrumgate-udp-startup-listeners";
const MAX_CONFIG_WORKERS: usize = 2;
// The data-plane loader rejects portforward.json above 1 MiB.
const MAX_CONFIG_BYTES: usize = 1024 * 1024;

/// Runs a supported saved rule edit and validation on a private candidate.
/// Tentative binds are held together to catch overlapping listen addresses,
/// with at most the compiler's 64 listeners per transport.
pub(super) fn check_listener_candidate(
    store: &ConfigStore,
    target: PortforwardListenerCandidate,
    body: &Value,
    signing_key: &[u8],
) -> Result<(Vec<PathRisk>, Option<HeaderValue>), ApiError> {
    let invalid = |message| ApiError::new(StatusCode::BAD_REQUEST, message);
    match target {
        PortforwardListenerCandidate::BatchEnable => {
            let batch = BatchEnable::deserialize(body)
                .map_err(|_| invalid("invalid port forwarding batch candidate"))?;
            let (findings, raw) = check_saved_candidate(store, |config| {
                let (tcp, udp) = routes::batch_enable_listeners(
                    config,
                    BatchEnable {
                        keys: batch.keys.clone(),
                        enable: batch.enable,
                    },
                )?;
                Ok(probe_listeners(tcp, udp, false))
            })?;
            let tag = findings.is_empty().then(|| {
                receipt(preview_mac(
                    PREVIEW_DOMAIN,
                    signing_key,
                    raw.as_deref(),
                    batch.enable,
                    &batch.keys,
                ))
            });
            Ok((findings, tag))
        }
        PortforwardListenerCandidate::EnableRule(key) => {
            let Enable { enable } = Enable::deserialize(body)
                .map_err(|_| invalid("invalid port forwarding rule candidate"))?;
            check_saved_candidate(store, |config| {
                let (tcp, udp) = routes::rule_enable_listeners(config, key, enable)?;
                Ok(probe_listeners(tcp, udp, false))
            })
            .map(|(findings, _)| (findings, None))
        }
        PortforwardListenerCandidate::ReplaceRule(key) => {
            let rule = Rule::deserialize(body)
                .map_err(|_| invalid("invalid port forwarding rule replacement candidate"))?;
            let ((findings, eligible), raw) = check_saved_candidate(store, |config| {
                let (tcp, udp, eligible) = replacement_listeners(config, &key, rule.clone())?;
                Ok((probe_listeners(tcp, udp, true), eligible))
            })?;
            let tag = if eligible && findings.is_empty() {
                Some(receipt(
                    listener_append_preview_mac(signing_key, raw.as_deref(), key, &rule).map_err(
                        |_| {
                            ApiError::new(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "could not serialize port forwarding rule",
                            )
                        },
                    )?,
                ))
            } else {
                None
            };
            Ok((findings, tag))
        }
    }
}

fn check_saved_candidate<T>(
    store: &ConfigStore,
    check: impl FnOnce(FileConfig) -> Result<T, Failure>,
) -> Result<(T, Option<Vec<u8>>), ApiError> {
    let (raw, config) = load_config(store).map_err(preflight_error)?;
    let outcome = check(config).map_err(preflight_error);
    if !store.raw_matches(CONFIG, raw.as_deref()).map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not recheck port forwarding configuration",
        )
    })? {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "port forwarding configuration changed during preflight",
        ));
    }
    outcome.map(|outcome| (outcome, raw))
}

fn preflight_error(failure: Failure) -> ApiError {
    match failure {
        Failure::Api(status, message) => ApiError::new(status, message),
        Failure::Problems(_) => {
            ApiError::new(StatusCode::BAD_REQUEST, "invalid portforward configuration")
        }
    }
}

pub(super) fn batch_listener_bindings(
    raw: Option<&[u8]>,
    batch: BatchEnable,
) -> Result<(Vec<SocketAddr>, Vec<SocketAddr>), ApiError> {
    parse_config(raw)
        .and_then(|config| routes::batch_enable_listeners(config, batch))
        .map_err(preflight_error)
}

pub(super) fn batch_enabled_addresses(
    raw: Option<&[u8]>,
    batch: BatchEnable,
) -> Result<(Vec<SocketAddr>, Vec<SocketAddr>), ApiError> {
    parse_config(raw)
        .and_then(|config| routes::batch_enabled_addresses(config, batch))
        .map_err(preflight_error)
}

fn replacement_listeners(
    mut config: FileConfig,
    key: &str,
    rule: Rule,
) -> Result<(Vec<SocketAddr>, Vec<SocketAddr>, bool), Failure> {
    let previous = config.clone();
    let (Json(replacement), changed) = routes::replace_rule(&mut config, key.to_owned(), rule)?;
    if !changed {
        return Ok((Vec::new(), Vec::new(), false));
    }
    validate_save_size(&config)?;
    let (tcp, udp) = routes::added_listeners(&previous, &config)?;
    let eligible = previous
        .rules
        .iter()
        .find(|rule| rule.key == key)
        .is_some_and(|saved| {
            is_listener_append(saved, &replacement)
                && match (saved.protocols.as_slice(), tcp.as_slice(), udp.as_slice()) {
                    ([ForwardProtocol::Tcp], [listener], []) => {
                        tcp_append_has_fixed_targets(saved, *listener)
                    }
                    ([ForwardProtocol::Udp], [], [_]) => true,
                    _ => false,
                }
        });
    Ok((tcp, udp, eligible))
}

fn is_listener_append(saved: &Rule, replacement: &Rule) -> bool {
    if !saved.enable || saved.auto_firewall {
        return false;
    }
    if *saved
        != (Rule {
            listen_ports: saved.listen_ports.clone(),
            ..replacement.clone()
        })
    {
        return false;
    }
    let (Ok(before), Ok(after)) = (
        fg_net::ports::parse_ports(&saved.listen_ports),
        fg_net::ports::parse_ports(&replacement.listen_ports),
    ) else {
        return false;
    };
    // Keep the old order so positional upstream mappings are left intact.
    after.ports.len() == before.ports.len() + 1 && after.ports.starts_with(&before.ports)
}

fn tcp_append_has_fixed_targets(rule: &Rule, listener: SocketAddr) -> bool {
    let shared_port = fg_net::ports::parse_ports(&rule.target_ports)
        .ok()
        .and_then(|ports| match ports.ports.as_slice() {
            [port] => Some(*port),
            _ => None,
        });
    rule.target_addresses.iter().all(|address| {
        // A bare target needs one shared port so it cannot inherit the new listener port.
        let target = address
            .parse::<SocketAddr>()
            .ok()
            .or_else(|| Some(SocketAddr::new(address.parse().ok()?, shared_port?)));
        target.is_some_and(|target| {
            // IPv4-mapped IPv6 and IPv4 spellings can reach the same listener.
            target.port() != listener.port()
                || target.ip().to_canonical() != listener.ip().to_canonical()
        })
    })
}

fn listener_append_preview_mac(
    signing_key: &[u8],
    raw: Option<&[u8]>,
    key: String,
    rule: &Rule,
) -> serde_json::Result<hmac::SimpleHmac<sha2::Sha256>> {
    // Keep the two transports and batch enable separate. The path and all
    // typed request fields are covered even when the path sets rule.key.
    let domain = if rule.protocols == [ForwardProtocol::Tcp] {
        TCP_APPEND_PREVIEW_DOMAIN
    } else {
        UDP_APPEND_PREVIEW_DOMAIN
    };
    Ok(preview_mac(
        domain,
        signing_key,
        raw,
        true,
        &[key, serde_json::to_string(rule)?],
    ))
}

fn probe_listeners(
    tcp: Vec<SocketAddr>,
    udp: Vec<SocketAddr>,
    loopback_only: bool,
) -> Vec<PathRisk> {
    if !loopback_only {
        return super::listener_preflight::probe(
            CONFIG,
            &["listen_address", "listen_ports"],
            tcp,
            udp,
        );
    }
    let mut held = Vec::with_capacity(tcp.len() + udp.len());
    let mut findings = Vec::new();
    for (addresses, kind, protocol, name) in [
        (tcp, Type::STREAM, Protocol::TCP, "TCP"),
        (udp, Type::DGRAM, Protocol::UDP, "UDP"),
    ] {
        for address in addresses {
            let reason = if address.port() == 0 {
                "port 0 selects a dynamic port and cannot be preflighted".to_owned()
            } else if !address.ip().to_canonical().is_loopback() {
                "replacement preflight cannot verify a non-loopback listener".to_owned()
            } else {
                let attempt = Socket::new(Domain::for_address(address), kind, Some(protocol))
                    .and_then(|socket| {
                        socket.bind(&address.into())?;
                        Ok(socket)
                    });
                match attempt {
                    Ok(socket) => {
                        // TCP stays bound without listen(), so this preview
                        // never accepts connections on a proposed address.
                        held.push(socket);
                        continue;
                    }
                    Err(error) => error.to_string(),
                }
            };
            findings.push(PathRisk {
                kind: RiskKind::ListenUnavailable,
                hop: 0,
                module: CONFIG.to_owned(),
                fields: vec!["listen_address".to_owned(), "listen_ports".to_owned()],
                addr: address.to_string(),
                error: format!("{name}: {reason}"),
            });
        }
    }
    findings
}

fn load_config(store: &ConfigStore) -> Result<(Option<Vec<u8>>, FileConfig), Failure> {
    let raw = store
        .load_raw(CONFIG)
        .map_err(|_| internal("could not read port forwarding configuration"))?;
    let config = parse_config(raw.as_deref())?;
    Ok((raw, config))
}

fn parse_config(raw: Option<&[u8]>) -> Result<FileConfig, Failure> {
    if raw.is_some_and(|bytes| bytes.len() > MAX_CONFIG_BYTES) {
        return Err(internal(
            "saved port forwarding configuration exceeds 1 MiB",
        ));
    }
    Ok(raw
        .map(serde_json::from_slice::<FileConfig>)
        .transpose()
        .map_err(|_| internal("invalid saved port forwarding configuration"))?
        .unwrap_or_default())
}

struct PortforwardAdmin {
    store: Arc<ConfigStore>,
    workers: Arc<Semaphore>,
    preview_key: Option<[u8; 32]>,
    guarded: Option<(Arc<SettingsState>, Arc<AccountManager>)>,
}

#[derive(Clone, Copy)]
enum ChangeKind {
    Metadata,
    Restart,
    GuardedRestart(Duration),
    RuleReplacement,
    SettingsReplacement,
}

#[derive(Clone, Default)]
pub(super) struct RuntimeReadings {
    pub udp_budget: Option<SharedSessionBudget>,
    pub tcp_usage: Option<TcpRelayUsage>,
    pub startup_listeners: Option<StartupListenerCounts>,
}

pub(super) fn mount(
    router: ApiRouter,
    store: Arc<ConfigStore>,
    preview_key: Option<[u8; 32]>,
    guarded: Option<(Arc<SettingsState>, Arc<AccountManager>)>,
    readings: RuntimeReadings,
) -> ApiRouter {
    let admin = Arc::new(PortforwardAdmin {
        store,
        workers: Arc::new(Semaphore::new(MAX_CONFIG_WORKERS)),
        preview_key,
        guarded,
    });
    let rules = admin.clone();
    let settings = admin.clone();
    router
        .route(
            Method::GET,
            "/api/portforward/rules",
            "List configured port forwards",
            move || rules.with_config(|_, _, config| Ok(Json(normalize(config).rules))),
        )
        .modeled_route(
            Method::GET,
            "/api/portforward/settings",
            "Get port forwarding settings",
            RouteModels::default()
                .response_header(
                    UDP_SESSION_USAGE,
                    "Occupied slots and startup limit of the directory runtime UDP session pool (active/limit)",
                )
                .response_header(
                    TCP_ACTIVE_CONNECTIONS,
                    "Number of admitted TCP relay tasks currently active, including upstream connection attempts",
                )
                .response_header(
                    TCP_STARTUP_LISTENERS,
                    "Number of TCP forwarding sockets successfully bound by the directory runtime at startup",
                )
                .response_header(
                    UDP_STARTUP_LISTENERS,
                    "Number of UDP forwarding sockets successfully bound by the directory runtime at startup",
                ),
            move || {
                settings.with_config(move |_, _, config| {
                    let configured = config.settings.max_udp_sessions;
                    let mut headers = HeaderMap::from_iter([
                        (
                            "x-ferrumgate-saved-udp-max-sessions",
                            HeaderValue::from(configured),
                        ),
                        (
                            "x-ferrumgate-saved-udp-startup-limit",
                            HeaderValue::from(startup_udp_session_limit(configured)),
                        ),
                    ].map(|(name, value)| (axum::http::HeaderName::from_static(name), value)));
                    if let Some(budget) = &readings.udp_budget {
                        let (active, limit) = budget.usage();
                        let usage = HeaderValue::from_str(&format!("{active}/{limit}"))
                            .expect("two decimal integers form a valid header");
                        headers.insert(UDP_SESSION_USAGE, usage);
                    }
                    if let Some(usage) = &readings.tcp_usage {
                        headers.insert(TCP_ACTIVE_CONNECTIONS, HeaderValue::from(usage.active()));
                    }
                    if let Some(counts) = readings.startup_listeners {
                        headers.insert(TCP_STARTUP_LISTENERS, HeaderValue::from(counts.tcp));
                        headers.insert(UDP_STARTUP_LISTENERS, HeaderValue::from(counts.udp));
                    }
                    Ok((headers, Json(normalize(config).settings)))
                })
            },
        )
        .route(
            Method::POST,
            "/api/portforward/rules",
            "Create port forwarding rule",
            {
                let admin = admin.clone();
                move |ApiJson(rule): ApiJson<Rule>| {
                    admin.change(ChangeKind::Restart, move |config| {
                        routes::create_rule(config, rule)
                    })
                }
            },
        )
        .route(
            Method::POST,
            "/api/portforward/rules/{key}/copy",
            "Copy port forwarding rule",
            {
                let admin = admin.clone();
                move |key: Result<Path<String>, PathRejection>, ApiJson(rule): ApiJson<Rule>| {
                    admin.change(ChangeKind::Restart, move |config| {
                        routes::copy_rule(config, item_key(key)?, rule)
                    })
                }
            },
        )
        .modeled_route(
            Method::PUT,
            "/api/portforward/rules/{key}",
            "Replace port forwarding rule",
            RouteModels::default()
                .optional_header(PORTFORWARD_LISTENER_PREVIEW, "Exact secondary TCP or UDP listener append candidate receipt from access path preflight")
                .optional_header(CONFIRM_HEADER, "Send 1 with the preflight receipt to stage a guarded restart from a direct administrator session")
                .response_header(ACTIVATION, "Whether the changed rule can reload or requires restart")
                .error_response(StatusCode::CONFLICT, "The candidate or saved configuration changed, another confirmation is pending, or port forwarding is disabled")
                .error_response(StatusCode::PRECONDITION_REQUIRED, "A guarded listener append requires the replacement preflight receipt"),
            {
                let admin = admin.clone();
                move |key: Result<Path<String>, PathRejection>,
                      accepted: Option<Extension<TcpAcceptedAt>>,
                      source: Option<Extension<fg_net::ClientAddr>>,
                      uri: Uri,
                      headers: HeaderMap,
                      ApiJson(rule): ApiJson<Rule>| async move {
                    let kind = admin.guarded_change_kind(ChangeKind::RuleReplacement, accepted, source, &uri, &headers)
                        .map_err(|error| Failure::Api(error.status, error.message))?;
                    let tag = preview_header(&headers, PORTFORWARD_LISTENER_PREVIEW, "invalid port forwarding preview receipt")
                        .map_err(|error| Failure::Api(error.status, error.message))?;
                    if matches!(kind, ChangeKind::GuardedRestart(_)) && tag.is_none() {
                        return Err(Failure::Api(StatusCode::PRECONDITION_REQUIRED, "guarded listener append requires a preflight receipt"));
                    }
                    let key = item_key(key)?;
                    let signing_key = admin.preview_key;
                    admin.change_with_snapshot(kind, move |config, raw| {
                        if let Some(tag) = tag {
                            let matches = match signing_key {
                                Some(signing_key) => listener_append_preview_mac(&signing_key, raw, key.clone(), &rule)
                                    .map_err(|_| internal("could not serialize port forwarding rule"))?
                                    .verify_slice(&tag).is_ok(),
                                None => false,
                            };
                            if !matches {
                                return Err(Failure::Api(StatusCode::CONFLICT, "port forwarding preview no longer matches; run preflight again"));
                            }
                        }
                        routes::replace_rule(config, key, rule)
                    }).await
                }
            },
        )
        .route(
            Method::DELETE,
            "/api/portforward/rules/{key}",
            "Delete port forwarding rule",
            {
                let admin = admin.clone();
                move |key: Result<Path<String>, PathRejection>| {
                    admin.change(ChangeKind::Restart, move |config| {
                        routes::delete_rule(config, item_key(key)?)
                    })
                }
            },
        )
        .route(
            Method::PUT,
            "/api/portforward/rules/{key}/enable",
            "Enable or disable port forwarding rule",
            {
                let admin = admin.clone();
                move |key: Result<Path<String>, PathRejection>,
                      ApiJson(Enable { enable }): ApiJson<Enable>| {
                    admin.change(ChangeKind::Restart, move |config| {
                        routes::enable_rule(config, item_key(key)?, enable)
                    })
                }
            },
        )
        .route(
            Method::PUT,
            "/api/portforward/rules-order",
            "Order port forwarding rules",
            {
                let admin = admin.clone();
                move |ApiJson(Keys { keys }): ApiJson<Keys>| {
                    admin.change(ChangeKind::Metadata, move |config| {
                        routes::order_rules(config, keys)
                    })
                }
            },
        )
        .modeled_route(
            Method::PUT,
            "/api/portforward/rules-enable",
            "Enable or disable port forwarding rules",
            RouteModels::default()
                .optional_header(PORTFORWARD_LISTENER_PREVIEW, "Exact port forwarding batch candidate receipt from access path preflight")
                .optional_header(CONFIRM_HEADER, "Send 1 with the preflight receipt to stage a guarded restart from a direct administrator session")
                .response_header(ACTIVATION, "A topology change requires restart")
                .error_response(StatusCode::CONFLICT, "The candidate or saved configuration changed, another confirmation is pending, or port forwarding is disabled")
                .error_response(StatusCode::PRECONDITION_REQUIRED, "A guarded save requires the port forwarding preflight receipt")
                .error_response(StatusCode::SERVICE_UNAVAILABLE, "The port forwarding configuration workers are busy"),
            {
                let admin = admin.clone();
                move |accepted: Option<Extension<TcpAcceptedAt>>,
                      source: Option<Extension<fg_net::ClientAddr>>,
                      uri: Uri,
                      headers: HeaderMap,
                      ApiJson(batch): ApiJson<BatchEnable>| async move {
                    let kind = admin.guarded_change_kind(ChangeKind::Restart, accepted, source, &uri, &headers)
                        .map_err(|error| Failure::Api(error.status, error.message))?;
                    let tag = preview_header(&headers, PORTFORWARD_LISTENER_PREVIEW, "invalid port forwarding preview receipt")
                        .map_err(|error| Failure::Api(error.status, error.message))?;
                    if matches!(kind, ChangeKind::GuardedRestart(_)) && tag.is_none() {
                        return Err(Failure::Api(StatusCode::PRECONDITION_REQUIRED, "guarded port forwarding save requires a preflight receipt"));
                    }
                    let key = admin.preview_key;
                    admin.change_with_snapshot(kind, move |config, raw| {
                        if let Some(tag) = tag && !key.is_some_and(|key| {
                            preview_mac(PREVIEW_DOMAIN, &key, raw, batch.enable, &batch.keys)
                                .verify_slice(&tag).is_ok()
                        }) {
                            return Err(Failure::Api(StatusCode::CONFLICT, "port forwarding preview no longer matches; run preflight again"));
                        }
                        if matches!(kind, ChangeKind::GuardedRestart(_)) && !config.settings.enable {
                            return Err(Failure::Api(StatusCode::CONFLICT, "port forwarding is disabled in saved configuration"));
                        }
                        routes::enable_rules(config, batch.keys, batch.enable)
                    }).await
                }
            },
        )
        .route(
            Method::PUT,
            "/api/portforward/rules-group",
            "Change port forwarding rule groups",
            {
                let admin = admin.clone();
                move |ApiJson(Group { keys, group }): ApiJson<Group>| {
                    admin.change(ChangeKind::Metadata, move |config| {
                        let changed = routes::group_rules(config, keys, group)?;
                        Ok((Json(json!({"ok": true})), changed))
                    })
                }
            },
        )
        .route(
            Method::POST,
            "/api/portforward/rules-delete",
            "Delete port forwarding rules",
            {
                let admin = admin.clone();
                move |ApiJson(Keys { keys }): ApiJson<Keys>| {
                    admin.change(ChangeKind::Restart, move |config| {
                        routes::delete_rules(config, keys)
                    })
                }
            },
        )
        .route(
            Method::PUT,
            "/api/portforward/settings",
            "Replace port forwarding settings",
            move |ApiJson(settings): ApiJson<Settings>| {
                admin.change(ChangeKind::SettingsReplacement, move |config| {
                    routes::replace_settings(config, settings)
                })
            },
        )
}

impl PortforwardAdmin {
    fn guarded_change_kind(
        &self,
        unguarded: ChangeKind,
        accepted: Option<Extension<TcpAcceptedAt>>,
        source: Option<Extension<fg_net::ClientAddr>>,
        uri: &Uri,
        headers: &HeaderMap,
    ) -> Result<ChangeKind, ApiError> {
        if !confirmation_requested(headers)? {
            return Ok(unguarded);
        }
        let Some((settings, accounts)) = &self.guarded else {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "guarded port forwarding staging is unavailable for this launch",
            ));
        };
        if !settings.direct_confirmation_session(accepted, source, uri, headers, accounts) {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "direct administrator session required for save confirmation",
            ));
        }
        let settings = settings.snapshot();
        if settings
            .disabled_modules
            .iter()
            .any(|module| module == CONFIG)
        {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "port forwarding is disabled in saved settings",
            ));
        }
        settings
            .confirm_timeout()
            .map(ChangeKind::GuardedRestart)
            .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "save confirmation is disabled"))
    }

    async fn change<T: IntoResponse + Send + 'static>(
        self: Arc<Self>,
        kind: ChangeKind,
        apply: impl FnOnce(&mut FileConfig) -> Change<T> + Send + 'static,
    ) -> Result<Response, Failure> {
        self.change_with_snapshot(kind, move |config, _| apply(config))
            .await
    }

    async fn change_with_snapshot<T: IntoResponse + Send + 'static>(
        self: Arc<Self>,
        kind: ChangeKind,
        apply: impl FnOnce(&mut FileConfig, Option<&[u8]>) -> Change<T> + Send + 'static,
    ) -> Result<Response, Failure> {
        let (value, activation) = self
            .with_config(move |store, raw, mut config| {
                let previous = matches!(kind, ChangeKind::RuleReplacement).then(|| config.clone());
                let previous_settings = matches!(kind, ChangeKind::SettingsReplacement)
                    .then(|| config.settings.clone());
                let (value, changed) = apply(&mut config, raw)?;
                if !changed {
                    return Ok((value, None));
                }
                validate_save_size(&config)?;
                let activation = match (kind, previous) {
                    (ChangeKind::Metadata, _) => None,
                    (ChangeKind::RuleReplacement, Some(previous)) => {
                        Some(if routes::check_rule_replacement(previous, &config)? {
                            "reload-or-restart"
                        } else {
                            "restart"
                        })
                    }
                    (ChangeKind::SettingsReplacement, _) => {
                        routes::check_candidate(&config)?;
                        previous_settings
                            .is_none_or(|previous| {
                                settings_require_restart(previous, &config.settings)
                            })
                            .then_some("restart")
                    }
                    _ => {
                        routes::check_candidate(&config)?;
                        Some("restart")
                    }
                };
                let saved = match kind {
                    ChangeKind::GuardedRestart(timeout) => store.save_listener_wait_restart(GuardedConfig::Portforward, raw, &config, timeout),
                    _ => store.save_if_unchanged(CONFIG, raw, &config),
                };
                if saved
                    .map_err(|_| internal("could not save port forwarding configuration"))?
                    .is_none()
                {
                    return Err(Failure::Api(
                        StatusCode::CONFLICT,
                        if matches!(kind, ChangeKind::GuardedRestart(_)) {
                            "port forwarding configuration changed or confirmation is already pending"
                        } else {
                            "port forwarding configuration changed; read it and retry"
                        },
                    ));
                }
                Ok((value, activation))
            })
            .await?;
        let mut response = value.into_response();
        if let Some(activation) = activation {
            response
                .headers_mut()
                .insert(ACTIVATION, HeaderValue::from_static(activation));
        }
        Ok(response)
    }

    async fn with_config<T: Send + 'static>(
        self: Arc<Self>,
        apply: impl FnOnce(&ConfigStore, Option<&[u8]>, FileConfig) -> Result<T, Failure>
        + Send
        + 'static,
    ) -> Result<T, Failure> {
        let permit = self.workers.clone().try_acquire_owned().map_err(|_| {
            Failure::Api(
                StatusCode::SERVICE_UNAVAILABLE,
                "port forwarding configuration is busy",
            )
        })?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let (raw, config) = load_config(&self.store)?;
            apply(&self.store, raw.as_deref(), config)
        })
        .await
        .map_err(|_| internal("port forwarding configuration operation failed"))?
    }
}

fn settings_require_restart(previous: Settings, candidate: &Settings) -> bool {
    let mut previous = normalize(FileConfig {
        settings: previous,
        ..FileConfig::default()
    })
    .settings;
    if startup_udp_session_limit(previous.max_udp_sessions)
        == startup_udp_session_limit(candidate.max_udp_sessions)
    {
        previous.max_udp_sessions = candidate.max_udp_sessions;
    }
    previous != *candidate
}

fn item_key(path: Result<Path<String>, PathRejection>) -> Result<String, Failure> {
    path.map(|Path(key)| key)
        .map_err(|_| Failure::Api(StatusCode::BAD_REQUEST, "invalid item key"))
}

fn validate_save_size(config: &FileConfig) -> Result<(), Failure> {
    let size = serde_json::to_vec_pretty(config)
        .map(|bytes| bytes.len())
        .map_err(|_| internal("could not serialize port forwarding configuration"))?;
    if size >= MAX_CONFIG_BYTES {
        return Err(Failure::Api(
            StatusCode::BAD_REQUEST,
            "port forwarding configuration would exceed 1 MiB",
        ));
    }
    Ok(())
}

fn internal(message: &'static str) -> Failure {
    Failure::Api(StatusCode::INTERNAL_SERVER_ERROR, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guarded_tcp_append_requires_a_fixed_upstream_distinct_from_the_new_listener() {
        let eligible = |target: &str, mapped: &str| {
            let saved = Rule {
                key: "edge".into(),
                enable: true,
                protocols: vec![ForwardProtocol::Tcp],
                listen_address: "127.0.0.1".into(),
                listen_ports: "16443".into(),
                target_addresses: vec![target.into()],
                target_ports: mapped.into(),
                ..Rule::default()
            };
            replacement_listeners(
                FileConfig {
                    rules: vec![saved.clone()],
                    ..FileConfig::default()
                },
                "edge",
                Rule {
                    listen_ports: "16443,16445".into(),
                    ..saved
                },
            )
            .map(|(_, _, eligible)| eligible)
        };
        assert!(matches!(eligible("127.0.0.1:16444", ""), Ok(true)));
        assert!(matches!(eligible("127.0.0.1", "16444"), Ok(true)));
        assert!(matches!(eligible("127.0.0.2", ""), Ok(false)));
        assert!(eligible("127.0.0.1:16445", "").is_err());
        assert!(matches!(
            eligible("[::ffff:127.0.0.1]:16445", ""),
            Ok(false)
        ));
    }

    #[test]
    fn batch_preflight_rejects_a_same_length_configuration_change_during_probes()
    -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        let saved = |name| {
            json!({
                "settings": {"enable": true},
                "rules": [{
                    "key": "probe", "name": name, "enable": false, "protocols": ["tcp"],
                    "listen_address": "127.0.0.1", "listen_ports": "16443",
                    "target_addresses": ["127.0.0.1:16444"],
                }],
            })
        };
        store.save(CONFIG, &saved("before"))?;
        let before = store.load_raw(CONFIG)?.expect("saved configuration");
        let enable = |config| {
            routes::batch_enable_listeners(
                config,
                BatchEnable {
                    keys: vec!["probe".to_owned()],
                    enable: true,
                },
            )
        };
        let listener: SocketAddr = "127.0.0.1:16443".parse()?;

        let unchanged = check_saved_candidate(&store, |config| {
            let (tcp, udp) = enable(config)?;
            assert_eq!(tcp, [listener]);
            assert!(udp.is_empty());
            Ok(())
        })
        .expect("the probed configuration is still current");
        assert_eq!(unchanged.1.as_deref(), Some(before.as_slice()));
        assert!(store.raw_matches(CONFIG, Some(&before))?);

        let changed = check_saved_candidate(&store, |config| {
            enable(config)?;
            store
                .save(CONFIG, &saved("afterx"))
                .expect("replace the saved configuration");
            Ok(())
        });
        assert!(
            matches!(changed, Err(error) if error.status == StatusCode::CONFLICT
            && error.message == "port forwarding configuration changed during preflight")
        );
        let after = store.load_raw(CONFIG)?.expect("replacement configuration");
        assert_eq!(after.len(), before.len());
        assert_ne!(after, before);

        let mut rule = Rule::deserialize(&saved("before")["rules"][0])?;
        rule.enable = true;
        let replacement = check_saved_candidate(&store, |config| {
            let (tcp, udp, eligible) = replacement_listeners(config, "probe", rule)?;
            assert_eq!(tcp, [listener]);
            assert!(udp.is_empty());
            assert!(!eligible);
            store
                .save(CONFIG, &saved("before"))
                .expect("restore the differently named configuration");
            Ok(())
        });
        assert!(
            matches!(replacement, Err(error) if error.status == StatusCode::CONFLICT
            && error.message == "port forwarding configuration changed during preflight")
        );
        assert!(store.raw_matches(CONFIG, Some(&before))?);
        Ok(())
    }
}
