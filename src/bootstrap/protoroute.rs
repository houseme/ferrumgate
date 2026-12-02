use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use anyhow::Result;
use axum::{
    Extension, Json,
    extract::Path,
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header},
};
use fg_admin::{
    ApiError, ApiJson, ApiRouter, RiskView, RouteModels, SettingsState,
    access::listener::TcpAcceptedAt,
    confirm::{CONFIRM_HEADER, confirmation_requested},
};
use fg_auth::AccountManager;
use fg_config::{ConfigStore, confirm::GuardedConfig};
use fg_protoroute::{
    KnockProvider, Module,
    model::{FileConfig, Net, Route, Rule, RuleFallback},
    routes::{CONFIG_NAME, EnableBody, rule_views},
    runtime::{Manager, RuleUpdate},
    validate::normalize_managed_with_knock,
};
use hmac::Mac;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;

const REVISION_HEADER: &str = "x-ferrumgate-config-revision";
const ENABLE_PATH: &str = "/api/protoroute/rules/{key}/enable";
const PREVIEW_HEADER: &str = "x-ferrumgate-protoroute-preview";
const ACTIVATION: &str = "x-ferrumgate-activation";
const PREVIEW_DOMAIN: &[u8] = b"ferrumgate:protoroute-enable:v1\0";

use super::listener_preflight::{preview_header, preview_mac, probe, receipt};

pub(super) fn prepare(
    store: Arc<ConfigStore>,
    settings: &SettingsState,
    demo: bool,
    deps: fg_protoroute::Deps,
) -> Result<Option<Module>> {
    if demo
        || settings
            .snapshot()
            .disabled_modules
            .iter()
            .any(|id| id == "protoroute")
    {
        return Ok(None);
    }
    Module::configured_with(store, deps)
}

pub(super) fn mount(
    router: ApiRouter,
    module: &Module,
    preview_key: Option<[u8; 32]>,
    guarded: Option<(Arc<SettingsState>, Arc<AccountManager>)>,
) -> ApiRouter {
    let rules = module.manager();
    let settings = module.manager();
    let apply = module.manager();
    let enable_knock = apply.deps().knock.clone();
    let store = module.config_store().clone();
    let routes_read = store.clone();
    let routes_write = store.clone();
    let fallback_read = store.clone();
    let fallback_write = store.clone();
    let writers = Arc::new(Semaphore::new(1));
    let route_writers = writers.clone();
    let fallback_writers = writers.clone();
    let apply_fallback = apply.clone();
    let previews = writers.clone();
    let preview_store = store.clone();
    let preview_knock = enable_knock.clone();
    router
        .route(
            Method::GET,
            "/api/protoroute/rules",
            "List protocol routing rules and runtime status",
            move || async move { Json(rule_views(&rules).await) },
        )
        .route(
            Method::GET,
            "/api/protoroute/settings",
            "Get protocol routing settings",
            move || async move { Json(settings.config().await.settings) },
        )
        .route(
            Method::PUT,
            "/api/protoroute/rules/{key}/routes",
            "Replace routes with an If-Match configuration revision",
            move |Path(key): Path<String>, headers: HeaderMap, ApiJson(routes): ApiJson<Vec<Route>>| {
                update_rule(routes_write, apply, route_writers, key, headers, RuleEdit::Routes(routes))
            },
        )
        .route(
            Method::GET,
            "/api/protoroute/rules/{key}/routes",
            "Read saved routes and their configuration revision",
            move |Path(key): Path<String>| async move {
                join_writer(tokio::task::spawn_blocking(move || {
                    let (raw, index, _) = load_rule(&routes_read, &key)?;
                    let mut document: Value = serde_json::from_slice(&raw).map_err(|_| invalid())?;
                    let routes = document["rules"][index]["routes"].take();
                    let mut headers = HeaderMap::new();
                    headers.insert(REVISION_HEADER, revision(&raw));
                    Ok((headers, Json(if routes.is_null() { json!([]) } else { routes })))
                }))
                .await
            },
        )
        .modeled_route(
            Method::GET,
            "/api/protoroute/rules/{key}/fallback",
            "Read saved fallback behavior and its configuration revision",
            RouteModels::default()
                .response_header(REVISION_HEADER, "Exact revision required to replace the saved fallback"),
            move |Path(key): Path<String>| async move {
                join_writer(tokio::task::spawn_blocking(move || {
                    let (raw, _, rule) = load_rule(&fallback_read, &key)?;
                    let mut headers = HeaderMap::new();
                    headers.insert(REVISION_HEADER, revision(&raw));
                    Ok((headers, Json(RuleFallback::from(rule))))
                }))
                .await
            },
        )
        .modeled_route(
            Method::PUT,
            "/api/protoroute/rules/{key}/fallback",
            "Replace fallback behavior with an If-Match configuration revision",
            RouteModels::default()
                .response_header(ACTIVATION, "Live update or restart required")
                .error_response(StatusCode::CONFLICT, "Protocol routing has a pending confirmation")
                .error_response(StatusCode::PRECONDITION_FAILED, "The saved configuration changed")
                .error_response(StatusCode::PRECONDITION_REQUIRED, "If-Match is required")
                .error_response(StatusCode::SERVICE_UNAVAILABLE, "The configuration writer is busy"),
            move |Path(key): Path<String>, headers: HeaderMap, ApiJson(fallback): ApiJson<RuleFallback>| {
                update_rule(fallback_write, apply_fallback, fallback_writers, key, headers, RuleEdit::Fallback(fallback))
            },
        )
        .modeled_route(
            Method::POST,
            "/api/protoroute/rules/{key}/enable/preview",
            "Preflight protocol routing rule activation",
            RouteModels::default()
                .response::<Vec<RiskView>>()
                .response_header(PREVIEW_HEADER, "Guarded save receipt when all new protocol routing listeners can bind")
                .error_response(StatusCode::CONFLICT, "The saved protocol routing configuration changed during preflight")
                .error_response(StatusCode::SERVICE_UNAVAILABLE, "The protocol routing configuration worker is busy"),
            move |Path(key): Path<String>, ApiJson(update): ApiJson<EnableBody>| async move {
                let signing_key = preview_key.ok_or_else(|| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "protocol routing preflight unavailable"))?;
                let permit = previews.try_acquire_owned().map_err(|_| busy())?;
                join_writer(tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    check_rule_enable(&preview_store, &key, update.enable, preview_knock.as_deref(), &signing_key)
                })).await
            },
        )
        .modeled_route(
            Method::PUT,
            ENABLE_PATH,
            "Stage protocol routing rule activation",
            RouteModels::default()
                .optional_header(PREVIEW_HEADER, "Exact protocol routing rule activation receipt")
                .optional_header(CONFIRM_HEADER, "Send 1 with a preflight receipt to stage a guarded restart from a direct administrator session")
                .response_header(ACTIVATION, "A changed listener requires restart")
                .error_response(StatusCode::CONFLICT, "The candidate or configuration changed, another confirmation is pending, or protocol routing is disabled")
                .error_response(StatusCode::PRECONDITION_REQUIRED, "A guarded save requires the protocol routing preflight receipt")
                .error_response(StatusCode::SERVICE_UNAVAILABLE, "The protocol routing configuration worker is busy"),
            move |accepted: Option<Extension<TcpAcceptedAt>>,
                  source: Option<Extension<fg_net::ClientAddr>>,
                  uri: Uri,
                  headers: HeaderMap,
                  Path(key): Path<String>,
                  ApiJson(update): ApiJson<EnableBody>| async move {
                let tag = preview_header(&headers, PREVIEW_HEADER, "invalid protocol routing preview receipt")?;
                let timeout = if confirmation_requested(&headers)? {
                    let Some((settings, accounts)) = guarded else {
                        return Err(ApiError::new(StatusCode::BAD_REQUEST, "guarded protocol routing staging is unavailable for this launch"));
                    };
                    if !settings.direct_confirmation_session(accepted, source, &uri, &headers, &accounts) {
                        return Err(ApiError::new(StatusCode::FORBIDDEN, "direct administrator session required for save confirmation"));
                    }
                    if tag.is_none() {
                        return Err(ApiError::new(StatusCode::PRECONDITION_REQUIRED, "guarded protocol routing save requires a preflight receipt"));
                    }
                    let settings = settings.snapshot();
                    if settings.disabled_modules.iter().any(|module| module == CONFIG_NAME) {
                        return Err(ApiError::new(StatusCode::CONFLICT, "protocol routing is disabled in saved settings"));
                    }
                    Some(settings.confirm_timeout().ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "save confirmation is disabled"))?)
                } else {
                    None
                };
                let receipt = tag.map(|tag| {
                    preview_key.map(|key| (key, tag)).ok_or_else(stale_receipt)
                }).transpose()?;
                set_rule_enable(store, writers, key, update.enable, enable_knock, receipt, timeout).await
            },
        )
}

fn revision(raw: &[u8]) -> HeaderValue {
    HeaderValue::from_str(&format!("\"{}\"", hex::encode(Sha256::digest(raw)))).expect("hex ETag")
}

fn load_rule(store: &ConfigStore, key: &str) -> Result<(Vec<u8>, usize, Rule), ApiError> {
    let raw = load_routing_bytes(store)?;
    let config: FileConfig = serde_json::from_slice(&raw).map_err(|_| invalid())?;
    let mut matches = config
        .rules
        .into_iter()
        .enumerate()
        .filter(|(_, rule)| rule.key.trim() == key);
    let (index, rule) = matches
        .next()
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "routing rule does not exist"))?;
    if matches.next().is_some() {
        return Err(invalid());
    }
    Ok((raw, index, rule))
}

enum RuleEdit {
    Routes(Vec<Route>),
    Fallback(RuleFallback),
}

async fn update_rule(
    store: Arc<ConfigStore>,
    manager: Arc<Manager>,
    writers: Arc<Semaphore>,
    key: String,
    headers: HeaderMap,
    edit: RuleEdit,
) -> Result<(HeaderMap, Json<Value>), ApiError> {
    let mut revisions = headers.get_all(header::IF_MATCH).iter();
    let expected = revisions
        .next()
        .cloned()
        .ok_or_else(|| ApiError::new(StatusCode::PRECONDITION_REQUIRED, "If-Match is required"))?;
    if revisions.next().is_some() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "expected one configuration revision",
        ));
    }
    let permit = writers.try_acquire_owned().map_err(|_| busy())?;
    // Finish publication even if the HTTP client disconnects after the save.
    join_writer(tokio::spawn(async move {
        let _permit = permit;
        let (raw, document, candidate, section) = join_writer(tokio::task::spawn_blocking({
            let store = store.clone();
            let key = key.clone();
            let knock = manager.deps().knock.clone();
            move || {
                let (raw, index, _) = load_rule(&store, &key)?;
                if expected != revision(&raw) {
                    return Err(ApiError::new(
                        StatusCode::PRECONDITION_FAILED,
                        "routing configuration changed",
                    ));
                }
                let mut document: Value = serde_json::from_slice(&raw).map_err(|_| invalid())?;
                let item = &mut document["rules"][index];
                let section = match edit {
                    RuleEdit::Routes(routes) => {
                        item["routes"] = json!(routes);
                        RuleUpdate::Routes
                    }
                    RuleEdit::Fallback(fallback) => {
                        item["targetAddresses"] = json!(fallback.target_addresses);
                        item["targetPorts"] = json!(fallback.target_ports);
                        item["proxyProtocol"] = json!(fallback.proxy_protocol);
                        item["sniffTimeout"] = json!(fallback.sniff_timeout);
                        RuleUpdate::Fallback
                    }
                };
                let candidate = normalize_managed_with_knock(
                    serde_json::from_value(document.clone()).map_err(|_| invalid())?,
                    knock.as_deref(),
                )
                .map_err(|_| invalid())?;
                Ok((raw, document, candidate, section))
            }
        }))
        .await?;
        let is_fallback = matches!(section, RuleUpdate::Fallback);
        let (saved, applied) = manager
            .save_rule_update(candidate, &key, section, async move {
                join_writer(tokio::task::spawn_blocking(move || {
                    // Preserve the exact candidate used by guarded activation and rollback.
                    let _confirmation = if is_fallback {
                        let transaction = fg_config::confirm::lock_for_restore(store.dir())
                            .map_err(|_| busy())?;
                        if fg_config::confirm::read_status(store.dir())
                            .map_err(|_| internal("could not read routing confirmation status"))?
                            .is_some_and(|status| status.modules().any(|name| name == CONFIG_NAME))
                        {
                            return Err(ApiError::new(
                                StatusCode::CONFLICT,
                                "protocol routing has a pending confirmation",
                            ));
                        }
                        Some(transaction)
                    } else {
                        None
                    };
                    let saved = store
                        .save_if_unchanged(CONFIG_NAME, Some(&raw), &document)
                        .map_err(|_| internal("could not save routing configuration"))?
                        .ok_or_else(|| {
                            ApiError::new(
                                StatusCode::PRECONDITION_FAILED,
                                "routing configuration changed",
                            )
                        })?;
                    Ok(saved.changed)
                }))
                .await
            })
            .await?;
        let mut headers = HeaderMap::new();
        if saved || applied {
            headers.insert(
                ACTIVATION,
                HeaderValue::from_static(if applied { "live" } else { "restart" }),
            );
        }
        Ok((headers, Json(json!({"ok": true}))))
    }))
    .await
}

fn load_routing_bytes(store: &ConfigStore) -> Result<Vec<u8>, ApiError> {
    store
        .load_raw(CONFIG_NAME)
        .map_err(|_| internal("could not read routing configuration"))?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "routing configuration is missing"))
}

async fn join_writer<T>(task: tokio::task::JoinHandle<Result<T, ApiError>>) -> Result<T, ApiError> {
    task.await
        .map_err(|_| internal("routing configuration worker failed"))?
}

fn internal(message: &'static str) -> ApiError {
    ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, message)
}

fn invalid() -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "invalid routing configuration")
}

fn busy() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "protocol routing configuration writer is busy",
    )
}

fn stale_receipt() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "protocol routing preview no longer matches; run preflight again",
    )
}

fn check_rule_enable(
    store: &ConfigStore,
    key: &str,
    enable: bool,
    knock: Option<&dyn KnockProvider>,
    signing_key: &[u8],
) -> Result<(HeaderMap, Json<Vec<RiskView>>), ApiError> {
    let raw = load_routing_bytes(store)?;
    let candidate = candidate_rule_enable(&raw, key, enable, knock, true)?;
    let findings = if let Some((_, rule)) = candidate.filter(|_| enable) {
        probe(
            CONFIG_NAME,
            &["listenAddress", "listenPorts"],
            preview_endpoints(&rule)?,
            Vec::new(),
        )
    } else {
        Vec::new()
    };
    if !store
        .raw_matches(CONFIG_NAME, Some(&raw))
        .map_err(|_| internal("could not recheck protocol routing configuration"))?
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "protocol routing configuration changed during preflight",
        ));
    }
    let mut headers = HeaderMap::new();
    if findings.is_empty() {
        headers.insert(
            PREVIEW_HEADER,
            receipt(preview_mac(
                PREVIEW_DOMAIN,
                signing_key,
                Some(&raw),
                enable,
                &[key.to_owned()],
            )),
        );
    }
    Ok((headers, Json(findings.iter().map(RiskView::from).collect())))
}

fn preview_endpoints(rule: &Rule) -> Result<Vec<SocketAddr>, ApiError> {
    let address = if rule.listen_address.is_empty() {
        None
    } else {
        Some(
            rule.listen_address
                .parse::<IpAddr>()
                .map_err(|_| invalid())?,
        )
    };
    let ports =
        fg_protoroute::validate::parse_listen_ports(&rule.listen_ports).map_err(|_| invalid())?;
    let mut endpoints = Vec::new();
    for net in &rule.protocols {
        let ip = match (net, address) {
            (Net::Tcp4, Some(IpAddr::V6(_))) | (Net::Tcp6, Some(IpAddr::V4(_))) => {
                return Err(invalid());
            }
            (_, Some(ip)) => ip,
            (Net::Tcp4, None) => Ipv4Addr::UNSPECIFIED.into(),
            (Net::Tcp6, None) => Ipv6Addr::UNSPECIFIED.into(),
            (Net::Tcp, None) => {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "TCP fallback preflight requires an explicit listenAddress",
                ));
            }
        };
        endpoints.extend(
            ports.iter().flat_map(|&(first, last)| {
                (first..=last).map(move |port| SocketAddr::new(ip, port))
            }),
        );
    }
    Ok(endpoints)
}

async fn set_rule_enable(
    store: Arc<ConfigStore>,
    writers: Arc<Semaphore>,
    key: String,
    enable: bool,
    knock: Option<Arc<dyn KnockProvider>>,
    receipt: Option<([u8; 32], [u8; 32])>,
    timeout: Option<Duration>,
) -> Result<(HeaderMap, Json<Value>), ApiError> {
    let permit = writers.try_acquire_owned().map_err(|_| busy())?;
    let changed = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let raw = load_routing_bytes(&store)?;
        if let Some((signing_key, tag)) = receipt
            && preview_mac(
                PREVIEW_DOMAIN,
                &signing_key,
                Some(&raw),
                enable,
                std::slice::from_ref(&key),
            )
            .verify_slice(&tag)
            .is_err()
        {
            return Err(stale_receipt());
        }
        stage_rule_enable(&store, &raw, &key, enable, knock.as_deref(), timeout)
    })
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "routing configuration writer failed",
        )
    })??;
    let mut headers = HeaderMap::new();
    if changed {
        headers.insert(ACTIVATION, HeaderValue::from_static("restart"));
    }
    Ok((headers, Json(json!({"ok": true}))))
}

fn stage_rule_enable(
    store: &ConfigStore,
    raw: &[u8],
    key: &str,
    enable: bool,
    knock: Option<&dyn KnockProvider>,
    timeout: Option<Duration>,
) -> Result<bool, ApiError> {
    let Some((document, _)) = candidate_rule_enable(raw, key, enable, knock, timeout.is_some())?
    else {
        return Ok(false);
    };
    let saved = match timeout {
        Some(timeout) => store.save_listener_wait_restart(
            GuardedConfig::Protoroute,
            Some(raw),
            &document,
            timeout,
        ),
        None => store.save_if_unchanged(CONFIG_NAME, Some(raw), &document),
    };
    let saved = saved
        .map_err(|_| internal("could not save routing configuration"))?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::CONFLICT,
                if timeout.is_some() {
                    "routing configuration changed or confirmation is already pending"
                } else {
                    "routing configuration changed; read it and retry"
                },
            )
        })?;
    Ok(saved.changed)
}

fn candidate_rule_enable(
    raw: &[u8],
    key: &str,
    enable: bool,
    knock: Option<&dyn KnockProvider>,
    guarded: bool,
) -> Result<Option<(Value, Rule)>, ApiError> {
    let mut config: FileConfig = serde_json::from_slice(raw).map_err(|_| invalid())?;
    if guarded && !config.settings.enable {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "protocol routing is disabled in saved configuration",
        ));
    }
    let mut matching = config
        .rules
        .iter_mut()
        .enumerate()
        .filter(|(_, rule)| rule.key.trim() == key);
    let (index, rule) = matching
        .next()
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "routing rule does not exist"))?;
    if matching.next().is_some() {
        return Err(invalid());
    }
    if rule.enable == enable {
        return Ok(None);
    }
    rule.enable = enable;
    let normalized = normalize_managed_with_knock(config, knock).map_err(|_| invalid())?;
    let rule = normalized
        .rules
        .into_iter()
        .find(|rule| rule.key == key)
        .ok_or_else(invalid)?;

    // Save the requested flag alone so omitted fields and legacy spellings
    // on unrelated rules keep their original meaning.
    let mut document: Value = serde_json::from_slice(raw).map_err(|_| invalid())?;
    document["rules"][index]["enable"] = Value::Bool(enable);
    Ok(Some((document, rule)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staged_activation_rejects_stale_configuration() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store = ConfigStore::open(temp.path())?;
        let mut config = json!({"rules": [{
            "key": "rule",
            "name": "original",
            "enable": false,
            "protocols": ["tcp4"],
            "listenPorts": "18804"
        }]});
        store.save(CONFIG_NAME, &config)?;
        let raw = store.load_raw(CONFIG_NAME)?.expect("original config bytes");
        config["rules"][0]["name"] = json!("newer");
        store.save(CONFIG_NAME, &config)?;
        let latest = store.load_raw(CONFIG_NAME)?;
        store.enable_history(30, &[]);

        let error = stage_rule_enable(&store, &raw, "rule", true, None, None)
            .expect_err("stale activation");
        assert_eq!(error.status, StatusCode::CONFLICT);
        assert_eq!(store.load_raw(CONFIG_NAME)?, latest);
        assert!(store.versions(CONFIG_NAME)?.is_empty());
        Ok(())
    }
}
