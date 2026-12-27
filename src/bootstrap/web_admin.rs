use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};

use axum::{
    Extension, Json,
    extract::Path,
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use fg_admin::{
    ApiError, ApiJson, ApiRouter, RouteModels, SECRET_MASK, SettingsState, WEB_LISTENER_PREVIEW,
    access::listener::TcpAcceptedAt,
    confirm::{CONFIRM_HEADER, confirmation_requested},
};
use fg_auth::AccountManager;
use fg_config::{ConfigStore, Loaded};
use fg_core::access_path::PathRisk;
use fg_gateway::web::{
    FileConfig, Listener, Settings, Site,
    auth::login_page::{self, LoginBranding, LoginPage},
    model::AuthUserSite,
    routes::{self, BatchEnable, Enable, Keys},
};
use hmac::Mac;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use super::listener_preflight::{preview_header, preview_mac, receipt};

mod listener_port;
mod panel_admin;
mod shared_auth;
mod upstream_balancing;
mod upstream_ca;
mod upstream_read_idle;

const PREVIEW_DOMAIN: &[u8] = b"ferrumgate:web-listeners-enable:v1\0";
const CONFIG: &str = "webservice";
const ACTIVATION: &str = "x-ferrumgate-activation";
const SETTINGS: &str = "/api/webservice/settings";
const CACHE: &str = "/api/webservice/cache";
const CACHE_PURGE: &str = "/api/webservice/cache/purge";

/// Parses `?listener=&site=` from the raw query.
fn cache_query(request: &axum::extract::Request) -> Option<(String, String)> {
    let query = request.uri().query()?;
    let mut listener = None;
    let mut site = None;
    for pair in query.split('&') {
        match pair
            .split_once('=')
            .map(|(key, value)| (key, value.to_owned()))
        {
            Some(("listener", value)) if !value.is_empty() => listener = Some(value),
            Some(("site", value)) if !value.is_empty() => site = Some(value),
            _ => {}
        }
    }
    Some((listener?, site?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CachePurge {
    listener: String,
    site: String,
    path: Option<String>,
}
const SETTINGS_SECRETS_OAUTH: &str = "/api/webservice/settings/secrets/oauth";
const SETTINGS_SECRETS_MARKER: &str = "/api/webservice/settings/secrets/marker";
const SITES: &str = "/api/webservice/listeners/{key}/sites";
const SITE_AUTH_OPTIONS: &str = "/api/webservice/listeners/{key}/sites/{site}/auth-options";
const MAX_BATCH_SITES: usize = 200;
const LOGIN_PREVIEW_LIMIT: u64 = 4 * 1024;
const LOGIN_PREVIEW_POLICY: &str = "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">\n";

struct WebAdmin {
    store: Arc<ConfigStore>,
    workers: Arc<Semaphore>,
    preview_key: Option<[u8; 32]>,
    guarded: Option<(Arc<SettingsState>, Arc<AccountManager>)>,
}

/// Simulates the saved listener edit, then probes only new TCP addresses.
pub(super) fn check_batch_listeners(
    store: &ConfigStore,
    body: &serde_json::Value,
    key: &[u8],
) -> Result<(Vec<PathRisk>, Option<HeaderValue>), ApiError> {
    check_batch_listeners_with(store, body, key, |tcp| {
        super::listener_preflight::probe_with_tcp_families(
            CONFIG,
            &["listenIp", "port"],
            tcp.into_iter()
                .map(|binding| (binding.address, binding.ipv6_only)),
            Vec::new(),
        )
    })
}

fn check_batch_listeners_with(
    store: &ConfigStore,
    body: &serde_json::Value,
    key: &[u8],
    probe: impl FnOnce(Vec<fg_gateway::web::model::ListenerBind>) -> Vec<PathRisk>,
) -> Result<(Vec<PathRisk>, Option<HeaderValue>), ApiError> {
    let batch = BatchEnable::deserialize(body).map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid Web listener batch candidate",
        )
    })?;
    let raw = store.load_raw(CONFIG).map_err(|_| internal())?;
    let mac = preview_mac(
        PREVIEW_DOMAIN,
        key,
        raw.as_deref(),
        batch.enable,
        &batch.keys,
    );
    let findings = batch_listener_delta(raw.as_deref(), batch).map(|delta| {
        let mut delta = delta.unwrap_or_default();
        let mut findings = super::listener_preflight::exclude_saved_tcp_conflicts(
            CONFIG,
            &["listenIp", "port"],
            &mut delta.added,
            delta.retained.iter().map(|binding| (CONFIG, binding)),
        );
        findings.extend(probe(delta.added));
        findings
    });
    if !store
        .raw_matches(CONFIG, raw.as_deref())
        .map_err(|_| internal())?
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "Web configuration changed during preflight",
        ));
    }
    findings.map(|findings| {
        let receipt = findings.is_empty().then(|| receipt(mac));
        (findings, receipt)
    })
}

pub(super) fn batch_listener_delta(
    raw: Option<&[u8]>,
    batch: BatchEnable,
) -> Result<Option<routes::ListenerBindingDelta>, ApiError> {
    routes::batch_enable_listener_delta(parse_listener_config(raw)?, batch)
        .map_err(listener_plan_error)
}

pub(super) fn batch_enabled_tcp_bindings(
    raw: Option<&[u8]>,
    batch: BatchEnable,
) -> Result<Vec<fg_gateway::web::model::ListenerBind>, ApiError> {
    routes::batch_enabled_tcp_bindings(parse_listener_config(raw)?, batch)
        .map_err(listener_plan_error)
}

fn parse_listener_config(raw: Option<&[u8]>) -> Result<FileConfig, ApiError> {
    Ok(raw
        .map(serde_json::from_slice::<FileConfig>)
        .transpose()
        .map_err(|_| internal())?
        .unwrap_or_default())
}

fn listener_plan_error(error: routes::Failure) -> ApiError {
    match error {
        routes::Failure::Api(status, message) => ApiError::new(status, message),
        routes::Failure::Problems(_) => {
            ApiError::new(StatusCode::BAD_REQUEST, "invalid Web configuration")
        }
    }
}

pub(super) fn mount(
    router: ApiRouter,
    store: Arc<ConfigStore>,
    preview_key: Option<[u8; 32]>,
    guarded: Option<(Arc<SettingsState>, Arc<AccountManager>)>,
    cache_admin: Option<std::sync::Arc<fg_gateway::CacheAdmin>>,
) -> ApiRouter {
    let state = Arc::new(WebAdmin {
        store,
        workers: Arc::new(Semaphore::new(4)),
        preview_key,
        guarded,
    });
    let router = panel_admin::mount(router, state.clone());
    let router = shared_auth::mount(router, state.clone());
    let router = listener_port::mount(router, state.clone());
    let router = upstream_ca::mount(router, state.clone());
    let router = upstream_read_idle::mount(router, state.clone());
    let router = upstream_balancing::mount(router, state.clone());
    router
        .upload_route(
            Method::POST,
            "/api/webservice/loginpage/preview",
            "Preview site login appearance without saving",
            LOGIN_PREVIEW_LIMIT,
            login_preview,
        )
        .route(
            Method::GET,
            "/api/webservice/listeners",
            "List configured Web listeners",
            {
                let state = state.clone();
                move || async move {
                    let mut listeners = read_config(state).await?.listeners;
                    for listener in &mut listeners {
                        listener.sites.clear();
                    }
                    Ok::<_, ApiError>(Json(listeners))
                }
            },
        )
        .route(
            Method::POST,
            "/api/webservice/listeners",
            "Create a Web listener",
            {
                let state = state.clone();
                move |ApiJson(listener): ApiJson<Listener>| {
                    change_listener(state, listener, routes::create)
                }
            },
        )
        .route(
            Method::POST,
            "/api/webservice/listeners/{key}/copy",
            "Copy a Web listener",
            {
                let state = state.clone();
                move |Path(key): Path<String>, ApiJson(listener): ApiJson<Listener>| {
                    change_listener(state, listener, move |file, listener| {
                        routes::copy(file, &key, listener)
                    })
                }
            },
        )
        .route(
            Method::PUT,
            "/api/webservice/listeners/{key}",
            "Replace a Web listener",
            {
                let state = state.clone();
                move |Path(key): Path<String>, ApiJson(listener): ApiJson<Listener>| {
                    change_listener(state, listener, move |file, listener| {
                        routes::update_metadata(file, &key, listener)
                    })
                }
            },
        )
        .route(
            Method::DELETE,
            "/api/webservice/listeners/{key}",
            "Remove a Web listener",
            {
                let state = state.clone();
                move |Path(key): Path<String>| {
                    change_config(state, move |file| routes::delete(file, &key))
                }
            },
        )
        .route(
            Method::PUT,
            "/api/webservice/listeners/{key}/enable",
            "Enable or disable a Web listener",
            {
                let state = state.clone();
                move |Path(key): Path<String>, ApiJson(Enable { enable }): ApiJson<Enable>| {
                    change_config(state, move |file| routes::enable(file, &key, enable))
                }
            },
        )
        .route(
            Method::PUT,
            "/api/webservice/listeners-order",
            "Reorder Web listeners",
            {
                let state = state.clone();
                move |ApiJson(Keys { keys }): ApiJson<Keys>| {
                    change_config(state, move |file| routes::order(file, keys))
                }
            },
        )
        .modeled_route(
            Method::PUT,
            "/api/webservice/listeners-enable",
            "Enable or disable Web listeners",
            RouteModels::default()
                .optional_header(
                    WEB_LISTENER_PREVIEW,
                    "Exact candidate receipt from the access path preflight; mismatched candidates or saved configuration return 409",
                )
                .optional_header(
                    CONFIRM_HEADER,
                    "Send 1 with an exact preflight receipt to stage a guarded restart from a direct administrator session",
                )
                .response_header(ACTIVATION, "Activation required for a saved change. Listener topology changes return restart.")
                .error_response(StatusCode::CONFLICT, "The candidate or saved configuration changed, another confirmation is pending, or Web service is disabled")
                .error_response(StatusCode::PRECONDITION_REQUIRED, "A guarded save requires the Web listener preflight receipt")
                .error_response(StatusCode::SERVICE_UNAVAILABLE, "The Web configuration write workers are busy"),
            {
                let state = state.clone();
                move |accepted: Option<Extension<TcpAcceptedAt>>,
                      source: Option<Extension<fg_net::ClientAddr>>,
                      uri: Uri,
                      headers: HeaderMap,
                      ApiJson(batch): ApiJson<BatchEnable>| async move {
                    let guarded = match confirmation_requested(&headers) {
                        Ok(guarded) => guarded,
                        Err(error) => return error.into_response(),
                    };
                    let tag = match preview_header(&headers, WEB_LISTENER_PREVIEW, "invalid Web listener preview receipt") {
                        Ok(tag) => tag,
                        Err(error) => return error.into_response(),
                    };
                    let timeout = if guarded {
                        let Some((settings, accounts)) = &state.guarded else {
                            return ApiError::new(StatusCode::BAD_REQUEST, "guarded Web listener staging is unavailable for this launch").into_response();
                        };
                        if !settings.direct_confirmation_session(accepted, source, &uri, &headers, accounts) {
                            return ApiError::new(StatusCode::FORBIDDEN, "direct administrator session required for save confirmation").into_response();
                        }
                        if tag.is_none() {
                            return ApiError::new(StatusCode::PRECONDITION_REQUIRED, "guarded Web listener save requires a preflight receipt").into_response();
                        }
                        let settings = settings.snapshot();
                        if settings.disabled_modules.iter().any(|module| module == CONFIG) {
                            return ApiError::new(StatusCode::CONFLICT, "Web service is disabled in saved settings").into_response();
                        }
                        let Some(timeout) = settings.confirm_timeout() else {
                            return ApiError::new(StatusCode::BAD_REQUEST, "save confirmation is disabled").into_response();
                        };
                        Some(timeout)
                    } else {
                        None
                    };
                    let key = state.preview_key;
                    edit_config_with_snapshot(state, timeout, move |file, raw| {
                        if timeout.is_some() && !file.settings.enable {
                            return Err(routes::Failure::Api(
                                StatusCode::CONFLICT,
                                "Web service is disabled in saved configuration",
                            ));
                        }
                        if let Some(tag) = tag && !key.is_some_and(|key| {
                            preview_mac(PREVIEW_DOMAIN, &key, raw, batch.enable, &batch.keys).verify_slice(&tag).is_ok()
                        }) {
                            return Err(routes::Failure::Api(
                                StatusCode::CONFLICT,
                                "Web listener preview no longer matches; run preflight again",
                            ));
                        }
                        let (value, changed) =
                            routes::batch_enable(file, batch.keys, batch.enable)?;
                        Ok((
                            value,
                            if changed {
                                ConfigChange::Runtime
                            } else {
                                ConfigChange::Unchanged
                            },
                        ))
                    })
                    .await
                }
            },
        )
        .route(
            Method::POST,
            "/api/webservice/listeners-delete",
            "Remove Web listeners",
            {
                let state = state.clone();
                move |ApiJson(Keys { keys }): ApiJson<Keys>| {
                    change_config(state, move |file| routes::batch_delete(file, keys))
                }
            },
        )
        .route(Method::GET, SITES, "List the sites on a Web listener", {
            let state = state.clone();
            move |Path(key): Path<String>| async move {
                let file = read_config(state)
                    .await
                    .map_err(IntoResponse::into_response)?;
                let sites = routes::sites(&file, &key).map_err(candidate_error)?;
                Ok::<_, Response>(Json(site_summaries(sites)))
            }
        })
        .route(Method::PUT, SITES, "Replace the sites on a Web listener", {
            let state = state.clone();
            move |Path(key): Path<String>, ApiJson(sites): ApiJson<Vec<Site>>| {
                change_config(state, move |file| {
                    let ((), changed) = routes::replace_sites(file, &key, sites)?;
                    Ok((Json(site_summaries(routes::sites(file, &key)?)), changed))
                })
            }
        })
        .route(
            Method::PUT,
            SITE_AUTH_OPTIONS,
            "Toggle a site's authentication options",
            {
                let state = state.clone();
                move |path: Path<(String, String)>,
                      ApiJson(update): ApiJson<SiteAuthOptions>| {
                    let (listener, site) = path.0;
                    change_config(state, move |file| {
                        let (options, changed) =
                            update_auth_options(file, &listener, &site, update)?;
                        Ok((
                            Json(options),
                            changed != ConfigChange::Unchanged,
                        ))
                    })
                }
            },
        )
        .route(
            Method::POST,
            "/api/webservice/sites/batch",
            "Update multiple sites",
            {
                let state = state.clone();
                move |ApiJson(batch): ApiJson<SiteBatch>| {
                    edit_config(state, move |file| update_sites(file, batch))
                }
            },
        )
        .route(Method::GET, CACHE, "Show a site's response-cache stats", {
            let cache_admin = cache_admin.clone();
            move |request: axum::extract::Request| async move {
                let Some((listener, site)) = cache_query(&request) else {
                    return ApiError::new(StatusCode::BAD_REQUEST, "listener and site are required")
                        .into_response();
                };
                match cache_admin.as_ref().and_then(|admin| admin.stats(&listener, &site)) {
                    Some(stats) => Json(serde_json::json!({
                        "enabled": stats.enabled,
                        "entries": stats.entries,
                        "bytes": stats.bytes,
                        "maxBytes": stats.max_bytes,
                    }))
                    .into_response(),
                    None => ApiError::new(StatusCode::NOT_FOUND, "site cache not found")
                        .into_response(),
                }
            }
        })
        .route(Method::POST, CACHE_PURGE, "Purge a site's response cache", {
            let cache_admin = cache_admin.clone();
            move |ApiJson(purge): ApiJson<CachePurge>| async move {
                let Some(admin) = cache_admin.as_ref() else {
                    return ApiError::new(StatusCode::NOT_FOUND, "site cache not found")
                        .into_response();
                };
                match admin.purge(&purge.listener, &purge.site, purge.path.as_deref()) {
                    Some(removed) => {
                        let stats = admin.stats(&purge.listener, &purge.site);
                        Json(serde_json::json!({
                            "removed": removed,
                            "enabled": stats.as_ref().is_some_and(|stats| stats.enabled),
                            "entries": stats.as_ref().map(|stats| stats.entries),
                            "bytes": stats.as_ref().map(|stats| stats.bytes),
                        }))
                        .into_response()
                    }
                    None => ApiError::new(StatusCode::NOT_FOUND, "site cache not found")
                        .into_response(),
                }
            }
        })
        .route(Method::GET, SETTINGS, "Get Web settings", {
            let state = state.clone();
            move || async move {
                let settings = read_config(state).await?.settings;
                Ok::<_, ApiError>(Json(settings_view(settings)))
            }
        })
        .route(Method::PUT, SETTINGS, "Update Web settings", {
            let state = state.clone();
            move |ApiJson(update): ApiJson<SettingsUpdate>| {
                change_config(state, move |file| update_settings(file, update))
            }
        })
        .route(Method::GET, SETTINGS_SECRETS_OAUTH, "Reveal the OAuth client secrets", {
            let state = state.clone();
            move || async move {
                let settings = read_config(state).await?.settings;
                let providers: Vec<_> = settings
                    .oauth_providers
                    .iter()
                    .map(|provider| {
                        serde_json::json!({
                            "key": provider.key,
                            "name": provider.name,
                            "kind": provider.kind,
                            "clientId": provider.client_id,
                            "clientSecret": provider.client_secret,
                            "issuer": provider.issuer,
                        })
                    })
                    .collect();
                Ok::<_, ApiError>(Json(serde_json::json!({ "providers": providers })))
            }
        })
        .route(Method::GET, SETTINGS_SECRETS_MARKER, "Reveal the auth marker key", {
            let state = state.clone();
            move || async move {
                let settings = read_config(state).await?.settings;
                Ok::<_, ApiError>(Json(serde_json::json!({
                    "authMarkerKey": settings.auth_marker_key,
                })))
            }
        })
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct LoginPreview {
    style: Option<String>,
    title: String,
    description: String,
    hide_footer: bool,
}

#[derive(Serialize)]
struct LoginPreviewDocument {
    html: String,
}

async fn login_preview(
    ApiJson(request): ApiJson<LoginPreview>,
) -> Result<Json<LoginPreviewDocument>, ApiError> {
    let defaults = LoginPage::default();
    let page = LoginPage {
        style: request.style.unwrap_or(defaults.style),
        title: request.title,
        description: request.description,
        hide_footer: request.hide_footer,
        ..defaults
    };
    if !login_page::validate(&page).is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid login page appearance",
        ));
    }
    let mut html = login_page::render(&page, None, false, "preview.local", "/");
    // The HTML is inserted into srcdoc. The policy must travel in the
    // document itself rather than only in the enclosing JSON response.
    let head = "<head>\n";
    let head_start = html.find(head).ok_or_else(internal)?;
    html.insert_str(head_start + head.len(), LOGIN_PREVIEW_POLICY);
    Ok(Json(LoginPreviewDocument { html }))
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "camelCase", deny_unknown_fields)]
enum SiteBatch {
    SetOptions {
        sites: Vec<SiteReference>,
        options: SiteOptions,
    },
    /// WP-30 批量域名操作：replace 替换全部；add/remove 增删。
    SetDomains {
        sites: Vec<SiteReference>,
        domains: Vec<String>,
    },
    AddDomains {
        sites: Vec<SiteReference>,
        domains: Vec<String>,
    },
    RemoveDomains {
        sites: Vec<SiteReference>,
        domains: Vec<String>,
    },
    /// WP-30 批量修改选项：only the safe switches (no access/credential
    /// changes) — compression on/off, access log, forwarded headers,
    /// WAF profile.
    SetProxyOptions {
        sites: Vec<SiteReference>,
        options: ProxyOptionUpdate,
    },
    /// WP-30 移动站点：moves sites from their listeners to the target
    /// listener (same key is kept; the target must not already contain
    /// the site).
    Move {
        sites: Vec<SiteReference>,
        target_listener: String,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProxyOptionUpdate {
    compression_enabled: Option<bool>,
    access_log: Option<bool>,
    forwarded_headers: Option<bool>,
    waf: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SiteReference {
    listener: String,
    site: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SiteOptions {
    group: Option<String>,
    enable: Option<bool>,
}

#[derive(Serialize)]
struct SiteBatchCounts {
    changed: usize,
    unchanged: usize,
}

/// WP-25 认证范围与信任: the per-site auth switches with the plan's
/// mutual constraints — the cookie forwarding and the backend marker
/// only make sense without site-level authentication, and the auth
/// scopes apply to Gately-authenticated sites only.
#[derive(Deserialize, Serialize, PartialEq, Clone, Copy, Default)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct SiteAuthOptions {
    auth_optional: Option<bool>,
    trust_auth_users: Option<bool>,
    trust_backend_auth: Option<bool>,
    pass_auth_cookies: Option<bool>,
    admin_pass: Option<bool>,
}

fn update_auth_options(
    file: &mut FileConfig,
    listener: &str,
    site: &str,
    update: SiteAuthOptions,
) -> Result<(SiteAuthOptions, ConfigChange), routes::Failure> {
    let invalid = |message| routes::Failure::Api(StatusCode::BAD_REQUEST, message);
    let (current, web_auth) =
        {
            let sites = routes::sites(file, listener)?;
            let target = sites.iter().find(|candidate| candidate.key == site).ok_or(
                routes::Failure::Api(StatusCode::NOT_FOUND, "site does not exist"),
            )?;
            (
                SiteAuthOptions {
                    auth_optional: Some(target.auth_optional),
                    trust_auth_users: Some(target.trust_auth_users),
                    trust_backend_auth: Some(target.trust_backend_auth),
                    pass_auth_cookies: Some(target.pass_auth_cookies),
                    admin_pass: Some(target.admin_pass),
                },
                target.web_auth,
            )
        };
    // 缺省沿用现值；约束按计划语义校验。
    let next = SiteAuthOptions {
        auth_optional: Some(
            update
                .auth_optional
                .or(current.auth_optional)
                .unwrap_or(false),
        ),
        trust_auth_users: Some(
            update
                .trust_auth_users
                .or(current.trust_auth_users)
                .unwrap_or(false),
        ),
        trust_backend_auth: Some(
            update
                .trust_backend_auth
                .or(current.trust_backend_auth)
                .unwrap_or(false),
        ),
        pass_auth_cookies: Some(
            update
                .pass_auth_cookies
                .or(current.pass_auth_cookies)
                .unwrap_or(false),
        ),
        admin_pass: Some(update.admin_pass.or(current.admin_pass).unwrap_or(false)),
    };
    if next.auth_optional == Some(true) && !web_auth {
        return Err(invalid(
            "authOptional applies only to sites with site authentication",
        ));
    }
    if next.pass_auth_cookies == Some(true) && web_auth {
        return Err(invalid(
            "passAuthCookies requires the site to turn authentication off",
        ));
    }
    if next.trust_backend_auth == Some(true) && web_auth {
        return Err(invalid(
            "trustBackendAuth requires the site to turn authentication off",
        ));
    }
    let changed = next != current;
    let listener_index = file
        .listeners
        .iter()
        .position(|entry| entry.key == listener)
        .expect("the listener existed a moment ago");
    let target = file.listeners[listener_index]
        .sites
        .iter_mut()
        .find(|candidate| candidate.key == site)
        .expect("the site existed a moment ago");
    target.auth_optional = next.auth_optional.expect("applied");
    target.trust_auth_users = next.trust_auth_users.expect("applied");
    target.trust_backend_auth = next.trust_backend_auth.expect("applied");
    target.pass_auth_cookies = next.pass_auth_cookies.expect("applied");
    target.admin_pass = next.admin_pass.expect("applied");
    Ok((
        next,
        if changed {
            ConfigChange::Runtime
        } else {
            ConfigChange::Unchanged
        },
    ))
}

fn update_sites(
    file: &mut FileConfig,
    batch: SiteBatch,
) -> Result<(Json<SiteBatchCounts>, ConfigChange), routes::Failure> {
    match batch {
        SiteBatch::SetOptions { sites, options } => {
            let references = resolve_batch_references(file, sites)?;
            update_sites_original(file, references, options)
        }
        SiteBatch::SetDomains { sites, domains } => {
            let references = resolve_batch_references(file, sites)?;
            apply_domains(file, references, domains, DomainOp::Replace)
        }
        SiteBatch::AddDomains { sites, domains } => {
            let references = resolve_batch_references(file, sites)?;
            apply_domains(file, references, domains, DomainOp::Add)
        }
        SiteBatch::RemoveDomains { sites, domains } => {
            let references = resolve_batch_references(file, sites)?;
            apply_domains(file, references, domains, DomainOp::Remove)
        }
        SiteBatch::SetProxyOptions { sites, options } => {
            let references = resolve_batch_references(file, sites)?;
            apply_proxy_options(file, references, options)
        }
        SiteBatch::Move {
            sites,
            target_listener,
        } => {
            let references = resolve_batch_references(file, sites)?;
            apply_move(file, references, &target_listener)
        }
    }
}

/// 一个站点在文件中的位置。
type SiteIndex = (usize, usize);

/// 解析批量引用为文件内索引（全部校验通过才继续）。
fn resolve_batch_references(
    file: &FileConfig,
    sites: Vec<SiteReference>,
) -> Result<Vec<SiteIndex>, routes::Failure> {
    let invalid = |message| routes::Failure::Api(StatusCode::BAD_REQUEST, message);
    if sites.is_empty() || sites.len() > MAX_BATCH_SITES {
        return Err(invalid(
            "batch must contain between 1 and 200 site references",
        ));
    }
    let mut requested = HashMap::new();
    for reference in &sites {
        if reference.listener.trim().is_empty() || reference.site.trim().is_empty() {
            return Err(invalid("listener and site keys must not be empty"));
        }
        let keys: &mut HashMap<&str, Option<(usize, usize)>> =
            requested.entry(reference.listener.as_str()).or_default();
        if keys.insert(reference.site.as_str(), None).is_some() {
            return Err(invalid("batch contains a duplicate site reference"));
        }
    }
    let ambiguous = || routes::Failure::Api(StatusCode::CONFLICT, "ambiguous site reference");
    let mut listeners = HashSet::with_capacity(requested.len());
    for (l, listener) in file.listeners.iter().enumerate() {
        let Some(keys) = requested.get_mut(listener.key.as_str()) else {
            continue;
        };
        if !listeners.insert(listener.key.as_str()) {
            return Err(ambiguous());
        }
        for (s, site) in listener.sites.iter().enumerate() {
            if let Some(index) = keys.get_mut(site.key.as_str())
                && index.replace((l, s)).is_some()
            {
                return Err(ambiguous());
            }
        }
    }
    requested
        .into_values()
        .flat_map(HashMap::into_values)
        .collect::<Option<Vec<_>>>()
        .ok_or(routes::Failure::Api(
            StatusCode::NOT_FOUND,
            "site reference does not exist",
        ))
}

/// 批量域名操作的方向。
enum DomainOp {
    Replace,
    Add,
    Remove,
}

/// 批量域名增删替换：每站点域名去重；结果不允许出现空域名表。
fn apply_domains(
    file: &mut FileConfig,
    indices: Vec<SiteIndex>,
    domains: Vec<String>,
    op: DomainOp,
) -> Result<(Json<SiteBatchCounts>, ConfigChange), routes::Failure> {
    let total = indices.len();
    let invalid = |message| routes::Failure::Api(StatusCode::BAD_REQUEST, message);
    if domains.is_empty() {
        return Err(invalid("the domain list must not be empty"));
    }
    for domain in &domains {
        let trimmed = domain.trim();
        if trimmed.is_empty()
            || trimmed.contains(char::is_whitespace)
            || trimmed.contains('?')
            || trimmed.contains('#')
        {
            let _ = domain;
            return Err(invalid(
                "domains must be non-empty and contain no spaces, ? or #",
            ));
        }
    }
    let mut changed = 0;
    for (l, s) in indices {
        let site = &mut file.listeners[l].sites[s];
        let mut next = site.domains.clone();
        match op {
            DomainOp::Replace => next = domains.clone(),
            DomainOp::Add => {
                for domain in &domains {
                    if !next.iter().any(|existing| existing == domain) {
                        next.push(domain.clone());
                    }
                }
            }
            DomainOp::Remove => {
                next.retain(|existing| !domains.contains(existing));
            }
        }
        next.retain(|domain| !domain.trim().is_empty());
        if next.is_empty() {
            return Err(invalid("a site needs at least one domain"));
        }
        next.dedup();
        if next != site.domains {
            site.domains = next;
            changed += 1;
        }
    }
    Ok((
        Json(SiteBatchCounts {
            changed,
            unchanged: total - changed,
        }),
        if changed != 0 {
            ConfigChange::Runtime
        } else {
            ConfigChange::Unchanged
        },
    ))
}

/// 批量选项：只开放不改变访问权限、不涉及凭据的开关。
fn apply_proxy_options(
    file: &mut FileConfig,
    indices: Vec<SiteIndex>,
    update: ProxyOptionUpdate,
) -> Result<(Json<SiteBatchCounts>, ConfigChange), routes::Failure> {
    let total = indices.len();
    let invalid = |message| routes::Failure::Api(StatusCode::BAD_REQUEST, message);
    if update.compression_enabled.is_none()
        && update.access_log.is_none()
        && update.forwarded_headers.is_none()
        && update.waf.is_none()
    {
        return Err(invalid("batch options must specify a field"));
    }
    if let Some(waf) = &update.waf
        && waf.chars().count() > 64
    {
        return Err(invalid("waf profile must have at most 64 characters"));
    }
    let mut changed = 0;
    for (l, s) in indices {
        let site = &mut file.listeners[l].sites[s];
        let mut touched = false;
        if let Some(enable) = update.compression_enabled {
            let current = site
                .compression
                .as_ref()
                .is_some_and(|config| config.enabled);
            if enable != current {
                match site.compression.as_mut() {
                    Some(config) => config.enabled = enable,
                    // 尚无压缩配置时开启即建立缺省配置。
                    None if enable => {
                        site.compression =
                            Some(fg_gateway::web::compress::CompressConfig { enabled: true });
                    }
                    None => {}
                }
                touched = true;
            }
        }
        if let Some(access_log) = update.access_log
            && site.access_log != access_log
        {
            site.access_log = access_log;
            touched = true;
        }
        if let Some(forwarded) = update.forwarded_headers
            && site.forwarded_headers != forwarded
        {
            site.forwarded_headers = forwarded;
            touched = true;
        }
        if let Some(waf) = &update.waf
            && site.waf != *waf
        {
            site.waf = waf.clone();
            touched = true;
        }
        if touched {
            changed += 1;
        }
    }
    Ok((
        Json(SiteBatchCounts {
            changed,
            unchanged: total - changed,
        }),
        if changed != 0 {
            ConfigChange::Runtime
        } else {
            ConfigChange::Unchanged
        },
    ))
}

/// 移动站点到目标监听器：键保持，目标监听器不得已有同名站点。
fn apply_move(
    file: &mut FileConfig,
    indices: Vec<SiteIndex>,
    target_listener: &str,
) -> Result<(Json<SiteBatchCounts>, ConfigChange), routes::Failure> {
    let total = indices.len();
    let invalid = |message| routes::Failure::Api(StatusCode::BAD_REQUEST, message);
    if target_listener.trim().is_empty() {
        return Err(invalid("the target listener must not be empty"));
    }
    let target_index = file
        .listeners
        .iter()
        .position(|listener| listener.key == target_listener)
        .ok_or({ routes::Failure::Api(StatusCode::NOT_FOUND, "target listener does not exist") })?;
    // 目标监听器不得已有同名站点。
    let moved_keys: Vec<String> = indices
        .iter()
        .filter(|&&(l, _)| l != target_index)
        .map(|&(l, s)| file.listeners[l].sites[s].key.clone())
        .collect();
    for key in &moved_keys {
        if file.listeners[target_index]
            .sites
            .iter()
            .any(|site| &site.key == key)
        {
            return Err(routes::Failure::Api(
                StatusCode::CONFLICT,
                "the target listener already has a site with the same key",
            ));
        }
    }
    // 收集站点（倒序删除保持索引有效）。
    let mut moved = Vec::with_capacity(indices.len());
    for &(l, s) in indices.iter().rev() {
        if l != target_index {
            moved.push(file.listeners[l].sites.remove(s));
        }
    }
    let count = moved.len();
    file.listeners[target_index].sites.extend(moved);
    Ok((
        Json(SiteBatchCounts {
            changed: count,
            unchanged: total - count,
        }),
        if count != 0 {
            ConfigChange::Restart
        } else {
            ConfigChange::Unchanged
        },
    ))
}

fn update_sites_original(
    file: &mut FileConfig,
    indices: Vec<SiteIndex>,
    options: SiteOptions,
) -> Result<(Json<SiteBatchCounts>, ConfigChange), routes::Failure> {
    let invalid = |message| routes::Failure::Api(StatusCode::BAD_REQUEST, message);
    let total = indices.len();
    let group = options.group.as_deref().map(str::trim);
    if group.is_none() && options.enable.is_none() {
        return Err(invalid("batch options must specify group or enable"));
    }
    if group.is_some_and(|name| name.chars().count() > 64) {
        return Err(invalid("group name must have at most 64 characters"));
    }
    let mut changed = 0;
    let mut changes_runtime = false;
    for (listener, site) in indices {
        let site = &mut file.listeners[listener].sites[site];
        let group_changed = group.is_some_and(|name| site.group != name);
        let enable_changed = options.enable.is_some_and(|enable| site.enable != enable);
        if let Some(name) = group.filter(|_| group_changed) {
            site.group.clear();
            site.group.push_str(name);
        }
        if let Some(enable) = options.enable.filter(|_| enable_changed) {
            site.enable = enable;
            changes_runtime = true;
        }
        if group_changed || enable_changed {
            changed += 1;
        }
    }
    Ok((
        Json(SiteBatchCounts {
            changed,
            unchanged: total - changed,
        }),
        if changes_runtime {
            ConfigChange::Runtime
        } else if changed != 0 {
            ConfigChange::Metadata
        } else {
            ConfigChange::Unchanged
        },
    ))
}

#[allow(dead_code)]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SettingsUpdate {
    enable: Option<bool>,
    stats_enabled: Option<bool>,
    response_header_timeout_ms: Option<u64>,
    auth_secret: Option<String>,
    auth_users: Option<Vec<AuthUserSite>>,
    sso_domains: Option<Vec<String>>,
    auto_ban_seconds: Option<u32>,
    oidc: Option<fg_gateway::web::oidc::model::OidcSettings>,
    /// WP-25 认证标记: both layers share this key; the masked view can
    /// be submitted verbatim.
    auth_marker_key: Option<String>,
    /// The self-service switch and the passkey toggle round-trip with
    /// the settings view.
    self_service_password: Option<bool>,
    passkey_login: Option<bool>,
    /// Subscription lists are managed by their own API; the field only
    /// needs to parse (and is ignored) so the settings view can be
    /// submitted verbatim.
    #[allow(dead_code)]
    ip_lists: Option<Vec<fg_gateway::web::model::IpListSite>>,
    /// WP-25 第三方登录: the providers (client secrets masked in the
    /// view; a masked submission keeps the stored value) and the
    /// callback base.
    oauth_providers: Option<Vec<fg_gateway::web::model::OAuthProviderSite>>,
    oauth_callback_base: Option<String>,
}

fn update_settings(
    file: &mut FileConfig,
    update: SettingsUpdate,
) -> routes::Change<Json<Settings>> {
    let settings = &mut file.settings;
    let mut view = settings_view(settings.clone());
    // The current redacted view can be submitted verbatim. Shared auth
    // users, session keys and policies are managed with the auth config.
    if update
        .auth_secret
        .is_some_and(|value| value != view.auth_secret)
        || update
            .auth_users
            .is_some_and(|value| value != view.auth_users)
        || update
            .sso_domains
            .is_some_and(|value| value != view.sso_domains)
        || update
            .auto_ban_seconds
            .is_some_and(|value| value != view.auto_ban_seconds)
        || update.oidc.is_some_and(|value| Some(value) != view.oidc)
    {
        return Err(routes::Failure::Api(
            StatusCode::BAD_REQUEST,
            "authentication settings must be managed separately",
        ));
    }
    view.enable = update.enable.unwrap_or(settings.enable);
    view.stats_enabled = update.stats_enabled.unwrap_or(settings.stats_enabled);
    view.response_header_timeout_ms = update
        .response_header_timeout_ms
        .unwrap_or(settings.response_header_timeout_ms);
    // WP-25 认证标记: a non-empty key needs 16+ characters, and the
    // masked view never overwrites a real key (the same convention as
    // the auth secret).
    if let Some(marker) = &update.auth_marker_key
        && !marker.is_empty()
    {
        if marker == SECRET_MASK {
            view.auth_marker_key.clone_from(&settings.auth_marker_key);
        } else if marker.chars().count() < 16 {
            return Err(routes::Failure::Api(
                StatusCode::BAD_REQUEST,
                "authMarkerKey needs at least 16 characters",
            ));
        }
    }
    view.auth_marker_key = update
        .auth_marker_key
        .unwrap_or_else(|| settings.auth_marker_key.clone());
    view.self_service_password = update
        .self_service_password
        .unwrap_or(settings.self_service_password);
    view.passkey_login = update.passkey_login.unwrap_or(settings.passkey_login);
    // 订阅列表由专属 API 管理：提交的视图原样保留存量。
    view.ip_lists.clone_from(&settings.ip_lists);
    // WP-25 第三方登录: masked secrets keep the stored values; a real
    // secret replaces it. The callback base round-trips as-is.
    if let Some(providers) = update.oauth_providers {
        let merged = providers
            .into_iter()
            .map(|mut provider| {
                if provider.client_secret == SECRET_MASK
                    && let Some(stored) = settings
                        .oauth_providers
                        .iter()
                        .find(|stored| stored.key == provider.key)
                {
                    provider.client_secret = stored.client_secret.clone();
                }
                provider
            })
            .collect::<Vec<_>>();
        view.oauth_providers = merged;
    }
    view.oauth_callback_base = update
        .oauth_callback_base
        .unwrap_or_else(|| settings.oauth_callback_base.clone());

    let changed = view.enable != settings.enable
        || view.stats_enabled != settings.stats_enabled
        || view.response_header_timeout_ms != settings.response_header_timeout_ms
        || view.auth_marker_key != settings.auth_marker_key
        || view.self_service_password != settings.self_service_password
        || view.passkey_login != settings.passkey_login
        || view.oauth_providers != settings.oauth_providers
        || view.oauth_callback_base != settings.oauth_callback_base;
    settings.enable = view.enable;
    settings.stats_enabled = view.stats_enabled;
    settings.response_header_timeout_ms = view.response_header_timeout_ms;
    settings.auth_marker_key = view.auth_marker_key.clone();
    settings.self_service_password = view.self_service_password;
    settings.passkey_login = view.passkey_login;
    settings.oauth_providers = view.oauth_providers.clone();
    settings.oauth_callback_base = view.oauth_callback_base.clone();
    Ok((Json(view), changed))
}

fn settings_view(mut settings: Settings) -> Settings {
    settings.redact_oidc();
    let mask = |secret: &mut String| {
        if !secret.is_empty() {
            *secret = SECRET_MASK.to_owned();
        }
    };
    mask(&mut settings.auth_secret);
    mask(&mut settings.auth_marker_key);
    for provider in &mut settings.oauth_providers {
        mask(&mut provider.client_secret);
    }
    for user in &mut settings.auth_users {
        mask(&mut user.password);
        mask(&mut user.totp_secret);
    }
    settings
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SiteSummary {
    key: String,
    name: String,
    enable: bool,
    group: String,
    domains: Vec<String>,
    site_type: String,
    /// WP-25 认证范围与信任：the auth switches the access-control page
    /// toggles.
    web_auth: bool,
    auth_optional: bool,
    trust_auth_users: bool,
    trust_backend_auth: bool,
    pass_auth_cookies: bool,
    admin_pass: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    login_branding: Option<LoginBranding>,
}

fn site_summaries(sites: &[Site]) -> Vec<SiteSummary> {
    sites
        .iter()
        .map(|site| SiteSummary {
            key: site.key.clone(),
            name: site.name.clone(),
            enable: site.enable,
            group: site.group.clone(),
            domains: site.domains.clone(),
            site_type: site.site_type.clone(),
            web_auth: site.web_auth,
            auth_optional: site.auth_optional,
            trust_auth_users: site.trust_auth_users,
            trust_backend_auth: site.trust_backend_auth,
            pass_auth_cookies: site.pass_auth_cookies,
            admin_pass: site.admin_pass,
            login_branding: site.login_branding.clone(),
        })
        .collect()
}

async fn read_config(state: Arc<WebAdmin>) -> Result<FileConfig, ApiError> {
    let permit = state
        .workers
        .clone()
        .try_acquire_owned()
        .map_err(|_| busy())?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let loaded = state.store.load(CONFIG).map_err(|_| internal())?;
        Ok(match loaded {
            Loaded::Found(value) => value,
            Loaded::Missing => FileConfig::default(),
        })
    })
    .await
    .map_err(|_| internal())?
}

async fn change_listener(
    state: Arc<WebAdmin>,
    listener: Listener,
    apply: impl FnOnce(&mut FileConfig, Listener) -> routes::Change<Json<Listener>> + Send + 'static,
) -> Response {
    if !listener.sites.is_empty() {
        return ApiError::new(
            StatusCode::BAD_REQUEST,
            "listener settings cannot include sites",
        )
        .into_response();
    }
    change_config(state, move |file| apply(file, listener)).await
}

async fn change_config<T>(
    state: Arc<WebAdmin>,
    apply: impl FnOnce(&mut FileConfig) -> routes::Change<T> + Send + 'static,
) -> Response
where
    T: IntoResponse + Send + 'static,
{
    edit_config(state, move |config| {
        let (value, changed) = apply(config)?;
        Ok((
            value,
            if changed {
                ConfigChange::Runtime
            } else {
                ConfigChange::Unchanged
            },
        ))
    })
    .await
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ConfigChange {
    Unchanged,
    Metadata,
    Runtime,
    Restart,
}

async fn edit_config<T>(
    state: Arc<WebAdmin>,
    apply: impl FnOnce(&mut FileConfig) -> Result<(T, ConfigChange), routes::Failure> + Send + 'static,
) -> Response
where
    T: IntoResponse + Send + 'static,
{
    edit_config_with_snapshot(state, None, move |file, _| apply(file)).await
}

async fn edit_config_with_snapshot<T>(
    state: Arc<WebAdmin>,
    guarded_timeout: Option<Duration>,
    apply: impl FnOnce(&mut FileConfig, Option<&[u8]>) -> Result<(T, ConfigChange), routes::Failure>
    + Send
    + 'static,
) -> Response
where
    T: IntoResponse + Send + 'static,
{
    let Ok(permit) = state.workers.clone().try_acquire_owned() else {
        return busy().into_response();
    };
    let read_store = state.store.clone();
    let prepared = tokio::task::spawn_blocking(move || {
        let failed = || {
            let error = internal();
            routes::Failure::Api(error.status, error.message)
        };
        let raw = read_store.load_raw(CONFIG).map_err(|_| failed())?;
        let mut config = raw
            .as_deref()
            .map(serde_json::from_slice::<FileConfig>)
            .transpose()
            .map_err(|_| failed())?
            .unwrap_or_default();
        let restart_settings = |config: &FileConfig| {
            (
                config.settings.enable,
                config.settings.stats_enabled,
                config.settings.response_header_timeout_ms,
                config
                    .listeners
                    .iter()
                    .filter(|listener| listener.enable)
                    .map(|listener| {
                        (
                            listener.key.clone(),
                            listener.binding().ok(),
                            listener.extra_http_binding().ok().flatten(),
                            listener.tls,
                        )
                    })
                    .collect::<Vec<_>>(),
            )
        };
        let previous = restart_settings(&config);
        let (value, changed) = apply(&mut config, raw.as_deref())?;
        let activation =
            if changed != ConfigChange::Restart && restart_settings(&config) == previous {
                "reload-or-restart"
            } else {
                "restart"
            };
        Ok::<_, routes::Failure>((raw, config, value, changed, activation, permit))
    })
    .await;
    let (raw, config, value, changed, activation, permit) = match prepared {
        Ok(Ok(prepared)) => prepared,
        Ok(Err(error)) => return candidate_error(error),
        Err(_) => return internal().into_response(),
    };
    if changed == ConfigChange::Unchanged {
        return value.into_response();
    }
    if matches!(changed, ConfigChange::Runtime | ConfigChange::Restart)
        && let Err(error) = routes::check_candidate(&config, state.store.dir()).await
    {
        return candidate_error(error);
    }
    let saved = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        if let Some(timeout) = guarded_timeout {
            return state
                .store
                .save_web_wait_restart(raw.as_deref(), &config, timeout);
        }
        state
            .store
            .save_if_unchanged(CONFIG, raw.as_deref(), &config)
    })
    .await;
    match saved {
        Ok(Ok(Some(saved))) => {
            let mut response = value.into_response();
            if matches!(changed, ConfigChange::Runtime | ConfigChange::Restart) && saved.changed {
                response
                    .headers_mut()
                    .insert(ACTIVATION, HeaderValue::from_static(activation));
            }
            response
        }
        Ok(Ok(None)) => ApiError::new(
            StatusCode::CONFLICT,
            if guarded_timeout.is_some() {
                "Web configuration changed or confirmation is already pending"
            } else {
                "Web configuration changed; read it and retry"
            },
        )
        .into_response(),
        _ => internal().into_response(),
    }
}

fn candidate_error(error: routes::Failure) -> Response {
    if let routes::Failure::Problems(problems) = error {
        let fields: Vec<_> = problems.into_iter().map(|problem| problem.field).collect();
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid Web configuration", "fields": fields})),
        )
            .into_response();
    }
    error.into_response()
}

fn busy() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "Web configuration workers are busy",
    )
}

fn internal() -> ApiError {
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "configuration operation failed",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn web_batch_preflight_checks_the_extra_http_port() -> anyhow::Result<()> {
        let occupied = std::net::TcpListener::bind("127.0.0.1:0")?;
        let extra = occupied.local_addr()?;
        let primary = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?;
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        store.save(CONFIG, &serde_json::json!({
            "settings":{"enable":true},
            "listeners":[{
                "key":"draft", "listenIp":"127.0.0.1", "port":primary.port(), "httpPort":extra.port()
            }],
        }))?;
        let candidate = serde_json::json!({"keys":["draft"],"enable":true});
        let (findings, receipt) = check_batch_listeners(&store, &candidate, &[7; 32]).unwrap();
        assert!(findings.iter().any(|risk| risk.addr == extra.to_string()));
        assert!(receipt.is_none());
        Ok(())
    }

    #[test]
    fn web_batch_preflight_checks_ipv6_only_with_an_occupied_ipv4_port() -> anyhow::Result<()> {
        match std::net::TcpListener::bind("[::1]:0") {
            Ok(socket) => drop(socket),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::Unsupported | std::io::ErrorKind::AddrNotAvailable
                ) =>
            {
                eprintln!("IPv6 loopback is unavailable: {error}");
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        }
        let ipv4 = std::net::TcpListener::bind("127.0.0.1:0")?;
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        store.save(
            CONFIG,
            &serde_json::json!({
                "settings":{"enable":true},
                "listeners":[{"key":"draft", "network":"tcp6", "port":ipv4.local_addr()?.port()}],
            }),
        )?;
        let candidate = serde_json::json!({"keys":["draft"],"enable":true});
        assert!(
            check_batch_listeners(&store, &candidate, &[7; 32])
                .unwrap()
                .0
                .is_empty()
        );
        Ok(())
    }

    #[test]
    fn web_batch_preflight_rejects_same_length_changes_during_bind() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        store.enable_history(10, &[]);
        let config = |name| {
            serde_json::json!({
                "settings":{"enable":true},
                "listeners":[{"key":"draft","name":name,"listenIp":"127.0.0.1","port":16681}]
            })
        };
        store.save(CONFIG, &config("before"))?;
        let original = store.load_raw(CONFIG)?.expect("initial config");
        let candidate = serde_json::json!({"keys":["draft"],"enable":true});
        let address = fg_gateway::web::model::ListenerBind {
            address: "127.0.0.1:16681".parse()?,
            ipv6_only: false,
        };
        assert!(
            check_batch_listeners_with(&store, &candidate, &[7; 32], |tcp| {
                assert_eq!(tcp, [address]);
                Vec::new()
            })
            .expect("unchanged candidate")
            .1
            .is_some()
        );
        assert!(store.raw_matches(CONFIG, Some(&original))?);
        assert!(store.versions(CONFIG)?.is_empty());

        let stale = check_batch_listeners_with(&store, &candidate, &[7; 32], |tcp| {
            assert_eq!(tcp, [address]);
            store
                .save(CONFIG, &config("afterx"))
                .expect("concurrent save");
            Vec::new()
        });
        assert!(matches!(stale, Err(error) if error.status == StatusCode::CONFLICT));
        let updated = store.load_raw(CONFIG)?.expect("newer config");
        assert_eq!(updated.len(), original.len());
        assert_ne!(updated, original);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&updated)?,
            config("afterx")
        );
        assert_eq!(store.versions(CONFIG)?.len(), 1);
        Ok(())
    }

    #[test]
    fn group_sites_rejects_ambiguous_stored_keys_without_changing_groups() -> anyhow::Result<()> {
        let mut file: FileConfig = serde_json::from_value(serde_json::json!({
            "listeners": [{"key":"edge", "sites":[
                {"key":"home", "group":"old"},
                {"key":"home", "group":"another"}
            ]}]
        }))?;
        let before = file.clone();
        let batch: SiteBatch = serde_json::from_value(serde_json::json!({
            "action":"setOptions",
            "sites":[{"listener":"edge","site":"home"}],
            "options":{"group":"new"}
        }))?;
        assert!(matches!(
            update_sites(&mut file, batch),
            Err(routes::Failure::Api(StatusCode::CONFLICT, _))
        ));
        assert_eq!(file, before);
        Ok(())
    }

    #[tokio::test]
    async fn concurrent_web_save_preserves_newer_configuration() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        let state = Arc::new(WebAdmin {
            store: store.clone(),
            workers: Arc::new(Semaphore::new(1)),
            preview_key: None,
            guarded: None,
        });
        store.save(CONFIG, &FileConfig::default())?;
        let (started, loaded) = tokio::sync::oneshot::channel();
        let (continue_change, continue_wait) = std::sync::mpsc::channel();
        let transaction = tokio::spawn(change_config(state, move |config| {
            let _ = started.send(());
            if continue_wait.recv().is_err() {
                return Err(routes::Failure::Api(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "test cancelled",
                ));
            }
            config.settings.response_header_timeout_ms = 21_000;
            Ok((Json(true), true))
        }));
        loaded.await?;
        let mut concurrent = FileConfig::default();
        concurrent.settings.response_header_timeout_ms = 42_000;
        store.save(CONFIG, &concurrent)?;
        continue_change.send(())?;
        assert_eq!(transaction.await?.status(), StatusCode::CONFLICT);
        assert_eq!(store.load::<FileConfig>(CONFIG)?, Loaded::Found(concurrent));
        Ok(())
    }
}
