//! Navigation panel store (`ArcSwap<Vec<Panel>>`), Axum management API routes
//! (WP-29 §4), and the runtime `serve_panel` handler for `SiteType::Panel`.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

use arc_swap::ArcSwap;
use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Path, rejection::PathRejection},
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use http_body_util::Full;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::Mutex;

use super::import::{
    ImportError, ImportReport, build_auto_sites, import_auto_sites, import_html_bookmarks,
    import_sunpanel_bytes,
};
use super::model::{BUILTIN_ICONS, Panel, PanelIcon, PanelLink, limits};
use super::render::{
    FaviconCandidate, PANEL_CSP, PanelLang, RenderCtx, extract_favicon_candidates_from_html,
    generate_favicon_from_icon, is_lan_ip, no_stun, render_disabled_html, render_html,
    render_not_found_html,
};
use super::validate::{is_valid_key, normalize_panel, validate_panel, validate_panels};
use crate::web::identity::Visitor;
use crate::web::model::Listener;
use crate::web::site::redirect::StunPart;
use crate::web::validate::Problem;

/// Persistence callback writing the full normalized panel list.
pub type PanelPersistFn = Arc<dyn Fn(&[Panel]) -> anyhow::Result<()> + Send + Sync>;

/// Reference-check hook (`before_remove`): given a panel key, returns human-readable
/// descriptions of any sites referencing that panel.
pub type SiteRefsFn = Arc<dyn Fn(&str) -> Vec<String> + Send + Sync>;

/// Provider returning current web service listeners for `auto_sites` discovery.
pub type ListenersProviderFn = Arc<dyn Fn() -> Vec<Listener> + Send + Sync>;

/// STUN address lookup callback used during runtime panel rendering.
pub type StunLookupFn = dyn Fn(&str, StunPart) -> Option<String> + Send + Sync;

/// Thread-safe navigation panel store with lock-free hot-path reads via
/// [`ArcSwap`] and serialized atomic mutations.
pub struct PanelStore {
    panels: ArcSwap<Vec<Panel>>,
    write_lock: Mutex<()>,
    persist: PanelPersistFn,
    on_restart: Arc<dyn Fn() + Send + Sync>,
    site_refs: SiteRefsFn,
    listeners_provider: ListenersProviderFn,
    generation_links: Option<Vec<PanelLink>>,
}

impl PanelStore {
    /// Creates an in-memory store with no-op hooks (ideal for tests and defaults).
    pub fn new(initial: Vec<Panel>) -> Self {
        let normalized: Vec<Panel> = initial.into_iter().map(normalize_panel).collect();
        Self {
            panels: ArcSwap::from_pointee(normalized),
            write_lock: Mutex::new(()),
            persist: Arc::new(|_| Ok(())),
            on_restart: Arc::new(|| {}),
            site_refs: Arc::new(|_| Vec::new()),
            listeners_provider: Arc::new(Vec::new),
            generation_links: None,
        }
    }

    /// Configures a persistence callback invoked before publishing any mutation.
    pub fn with_persist(mut self, persist: PanelPersistFn) -> Self {
        self.persist = persist;
        self
    }

    /// Configures the serving-change / restart callback.
    ///
    /// Per WP-29 §3.3 & §6, metadata-only operations (`panels-order` and
    /// `panels-group`) persist and publish the snapshot WITHOUT calling this hook.
    pub fn with_on_restart(mut self, on_restart: Arc<dyn Fn() + Send + Sync>) -> Self {
        self.on_restart = on_restart;
        self
    }

    /// Configures the `before_remove` hook checking site references to a panel key.
    pub fn with_site_refs(mut self, site_refs: SiteRefsFn) -> Self {
        self.site_refs = site_refs;
        self
    }

    /// Configures a listeners provider used by `auto_sites` rendering and import.
    pub fn with_listeners_provider(mut self, provider: ListenersProviderFn) -> Self {
        self.listeners_provider = provider;
        self
    }

    pub(crate) fn with_generation_links(mut self, listeners: &[Listener]) -> Self {
        if self.panels.load().iter().any(|panel| panel.auto_sites) {
            self.generation_links = Some(build_auto_sites(listeners));
        }
        self
    }

    /// Lock-free snapshot read for the hot request path.
    pub fn snapshot(&self) -> Arc<Vec<Panel>> {
        self.panels.load_full()
    }

    /// Looks up one panel by key from the current lock-free snapshot.
    pub fn get(&self, key: &str) -> Option<Panel> {
        self.panels
            .load()
            .iter()
            .find(|panel| panel.key == key)
            .cloned()
    }

    /// Returns auto-discovered site links from the configured listeners provider.
    pub fn auto_site_links(&self) -> Vec<super::model::PanelLink> {
        let listeners = (self.listeners_provider)();
        build_auto_sites(&listeners)
    }

    /// Atomically normalizes, validates, persists, and swaps the entire panel list.
    pub async fn replace_all(&self, panels: Vec<Panel>) -> Result<(), Vec<Problem>> {
        let _guard = self.write_lock.lock().await;
        let normalized: Vec<Panel> = panels.into_iter().map(normalize_panel).collect();
        let problems = validate_panels(&normalized);
        if !problems.is_empty() {
            return Err(problems);
        }
        let persist = self.persist.clone();
        let saved = normalized.clone();
        if let Ok(Err(err)) = tokio::task::spawn_blocking(move || persist(&saved)).await {
            tracing::warn!(%err, "persisting panels failed");
        }
        self.panels.store(Arc::new(normalized));
        (self.on_restart)();
        Ok(())
    }
}

/// Request metadata passed to [`serve_panel`] for `SiteType::Panel` requests.
pub struct PanelServeRequest<'a> {
    pub method: &'a Method,
    pub uri: &'a Uri,
    pub headers: &'a HeaderMap,
    pub host: &'a str,
    pub port: u16,
    pub client_ip: IpAddr,
    pub remote_ip: Option<IpAddr>,
    pub authed: bool,
    pub identity: &'a Visitor,
    pub wildcard_capture: Option<&'a str>,
    pub stun_lookup: Option<&'a StunLookupFn>,
}

/// Serves a `SiteType::Panel` HTTP request against `store` (WP-29 §3.3).
///
/// - Missing panel key → `404 Not Found` HTML notice with [`PANEL_CSP`].
/// - Disabled panel (`enable == false`) → `503 Service Unavailable` HTML notice
///   stating the panel is disabled, with [`PANEL_CSP`].
/// - Enabled panel → `200 OK` server-rendered HTML with LAN detection,
///   server-side auth/group filtering, language negotiation, and [`PANEL_CSP`].
/// - `HEAD` requests return headers with an empty body.
pub fn serve_panel(store: &PanelStore, panel_key: &str, req: &PanelServeRequest<'_>) -> Response {
    serve_panel_body(store, panel_key, req).map(Body::new)
}

pub(crate) fn serve_panel_body(
    store: &PanelStore,
    panel_key: &str,
    req: &PanelServeRequest<'_>,
) -> Response<Full<Bytes>> {
    let query_lang = query_param(req.uri, "lang");
    let accept_lang = req
        .headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok());
    let lang = PanelLang::from_query_or_header(query_lang.as_deref(), accept_lang);
    let is_head = req.method == Method::HEAD;

    let panels = store.panels.load();
    let Some(panel) = panels.iter().find(|panel| panel.key == panel_key) else {
        let html = render_not_found_html(panel_key, lang);
        return panel_response(StatusCode::NOT_FOUND, html, is_head);
    };

    if !panel.enable {
        let html = render_disabled_html(panel, lang);
        return panel_response(StatusCode::SERVICE_UNAVAILABLE, html, is_head);
    }

    let visitor_lan = is_lan_ip(req.client_ip, &panel.lan_cidrs);
    let dynamic_links;
    let auto_links = if !panel.auto_sites {
        &[]
    } else if let Some(links) = &store.generation_links {
        links.as_slice()
    } else {
        dynamic_links = store.auto_site_links();
        dynamic_links.as_slice()
    };

    let stun_cb: &dyn Fn(&str, StunPart) -> Option<String> = match req.stun_lookup {
        Some(f) => f,
        None => &no_stun,
    };

    let ctx = RenderCtx {
        panel,
        visitor_lan,
        authed: req.authed,
        identity: req.identity,
        lang: lang.code(),
        host: req.host,
        port: req.port,
        path: req.uri.path(),
        args: req.uri.query().unwrap_or(""),
        client_ip: Some(req.client_ip),
        remote_ip: req.remote_ip.or(Some(req.client_ip)),
        wildcard_capture: req.wildcard_capture,
        auto_links,
        stun_lookup: stun_cb,
    };

    let html = render_html(&ctx);
    panel_response(StatusCode::OK, html, is_head)
}

/// Mounts all WP-29 panel management routes under `/api/webservice/panels*`.
pub fn mount_panel_routes(router: Router, store: Arc<PanelStore>) -> Router {
    let s_list = store.clone();
    let s_create = store.clone();
    let s_get = store.clone();
    let s_update = store.clone();
    let s_delete = store.clone();
    let s_copy = store.clone();
    let s_enable = store.clone();
    let s_order = store.clone();
    let s_batch_enable = store.clone();
    let s_batch_group = store.clone();
    let s_batch_delete = store.clone();
    let s_preview_unsaved = store.clone();
    let s_preview_key = store.clone();
    let s_sunpanel = store.clone();
    let s_import = store;

    let panel_body_limit = DefaultBodyLimit::max(limits::MAX_PANEL_BODY_BYTES);
    let upload_body_limit = DefaultBodyLimit::max(limits::MAX_SUNPANEL_UPLOAD_BYTES);

    router
        .route(
            "/api/webservice/panels",
            get(move || async move { panels_list(s_list).await })
                .post(move |body: Bytes| async move { panels_create(s_create, body).await })
                .layer(panel_body_limit),
        )
        .route("/api/webservice/panels/icons", get(panels_icons))
        .route(
            "/api/webservice/panels/favicon",
            post(panels_favicon).layer(panel_body_limit),
        )
        .route(
            "/api/webservice/panels/preview",
            post(
                move |uri: Uri, headers: HeaderMap, body: Bytes| async move {
                    panels_preview_unsaved(s_preview_unsaved, uri, headers, body).await
                },
            )
            .layer(panel_body_limit),
        )
        .route(
            "/api/webservice/panels/sunpanel",
            post(move |uri: Uri, body: Bytes| async move {
                panels_import_sunpanel(s_sunpanel, uri, body).await
            })
            .layer(upload_body_limit),
        )
        .route(
            "/api/webservice/panels/import",
            post(move |uri: Uri, body: Bytes| async move {
                panels_import_unified(s_import, uri, body).await
            })
            .layer(upload_body_limit),
        )
        .route(
            "/api/webservice/panels/{key}",
            get(
                move |path: Result<Path<String>, PathRejection>| async move {
                    panels_get(s_get, path).await
                },
            )
            .put(
                move |path: Result<Path<String>, PathRejection>, body: Bytes| async move {
                    panels_update(s_update, path, body).await
                },
            )
            .delete(
                move |path: Result<Path<String>, PathRejection>| async move {
                    panels_delete(s_delete, path).await
                },
            )
            .layer(panel_body_limit),
        )
        .route(
            "/api/webservice/panels/{key}/copy",
            post(
                move |path: Result<Path<String>, PathRejection>, body: Bytes| async move {
                    panels_copy(s_copy, path, body).await
                },
            )
            .layer(panel_body_limit),
        )
        .route(
            "/api/webservice/panels/{key}/enable",
            put(
                move |path: Result<Path<String>, PathRejection>, body: Bytes| async move {
                    panels_enable(s_enable, path, body).await
                },
            ),
        )
        .route(
            "/api/webservice/panels/{key}/preview",
            post(
                move |path: Result<Path<String>, PathRejection>,
                      uri: Uri,
                      headers: HeaderMap,
                      body: Bytes| async move {
                    panels_preview_by_key(s_preview_key, path, uri, headers, body).await
                },
            )
            .layer(panel_body_limit),
        )
        .route(
            "/api/webservice/panels-order",
            put(move |body: Bytes| async move { panels_order(s_order, body).await }),
        )
        .route(
            "/api/webservice/panels-enable",
            put(move |body: Bytes| async move { panels_batch_enable(s_batch_enable, body).await }),
        )
        .route(
            "/api/webservice/panels-group",
            put(move |body: Bytes| async move { panels_batch_group(s_batch_group, body).await }),
        )
        .route(
            "/api/webservice/panels-delete",
            post(move |body: Bytes| async move { panels_batch_delete(s_batch_delete, body).await }),
        )
}

// ---------------------------------------------------------------------------
// Internal helpers & error formatting
// ---------------------------------------------------------------------------

enum Failure {
    Api(StatusCode, String),
    Problems(Vec<Problem>),
    Referenced { key: String, refs: Vec<String> },
}

impl From<Failure> for Response {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Api(status, message) => json_response(status, json!({ "error": message })),
            Failure::Problems(problems) => json_response(
                StatusCode::BAD_REQUEST,
                json!({
                    "error": "invalid panel configuration",
                    "problems": problems
                        .iter()
                        .map(|p| json!({ "field": p.field, "reason": p.reason }))
                        .collect::<Vec<_>>(),
                }),
            ),
            Failure::Referenced { key, refs } => json_response(
                StatusCode::CONFLICT,
                json!({
                    "error": format!(
                        "panel '{key}' is referenced by site(s): {}",
                        refs.join(", ")
                    ),
                    "references": refs,
                }),
            ),
        }
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        self.into()
    }
}

fn json_response(status: StatusCode, value: impl Serialize) -> Response {
    let mut resp = (status, Json(value)).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn html_response(status: StatusCode, html: String, is_head: bool) -> Response {
    panel_response(status, html, is_head).map(Body::new)
}

fn panel_response(status: StatusCode, html: String, is_head: bool) -> Response<Full<Bytes>> {
    let len = html.len();
    let mut resp = Response::new(Full::new(if is_head { Bytes::new() } else { html.into() }));
    *resp.status_mut() = status;
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(PANEL_CSP),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    resp
}

type Change<T> = Result<(T, bool, bool), Failure>;

/// Serializes writes, applies `change` to a cloned candidate list, persists
/// before publishing into `ArcSwap`, and fires `on_restart` only when
/// `needs_restart` is true.
#[allow(clippy::result_large_err)]
async fn mutate<T>(
    store: &PanelStore,
    change: impl FnOnce(&mut Vec<Panel>) -> Change<T>,
) -> Result<T, Response> {
    let _guard = store.write_lock.lock().await;
    let mut candidate = (**store.panels.load()).clone();
    let (value, changed, needs_restart) = change(&mut candidate).map_err(Response::from)?;
    if changed {
        let persist = store.persist.clone();
        let saved = candidate.clone();
        tokio::task::spawn_blocking(move || persist(&saved))
            .await
            .map_err(|_| internal_error())?
            .map_err(|err| {
                tracing::warn!(%err, "persisting panels failed");
                internal_error()
            })?;
        store.panels.store(Arc::new(candidate));
        if needs_restart {
            (store.on_restart)();
        }
    }
    Ok(value)
}

fn internal_error() -> Response {
    Failure::Api(
        StatusCode::INTERNAL_SERVER_ERROR,
        "panel storage operation failed".to_owned(),
    )
    .into_response()
}

fn decode_error() -> Response {
    Failure::Api(StatusCode::BAD_REQUEST, "invalid JSON body".to_owned()).into_response()
}

fn settle(panels: &mut [Panel]) -> Result<(), Failure> {
    for panel in panels.iter_mut() {
        *panel = normalize_panel(std::mem::take(panel));
    }
    let problems = validate_panels(panels);
    if problems.is_empty() {
        Ok(())
    } else {
        Err(Failure::Problems(problems))
    }
}

fn item_key(path: Result<Path<String>, PathRejection>) -> Result<String, Failure> {
    match path {
        Ok(Path(key)) if is_valid_key(&key) => Ok(key),
        _ => Err(Failure::Api(
            StatusCode::BAD_REQUEST,
            "invalid panel key".to_owned(),
        )),
    }
}

fn batch_keys(mut keys: Vec<String>) -> Result<Vec<String>, Failure> {
    if keys.is_empty()
        || keys.len() > limits::MAX_BATCH_KEYS
        || !keys.iter().all(|k| is_valid_key(k))
    {
        return Err(Failure::Api(
            StatusCode::BAD_REQUEST,
            format!(
                "expected between 1 and {} valid panel keys",
                limits::MAX_BATCH_KEYS
            ),
        ));
    }
    let mut seen = HashSet::with_capacity(keys.len());
    keys.retain(|k| seen.insert(k.clone()));
    Ok(keys)
}

fn locate(panels: &[Panel], key: &str) -> Result<usize, Failure> {
    panels
        .iter()
        .position(|p| p.key == key)
        .ok_or_else(|| Failure::Api(StatusCode::NOT_FOUND, "panel not found".to_owned()))
}

fn find_indices(panels: &[Panel], keys: &[String]) -> Option<Vec<usize>> {
    let mut slots: HashMap<&str, usize> = keys
        .iter()
        .enumerate()
        .map(|(slot, key)| (key.as_str(), slot))
        .collect();
    if slots.len() != keys.len() {
        return None;
    }
    let mut indices = vec![0; keys.len()];
    for (idx, panel) in panels.iter().enumerate() {
        if let Some(slot) = slots.remove(panel.key.as_str()) {
            indices[slot] = idx;
            if slots.is_empty() {
                break;
            }
        }
    }
    slots.is_empty().then_some(indices)
}

fn random_key(panels: &[Panel]) -> Result<String, Failure> {
    use aws_lc_rs::rand::SecureRandom;

    let rng = aws_lc_rs::rand::SystemRandom::new();
    for _ in 0..8 {
        let mut bytes = [0u8; 8];
        if rng.fill(&mut bytes[2..]).is_err() {
            continue;
        }
        let key = format!("{:012x}", u64::from_be_bytes(bytes));
        if !panels.iter().any(|p| p.key == key) {
            return Ok(key);
        }
    }
    Err(Failure::Api(
        StatusCode::INTERNAL_SERVER_ERROR,
        "unable to generate unique panel key".to_owned(),
    ))
}

/// Parses a single percent-decoded query parameter from an Axum [`Uri`].
pub fn query_param(uri: &Uri, name: &str) -> Option<String> {
    let query = uri.query()?;
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let decoded_key = percent_encoding::percent_decode_str(k).decode_utf8_lossy();
        if decoded_key == name {
            return Some(
                percent_encoding::percent_decode_str(v)
                    .decode_utf8_lossy()
                    .into_owned(),
            );
        }
    }
    None
}

fn parse_bool_query(uri: &Uri, name: &str) -> bool {
    query_param(uri, name)
        .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
        .unwrap_or(false)
}

// ---------------------------------------------------------------------------
// Route handlers
// ---------------------------------------------------------------------------

async fn panels_list(store: Arc<PanelStore>) -> Response {
    let panels = store.snapshot();
    json_response(StatusCode::OK, &*panels)
}

async fn panels_get(store: Arc<PanelStore>, path: Result<Path<String>, PathRejection>) -> Response {
    let key = match item_key(path) {
        Ok(k) => k,
        Err(err) => return err.into_response(),
    };
    match store.get(&key) {
        Some(panel) => json_response(StatusCode::OK, panel),
        None => Failure::Api(StatusCode::NOT_FOUND, "panel not found".to_owned()).into_response(),
    }
}

async fn panels_create(store: Arc<PanelStore>, body: Bytes) -> Response {
    let Ok(panel) = serde_json::from_slice::<Panel>(&body) else {
        return decode_error();
    };
    match mutate(&store, move |panels| {
        let mut panel = panel;
        if !is_valid_key(&panel.key) || panels.iter().any(|p| p.key == panel.key) {
            panel.key = random_key(panels)?;
        }
        panels.push(panel);
        settle(panels)?;
        let created = panels.last().cloned().expect("just pushed");
        Ok((json_response(StatusCode::OK, created), true, true))
    })
    .await
    {
        Ok(resp) => resp,
        Err(resp) => resp,
    }
}

async fn panels_update(
    store: Arc<PanelStore>,
    path: Result<Path<String>, PathRejection>,
    body: Bytes,
) -> Response {
    let Ok(mut panel) = serde_json::from_slice::<Panel>(&body) else {
        return decode_error();
    };
    let key = match item_key(path) {
        Ok(k) => k,
        Err(err) => return err.into_response(),
    };
    match mutate(&store, move |panels| {
        let idx = locate(panels, &key)?;
        panel.key = key;
        panels[idx] = panel;
        settle(panels)?;
        let updated = panels[idx].clone();
        Ok((json_response(StatusCode::OK, updated), true, true))
    })
    .await
    {
        Ok(resp) => resp,
        Err(resp) => resp,
    }
}

async fn panels_copy(
    store: Arc<PanelStore>,
    path: Result<Path<String>, PathRejection>,
    body: Bytes,
) -> Response {
    let source_key = match item_key(path) {
        Ok(k) => k,
        Err(err) => return err.into_response(),
    };
    let override_panel = if body.is_empty() {
        None
    } else {
        match serde_json::from_slice::<Panel>(&body) {
            Ok(p) => Some(p),
            Err(_) => return decode_error(),
        }
    };

    match mutate(&store, move |panels| {
        let idx = locate(panels, &source_key)?;
        let mut copied = match override_panel {
            Some(p) => p,
            None => {
                let mut cloned = panels[idx].clone();
                let copy_name = format!("{} (copy)", cloned.name);
                cloned.name = copy_name.chars().take(limits::MAX_NAME_CHARS).collect();
                cloned
            }
        };
        // WP-29 §3.3: copying clears system-maintained favicon so it regenerates.
        copied.favicon = None;
        copied.key = random_key(panels)?;
        panels.insert(idx + 1, copied);
        settle(panels)?;
        let created = panels[idx + 1].clone();
        Ok((json_response(StatusCode::OK, created), true, true))
    })
    .await
    {
        Ok(resp) => resp,
        Err(resp) => resp,
    }
}

async fn panels_delete(
    store: Arc<PanelStore>,
    path: Result<Path<String>, PathRejection>,
) -> Response {
    let key = match item_key(path) {
        Ok(k) => k,
        Err(err) => return err.into_response(),
    };
    let site_refs = store.site_refs.clone();
    match mutate(&store, move |panels| {
        let idx = locate(panels, &key)?;
        let refs = site_refs(&key);
        if !refs.is_empty() {
            return Err(Failure::Referenced { key, refs });
        }
        panels.remove(idx);
        Ok((
            json_response(StatusCode::OK, json!({ "removed": 1 })),
            true,
            true,
        ))
    })
    .await
    {
        Ok(resp) => resp,
        Err(resp) => resp,
    }
}

async fn panels_enable(
    store: Arc<PanelStore>,
    path: Result<Path<String>, PathRejection>,
    body: Bytes,
) -> Response {
    let Ok(EnableBody { enable }) = serde_json::from_slice::<EnableBody>(&body) else {
        return decode_error();
    };
    let key = match item_key(path) {
        Ok(k) => k,
        Err(err) => return err.into_response(),
    };
    match mutate(&store, move |panels| {
        let idx = locate(panels, &key)?;
        let changed = panels[idx].enable != enable;
        panels[idx].enable = enable;
        Ok((
            json_response(StatusCode::OK, json!({ "ok": true })),
            changed,
            changed,
        ))
    })
    .await
    {
        Ok(resp) => resp,
        Err(resp) => resp,
    }
}

async fn panels_order(store: Arc<PanelStore>, body: Bytes) -> Response {
    let Ok(KeysBody { keys }) = serde_json::from_slice::<KeysBody>(&body) else {
        return decode_error();
    };
    match mutate(&store, move |panels| {
        if keys.len() != panels.len() {
            return Err(Failure::Api(
                StatusCode::BAD_REQUEST,
                "order must include every panel once".to_owned(),
            ));
        }
        let Some(indices) = find_indices(panels, &keys) else {
            return Err(Failure::Api(
                StatusCode::BAD_REQUEST,
                "order contains an unknown or duplicate panel key".to_owned(),
            ));
        };
        let unchanged = indices.iter().enumerate().all(|(i, &old)| i == old);
        if unchanged {
            return Ok((
                json_response(StatusCode::OK, json!({ "ok": true })),
                false,
                false,
            ));
        }
        let reordered: Vec<Panel> = indices.into_iter().map(|i| panels[i].clone()).collect();
        *panels = reordered;
        // WP-29 §3.3 & §6: reordering NEVER triggers a restart.
        Ok((
            json_response(StatusCode::OK, json!({ "ok": true })),
            true,
            false,
        ))
    })
    .await
    {
        Ok(resp) => resp,
        Err(resp) => resp,
    }
}

async fn panels_batch_enable(store: Arc<PanelStore>, body: Bytes) -> Response {
    let Ok(BatchEnableBody { keys, enable }) = serde_json::from_slice::<BatchEnableBody>(&body)
    else {
        return decode_error();
    };
    let keys = match batch_keys(keys) {
        Ok(k) => k,
        Err(err) => return err.into_response(),
    };
    match mutate(&store, move |panels| {
        let indices = find_indices(panels, &keys)
            .ok_or_else(|| Failure::Api(StatusCode::NOT_FOUND, "panel not found".to_owned()))?;
        let mut changed = 0usize;
        for idx in indices {
            if panels[idx].enable != enable {
                panels[idx].enable = enable;
                changed += 1;
            }
        }
        Ok((
            json_response(StatusCode::OK, json!({ "changed": changed })),
            changed > 0,
            changed > 0,
        ))
    })
    .await
    {
        Ok(resp) => resp,
        Err(resp) => resp,
    }
}

async fn panels_batch_group(store: Arc<PanelStore>, body: Bytes) -> Response {
    let Ok(BatchGroupBody { keys, group }) = serde_json::from_slice::<BatchGroupBody>(&body) else {
        return decode_error();
    };
    let keys = match batch_keys(keys) {
        Ok(k) => k,
        Err(err) => return err.into_response(),
    };
    let trimmed_group = group.trim().to_owned();
    if trimmed_group.chars().count() > limits::MAX_GROUP_CHARS {
        return Failure::Api(
            StatusCode::BAD_REQUEST,
            format!(
                "group exceeds maximum {} characters",
                limits::MAX_GROUP_CHARS
            ),
        )
        .into_response();
    }
    match mutate(&store, move |panels| {
        let indices = find_indices(panels, &keys)
            .ok_or_else(|| Failure::Api(StatusCode::NOT_FOUND, "panel not found".to_owned()))?;
        let mut changed = 0usize;
        for idx in indices {
            if panels[idx].group != trimmed_group {
                panels[idx].group = trimmed_group.clone();
                changed += 1;
            }
        }
        // WP-29 §3.3 & §6: changing group NEVER triggers a restart.
        Ok((
            json_response(StatusCode::OK, json!({ "changed": changed })),
            changed > 0,
            false,
        ))
    })
    .await
    {
        Ok(resp) => resp,
        Err(resp) => resp,
    }
}

async fn panels_batch_delete(store: Arc<PanelStore>, body: Bytes) -> Response {
    let Ok(KeysBody { keys }) = serde_json::from_slice::<KeysBody>(&body) else {
        return decode_error();
    };
    let keys = match batch_keys(keys) {
        Ok(k) => k,
        Err(err) => return err.into_response(),
    };
    let site_refs = store.site_refs.clone();
    match mutate(&store, move |panels| {
        find_indices(panels, &keys)
            .ok_or_else(|| Failure::Api(StatusCode::NOT_FOUND, "panel not found".to_owned()))?;
        for key in &keys {
            let refs = site_refs(key);
            if !refs.is_empty() {
                return Err(Failure::Referenced {
                    key: key.clone(),
                    refs,
                });
            }
        }
        let drop_set: HashSet<&str> = keys.iter().map(String::as_str).collect();
        panels.retain(|p| !drop_set.contains(p.key.as_str()));
        let count = keys.len();
        Ok((
            json_response(StatusCode::OK, json!({ "removed": count })),
            true,
            true,
        ))
    })
    .await
    {
        Ok(resp) => resp,
        Err(resp) => resp,
    }
}

async fn panels_icons() -> Response {
    json_response(StatusCode::OK, BUILTIN_ICONS)
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
struct FaviconRequest {
    icon: String,
    title: String,
    bg_color: String,
    html: String,
    base_url: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FaviconResponse {
    favicon: PanelIcon,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    candidates: Vec<FaviconCandidate>,
}

async fn panels_favicon(body: Bytes) -> Response {
    let Ok(req) = serde_json::from_slice::<FaviconRequest>(&body) else {
        return decode_error();
    };
    if req.html.len() > limits::MAX_FAVICON_HTML_BYTES {
        return Failure::Api(
            StatusCode::BAD_REQUEST,
            format!(
                "HTML payload exceeds maximum {} bytes",
                limits::MAX_FAVICON_HTML_BYTES
            ),
        )
        .into_response();
    }
    let candidates = if !req.html.trim().is_empty() && !req.base_url.trim().is_empty() {
        extract_favicon_candidates_from_html(&req.html, &req.base_url)
    } else {
        Vec::new()
    };
    let favicon = generate_favicon_from_icon(&req.icon, &req.title, &req.bg_color);
    json_response(
        StatusCode::OK,
        FaviconResponse {
            favicon,
            candidates,
        },
    )
}

async fn panels_preview_unsaved(
    store: Arc<PanelStore>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Ok(panel) = serde_json::from_slice::<Panel>(&body) else {
        return decode_error();
    };
    render_preview_response(&store, panel, &uri, &headers)
}

async fn panels_preview_by_key(
    store: Arc<PanelStore>,
    path: Result<Path<String>, PathRejection>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let key = match item_key(path) {
        Ok(k) => k,
        Err(err) => return err.into_response(),
    };
    let Some(stored) = store.get(&key) else {
        return Failure::Api(StatusCode::NOT_FOUND, "panel not found".to_owned()).into_response();
    };
    let panel = if body.is_empty() {
        stored
    } else {
        match serde_json::from_slice::<Panel>(&body) {
            Ok(p) => p,
            Err(_) => return decode_error(),
        }
    };
    render_preview_response(&store, panel, &uri, &headers)
}

fn render_preview_response(
    store: &PanelStore,
    raw_panel: Panel,
    uri: &Uri,
    headers: &HeaderMap,
) -> Response {
    let panel = normalize_panel(raw_panel);
    let problems = validate_panel(&panel);
    if !problems.is_empty() {
        return Failure::Problems(problems).into_response();
    }

    let query_lang = query_param(uri, "lang");
    let accept_lang = headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok());
    let lang = PanelLang::from_query_or_header(query_lang.as_deref(), accept_lang);
    let visitor_lan = parse_bool_query(uri, "lan");
    let authed = parse_bool_query(uri, "authed");

    let mut identity = Visitor::default();
    if authed {
        identity.user = query_param(uri, "user").unwrap_or_else(|| "preview".to_owned());
        if let Some(groups) = query_param(uri, "groups") {
            identity.groups = groups
                .split(',')
                .map(|g| g.trim().to_owned())
                .filter(|g| !g.is_empty())
                .collect();
        }
    }

    let auto_links = if panel.auto_sites {
        store.auto_site_links()
    } else {
        Vec::new()
    };

    let ctx = RenderCtx {
        panel: &panel,
        visitor_lan,
        authed,
        identity: &identity,
        lang: lang.code(),
        host: "preview.local",
        port: 443,
        path: "/",
        args: "",
        client_ip: None,
        remote_ip: None,
        wildcard_capture: None,
        auto_links: &auto_links,
        stun_lookup: &no_stun,
    };

    let html = render_html(&ctx);
    html_response(StatusCode::OK, html, false)
}

async fn panels_import_sunpanel(store: Arc<PanelStore>, uri: Uri, body: Bytes) -> Response {
    let filename = query_param(&uri, "filename");
    let report = match import_sunpanel_bytes(&body, filename.as_deref()) {
        Ok(report) => report,
        Err(err) => return import_error_response(err),
    };
    persist_imported_report(&store, report).await
}

async fn panels_import_unified(store: Arc<PanelStore>, uri: Uri, body: Bytes) -> Response {
    let format = query_param(&uri, "format")
        .unwrap_or_else(|| "sunpanel".to_owned())
        .to_ascii_lowercase();
    let name = query_param(&uri, "name").unwrap_or_default();

    let report = match format.as_str() {
        "sunpanel" => {
            let filename = query_param(&uri, "filename");
            match import_sunpanel_bytes(&body, filename.as_deref()) {
                Ok(r) => r,
                Err(err) => return import_error_response(err),
            }
        }
        "bookmarks" | "html" => {
            let Ok(html) = std::str::from_utf8(&body) else {
                return Failure::Api(
                    StatusCode::BAD_REQUEST,
                    "HTML bookmarks payload must be valid UTF-8".to_owned(),
                )
                .into_response();
            };
            match import_html_bookmarks(html, &name) {
                Ok(r) => r,
                Err(err) => return import_error_response(err),
            }
        }
        "auto-sites" | "sites" => {
            let listeners = (store.listeners_provider)();
            import_auto_sites(&listeners, &name)
        }
        other => {
            return Failure::Api(
                StatusCode::BAD_REQUEST,
                format!("unsupported import format '{other}'"),
            )
            .into_response();
        }
    };

    persist_imported_report(&store, report).await
}

async fn persist_imported_report(store: &PanelStore, mut report: ImportReport) -> Response {
    match mutate(store, move |panels| {
        report.panel.key = random_key(panels)?;
        report.panel.enable = false;
        panels.push(report.panel.clone());
        settle(panels)?;
        report.panel = panels.last().cloned().expect("just pushed");
        Ok((json_response(StatusCode::OK, report), true, false))
    })
    .await
    {
        Ok(resp) => resp,
        Err(resp) => resp,
    }
}

fn import_error_response(err: ImportError) -> Response {
    let status = match err {
        ImportError::PayloadTooLarge { .. } | ImportError::JsonTooLarge { .. } => {
            StatusCode::PAYLOAD_TOO_LARGE
        }
        _ => StatusCode::BAD_REQUEST,
    };
    Failure::Api(status, err.to_string()).into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeysBody {
    keys: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnableBody {
    enable: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchEnableBody {
    keys: Vec<String>,
    enable: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchGroupBody {
    keys: Vec<String>,
    group: String,
}
