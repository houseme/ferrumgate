//! WP-26 management API: subscription IP list and share link CRUD,
//! persisting through webservice.json (same 0600-free JSON shape as the
//! cert collection; the management router owns authentication).
#![allow(dead_code)]

use std::path::PathBuf;

use axum::body::Bytes;
use axum::extract::Path;
use hyper::{StatusCode, header::CONTENT_TYPE};
use serde_json::{Value, json};

use crate::web::model::{IpListSite, Settings, ShareLinkSite};

pub struct AccessAdminState {
    pub config_dir: PathBuf,
    /// WP-26 ipLists: the gateway's live subscription registry — the
    /// manual refresh stores into it so the data plane sees the result
    /// immediately (None in tests: a throwaway registry is used).
    pub list_registry: Option<std::sync::Arc<fg_net::ip_list::Registry>>,
}

fn read_config(dir: &std::path::Path) -> crate::web::model::FileConfig {
    let path = dir.join("webservice.json");
    match std::fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
        Err(_) => Default::default(),
    }
}

fn read_settings(dir: &std::path::Path) -> Settings {
    let path = dir.join("webservice.json");
    match std::fs::read(&path) {
        Ok(bytes) => serde_json::from_slice::<crate::web::model::FileConfig>(&bytes)
            .map(|config| config.settings)
            .unwrap_or_default(),
        Err(_) => Settings::default(),
    }
}

fn persist_config(
    dir: &std::path::Path,
    config: &crate::web::model::FileConfig,
) -> Result<(), String> {
    let path = dir.join("webservice.json");
    let bytes = serde_json::to_string_pretty(config).map_err(|error| error.to_string())?;
    let temp = path.with_extension("json.tmp");
    std::fs::write(&temp, bytes).map_err(|error| error.to_string())?;
    std::fs::rename(&temp, &path).map_err(|error| error.to_string())
}

pub(crate) fn reply(status: StatusCode, body: Value) -> hyper::Response<axum::body::Body> {
    let mut response = hyper::Response::new(axum::body::Body::from(body.to_string()));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, "application/json".parse().expect("static"));
    response
}

pub(crate) fn error(status: StatusCode, message: &str) -> hyper::Response<axum::body::Body> {
    reply(status, json!({ "error": message }))
}

fn token() -> String {
    let mut bytes = [0u8; 12];
    let _ = getrandom::fill(&mut bytes);
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub async fn lists_all(
    state: std::sync::Arc<AccessAdminState>,
) -> hyper::Response<axum::body::Body> {
    let settings = read_settings(&state.config_dir);
    reply(
        StatusCode::OK,
        serde_json::to_value(&settings.ip_lists).unwrap_or_else(|_| json!([])),
    )
}

pub async fn lists_create(
    state: std::sync::Arc<AccessAdminState>,
    body: Bytes,
) -> hyper::Response<axum::body::Body> {
    let Ok(mut entry) = serde_json::from_slice::<IpListSite>(&body) else {
        return error(StatusCode::BAD_REQUEST, "订阅列表格式无效");
    };
    if entry.key.is_empty() {
        entry.key = token();
    }
    let mut config = read_config(&state.config_dir);
    if config
        .settings
        .ip_lists
        .iter()
        .any(|list| list.key == entry.key)
    {
        return error(StatusCode::CONFLICT, "订阅列表 key 已存在");
    }
    config.settings.ip_lists.push(entry);
    match persist_config(&state.config_dir, &config) {
        Ok(()) => reply(StatusCode::CREATED, json!({"ok": true})),
        Err(text) => error(StatusCode::INTERNAL_SERVER_ERROR, &text),
    }
}

pub async fn lists_replace(
    state: std::sync::Arc<AccessAdminState>,
    path: Path<String>,
    body: Bytes,
) -> hyper::Response<axum::body::Body> {
    let Ok(entry) = serde_json::from_slice::<IpListSite>(&body) else {
        return error(StatusCode::BAD_REQUEST, "订阅列表格式无效");
    };
    let mut config = read_config(&state.config_dir);
    let Some(existing) = config
        .settings
        .ip_lists
        .iter_mut()
        .find(|list| list.key == path.as_str())
    else {
        return error(StatusCode::NOT_FOUND, "订阅列表不存在");
    };
    existing.name = entry.name;
    existing.enable = entry.enable;
    existing.url = entry.url;
    existing.refresh_hours = entry.refresh_hours;
    existing.remark = entry.remark;
    match persist_config(&state.config_dir, &config) {
        Ok(()) => reply(StatusCode::OK, json!({"ok": true})),
        Err(text) => error(StatusCode::INTERNAL_SERVER_ERROR, &text),
    }
}

pub async fn lists_remove(
    state: std::sync::Arc<AccessAdminState>,
    path: Path<String>,
) -> hyper::Response<axum::body::Body> {
    let mut config = read_config(&state.config_dir);
    let before = config.settings.ip_lists.len();
    config
        .settings
        .ip_lists
        .retain(|list| list.key != path.as_str());
    if config.settings.ip_lists.len() == before {
        return error(StatusCode::NOT_FOUND, "订阅列表不存在");
    }
    match persist_config(&state.config_dir, &config) {
        Ok(()) => reply(StatusCode::OK, json!({"ok": true})),
        Err(text) => error(StatusCode::INTERNAL_SERVER_ERROR, &text),
    }
}

/// Manual refresh: run one download pass immediately and report the
/// outcome; the scheduled loop continues on its own interval.
pub async fn lists_refresh(
    state: std::sync::Arc<AccessAdminState>,
    path: Path<String>,
) -> hyper::Response<axum::body::Body> {
    let settings = read_settings(&state.config_dir);
    let Some(entry) = settings
        .ip_lists
        .iter()
        .find(|list| list.key == path.as_str())
    else {
        return error(StatusCode::NOT_FOUND, "订阅列表不存在");
    };
    let feed = fg_net::ip_list_feed::Feed {
        key: entry.key.clone(),
        enable: entry.enable,
        url: entry.url.clone(),
        refresh: std::time::Duration::from_secs(u64::from(entry.refresh_hours) * 3600),
    };
    let registry = state
        .list_registry
        .clone()
        .unwrap_or_else(|| std::sync::Arc::new(fg_net::ip_list::Registry::new()));
    let captured = registry.clone();
    let store = move |key: &str, set: Option<std::sync::Arc<fg_net::ip_list::IpSet>>| {
        captured.store(key, set);
    };
    // The download runs once here (async); `refresh_once` re-reads the
    // cached answer through its injected fetch. An http(s) URL goes
    // through the shared outbound client; a local path (tests) reads
    // from disk.
    let fetched: Result<Vec<u8>, String> =
        if feed.url.starts_with("http://") || feed.url.starts_with("https://") {
            let Ok(http) = fg_dns::OutboundHttp::new() else {
                return error(StatusCode::INTERNAL_SERVER_ERROR, "出站客户端不可用");
            };
            let url = feed.url.clone();
            http.send(hyper::Method::GET, &url, &[], None)
                .await
                .map(|reply| reply.body.to_vec())
                .map_err(|fail| fail.detail())
        } else {
            std::fs::read(&feed.url).map_err(|error| error.to_string())
        };
    let outcome = fg_net::ip_list_feed::refresh_once(
        &feed,
        &state.config_dir,
        &move |_| fetched.clone(),
        &store,
    );
    reply(
        StatusCode::OK,
        json!({
            "outcome": match outcome {
                fg_net::ip_list_feed::RefreshOutcome::Updated { entries, skipped } => {
                    json!({"status": "updated", "entries": entries, "skipped": skipped})
                }
                fg_net::ip_list_feed::RefreshOutcome::Unparseable { reason } => {
                    json!({"status": "unparseable", "reason": reason})
                }
                fg_net::ip_list_feed::RefreshOutcome::Failed { reason } => {
                    json!({"status": "failed", "reason": reason})
                }
            },
        }),
    )
}

/// `PUT /iplists/{key}/enable` — body `{"enable": bool}`.
pub async fn lists_enable(
    state: std::sync::Arc<AccessAdminState>,
    path: Path<String>,
    body: Bytes,
) -> hyper::Response<axum::body::Body> {
    let Ok(request) = serde_json::from_slice::<EnableRequest>(&body) else {
        return error(StatusCode::BAD_REQUEST, "启用请求格式无效");
    };
    let mut config = read_config(&state.config_dir);
    let Some(entry) = config
        .settings
        .ip_lists
        .iter_mut()
        .find(|list| list.key == path.as_str())
    else {
        return error(StatusCode::NOT_FOUND, "订阅列表不存在");
    };
    entry.enable = request.enable;
    match persist_config(&state.config_dir, &config) {
        Ok(()) => reply(StatusCode::OK, json!({"ok": true})),
        Err(text) => error(StatusCode::INTERNAL_SERVER_ERROR, &text),
    }
}

/// `POST /iplists/{key}/copy` — duplicates the entry as a disabled
/// copy with a fresh key.
pub async fn lists_copy(
    state: std::sync::Arc<AccessAdminState>,
    path: Path<String>,
) -> hyper::Response<axum::body::Body> {
    let mut config = read_config(&state.config_dir);
    let index = config
        .settings
        .ip_lists
        .iter()
        .position(|list| list.key == path.as_str());
    let Some(index) = index else {
        return error(StatusCode::NOT_FOUND, "订阅列表不存在");
    };
    let mut copy = config.settings.ip_lists[index].clone();
    copy.key = format!("{}-copy-{}", copy.key, &token()[..6]);
    copy.name = format!("{} (副本)", copy.name);
    copy.enable = false;
    config.settings.ip_lists.insert(index + 1, copy);
    match persist_config(&state.config_dir, &config) {
        Ok(()) => reply(StatusCode::CREATED, json!({"ok": true})),
        Err(text) => error(StatusCode::INTERNAL_SERVER_ERROR, &text),
    }
}

/// `PUT /iplists-order` — body `{"keys": [...]}`; keys not mentioned
/// keep their relative order behind the reordered ones.
pub async fn lists_order(
    state: std::sync::Arc<AccessAdminState>,
    body: Bytes,
) -> hyper::Response<axum::body::Body> {
    let Ok(request) = serde_json::from_slice::<OrderRequest>(&body) else {
        return error(StatusCode::BAD_REQUEST, "排序请求格式无效");
    };
    let mut config = read_config(&state.config_dir);
    let lists = &mut config.settings.ip_lists;
    let mut ordered = Vec::with_capacity(lists.len());
    for key in &request.keys {
        let Some(position) = lists.iter().position(|list| &list.key == key) else {
            return error(StatusCode::NOT_FOUND, &format!("订阅列表 {key:?} 不存在"));
        };
        ordered.push(lists.remove(position));
    }
    // 未提及的条目按原相对顺序排在提及项之后。
    ordered.append(lists);
    *lists = ordered;
    match persist_config(&state.config_dir, &config) {
        Ok(()) => reply(StatusCode::OK, json!({"ok": true})),
        Err(text) => error(StatusCode::INTERNAL_SERVER_ERROR, &text),
    }
}

/// `PUT /iplists-enable` — batch enable/disable.
pub async fn lists_batch_enable(
    state: std::sync::Arc<AccessAdminState>,
    body: Bytes,
) -> hyper::Response<axum::body::Body> {
    let Ok(request) = serde_json::from_slice::<BatchEnableRequest>(&body) else {
        return error(StatusCode::BAD_REQUEST, "批量启用请求格式无效");
    };
    let mut config = read_config(&state.config_dir);
    let mut changed = 0usize;
    for key in &request.keys {
        if let Some(entry) = config
            .settings
            .ip_lists
            .iter_mut()
            .find(|list| &list.key == key)
        {
            entry.enable = request.enable;
            changed += 1;
        }
    }
    if changed != request.keys.len() {
        return error(StatusCode::NOT_FOUND, "部分订阅列表不存在");
    }
    match persist_config(&state.config_dir, &config) {
        Ok(()) => reply(StatusCode::OK, json!({"ok": true, "changed": changed})),
        Err(text) => error(StatusCode::INTERNAL_SERVER_ERROR, &text),
    }
}

/// `POST /iplists-delete` — batch removal.
pub async fn lists_batch_delete(
    state: std::sync::Arc<AccessAdminState>,
    body: Bytes,
) -> hyper::Response<axum::body::Body> {
    let Ok(request) = serde_json::from_slice::<KeysRequest>(&body) else {
        return error(StatusCode::BAD_REQUEST, "批量删除请求格式无效");
    };
    let mut config = read_config(&state.config_dir);
    let before = config.settings.ip_lists.len();
    config
        .settings
        .ip_lists
        .retain(|list| !request.keys.contains(&list.key));
    if config.settings.ip_lists.len() == before {
        // Nothing removed means every key was unknown.
        return error(StatusCode::NOT_FOUND, "订阅列表不存在");
    }
    match persist_config(&state.config_dir, &config) {
        Ok(()) => reply(StatusCode::OK, json!({"ok": true})),
        Err(text) => error(StatusCode::INTERNAL_SERVER_ERROR, &text),
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct EnableRequest {
    enable: bool,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct OrderRequest {
    keys: Vec<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchEnableRequest {
    keys: Vec<String>,
    enable: bool,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct KeysRequest {
    keys: Vec<String>,
}

/// The site whose share links the API manages: the first enabled
/// site in the compiled order (share links are per-site; the panel
/// passes an explicit site once WP-29 lands). Resolved per request so
/// settings edits never strand the API on a stale key.
fn share_site_of(config: &crate::web::model::FileConfig) -> Result<String, String> {
    config
        .listeners
        .iter()
        .flat_map(|listener| listener.sites.iter())
        .find(|site| site.enable)
        .map(|site| site.key.clone())
        .ok_or_else(|| "没有启用中的站点".to_owned())
}

fn share_links_of<'a>(
    config: &'a mut crate::web::model::FileConfig,
    site_key: &str,
) -> Result<&'a mut Vec<ShareLinkSite>, String> {
    config
        .listeners
        .iter_mut()
        .flat_map(|listener| listener.sites.iter_mut())
        .find(|site| site.key == site_key)
        .map(|site| &mut site.share_links)
        .ok_or_else(|| format!("site {site_key:?} 不存在"))
}

pub async fn links_all(
    state: std::sync::Arc<AccessAdminState>,
) -> hyper::Response<axum::body::Body> {
    let mut config = read_config(&state.config_dir);
    let site_key = match share_site_of(&config) {
        Ok(key) => key,
        Err(reason) => return error(StatusCode::NOT_FOUND, &reason),
    };
    let links = match share_links_of(&mut config, &site_key) {
        Ok(links) => links.clone(),
        Err(reason) => return error(StatusCode::NOT_FOUND, &reason),
    };
    reply(
        StatusCode::OK,
        serde_json::to_value(links).unwrap_or_else(|_| json!([])),
    )
}

pub async fn links_create(
    state: std::sync::Arc<AccessAdminState>,
    body: Bytes,
) -> hyper::Response<axum::body::Body> {
    let Ok(mut link) = serde_json::from_slice::<ShareLinkSite>(&body) else {
        return error(StatusCode::BAD_REQUEST, "分享链接格式无效");
    };
    if link.key.is_empty() {
        link.key = token();
    }
    if link.token.len() < 16 {
        link.token = token() + &token();
    }
    let mut config = read_config(&state.config_dir);
    let site_key = match share_site_of(&config) {
        Ok(key) => key,
        Err(reason) => return error(StatusCode::NOT_FOUND, &reason),
    };
    let links = match share_links_of(&mut config, &site_key) {
        Ok(links) => links,
        Err(reason) => return error(StatusCode::NOT_FOUND, &reason),
    };
    let key = link.key.clone();
    if links.iter().any(|link| link.key == key) {
        return error(StatusCode::CONFLICT, "分享链接 key 已存在");
    }
    links.push(link);
    match persist_config(&state.config_dir, &config) {
        Ok(()) => reply(StatusCode::CREATED, json!({"ok": true})),
        Err(text) => error(StatusCode::INTERNAL_SERVER_ERROR, &text),
    }
}

pub async fn links_replace(
    state: std::sync::Arc<AccessAdminState>,
    path: Path<String>,
    body: Bytes,
) -> hyper::Response<axum::body::Body> {
    let Ok(submitted) = serde_json::from_slice::<ShareLinkSite>(&body) else {
        return error(StatusCode::BAD_REQUEST, "分享链接格式无效");
    };
    let mut config = read_config(&state.config_dir);
    let site_key = match share_site_of(&config) {
        Ok(key) => key,
        Err(reason) => return error(StatusCode::NOT_FOUND, &reason),
    };
    let links = match share_links_of(&mut config, &site_key) {
        Ok(links) => links,
        Err(reason) => return error(StatusCode::NOT_FOUND, &reason),
    };
    let Some(existing) = links.iter_mut().find(|link| link.key == path.as_str()) else {
        return error(StatusCode::NOT_FOUND, "分享链接不存在");
    };
    // Merge: an empty submitted token keeps the stored one (the API
    // never reveals it).
    if !submitted.token.is_empty() && submitted.token.len() >= 16 {
        existing.token = submitted.token.clone();
    }
    existing.name = submitted.name;
    existing.expires_at = submitted.expires_at;
    existing.max_uses = submitted.max_uses;
    existing.path_prefix = submitted.path_prefix;
    match persist_config(&state.config_dir, &config) {
        Ok(()) => reply(StatusCode::OK, json!({"ok": true})),
        Err(text) => error(StatusCode::INTERNAL_SERVER_ERROR, &text),
    }
}

pub async fn links_remove(
    state: std::sync::Arc<AccessAdminState>,
    path: Path<String>,
) -> hyper::Response<axum::body::Body> {
    let mut config = read_config(&state.config_dir);
    let site_key = match share_site_of(&config) {
        Ok(key) => key,
        Err(reason) => return error(StatusCode::NOT_FOUND, &reason),
    };
    let links = match share_links_of(&mut config, &site_key) {
        Ok(links) => links,
        Err(reason) => return error(StatusCode::NOT_FOUND, &reason),
    };
    let before = links.len();
    links.retain(|link| link.key != path.as_str());
    if links.len() == before {
        return error(StatusCode::NOT_FOUND, "分享链接不存在");
    }
    match persist_config(&state.config_dir, &config) {
        Ok(()) => reply(StatusCode::OK, json!({"ok": true})),
        Err(text) => error(StatusCode::INTERNAL_SERVER_ERROR, &text),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("fgnet-access-admin-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn list_crud_roundtrips_through_webservice_json() {
        let dir = temp_dir("list-crud");
        let state = std::sync::Arc::new(AccessAdminState {
            config_dir: dir.clone(),
            list_registry: None,
        });
        let body = Bytes::from(
            json!({"key": "feeds", "name": "block feeds", "enable": true, "url": "https://feeds.test/list"}).to_string(),
        );
        let response = futures_executor_block(lists_create(state.clone(), body));
        let (parts, body) = response.into_parts();
        let bytes = futures_executor_block(http_body_util::BodyExt::collect(body))
            .expect("body")
            .to_bytes();
        assert_eq!(
            parts.status,
            StatusCode::CREATED,
            "{}",
            String::from_utf8_lossy(&bytes)
        );
        let raw = std::fs::read_to_string(dir.join("webservice.json")).expect("file written");
        eprintln!("DEBUG raw: {raw}");
        if let Err(error) = serde_json::from_str::<crate::web::model::FileConfig>(&raw) {
            eprintln!("DEBUG parse error: {error}");
        }
        let settings = read_settings(&dir);
        assert_eq!(settings.ip_lists.len(), 1);
        assert_eq!(settings.ip_lists[0].key, "feeds");
        // Replace keeps the key, updates the URL.
        let body = Bytes::from(
            json!({"key": "feeds", "name": "renamed", "enable": false, "url": "https://feeds.test/v2"}).to_string(),
        );
        let _ =
            futures_executor_block(lists_replace(state.clone(), Path("feeds".to_owned()), body));
        let settings = read_settings(&dir);
        assert_eq!(settings.ip_lists[0].name, "renamed");
        // Remove.
        let removed = futures_executor_block(lists_remove(state.clone(), Path("feeds".to_owned())));
        assert_eq!(removed.status(), StatusCode::OK);
        assert!(read_settings(&dir).ip_lists.is_empty());
    }

    #[test]
    fn share_link_tokens_generate_at_the_floor() {
        let dir = temp_dir("share-links");
        let state = std::sync::Arc::new(AccessAdminState {
            config_dir: dir.clone(),
            list_registry: None,
        });
        // Seed a site whose key matches the state's share_site_key.
        let site = crate::web::model::Site {
            key: "site".to_owned(),
            enable: true,
            ..crate::web::model::Site::default()
        };
        let config = crate::web::model::FileConfig {
            listeners: vec![crate::web::model::Listener {
                key: "seed".to_owned(),
                enable: true,
                sites: vec![site],
                ..crate::web::model::Listener::default()
            }],
            ..crate::web::model::FileConfig::default()
        };
        std::fs::write(
            dir.join("webservice.json"),
            serde_json::to_string_pretty(&config).expect("serialize"),
        )
        .expect("write seed");
        let body = Bytes::from(json!({"name": "guest link"}).to_string());
        let _ = futures_executor_block(links_create(state.clone(), body));
        let config = read_config(&dir);
        let links = &config.listeners[0].sites[0].share_links;
        assert_eq!(links.len(), 1);
        assert!(links[0].token.len() >= 16, "token floor");
        assert!(!links[0].key.is_empty());
    }

    // Minimal block-on helper for the sync tests (tokio rt is available
    // in the test build).
    fn futures_executor_block<T>(future: impl std::future::Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
            .block_on(future)
    }
}
