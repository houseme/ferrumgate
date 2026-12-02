use std::collections::HashSet;

use leptos::prelude::*;
use serde::Deserialize;
use wasm_bindgen_futures::spawn_local;

use super::{Load, site_stats::valid_key, status};
use crate::api::{self, Error};

const PATH: &str = "api/webservice/topology";
const MAX_LISTENERS: usize = 64;
const MAX_SITES: usize = 64;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Snapshot {
    active_requests: u64,
    listeners: Vec<Listener>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Listener {
    key: String,
    active_requests: u64,
    sites: Vec<Site>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Site {
    key: String,
    site_type: String,
    active_requests: u32,
    requests: u64,
}

impl Snapshot {
    fn validate(self) -> Result<Self, Error> {
        if self.listeners.len() > MAX_LISTENERS
            || self
                .listeners
                .iter()
                .map(|row| row.sites.len())
                .sum::<usize>()
                > MAX_SITES
        {
            return Err(Error::BadResponse);
        }

        let mut listener_keys = HashSet::new();
        let mut total = 0;
        for listener in &self.listeners {
            let mut site_keys = HashSet::new();
            if !listener_keys.insert(&listener.key)
                || !listener
                    .sites
                    .iter()
                    .all(|site| site_keys.insert(&site.key))
            {
                return Err(Error::BadResponse);
            }
            let active: u64 = listener
                .sites
                .iter()
                .map(|site| u64::from(site.active_requests))
                .sum();
            if active != listener.active_requests {
                return Err(Error::BadResponse);
            }
            total += active;
        }
        if total != self.active_requests {
            return Err(Error::BadResponse);
        }
        Ok(self)
    }
}

fn read_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效。请刷新页面后重新登录。",
        Error::Http(403) => "当前会话无权读取 Web 运行拓扑。",
        Error::Http(404) => "此实例未提供 Web 运行拓扑，或运行统计尚未启用。",
        _ => error.notice(),
    }
}

#[component]
pub(super) fn Topology() -> impl IntoView {
    let snapshot = RwSignal::new(None::<Load<Snapshot>>);

    view! {
        <section class="module-panel configuration-panel" aria-labelledby="web-topology-heading">
            <div class="list-toolbar">
                <h2 id="web-topology-heading">"Web 运行拓扑"</h2>
                <button class="quiet" type="button"
                    disabled=move || snapshot.with(|result| matches!(result, Some(Load::Pending)))
                    on:click=move |_| {
                        if !snapshot.with_untracked(|result| matches!(result, Some(Load::Pending))) {
                            snapshot.set(Some(Load::Pending));
                            spawn_local(async move {
                                let result = match api::get::<Snapshot>(PATH).await.and_then(Snapshot::validate) {
                                    Ok(data) => Load::Ready(data),
                                    Err(error) => Load::Failed(read_notice(&error)),
                                };
                                let _ = snapshot.try_set(Some(result));
                            });
                        }
                    }>
                    {move || if snapshot.with(Option::is_some) { "刷新拓扑" } else { "读取拓扑" }}
                </button>
            </div>
            {move || snapshot.with(|result| result.as_ref().map(|result| match result {
                Load::Pending => status("正在读取 Web 运行拓扑…").into_any(),
                Load::Failed(message) => status(message).into_any(),
                Load::Ready(data) => show_snapshot(data).into_any(),
            }))}
        </section>
    }
}

fn node_label(kind: &str, key: &str, position: usize) -> String {
    if valid_key(key) {
        format!("{kind} {key}")
    } else {
        format!("{kind}（第 {position} 项）")
    }
}

fn site_kind(kind: &str) -> &'static str {
    match kind.trim() {
        "proxy" => "反向代理",
        "redirect" => "重定向",
        "static" => "静态文件",
        "text" => "固定文本",
        "panel" => "导航面板",
        "close" => "关闭连接",
        _ => "未知",
    }
}

fn show_snapshot(snapshot: &Snapshot) -> AnyView {
    if snapshot.listeners.is_empty() {
        return status("当前暂无运行中的 Web 监听器。").into_any();
    }
    let active = snapshot.active_requests;
    let groups = snapshot
        .listeners
        .iter()
        .enumerate()
        .map(|(index, listener)| {
            let listener_name = node_label("监听器", &listener.key, index + 1);
            let listener_active = listener.active_requests;
            let sites = listener
                .sites
                .iter()
                .enumerate()
                .map(|(index, site)| {
                    let site_name = node_label("站点", &site.key, index + 1);
                    let kind = site_kind(&site.site_type);
                    let active = site.active_requests;
                    let requests = site.requests;
                    view! {
                        <tr>
                            <th scope="row">{site_name}</th>
                            <td>{kind}</td>
                            <td>{active}</td>
                            <td>{requests}</td>
                        </tr>
                    }
                })
                .collect_view();
            view! {
                <tbody>
                    <tr>
                        <th scope="rowgroup" colspan="2">{listener_name}</th>
                        <td>{listener_active}</td>
                        <td>"—"</td>
                    </tr>
                    {sites}
                </tbody>
            }
        })
        .collect_view();
    view! {
        <p>"全局处理中请求 "{active}</p>
        <div class="configuration-table">
            <table aria-label="Web 运行拓扑计数">
                <thead><tr><th scope="col">"节点"</th><th scope="col">"站点类型"</th>
                    <th scope="col">"处理中请求"</th><th scope="col">"累计完成请求"</th></tr></thead>
                {groups}
            </table>
        </div>
    }
    .into_any()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn snapshot_uses_anonymous_counts_and_listener_local_site_keys() {
        let payload = json!({
            "activeRequests": 1,
            "listeners": [
                {"key": "edge", "activeRequests": 1, "address": "private.test", "sites": [
                    {"key": "site", "siteType": "proxy", "activeRequests": 1, "requests": 0,
                        "target": "https://private.test"}
                ]},
                {"key": "second", "activeRequests": 0, "sites": [
                    {"key": "site", "siteType": "text", "activeRequests": 0, "requests": 1}
                ]}
            ]
        });
        let data = serde_json::from_value::<Snapshot>(payload)
            .unwrap()
            .validate()
            .unwrap();
        assert_eq!(data.active_requests, 1);
        assert_eq!(data.listeners[1].sites[0].requests, 1);
        assert_eq!(
            node_label("监听器", &data.listeners[0].key, 1),
            "监听器 edge"
        );
        assert_eq!(
            node_label("站点", "https://private.test", 2),
            "站点（第 2 项）"
        );
        assert_eq!(site_kind("https://private.test"), "未知");
    }

    #[test]
    fn snapshot_rejects_inconsistent_counts_and_excess_rows() {
        let read = |payload| {
            serde_json::from_value::<Snapshot>(payload)
                .unwrap()
                .validate()
        };
        let site = json!({"key": "site", "siteType": "text", "activeRequests": 1, "requests": 4});
        let listener = json!({"key": "edge", "activeRequests": 1, "sites": [site]});
        assert!(read(json!({"activeRequests": 0, "listeners": [listener]})).is_err());
        assert!(read(json!({"activeRequests": 2, "listeners": [listener, listener]})).is_err());
        let mut wrong_total = listener.clone();
        wrong_total["activeRequests"] = json!(0);
        assert!(read(json!({"activeRequests": 0, "listeners": [wrong_total]})).is_err());
        let listeners = (0..=MAX_LISTENERS)
            .map(|key| json!({"key": key.to_string(), "activeRequests": 0, "sites": []}))
            .collect::<Vec<_>>();
        assert!(read(json!({"activeRequests": 0, "listeners": listeners})).is_err());
        let sites = (0..=MAX_SITES)
            .map(|key| json!({"key": key.to_string(), "siteType": "text", "activeRequests": 0, "requests": 0}))
            .collect::<Vec<_>>();
        let rows = json!({"activeRequests": 0, "listeners": [
            {"key": "edge", "activeRequests": 0, "sites": &sites[..32]},
            {"key": "other", "activeRequests": 0, "sites": &sites[32..]},
        ]});
        assert!(read(rows).is_err());
        let mut a = listener;
        a["sites"] = json!([site, site]);
        a["activeRequests"] = json!(2);
        assert!(read(json!({"activeRequests": 2, "listeners": [a]})).is_err());
    }
}
