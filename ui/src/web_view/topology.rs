use std::collections::HashSet;

use leptos::prelude::*;
use serde::{Deserialize, Deserializer};
use wasm_bindgen::JsValue;
use wasm_bindgen_futures::spawn_local;
use web_sys::js_sys::Date;

use super::{Load, site_stats::valid_key, status};
use crate::api::{self, Error};

const PATH: &str = "api/webservice/topology";
const MAX_LISTENERS: usize = 64;
const MAX_SITES: usize = 64;
const LAST_FOUR_DIGIT_YEAR_UNIX_MS: u64 = 253_402_300_799_999;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Snapshot {
    #[serde(default, deserialize_with = "read_sampled_at")]
    sampled_at_unix_ms: Option<u64>,
    active_requests: u64,
    status_counts: Option<StatusCounts>,
    listeners: Vec<Listener>,
}

fn read_sampled_at<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<u64>, D::Error> {
    Ok(serde_json::Value::deserialize(deserializer)?
        .as_u64()
        .filter(|millis| *millis <= LAST_FOUR_DIGIT_YEAR_UNIX_MS))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Listener {
    key: String,
    active_requests: u64,
    status_counts: Option<StatusCounts>,
    sites: Vec<Site>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Site {
    key: String,
    site_type: String,
    active_requests: u32,
    requests: u64,
    status_counts: Option<StatusCounts>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
struct StatusCounts {
    #[serde(rename = "2xx")]
    successful: u64,
    #[serde(rename = "3xx")]
    redirection: u64,
    #[serde(rename = "4xx")]
    client_error: u64,
    #[serde(rename = "5xx")]
    server_error: u64,
}

impl StatusCounts {
    fn accumulate(&mut self, counts: Self) {
        self.successful = self.successful.saturating_add(counts.successful);
        self.redirection = self.redirection.saturating_add(counts.redirection);
        self.client_error = self.client_error.saturating_add(counts.client_error);
        self.server_error = self.server_error.saturating_add(counts.server_error);
    }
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
        let mut total_counts = StatusCounts::default();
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
            let mut listener_counts = StatusCounts::default();
            for site in &listener.sites {
                match (self.status_counts.is_some(), site.status_counts) {
                    (true, Some(counts)) => listener_counts.accumulate(counts),
                    (false, None) => {}
                    _ => return Err(Error::BadResponse),
                }
            }
            if listener.status_counts != self.status_counts.map(|_| listener_counts) {
                return Err(Error::BadResponse);
            }
            total_counts.accumulate(listener_counts);
            total += active;
        }
        if total != self.active_requests || self.status_counts.is_some_and(|v| v != total_counts) {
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

fn parse_listener_selection(value: &str, listeners: usize) -> Option<usize> {
    value.parse().ok().filter(|index| *index < listeners)
}

fn show_snapshot(snapshot: &Snapshot) -> AnyView {
    let sampled_at = snapshot
        .sampled_at_unix_ms
        .and_then(|millis| {
            Date::new(&JsValue::from_f64(millis as f64))
                .to_iso_string()
                .as_string()
        })
        .map(|stamp| {
            let datetime = stamp.clone();
            view! { <p>"采样开始时间（UTC） "<time datetime=datetime>{stamp}</time></p> }
        });
    if snapshot.listeners.is_empty() {
        return view! {
            {sampled_at}
            {status("当前暂无运行中的 Web 监听器。")}
        }
        .into_any();
    }
    let active = snapshot.active_requests;
    let listener_count = snapshot.listeners.len();
    // The selection belongs to this ready snapshot and is dropped while refreshing.
    let selected_listener = RwSignal::new(None::<usize>);
    let listener_filter = (listener_count > 1).then(|| {
        let options = snapshot
            .listeners
            .iter()
            .enumerate()
            .map(|(index, listener)| {
                let name = node_label("监听器", &listener.key, index + 1);
                view! { <option value=index.to_string()>{name}</option> }
            })
            .collect_view();
        view! {
            <div class="list-toolbar">
                <label for="web-topology-listener">"显示监听器"</label>
                <select id="web-topology-listener"
                    prop:value=move || selected_listener.get().map(|index| index.to_string()).unwrap_or_default()
                    on:change=move |event| {
                        selected_listener.set(parse_listener_selection(&event_target_value(&event), listener_count));
                    }>
                    <option value="">"全部监听器"</option>
                    {options}
                </select>
            </div>
        }
    });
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
                            {site.status_counts.map(status_cells)}
                        </tr>
                    }
                })
                .collect_view();
            view! {
                <tbody hidden=move || selected_listener.get().is_some_and(|selected| selected != index)>
                    <tr>
                        <th scope="rowgroup" colspan="2">{listener_name}</th>
                        <td>{listener_active}</td>
                        <td>"—"</td>
                        {listener.status_counts.map(status_cells)}
                    </tr>
                    {sites}
                </tbody>
            }
        })
        .collect_view();
    view! {
        {sampled_at}
        <p>"全局处理中请求 "{active}</p>
        {listener_filter}
        <div class="configuration-table">
            <table aria-label="Web 运行拓扑计数">
                <thead><tr><th scope="col">"节点"</th><th scope="col">"站点类型"</th>
                    <th scope="col">"处理中请求"</th><th scope="col">"累计完成请求"</th>
                    {snapshot.status_counts.map(|_| view! {
                        <th scope="col">"2xx"</th><th scope="col">"3xx"</th>
                        <th scope="col">"4xx"</th><th scope="col">"5xx"</th>
                    })}
                </tr></thead>
                {groups}
                {snapshot.status_counts.map(|counts| view! {
                    <tfoot><tr>
                        <th scope="row" colspan="4">"全局累计状态计数"</th>
                        {status_cells(counts)}
                    </tr></tfoot>
                })}
            </table>
        </div>
    }
    .into_any()
}

fn status_cells(counts: StatusCounts) -> impl IntoView {
    view! {
        <td>{counts.successful}</td><td>{counts.redirection}</td>
        <td>{counts.client_error}</td><td>{counts.server_error}</td>
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn listener_selection_uses_only_indices_in_the_loaded_snapshot() {
        assert_eq!(parse_listener_selection("0", 2), Some(0));
        assert_eq!(parse_listener_selection("1", 2), Some(1));
        for value in ["", "2", "-1", "edge", "1/2", "999999999999999999999999"] {
            assert_eq!(parse_listener_selection(value, 2), None, "{value}");
        }
        assert_eq!(parse_listener_selection("0", 0), None);
    }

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
        assert_eq!(data.status_counts, None);
        assert_eq!(data.sampled_at_unix_ms, None);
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
    fn snapshot_keeps_bounded_server_sample_time_and_ignores_invalid_values() {
        for (value, expected) in [
            (json!(1_796_271_845_123_u64), Some(1_796_271_845_123)),
            (
                json!(LAST_FOUR_DIGIT_YEAR_UNIX_MS),
                Some(LAST_FOUR_DIGIT_YEAR_UNIX_MS),
            ),
            (json!(LAST_FOUR_DIGIT_YEAR_UNIX_MS + 1), None),
            (json!(-1), None),
            (json!(1.5), None),
            (json!("not a timestamp"), None),
            (json!(null), None),
        ] {
            let snapshot = serde_json::from_value::<Snapshot>(json!({
                "sampledAtUnixMs": value, "activeRequests": 0, "listeners": [],
            }))
            .unwrap()
            .validate()
            .unwrap();
            assert_eq!(snapshot.sampled_at_unix_ms, expected);
        }
    }

    #[test]
    fn snapshot_binds_status_totals_to_the_same_sampled_rows() {
        let counts = json!({"2xx": 1, "3xx": 2, "4xx": 3, "5xx": 4});
        let payload = json!({
            "activeRequests": 0,
            "statusCounts": counts,
            "listeners": [{
                "key": "edge",
                "activeRequests": 0,
                "statusCounts": counts,
                "sites": [{
                    "key": "site", "siteType": "proxy", "activeRequests": 0,
                    "requests": 12, "statusCounts": counts
                }]
            }]
        });
        let read = |value| {
            serde_json::from_value::<Snapshot>(value)
                .unwrap()
                .validate()
        };
        let data = read(payload.clone()).unwrap();
        assert_eq!(data.status_counts.unwrap().server_error, 4);
        let mut invalid = payload.clone();
        invalid["listeners"][0]["statusCounts"]["3xx"] = json!(3);
        assert!(read(invalid).is_err());
        let mut missing = payload;
        missing["listeners"][0]["sites"][0]
            .as_object_mut()
            .unwrap()
            .remove("statusCounts");
        assert!(read(missing).is_err());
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
