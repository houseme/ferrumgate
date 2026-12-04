use leptos::prelude::*;
use serde::Deserialize;
use wasm_bindgen_futures::spawn_local;

use super::{format_metric, perf_notice};
use crate::api;

const MAX_RENDERED_PROCESSES: usize = 64;
// Matches fg-perf's short ring.
const MAX_HISTORY_POINTS: usize = 12;
const PROCESS_SCOPES: [(&str, &str); 8] = [
    ("", "全部模块"),
    ("cloudflared", "Cloudflare Tunnel"),
    ("easytier", "EasyTier"),
    ("filebrowser", "File Browser"),
    ("frp", "FRP"),
    ("netbird", "NetBird"),
    ("smb", "SMB"),
    ("tailscale", "Tailscale"),
];

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProcessRow {
    #[serde(rename = "key")]
    module: String,
    name: String,
    #[serde(default, deserialize_with = "api::read_utc_timestamp")]
    started_at: Option<String>,
    restarts: Option<u32>,
    cpu: Option<f64>,
    rss: Option<u64>,
    gone: bool,
    sample_status: Option<SampleStatus>,
    #[serde(default, deserialize_with = "api::read_utc_timestamp")]
    sampled_at: Option<String>,
    #[serde(default, deserialize_with = "read_history")]
    history: Vec<ProcessPoint>,
}

#[derive(Deserialize)]
struct ProcessPoint {
    #[serde(default, deserialize_with = "api::read_utc_timestamp")]
    at: Option<String>,
    cpu: Option<f64>,
    rss: Option<f64>,
}

fn read_history<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<ProcessPoint>, D::Error> {
    let raw = serde_json::Value::deserialize(deserializer)?;
    if !raw
        .as_array()
        .is_some_and(|points| points.len() <= MAX_HISTORY_POINTS)
    {
        return Ok(Vec::new());
    }
    // An unsupported history payload must not hide a usable current snapshot.
    let Ok(mut points) = serde_json::from_value::<Vec<ProcessPoint>>(raw) else {
        return Ok(Vec::new());
    };
    points.retain(|point| point.at.is_some());
    points.sort_by(|left, right| {
        timestamp_order(left.at.as_deref().unwrap_or_default())
            .cmp(&timestamp_order(right.at.as_deref().unwrap_or_default()))
    });
    Ok(points)
}

fn timestamp_order(value: &str) -> (&str, &str) {
    let utc = value
        .strip_suffix('Z')
        .or_else(|| value.strip_suffix("+00:00"))
        .unwrap_or(value);
    utc.split_once('.').map_or((utc, ""), |(second, fraction)| {
        (second, fraction.trim_end_matches('0'))
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum SampleStatus {
    Available,
    Unavailable,
    Gone,
    #[serde(other)]
    Unknown,
}

impl ProcessRow {
    fn status(&self) -> &'static str {
        if self.gone {
            return "已离开登记（保留期）";
        }
        match self.sample_status {
            Some(SampleStatus::Available) => "已采样",
            Some(SampleStatus::Unavailable) => "采样不可用",
            Some(SampleStatus::Gone) => "已离开登记（保留期）",
            Some(SampleStatus::Unknown) | None => "已登记",
        }
    }
}

fn display_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Response {
    processes: Vec<ProcessRow>,
    #[serde(default, deserialize_with = "api::read_utc_timestamp")]
    sampled_at: Option<String>,
    sample_age_ms: Option<u64>,
    total_cpu: Option<f64>,
    total_rss: Option<u64>,
}

struct Snapshot {
    processes: Vec<ProcessRow>,
    truncated: bool,
    sampled_at: Option<String>,
    sample_age_ms: Option<u64>,
    total_cpu: Option<f64>,
    total_rss: Option<u64>,
}

impl Snapshot {
    fn for_scope(response: Response, scope: &str) -> Result<Self, api::Error> {
        let invalid_cpu = response
            .total_cpu
            .is_some_and(|cpu| !cpu.is_finite() || cpu < 0.0);
        let foreign_rows = !scope.is_empty()
            && response.processes.iter().any(|row| {
                !row.module
                    .split_once(':')
                    .is_some_and(|(module, instance)| module == scope && !instance.is_empty())
            });
        if invalid_cpu || foreign_rows {
            return Err(api::Error::BadResponse);
        }
        Ok(Self::new(response))
    }

    fn new(mut response: Response) -> Self {
        response.processes.retain_mut(|row| {
            let Some((module, _instance)) = row.module.split_once(':') else {
                return false;
            };
            if !display_name(module) || !display_name(&row.name) {
                return false;
            }
            // The API key is module:instance. Keep only the validated module.
            row.module.truncate(module.len());
            true
        });
        let truncated = response.processes.len() > MAX_RENDERED_PROCESSES;
        response.processes.truncate(MAX_RENDERED_PROCESSES);
        Self {
            processes: response.processes,
            truncated,
            sampled_at: response.sampled_at,
            sample_age_ms: response.sample_age_ms,
            total_cpu: response.total_cpu,
            total_rss: response.total_rss,
        }
    }
}

enum LoadState {
    Closed,
    Loading(u64),
    Loaded(Snapshot, &'static str),
    Failed(&'static str),
}

fn select_scope(value: &str) -> Option<&'static str> {
    PROCESS_SCOPES
        .iter()
        .find_map(|(scope, _)| (*scope == value).then_some(*scope))
}

fn process_path(scope: &str) -> String {
    if scope.is_empty() {
        "api/perf/processes".to_owned()
    } else {
        format!("api/perf/processes?scope={scope}")
    }
}

fn fetch_snapshot(state: RwSignal<LoadState>, request: u64, scope: &'static str) {
    spawn_local(async move {
        let response = api::get::<Response>(&process_path(scope)).await;
        let next = match response.and_then(|response| Snapshot::for_scope(response, scope)) {
            Ok(snapshot) => LoadState::Loaded(snapshot, scope),
            Err(error) => LoadState::Failed(perf_notice(error)),
        };
        // Closing, reopening or navigating away can supersede this request.
        if state.try_with_untracked(
            |value| matches!(value, LoadState::Loading(active) if *active == request),
        ) == Some(true)
        {
            let _ = state.try_set(next);
        }
    });
}

#[component]
pub(super) fn ProcView() -> impl IntoView {
    let state = RwSignal::new(LoadState::Closed);
    let sequence = StoredValue::new(0_u64);
    let scope = RwSignal::new("");
    let start = move || {
        let request = sequence.get_value().wrapping_add(1);
        sequence.set_value(request);
        state.set(LoadState::Loading(request));
        fetch_snapshot(state, request, scope.get_untracked());
    };
    let open = move || state.with(|value| !matches!(value, LoadState::Closed));
    let busy = move || state.with(|value| matches!(value, LoadState::Loading(_)));

    view! {
        <div class="configuration-panel">
            <button type="button" class="quiet" aria-controls="performance-processes"
                aria-expanded=move || open().to_string()
                on:click=move |_| {
                    if state.with_untracked(|value| matches!(value, LoadState::Closed)) {
                        start();
                    } else {
                        state.set(LoadState::Closed);
                        scope.set("");
                    }
                }>{move || if open() { "收起托管进程" } else { "查看托管进程" }}</button>
            <div id="performance-processes" class="configuration-panel" hidden=move || !open()>
                <section class="module-panel" aria-labelledby="perf-processes-heading">
                    <h2 id="perf-processes-heading">"托管进程"</h2>
                    <div class="list-toolbar">
                        <label for="perf-process-scope">"模块"</label>
                        <select id="perf-process-scope" disabled=busy prop:value=move || scope.get()
                            on:change=move |event| {
                                if !open() || busy() {
                                    return;
                                }
                                if let Some(next) = select_scope(&event_target_value(&event))
                                    && next != scope.get_untracked()
                                {
                                    scope.set(next);
                                    start();
                                }
                            }>
                            {PROCESS_SCOPES.into_iter().map(|(value, label)| view! {
                                <option value=value>{label}</option>
                            }).collect_view()}
                        </select>
                        <button type="button" class="quiet" disabled=busy
                            on:click=move |_| {
                                if state.with_untracked(|value| matches!(value, LoadState::Loaded(..) | LoadState::Failed(_))) {
                                    start();
                                }
                            }>"刷新进程"</button>
                    </div>
                    {move || state.with(|value| match value {
                        LoadState::Closed => ().into_any(),
                        LoadState::Loading(_) => view! {
                            <p class="list-empty" role="status">"正在读取托管进程快照…"</p>
                        }.into_any(),
                        LoadState::Failed(notice) => view! {
                            <p class="list-empty" role="status">{*notice}</p>
                        }.into_any(),
                        LoadState::Loaded(snapshot, scope) => render_snapshot(snapshot, scope).into_any(),
                    })}
                </section>
            </div>
        </div>
    }
}

fn render_time(stamp: String) -> impl IntoView {
    let datetime = stamp.clone();
    view! { <time datetime=datetime>{stamp}</time> }
}

fn format_sample_age(milliseconds: u64) -> String {
    if milliseconds < 1_000 {
        "不到 1 秒".to_owned()
    } else {
        format!("约 {} 秒", milliseconds / 1_000)
    }
}

fn format_history_rss(value: Option<f64>) -> String {
    value
        .filter(|bytes| (0.0..=u64::MAX as f64).contains(bytes) && bytes.fract() == 0.0)
        .map_or_else(|| "暂无数据".to_owned(), |bytes| format!("{bytes:.0} 字节"))
}

fn format_rss(value: Option<u64>) -> String {
    value.map_or_else(|| "暂无数据".to_owned(), |bytes| format!("{bytes} 字节"))
}

fn render_history(points: &[ProcessPoint], name: &str) -> AnyView {
    if points.is_empty() {
        return "暂无数据".into_any();
    }
    let label = format!("{name} 的近期采样");
    let rows = points
        .iter()
        .filter_map(|point| {
            let stamp = point.at.clone()?;
            let cpu = format_metric(point.cpu, "%");
            let rss = format_history_rss(point.rss);
            Some(view! {
                <tr>
                    <th scope="row">{render_time(stamp)}</th>
                    <td>{cpu}</td>
                    <td>{rss}</td>
                </tr>
            })
        })
        .collect_view();
    view! {
        <details>
            <summary>{label}</summary>
            <div class="table-scroll">
                <table aria-label="近期托管进程采样">
                    <thead><tr>
                        <th scope="col">"UTC 时间"</th>
                        <th scope="col">"CPU"</th>
                        <th scope="col">"常驻内存（RSS）"</th>
                    </tr></thead>
                    <tbody>{rows}</tbody>
                </table>
            </div>
        </details>
    }
    .into_any()
}

fn render_snapshot(snapshot: &Snapshot, scope: &str) -> impl IntoView + use<> {
    let sampled_at = snapshot.sampled_at.clone();
    let age = snapshot.sample_age_ms.map(format_sample_age);
    let total_cpu = format_metric(snapshot.total_cpu, "%");
    let total_rss = format_rss(snapshot.total_rss);
    let has_totals = snapshot.total_cpu.is_some() || snapshot.total_rss.is_some();
    let total_scope = if scope.is_empty() {
        "全部模块"
    } else {
        "所选模块"
    };
    let empty = snapshot.processes.is_empty();
    let show_row_times = snapshot
        .processes
        .iter()
        .any(|row| row.sampled_at.is_some());
    let show_history = snapshot.processes.iter().any(|row| !row.history.is_empty());
    let show_launch = snapshot
        .processes
        .iter()
        .any(|row| row.started_at.is_some() || row.restarts.is_some());
    let rows = snapshot
        .processes
        .iter()
        .map(|row| {
            let module = row.module.clone();
            let name = row.name.clone();
            let cpu = format_metric(row.cpu, "%");
            let rss = format_rss(row.rss);
            let status = row.status();
            let sampled_at = row.sampled_at.clone();
            let started_at = row.started_at.clone();
            let restarts = row
                .restarts
                .map_or_else(|| "—".to_owned(), |count| count.to_string());
            let history = show_history.then(|| render_history(&row.history, &name));
            view! {
                <tr>
                    <td>{module}</td><th scope="row">{name}</th>
                    <td>{cpu}</td><td>{rss}</td><td>{status}</td>
                    {show_launch.then(|| view! {
                        <td>{started_at.map(render_time)}</td><td>{restarts}</td>
                    })}
                    {show_row_times.then(|| view! {
                        <td>{match sampled_at {
                            Some(stamp) => render_time(stamp).into_any(),
                            None => "—".into_any(),
                        }}</td>
                    })}
                    {history.map(|history| view! { <td>{history}</td> })}
                </tr>
            }
        })
        .collect_view();
    view! {
        <dl class="metrics">
            {sampled_at.map(|stamp| view! {
                <div><dt>"快照采样时间（UTC）"</dt><dd>{render_time(stamp)}</dd></div>
            })}
            {age.map(|value| view! {
                <div><dt>"读取时距采样已过"</dt><dd>{value}</dd></div>
            })}
            <div><dt>{total_scope}" CPU 采样合计"</dt><dd>{total_cpu}</dd></div>
            <div><dt>{total_scope}" 常驻内存（RSS）采样合计"</dt><dd>{total_rss}</dd></div>
        </dl>
        {has_totals.then(|| view! {
            <p class="help">"合计按服务端快照计算，可能包含已离开登记的保留期采样。"</p>
        })}
        {snapshot.truncated.then(|| view! {
            <p class="list-empty" role="status">
                {format!("最多显示 {MAX_RENDERED_PROCESSES} 条进程记录。")}
            </p>
        })}
        {if empty {
            view! {
                <p class="list-empty" role="status">
                    {if scope.is_empty() {
                        "暂无托管进程记录。若已启动托管程序，请等待下一次采样后刷新。"
                    } else {
                        "该模块暂无托管进程记录。若已启动托管程序，请等待下一次采样后刷新。"
                    }}
                </p>
            }.into_any()
        } else {
            view! {
                <div class="table-scroll">
                    <table aria-label="托管进程采样">
                        <thead><tr>
                            <th scope="col">"模块"</th><th scope="col">"名称"</th>
                            <th scope="col">"CPU"</th><th scope="col">"常驻内存（RSS）"</th><th scope="col">"状态"</th>
                            {show_launch.then(|| view! {
                                <th scope="col">"启动时间（UTC）"</th><th scope="col">"自动重启次数"</th>
                            })}
                            {show_row_times.then(|| view! { <th scope="col">"指标采样时间（UTC）"</th> })}
                            {show_history.then(|| view! { <th scope="col">"近期采样"</th> })}
                        </tr></thead>
                        <tbody>{rows}</tbody>
                    </table>
                </div>
            }.into_any()
        }}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_selector_only_builds_the_supported_queries() {
        for (value, _) in PROCESS_SCOPES {
            let selected = select_scope(value).unwrap();
            let expected = if value.is_empty() {
                "api/perf/processes".to_owned()
            } else {
                format!("api/perf/processes?scope={value}")
            };
            assert_eq!(process_path(selected), expected);
        }
        for invalid in [
            "frp:private",
            "frp&scope=smb",
            "%66rp",
            " frp",
            "FRP",
            "new-module",
        ] {
            assert!(select_scope(invalid).is_none(), "{invalid}");
        }
    }

    #[test]
    fn scoped_snapshots_fail_closed_on_foreign_or_unverifiable_rows() {
        let response = |keys: &[&str]| {
            let rows: Vec<_> = keys
                .iter()
                .map(|key| {
                    serde_json::json!({
                        "key": key, "name": "frpc", "gone": false,
                        "history": [{"at": "2026-12-02T23:01:05Z", "cpu": 0.0, "rss": 1024}]
                    })
                })
                .collect();
            serde_json::from_value(serde_json::json!({ "processes": rows })).unwrap()
        };
        let snapshot = Snapshot::for_scope(response(&["frp:client:private"]), "frp").unwrap();
        assert_eq!(snapshot.processes[0].module, "frp");
        assert_eq!(snapshot.processes[0].history.len(), 1);
        assert!(
            Snapshot::for_scope(response(&[]), "frp")
                .unwrap()
                .processes
                .is_empty()
        );
        for foreign in ["netbird:private", "frp-other:private", "frp", "frp:"] {
            assert!(matches!(
                Snapshot::for_scope(response(&["frp:client", foreign]), "frp"),
                Err(api::Error::BadResponse)
            ));
        }
        let snapshot = Snapshot::for_scope(response(&["frp:client", "netbird:node"]), "").unwrap();
        assert_eq!(snapshot.processes.len(), 2);
    }

    #[test]
    fn scoped_totals_cover_the_snapshot_when_visible_rows_are_truncated() {
        let row = serde_json::json!({
            "key":"frp:main", "name":"frpc", "gone":false, "cpu":2.0, "rss":2048
        });
        let count = MAX_RENDERED_PROCESSES + 1;
        let response = serde_json::from_value(serde_json::json!({
            "processes": vec![row; count],
            "totalCpu": count as f64 * 2.0,
            "totalRss": count as u64 * 2048
        }))
        .unwrap();
        let snapshot = Snapshot::for_scope(response, "frp").unwrap();
        assert!(snapshot.truncated);
        assert_eq!(snapshot.processes.len(), MAX_RENDERED_PROCESSES);
        assert_eq!(snapshot.total_cpu, Some(count as f64 * 2.0));
        assert_eq!(snapshot.total_rss, Some(count as u64 * 2048));
    }

    #[test]
    fn totals_distinguish_missing_readings_and_reject_invalid_values() {
        let snapshot = |json| {
            let response = serde_json::from_value::<Response>(json).unwrap();
            Snapshot::for_scope(response, "").unwrap()
        };
        let legacy = snapshot(serde_json::json!({"processes":[]}));
        assert_eq!((legacy.total_cpu, legacy.total_rss), (None, None));
        let zero = snapshot(serde_json::json!({"processes": [], "totalCpu": 0, "totalRss": 0}));
        assert_eq!(format_metric(zero.total_cpu, "%"), "0.00%");
        assert_eq!(format_rss(zero.total_rss), "0 字节");
        let partial =
            snapshot(serde_json::json!({"processes": [], "totalCpu": null, "totalRss": 0}));
        assert_eq!((partial.total_cpu, partial.total_rss), (None, Some(0)));
        let negative_cpu = serde_json::from_value(serde_json::json!({
            "processes": [], "totalCpu": -1.0
        }))
        .unwrap();
        assert!(matches!(
            Snapshot::for_scope(negative_cpu, ""),
            Err(api::Error::BadResponse)
        ));
        assert!(
            serde_json::from_value::<Response>(
                serde_json::json!({"processes": [], "totalRss": -1})
            )
            .is_err()
        );
        assert!(
            serde_json::from_value::<Response>(
                serde_json::json!({"processes": [], "totalCpu": "unknown"})
            )
            .is_err()
        );
    }

    #[test]
    fn snapshot_keeps_only_safe_labels_and_bounds_rows() {
        let response = serde_json::from_value(serde_json::json!({
            "processes": [
                {"key":"frp:private-instance","name":"frpc","pid":101,"cpu":null,
                 "rss":0,"gone":false,"history":[],"command":"/private/executable --secret"},
                {"key":"tailscale:main","name":"tailscaled","cpu":0.0,"rss":null,"gone":true},
                {"key":"frp:main","name":"/private/executable","gone":false},
                {"key":"/private/module:main","name":"frpc","gone":false}
            ],
            "totalCpu": 0.0, "totalRss": 0
        }))
        .unwrap();
        let snapshot = Snapshot::new(response);
        assert_eq!(snapshot.processes.len(), 2);
        let first = &snapshot.processes[0];
        assert_eq!(
            (first.module.as_str(), first.name.as_str()),
            ("frp", "frpc")
        );
        assert_eq!((first.cpu, first.rss, first.gone), (None, Some(0), false));
        assert_eq!(first.status(), "已登记");
        let gone = &snapshot.processes[1];
        assert_eq!((gone.cpu, gone.rss, gone.gone), (Some(0.0), None, true));
        assert_eq!(gone.status(), "已离开登记（保留期）");
        assert!(snapshot.sampled_at.is_none());
        assert!(snapshot.sample_age_ms.is_none());

        let response = serde_json::from_value(serde_json::json!({
            "processes": vec![serde_json::json!({
                "key":"frp:main","name":"frpc","gone":false
            }); MAX_RENDERED_PROCESSES + 1]
        }))
        .unwrap();
        let snapshot = Snapshot::new(response);
        assert_eq!(snapshot.processes.len(), MAX_RENDERED_PROCESSES);
        assert!(snapshot.truncated);
    }

    #[test]
    fn snapshot_distinguishes_sampling_status_and_retained_readings() {
        let response = serde_json::from_value(serde_json::json!({
            "sampledAt":"2026-12-02T23:01:05Z","sampleAgeMs":1240,
            "processes":[
                {"key":"frp:one","name":"frpc","cpu":0.0,"rss":1024,"gone":false,
                 "sampleStatus":"available","sampledAt":"2026-12-02T23:01:05Z",
                 "startedAt":"2026-12-02T23:01:00Z","restarts":0},
                {"key":"tailscale:main","name":"tailscaled","cpu":null,"rss":null,"gone":false,
                 "sampleStatus":"unavailable","sampledAt":null},
                {"key":"frp:two","name":"frps","cpu":0.2,"rss":2048,"gone":true,
                 "sampleStatus":"gone","sampledAt":"2026-12-02T23:01:00.123Z"},
                {"key":"frp:three","name":"frpc","gone":false,"sampleStatus":"future"}
            ]
        }))
        .unwrap();
        let snapshot = Snapshot::new(response);
        assert_eq!(snapshot.sampled_at.as_deref(), Some("2026-12-02T23:01:05Z"));
        assert_eq!(snapshot.sample_age_ms, Some(1240));
        assert_eq!(snapshot.processes[0].status(), "已采样");
        assert_eq!(snapshot.processes[0].cpu, Some(0.0));
        assert_eq!(
            snapshot.processes[0].started_at.as_deref(),
            Some("2026-12-02T23:01:00Z")
        );
        assert_eq!(snapshot.processes[0].restarts, Some(0));
        assert_eq!(snapshot.processes[1].status(), "采样不可用");
        assert!(snapshot.processes[1].sampled_at.is_none());
        assert!(snapshot.processes[1].started_at.is_none());
        assert!(snapshot.processes[1].restarts.is_none());
        let gone = &snapshot.processes[2];
        assert_eq!(gone.status(), "已离开登记（保留期）");
        assert_eq!(gone.sampled_at.as_deref(), Some("2026-12-02T23:01:00.123Z"));
        assert_eq!(snapshot.processes[3].status(), "已登记");
    }

    #[test]
    fn empty_snapshots_preserve_reported_age_and_ignore_invalid_times() {
        let response = serde_json::from_value(serde_json::json!({
            "sampledAt":"not a timestamp","sampleAgeMs":999,"processes":[]
        }))
        .unwrap();
        let snapshot = Snapshot::new(response);
        assert!(snapshot.processes.is_empty());
        assert!(snapshot.sampled_at.is_none());
        assert_eq!(
            snapshot.sample_age_ms.map(format_sample_age).as_deref(),
            Some("不到 1 秒")
        );
        assert_eq!(format_sample_age(1000), "约 1 秒");
    }

    #[test]
    fn history_keeps_ordered_utc_samples_and_separates_missing_from_zero() {
        let response: Response = serde_json::from_value(serde_json::json!({
            "processes":[{
                "key":"frp:private-instance","name":"frpc","gone":false,
                "history":[
                    {"at":"2026-12-02T23:01:06Z","cpu":null,"rss":1024.0},
                    {"at":"2026-12-02T23:01:05.10+00:00","cpu":-1.0,"rss":null,"pid":12},
                    {"at":"2026-12-02T23:01:05Z","cpu":0.0,"rss":0.0},
                    {"at":"2026-12-02T23:01:05.01Z","cpu":50.0,"rss":-1.0},
                    {"at":"2026-12-02T23:01:05+01:00","cpu":1.0,"rss":1.0},
                    {"at":"2026-02-29T23:01:05Z","cpu":1.0,"rss":1.0}
                ]
            }]
        }))
        .unwrap();
        let snapshot = Snapshot::new(response);
        let row = &snapshot.processes[0];
        assert_eq!(row.module, "frp");
        assert_eq!(
            row.history
                .iter()
                .filter_map(|point| point.at.as_deref())
                .collect::<Vec<_>>(),
            [
                "2026-12-02T23:01:05Z",
                "2026-12-02T23:01:05.01Z",
                "2026-12-02T23:01:05.10+00:00",
                "2026-12-02T23:01:06Z",
            ]
        );
        assert_eq!(format_metric(row.history[0].cpu, "%"), "0.00%");
        assert_eq!(format_history_rss(row.history[0].rss), "0 字节");
        assert_eq!(format_history_rss(row.history[1].rss), "暂无数据");
        assert_eq!(format_metric(row.history[2].cpu, "%"), "暂无数据");
        assert_eq!(format_history_rss(row.history[2].rss), "暂无数据");
        assert_eq!(format_history_rss(row.history[3].rss), "1024 字节");
    }

    #[test]
    fn missing_invalid_or_oversized_history_keeps_current_snapshots() {
        for history in [
            serde_json::Value::Null,
            serde_json::json!({"future": []}),
            serde_json::json!([{"at":"2026-12-02T23:01:05Z","cpu":"bad","rss":0}]),
            serde_json::json!(vec![
                serde_json::json!({"at":"2026-12-02T23:01:05Z","cpu":1.0});
                MAX_HISTORY_POINTS + 1
            ]),
        ] {
            let response = serde_json::from_value(serde_json::json!({
                "processes":[{
                    "key":"frp:main","name":"frpc","gone":false,"cpu":0.0,
                    "history": history,
                }]
            }))
            .unwrap();
            let snapshot = Snapshot::new(response);
            assert_eq!(snapshot.processes[0].cpu, Some(0.0));
            assert!(snapshot.processes[0].history.is_empty());
        }
    }
}
