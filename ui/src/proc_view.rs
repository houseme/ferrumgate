use leptos::prelude::*;
use serde::Deserialize;
use wasm_bindgen_futures::spawn_local;

use super::{format_metric, perf_notice};
use crate::api;

const MAX_RENDERED_PROCESSES: usize = 64;

#[derive(Deserialize)]
struct ProcessRow {
    #[serde(rename = "key")]
    module: String,
    name: String,
    cpu: Option<f64>,
    rss: Option<u64>,
    gone: bool,
}

fn display_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
}

#[derive(Deserialize)]
struct Response {
    processes: Vec<ProcessRow>,
}

struct Snapshot {
    processes: Vec<ProcessRow>,
    truncated: bool,
}

impl Snapshot {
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
        }
    }
}

enum LoadState {
    Closed,
    Loading(u64),
    Loaded(Snapshot),
    Failed(&'static str),
}

fn fetch_snapshot(state: RwSignal<LoadState>, request: u64) {
    spawn_local(async move {
        let next = match api::get::<Response>("api/perf/processes").await {
            Ok(response) => LoadState::Loaded(Snapshot::new(response)),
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
    let start = move || {
        let request = sequence.get_value().wrapping_add(1);
        sequence.set_value(request);
        state.set(LoadState::Loading(request));
        fetch_snapshot(state, request);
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
                    }
                }>{move || if open() { "收起托管进程" } else { "查看托管进程" }}</button>
            <div id="performance-processes" class="configuration-panel" hidden=move || !open()>
                <section class="module-panel" aria-labelledby="perf-processes-heading">
                    <h2 id="perf-processes-heading">"托管进程"</h2>
                    <div class="list-toolbar">
                        <button type="button" class="quiet" disabled=busy
                            on:click=move |_| {
                                if state.with_untracked(|value| matches!(value, LoadState::Loaded(_) | LoadState::Failed(_))) {
                                    start();
                                }
                            }>"刷新进程"</button>
                    </div>
                    <p class="list-empty">"当前版本仅在 Linux 服务端采集托管进程。"</p>
                    {move || state.with(|value| match value {
                        LoadState::Closed => ().into_any(),
                        LoadState::Loading(_) => view! {
                            <p class="list-empty" role="status">"正在读取托管进程快照…"</p>
                        }.into_any(),
                        LoadState::Failed(notice) => view! {
                            <p class="list-empty" role="status">{*notice}</p>
                        }.into_any(),
                        LoadState::Loaded(snapshot) if snapshot.processes.is_empty() => view! {
                            <p class="list-empty" role="status">
                                "暂无托管进程快照。若已启动托管程序，请等待下一次采样后刷新。"
                            </p>
                        }.into_any(),
                        LoadState::Loaded(snapshot) => render_snapshot(snapshot).into_any(),
                    })}
                </section>
            </div>
        </div>
    }
}

fn render_snapshot(snapshot: &Snapshot) -> impl IntoView + use<> {
    let rows = snapshot
        .processes
        .iter()
        .map(|row| {
            let module = row.module.clone();
            let name = row.name.clone();
            let cpu = format_metric(row.cpu, "%");
            let rss = row
                .rss
                .map_or_else(|| "暂无数据".to_owned(), |bytes| format!("{bytes} 字节"));
            let status = if row.gone {
                "已离开登记"
            } else {
                "已登记"
            };
            view! {
                <tr>
                    <td>{module}</td><th scope="row">{name}</th>
                    <td>{cpu}</td><td>{rss}</td><td>{status}</td>
                </tr>
            }
        })
        .collect_view();
    view! {
        {snapshot.truncated.then(|| view! {
            <p class="list-empty" role="status">
                {format!("最多显示 {MAX_RENDERED_PROCESSES} 条进程记录。")}
            </p>
        })}
        <div class="table-scroll">
            <table aria-label="托管进程采样">
                <thead><tr>
                    <th scope="col">"模块"</th><th scope="col">"名称"</th>
                    <th scope="col">"CPU"</th><th scope="col">"常驻内存（RSS）"</th><th scope="col">"状态"</th>
                </tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let gone = &snapshot.processes[1];
        assert_eq!((gone.cpu, gone.rss, gone.gone), (Some(0.0), None, true));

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
}
