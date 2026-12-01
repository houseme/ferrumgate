use leptos::prelude::*;
use serde::Deserialize;
use wasm_bindgen_futures::spawn_local;

use super::{format_metric, perf_notice, sample_value};
use crate::api::{self, Error};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Window {
    Minute,
    Hour,
}

impl Window {
    fn tag(self) -> &'static str {
        match self {
            Self::Minute => "60s",
            Self::Hour => "1h",
        }
    }

    fn step(self) -> u32 {
        match self {
            Self::Minute => 5,
            Self::Hour => 60,
        }
    }

    fn limit(self) -> usize {
        match self {
            Self::Minute => 12,
            Self::Hour => 60,
        }
    }

    fn description(self) -> &'static str {
        match self {
            Self::Minute => "最近 60 秒，每 5 秒采样。",
            Self::Hour => "最近 1 小时，每分钟平均值。",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Metric {
    HostCpu,
    HostLoad1,
    ProcRss,
}

impl Metric {
    fn label(self) -> &'static str {
        match self {
            Self::HostCpu => "主机 CPU",
            Self::HostLoad1 => "主机负载（1 分钟）",
            Self::ProcRss => "进程 RSS",
        }
    }

    fn unit(self) -> &'static str {
        match self {
            Self::HostCpu => "%",
            Self::HostLoad1 => "",
            Self::ProcRss => " MiB",
        }
    }

    fn reading(self, value: Option<f64>) -> Option<f64> {
        sample_value(value).map(|value| match self {
            Self::HostCpu | Self::HostLoad1 => value,
            Self::ProcRss => value / 1_048_576.0,
        })
    }
}

#[derive(Deserialize)]
struct Point {
    at: String,
    value: Option<f64>,
}

#[derive(Default, Deserialize)]
struct Series {
    points: Vec<Point>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Metrics {
    #[serde(default)]
    host_cpu: Series,
    #[serde(default)]
    host_load1: Series,
    #[serde(default)]
    proc_rss: Series,
}

#[derive(Deserialize)]
struct Overview {
    range: String,
    step: u32,
    series: Metrics,
}

enum HistoryState {
    Loading,
    Ready(Metrics),
    Failed(&'static str),
}

fn recent_points(series: &Series, window: Window) -> &[Point] {
    &series.points[series.points.len().saturating_sub(window.limit())..]
}

fn fetch_history(state: RwSignal<HistoryState>, window: Window) {
    spawn_local(async move {
        let path = format!("api/perf/overview?range={}", window.tag());
        let next = match api::get::<Overview>(&path).await {
            Ok(overview) if overview.range == window.tag() && overview.step == window.step() => {
                HistoryState::Ready(overview.series)
            }
            Ok(_) => HistoryState::Failed(perf_notice(Error::BadResponse)),
            Err(error) => HistoryState::Failed(perf_notice(error)),
        };
        let _ = state.try_set(next);
    });
}

#[component]
pub(super) fn PerfHistory() -> impl IntoView {
    let window = RwSignal::new(Window::Minute);
    let metric = RwSignal::new(Metric::HostCpu);
    let state = RwSignal::new(HistoryState::Loading);
    let busy = move || state.with(|value| matches!(value, HistoryState::Loading));
    let update = move |range| {
        if !state.with_untracked(|value| matches!(value, HistoryState::Loading)) {
            window.set(range);
            state.set(HistoryState::Loading);
            fetch_history(state, range);
        }
    };
    fetch_history(state, Window::Minute);

    view! {
        <section class="module-panel" aria-labelledby="perf-history-heading">
            <h2 id="perf-history-heading">"性能历史"</h2>
            <div class="list-toolbar" role="group" aria-label="历史时间窗口">
                <button class="quiet" type="button" disabled=busy
                    aria-pressed=move || (window.get() == Window::Minute).to_string()
                    on:click=move |_| {
                        if window.get_untracked() != Window::Minute { update(Window::Minute); }
                    }>"最近 60 秒"</button>
                <button class="quiet" type="button" disabled=busy
                    aria-pressed=move || (window.get() == Window::Hour).to_string()
                    on:click=move |_| {
                        if window.get_untracked() != Window::Hour { update(Window::Hour); }
                    }>"最近 1 小时"</button>
                <button class="quiet" type="button" disabled=busy
                    on:click=move |_| update(window.get_untracked())>"刷新历史"</button>
            </div>
            <div class="list-toolbar" role="group" aria-label="历史指标">
                <button class="quiet" type="button"
                    aria-pressed=move || (metric.get() == Metric::HostCpu).to_string()
                    on:click=move |_| metric.set(Metric::HostCpu)>{Metric::HostCpu.label()}</button>
                <button class="quiet" type="button"
                    aria-pressed=move || (metric.get() == Metric::HostLoad1).to_string()
                    on:click=move |_| metric.set(Metric::HostLoad1)>{Metric::HostLoad1.label()}</button>
                <button class="quiet" type="button"
                    aria-pressed=move || (metric.get() == Metric::ProcRss).to_string()
                    on:click=move |_| metric.set(Metric::ProcRss)>{Metric::ProcRss.label()}</button>
            </div>
            {move || state.with(|value| match value {
                HistoryState::Loading => view! {
                    <p class="list-empty" role="status">"正在读取性能历史…"</p>
                }.into_any(),
                HistoryState::Failed(notice) => view! {
                    <p class="list-empty" role="status">{*notice}</p>
                }.into_any(),
                HistoryState::Ready(series) => {
                    let selected = metric.get();
                    let series = match selected {
                        Metric::HostCpu => &series.host_cpu,
                        Metric::HostLoad1 => &series.host_load1,
                        Metric::ProcRss => &series.proc_rss,
                    };
                    render_series(series, selected, window.get()).into_any()
                }
            })}
        </section>
    }
}

fn render_series(series: &Series, metric: Metric, window: Window) -> impl IntoView + use<> {
    let points = recent_points(series, window);
    if points.is_empty() {
        return view! {
            <p class="list-empty" role="status">"当前窗口暂无采样。"</p>
        }
        .into_any();
    }
    let Some(max) = points
        .iter()
        .filter_map(|point| metric.reading(point.value))
        .reduce(f64::max)
    else {
        return view! {
            <p class="list-empty" role="status">"当前窗口暂无有效采样。"</p>
        }
        .into_any();
    };
    let max = max.max(if metric == Metric::HostCpu {
        100.0
    } else {
        1.0
    });
    let scale = format!(
        "{} 量尺上限 {}。",
        metric.label(),
        format_metric(Some(max), metric.unit())
    );
    let rows = points
        .iter()
        .rev()
        .map(|point| {
            let at = point.at.clone();
            let datetime = at.clone();
            let reading = metric.reading(point.value);
            let text = format_metric(reading, metric.unit());
            let label = format!("{} {at}", metric.label());
            view! {
                <tr>
                    <th scope="row"><time datetime=datetime>{at}</time></th>
                    <td>{text}</td>
                    <td>{reading.map(|value| view! {
                        <meter class="perf-meter" min="0" max=max value=value aria-label=label/>
                    })}</td>
                </tr>
            }
        })
        .collect_view();
    view! {
        <p class="list-empty">{window.description()}" "{scale}</p>
        <div class="table-scroll">
            <table aria-label=metric.label()>
                <thead><tr><th scope="col">"采样时间"</th><th scope="col">"数值"</th><th scope="col">"计量"</th></tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
    }.into_any()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_actual_series_shape_and_preserves_missing_and_zero() {
        let data: Overview = serde_json::from_str(
            r#"{
            "range":"60s","step":5,"series":{
                "hostCpu":{"range":"60s","step":5,"points":[
                    {"at":"2026-12-01T00:00:00Z","value":null},
                    {"at":"2026-12-01T00:00:05Z","value":0}
                ],"peak":[null,0]},
                "hostLoad1":{"points":[
                    {"at":"2026-12-01T00:00:00Z","value":null},
                    {"at":"2026-12-01T00:00:05Z","value":0},
                    {"at":"2026-12-01T00:00:10Z","value":2.5}
                ]},
                "procRss":{"points":[{"at":"2026-12-01T00:00:05Z","value":2097152}]}
            },"alerts":{"firing":0,"pending":0}}"#,
        )
        .unwrap();
        let points = recent_points(&data.series.host_cpu, Window::Minute);
        assert_eq!(points[0].at, "2026-12-01T00:00:00Z");
        assert_eq!(Metric::HostCpu.reading(points[0].value), None);
        assert_eq!(Metric::HostCpu.reading(points[1].value), Some(0.0));
        let load = Metric::HostLoad1;
        let points = recent_points(&data.series.host_load1, Window::Minute);
        assert_eq!(load.reading(points[0].value), None);
        assert_eq!(load.reading(points[1].value), Some(0.0));
        assert_eq!(
            format_metric(load.reading(points[2].value), load.unit()),
            "2.50"
        );
        assert_eq!(
            Metric::ProcRss.reading(data.series.proc_rss.points[0].value),
            Some(2.0)
        );
    }

    #[test]
    fn caps_overlarge_responses_without_creating_synthetic_points() {
        let series = Series {
            points: (0..70)
                .map(|i| Point {
                    at: i.to_string(),
                    value: None,
                })
                .collect(),
        };
        let minute = recent_points(&series, Window::Minute);
        let hour = recent_points(&series, Window::Hour);
        assert_eq!(minute.len(), 12);
        assert_eq!(minute[0].at, "58");
        assert_eq!(hour.len(), 60);
        assert_eq!(hour[0].at, "10");
        assert_eq!(hour[59].at, "69");
    }
}
