use leptos::prelude::*;
use serde::Deserialize;
use wasm_bindgen_futures::spawn_local;

use super::{format_metric, perf_notice, sample_value};
use crate::{
    api::{self, Error},
    list::Page,
};

const DAY_POINTS_PER_PAGE: usize = 24;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Window {
    Minute,
    Hour,
    Day,
}

impl Window {
    const ALL: [Self; 3] = [Self::Minute, Self::Hour, Self::Day];

    fn tag(self) -> &'static str {
        match self {
            Self::Minute => "60s",
            Self::Hour => "1h",
            Self::Day => "24h",
        }
    }

    fn step(self) -> u32 {
        match self {
            Self::Minute => 5,
            Self::Hour => 60,
            Self::Day => 300,
        }
    }

    fn limit(self) -> usize {
        match self {
            Self::Minute => 12,
            Self::Hour => 60,
            Self::Day => 288,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Minute => "最近 60 秒",
            Self::Hour => "最近 1 小时",
            Self::Day => "最近 24 小时",
        }
    }

    fn description(self) -> &'static str {
        match self {
            Self::Minute => "最近 60 秒，每 5 秒采样。",
            Self::Hour => "最近 1 小时，每分钟平均值。",
            Self::Day => "最近 24 小时，每 5 分钟平均值。",
        }
    }

    fn page_size(self) -> usize {
        match self {
            Self::Day => DAY_POINTS_PER_PAGE,
            _ => self.limit(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Metric {
    HostCpu,
    HostMem,
    HostDisk,
    HostLoad1,
    NetRx,
    NetTx,
    ProcCpu,
    ProcRss,
}

impl Metric {
    const ALL: [Self; 8] = [
        Self::HostCpu,
        Self::HostMem,
        Self::HostDisk,
        Self::HostLoad1,
        Self::NetRx,
        Self::NetTx,
        Self::ProcCpu,
        Self::ProcRss,
    ];

    fn label(self) -> &'static str {
        match self {
            Self::HostCpu => "主机 CPU",
            Self::HostMem => "主机内存使用率",
            Self::HostDisk => "配置分区使用率",
            Self::HostLoad1 => "主机负载（1 分钟）",
            Self::NetRx => "主机接收速率",
            Self::NetTx => "主机发送速率",
            Self::ProcCpu => "FerrumGate 进程 CPU",
            Self::ProcRss => "进程 RSS",
        }
    }

    fn unit(self) -> &'static str {
        match self {
            Self::HostCpu | Self::HostMem | Self::HostDisk | Self::ProcCpu => "%",
            Self::HostLoad1 => "",
            Self::NetRx | Self::NetTx => " B/s",
            Self::ProcRss => " MiB",
        }
    }

    fn reading(self, value: Option<f64>) -> Option<f64> {
        sample_value(value)
            .filter(|value| !matches!(self, Self::HostMem | Self::HostDisk) || *value <= 100.0)
            .map(|value| match self {
                Self::ProcRss => value / 1_048_576.0,
                _ => value,
            })
    }

    fn scale(self, max_reading: f64) -> f64 {
        match self {
            Self::HostMem | Self::HostDisk => 100.0,
            Self::HostCpu | Self::ProcCpu => max_reading.max(100.0),
            Self::HostLoad1 | Self::NetRx | Self::NetTx | Self::ProcRss => max_reading.max(1.0),
        }
    }

    fn format(self, reading: Option<f64>) -> String {
        if matches!(self, Self::NetRx | Self::NetTx)
            && let Some(rate) = sample_value(reading)
        {
            const KIB: f64 = 1_024.0;
            const MIB: f64 = KIB * KIB;
            if rate >= MIB {
                return format_metric(Some(rate / MIB), " MiB/s");
            }
            if rate >= KIB {
                return format_metric(Some(rate / KIB), " KiB/s");
            }
            if rate > 0.0 && rate < 0.01 {
                return "<0.01 B/s".to_owned();
            }
        }
        format_metric(reading, self.unit())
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
    host_mem: Series,
    #[serde(default)]
    host_disk: Series,
    #[serde(default)]
    host_load1: Series,
    #[serde(default)]
    net_rx_bps: Series,
    #[serde(default)]
    net_tx_bps: Series,
    #[serde(default)]
    proc_cpu: Series,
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

fn newest_page(points: &[Point], requested: usize, window: Window) -> Page<'_, Point> {
    let size = window.page_size();
    let count = points.len().div_ceil(size).max(1);
    let number = requested.clamp(1, count);
    let end = points.len() - (number - 1) * size;
    let start = end.saturating_sub(size);
    Page {
        rows: &points[start..end],
        number,
        count,
    }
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
    let page = RwSignal::new(1_usize);
    let state = RwSignal::new(HistoryState::Loading);
    let busy = move || state.with(|value| matches!(value, HistoryState::Loading));
    let update = move |range| {
        if !state.with_untracked(|value| matches!(value, HistoryState::Loading)) {
            batch(|| {
                window.set(range);
                page.set(1);
                state.set(HistoryState::Loading);
            });
            fetch_history(state, range);
        }
    };
    let select_metric = move |next| {
        if metric.get_untracked() != next {
            batch(|| {
                metric.set(next);
                page.set(1);
            });
        }
    };
    fetch_history(state, Window::Minute);
    let ranges = Window::ALL
        .into_iter()
        .map(|range| {
            view! {
                <button class="quiet" type="button" disabled=busy
                    aria-pressed=move || (window.get() == range).to_string()
                    on:click=move |_| {
                        if window.get_untracked() != range { update(range); }
                    }>{range.label()}</button>
            }
        })
        .collect_view();
    let metrics = Metric::ALL
        .into_iter()
        .map(|choice| {
            view! {
                <button class="quiet" type="button"
                    aria-pressed=move || (metric.get() == choice).to_string()
                    on:click=move |_| select_metric(choice)>{choice.label()}</button>
            }
        })
        .collect_view();

    view! {
        <section class="module-panel" aria-labelledby="perf-history-heading">
            <h2 id="perf-history-heading">"性能历史"</h2>
            <div class="list-toolbar" role="group" aria-label="历史时间窗口">
                {ranges}
                <button class="quiet" type="button" disabled=busy
                    on:click=move |_| update(window.get_untracked())>"刷新历史"</button>
            </div>
            <div class="list-toolbar" role="group" aria-label="历史指标">
                {metrics}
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
                        Metric::HostMem => &series.host_mem,
                        Metric::HostDisk => &series.host_disk,
                        Metric::HostLoad1 => &series.host_load1,
                        Metric::NetRx => &series.net_rx_bps,
                        Metric::NetTx => &series.net_tx_bps,
                        Metric::ProcCpu => &series.proc_cpu,
                        Metric::ProcRss => &series.proc_rss,
                    };
                    render_series(series, selected, window.get(), page).into_any()
                }
            })}
        </section>
    }
}

fn render_series(
    series: &Series,
    metric: Metric,
    window: Window,
    page: RwSignal<usize>,
) -> impl IntoView + use<> {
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
    let max = metric.scale(max);
    let scale = format!("{} 量尺上限 {}。", metric.label(), metric.format(Some(max)));
    let visible = newest_page(points, page.get(), window);
    let current = visible.number;
    let pages = visible.count;
    let page_label = format!("第 {current} / {pages} 页，共 {} 个采样点", points.len());
    let rows = visible
        .rows
        .iter()
        .rev()
        .map(|point| {
            let at = point.at.clone();
            let datetime = at.clone();
            let reading = metric.reading(point.value);
            let text = metric.format(reading);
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
        <p class="list-empty">
            {window.description()}" "{scale}
            {matches!(metric, Metric::NetRx | Metric::NetTx).then_some(" 汇总主机网络接口流量。")}
        </p>
        <div class="table-scroll">
            <table aria-label=metric.label()>
                <thead><tr><th scope="col">"采样时间"</th><th scope="col">"数值"</th><th scope="col">"计量"</th></tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
        {(pages > 1).then(|| view! {
            <div class="list-pagination" role="group" aria-label="历史采样分页">
                <span role="status">{page_label}</span>
                <button class="quiet" type="button" disabled={current <= 1}
                    on:click=move |_| page.set(current.saturating_sub(1))>"较新一页"</button>
                <button class="quiet" type="button" disabled={current >= pages}
                    on:click=move |_| page.set(current.saturating_add(1))>"较早一页"</button>
            </div>
        })}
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
                "hostMem":{"points":[
                    {"at":"2026-12-01T00:00:00Z","value":null},
                    {"at":"2026-12-01T00:00:05Z","value":0},
                    {"at":"2026-12-01T00:00:10Z","value":76.25},
                    {"at":"2026-12-01T00:00:15Z","value":100},
                    {"at":"2026-12-01T00:00:20Z","value":101}
                ]},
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
        let memory = Metric::HostMem;
        let points = recent_points(&data.series.host_mem, Window::Minute);
        assert_eq!(
            points
                .iter()
                .map(|point| memory.reading(point.value))
                .collect::<Vec<_>>(),
            [None, Some(0.0), Some(76.25), Some(100.0), None]
        );
        assert_eq!(
            format_metric(memory.reading(points[1].value), memory.unit()),
            "0.00%"
        );
        assert_eq!(memory.reading(Some(-1.0)), None);
        assert_eq!(memory.reading(Some(f64::INFINITY)), None);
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

    #[test]
    fn config_volume_history_preserves_zero_and_rejects_invalid_percentages() {
        let data: Overview = serde_json::from_str(
            r#"{"range":"24h","step":300,"series":{"hostDisk":{"points":[
                {"at":"2026-12-02T00:00:00Z","value":null},
                {"at":"2026-12-02T00:05:00Z","value":0},
                {"at":"2026-12-02T00:10:00Z","value":73.25},
                {"at":"2026-12-02T00:15:00Z","value":100},
                {"at":"2026-12-02T00:20:00Z","value":101},
                {"at":"2026-12-02T00:25:00Z","value":-1}
            ]}}}"#,
        )
        .unwrap();
        let metric = Metric::HostDisk;
        let readings = recent_points(&data.series.host_disk, Window::Day)
            .iter()
            .map(|point| metric.reading(point.value))
            .collect::<Vec<_>>();
        assert_eq!(
            readings,
            [None, Some(0.0), Some(73.25), Some(100.0), None, None]
        );
        assert_eq!(format_metric(readings[1], metric.unit()), "0.00%");
        assert_eq!(metric.reading(Some(f64::INFINITY)), None);
        assert_eq!(metric.scale(73.25), 100.0);
    }

    #[test]
    fn process_cpu_preserves_missing_zero_and_multicore_readings() {
        let data: Overview = serde_json::from_str(
            r#"{"range":"24h","step":300,"series":{
                "procCpu":{"points":[
                    {"at":"2026-12-02T00:00:00Z","value":null},
                    {"at":"2026-12-02T00:05:00Z","value":0},
                    {"at":"2026-12-02T00:10:00Z","value":165.25}
                ]}
            }}"#,
        )
        .unwrap();
        let readings = recent_points(&data.series.proc_cpu, Window::Day)
            .iter()
            .map(|point| Metric::ProcCpu.reading(point.value))
            .collect::<Vec<_>>();
        assert_eq!(readings, [None, Some(0.0), Some(165.25)]);
        assert_eq!(Metric::ProcCpu.scale(165.25), 165.25);
        assert_eq!(Metric::ProcCpu.scale(0.0), 100.0);
    }

    #[test]
    fn network_history_keeps_bytes_per_second_and_selects_display_units() {
        let data: Overview = serde_json::from_str(
            r#"{"range":"24h","step":300,"series":{
                "netRxBps":{"points":[
                    {"at":"2026-12-02T00:00:00Z","value":null},
                    {"at":"2026-12-02T00:05:00Z","value":0},
                    {"at":"2026-12-02T00:10:00Z","value":1024},
                    {"at":"2026-12-02T00:15:00Z","value":2097152}
                ]},
                "netTxBps":{"points":[
                    {"at":"2026-12-02T00:00:00Z","value":-1},
                    {"at":"2026-12-02T00:05:00Z","value":0.001},
                    {"at":"2026-12-02T00:10:00Z","value":512.5}
                ]}
            }}"#,
        )
        .unwrap();
        let readings = |metric: Metric, series: &Series| {
            recent_points(series, Window::Day)
                .iter()
                .map(|point| metric.reading(point.value))
                .collect::<Vec<_>>()
        };
        let rx = readings(Metric::NetRx, &data.series.net_rx_bps);
        let tx = readings(Metric::NetTx, &data.series.net_tx_bps);
        assert_eq!(rx, [None, Some(0.0), Some(1024.0), Some(2_097_152.0)]);
        assert_eq!(tx, [None, Some(0.001), Some(512.5)]);
        assert_eq!(Metric::NetRx.format(rx[0]), "暂无数据");
        assert_eq!(Metric::NetRx.format(rx[1]), "0.00 B/s");
        assert_eq!(Metric::NetRx.format(rx[2]), "1.00 KiB/s");
        assert_eq!(Metric::NetRx.format(rx[3]), "2.00 MiB/s");
        assert_eq!(Metric::NetTx.format(tx[1]), "<0.01 B/s");
        assert_eq!(Metric::NetTx.format(tx[2]), "512.50 B/s");
        assert_eq!(Metric::NetTx.scale(0.0), 1.0);
    }

    #[test]
    fn day_window_pages_real_points_newest_first_without_filling_gaps() {
        assert_eq!(Window::Day.tag(), "24h");
        assert_eq!(Window::Day.step(), 300);
        let series = Series {
            points: (0..303)
                .map(|index| Point {
                    at: index.to_string(),
                    value: (index % 2 == 0).then_some(0.0),
                })
                .collect(),
        };
        let points = recent_points(&series, Window::Day);
        assert_eq!(points.len(), 288);
        let newest = newest_page(points, 1, Window::Day);
        assert_eq!(
            (newest.number, newest.count, newest.rows.len()),
            (1, 12, 24)
        );
        assert_eq!(newest.rows.last().unwrap().at, "302");
        assert_eq!(newest.rows[0].at, "279");
        assert_eq!(newest.rows[0].value, None);
        assert_eq!(newest.rows[1].value, Some(0.0));
        let oldest = newest_page(points, usize::MAX, Window::Day);
        assert_eq!((oldest.number, oldest.rows.len()), (12, 24));
        assert_eq!(oldest.rows[0].at, "15");
        let short = &points[..25];
        assert_eq!(newest_page(short, 1, Window::Day).rows[0].at, "16");
        assert_eq!(newest_page(short, 2, Window::Day).rows[0].at, "15");
        assert_eq!(newest_page(short, 2, Window::Day).rows.len(), 1);
    }
}
