#[path = "perf_alerts_view.rs"]
mod perf_alerts_view;
#[path = "perf_history.rs"]
mod perf_history;
#[path = "perf_rules_view.rs"]
mod perf_rules_view;
#[path = "proc_view.rs"]
mod proc_view;

use leptos::prelude::*;
use serde::Deserialize;
use wasm_bindgen_futures::spawn_local;

use crate::api::{self, Error};

const MAX_RENDERED_SITES: usize = 64;

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Site {
    name: String,
    active: Option<u64>,
    qps: Option<f64>,
    err5xx: Option<f64>,
    latency_p95: Option<f64>,
    window_requests: u64,
    healthy_backends: usize,
    total_backends: usize,
    backends_truncated: bool,
}

struct Snapshot {
    sites: Vec<Site>,
    total: usize,
    max_qps: f64,
}

impl Snapshot {
    fn new(mut sites: Vec<Site>) -> Self {
        let total = sites.len();
        sites.truncate(MAX_RENDERED_SITES);
        let max_qps = sites
            .iter()
            .filter_map(|site| sample_value(site.qps))
            .fold(0.0, f64::max);
        Self {
            sites,
            total,
            max_qps: if max_qps > 0.0 { max_qps } else { 1.0 },
        }
    }
}

fn sample_value(value: Option<f64>) -> Option<f64> {
    value.filter(|value| value.is_finite() && *value >= 0.0)
}

fn format_metric(value: Option<f64>, unit: &str) -> String {
    sample_value(value).map_or_else(
        || "暂无数据".to_owned(),
        |value| format!("{value:.2}{unit}"),
    )
}

enum LoadState {
    Loading,
    Loaded(Snapshot),
    Failed(&'static str),
}

fn fetch_snapshot(state: RwSignal<LoadState>) {
    spawn_local(async move {
        let next = match api::get::<Vec<Site>>("api/perf/sites").await {
            Ok(sites) => LoadState::Loaded(Snapshot::new(sites)),
            Err(error) => LoadState::Failed(perf_notice(error)),
        };
        // Navigation can dispose the view while its single request finishes.
        let _ = state.try_set(next);
    });
}

fn perf_notice(error: Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "性能监控未启用，或当前会话无读取权限。",
        Error::Http(404) => "此实例未提供性能监控接口。",
        _ => error.notice(),
    }
}

#[component]
pub fn PerfView() -> impl IntoView {
    let state = RwSignal::new(LoadState::Loading);
    let history_open = RwSignal::new(false);
    let history_loaded = RwSignal::new(false);
    fetch_snapshot(state);

    view! {
        <section class="overview" aria-labelledby="site-perf-heading">
            <div class="overview-heading">
                <h1 id="site-perf-heading">"站点性能"</h1>
                <button type="button" class="quiet"
                    disabled=move || state.with(|state| matches!(state, LoadState::Loading))
                    on:click=move |_| {
                        if !state.with_untracked(|state| matches!(state, LoadState::Loading)) {
                            state.set(LoadState::Loading);
                            fetch_snapshot(state);
                        }
                    }
                >"刷新性能"</button>
            </div>
            {move || state.with(|state| match state {
                LoadState::Loading => view! { <p role="status">"正在读取站点快照…"</p> }.into_any(),
                LoadState::Failed(notice) => view! { <p role="status">{*notice}</p> }.into_any(),
                LoadState::Loaded(snapshot) if snapshot.sites.is_empty() => view! {
                    <p role="status">"暂无站点快照。启用站点统计后，等待下一次采样再刷新。"</p>
                }.into_any(),
                LoadState::Loaded(snapshot) => render_snapshot(snapshot).into_any(),
            })}
            <div class="configuration-panel">
                <button type="button" class="quiet" aria-controls="performance-history"
                    aria-expanded=move || history_open.get().to_string()
                    on:click=move |_| {
                        history_open.update(|open| *open = !*open);
                        if !history_loaded.get_untracked() {
                            history_loaded.set(true);
                        }
                    }>{move || if history_open.get() { "收起性能历史" } else { "查看性能历史" }}</button>
                <div id="performance-history" class="configuration-panel" hidden=move || !history_open.get()>
                    {move || history_loaded.get().then(|| view! { <perf_history::PerfHistory/> })}
                </div>
            </div>
            <proc_view::ProcView/>
            <perf_alerts_view::PerfAlertsView/>
            <perf_rules_view::PerfRulesView/>
        </section>
    }
}

fn render_snapshot(snapshot: &Snapshot) -> impl IntoView + use<> {
    let shown = snapshot.sites.len();
    let rows = snapshot
        .sites
        .iter()
        .cloned()
        .map(|site| render_site(site, snapshot.max_qps))
        .collect_view();
    let limit = (shown < snapshot.total)
        .then(|| format!("显示前 {shown} 个站点，共 {} 个。", snapshot.total));
    view! {
        <p class="help">"请求率横条按已显示站点的最高请求率缩放。"</p>
        {limit.map(|notice| view! { <p class="help" role="status">{notice}</p> })}
        <div class="perf-cards">{rows}</div>
    }
}

fn render_site(site: Site, max_qps: f64) -> impl IntoView {
    let qps = sample_value(site.qps);
    let meter = qps.map(|value| {
        let name = format!("{} 请求率，每秒请求数", site.name);
        view! { <meter class="perf-meter" min="0" max=max_qps value=value aria-label=name/> }
    });
    let backends = if site.total_backends == 0 {
        "暂无后端记录".to_owned()
    } else {
        format!("{} / {}", site.healthy_backends, site.total_backends)
    };
    let active = site
        .active
        .map_or_else(|| "暂无数据".to_owned(), |value| value.to_string());
    view! {
        <article class="module-panel">
            <h2>{site.name}</h2>
            <div class="perf-card-body">
                <p>"请求率 "<strong>{format_metric(qps, " 请求/秒")}</strong></p>
                {meter}
                <dl class="perf-readings">
                    <div><dt>"窗口请求数"</dt><dd>{site.window_requests}</dd></div>
                    <div><dt>"活跃请求"</dt><dd>{active}</dd></div>
                    <div><dt>"5xx 比例"</dt><dd>{format_metric(site.err5xx, "%")}</dd></div>
                    <div><dt>"P95 响应头延迟"</dt><dd>{format_metric(site.latency_p95, " 毫秒")}</dd></div>
                    <div><dt>"健康后端"</dt><dd>{backends}</dd></div>
                </dl>
                {site.backends_truncated.then(|| view! { <p class="help">"后端统计仅含已采集的部分节点。"</p> })}
            </div>
        </article>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_limits_rendering_and_keeps_missing_metrics_distinct() {
        let site: Site = serde_json::from_str(
            r#"{"name":"fixture","active":null,"qps":0.25,"err5xx":null,"latencyP95":2.5,"windowRequests":5,"healthyBackends":1,"totalBackends":1,"backends":[],"backendsTruncated":false}"#,
        )
        .unwrap();
        let mut sites = vec![site.clone(); MAX_RENDERED_SITES];
        sites.push(Site {
            qps: Some(1000.0),
            ..site
        });
        let snapshot = Snapshot::new(sites);
        assert_eq!(snapshot.sites.len(), MAX_RENDERED_SITES);
        assert_eq!(snapshot.total, MAX_RENDERED_SITES + 1);
        assert_eq!(snapshot.max_qps, 0.25);
        assert_eq!(format_metric(snapshot.sites[0].err5xx, "%"), "暂无数据");
        assert_eq!(format_metric(Some(0.0), "%"), "0.00%");
        assert_eq!(
            format_metric(snapshot.sites[0].latency_p95, " 毫秒"),
            "2.50 毫秒"
        );
    }
}
