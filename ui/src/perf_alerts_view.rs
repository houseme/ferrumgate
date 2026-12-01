use leptos::prelude::*;
use serde::{Deserialize, Deserializer};

use super::{format_metric, perf_notice};
use crate::{api, format_uptime};

const ALERTS_PATH: &str = "api/perf/alerts";
const MAX_RENDERED_ALERTS: usize = 64;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Alert {
    metric: Option<Metric>,
    level: Option<Level>,
    state: State,
    value: Option<f64>,
    #[serde(deserialize_with = "read_since")]
    since: Option<String>,
    duration_secs: u64,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum State {
    Firing,
    Pending,
    #[serde(other)]
    Unknown,
}

impl State {
    fn label(self) -> &'static str {
        match self {
            Self::Firing => "告警中",
            Self::Pending => "计时中",
            Self::Unknown => "未知",
        }
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Level {
    Warn,
    Error,
    #[serde(other)]
    Unknown,
}

impl Level {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Warn => "警告",
            Self::Error => "错误",
            Self::Unknown => "未知",
        }
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) enum Metric {
    HostCpu,
    HostMem,
    HostDisk,
    ProcCpu,
    ProcRss,
    SiteActive,
    SiteQps,
    Site5xx,
    SiteLatencyP95,
    BackendConns,
    #[serde(other)]
    Unknown,
}

impl Metric {
    pub(super) fn labels(self) -> (&'static str, &'static str) {
        match self {
            Self::HostCpu => ("主机 CPU", "%"),
            Self::HostMem => ("主机内存", "%"),
            Self::HostDisk => ("配置分区占用", "%"),
            Self::ProcCpu => ("进程 CPU", "%"),
            Self::ProcRss => ("进程常驻内存", " MiB"),
            Self::SiteActive => ("站点进行中请求", " 个"),
            Self::SiteQps => ("站点请求率", " 次/秒"),
            Self::Site5xx => ("站点 5xx 比例", "%"),
            Self::SiteLatencyP95 => ("站点 P95 延迟", " 毫秒"),
            Self::BackendConns => ("后端连接数", " 条"),
            Self::Unknown => ("未知指标", ""),
        }
    }

    fn reading(self, value: Option<f64>) -> String {
        let value = match self {
            Self::ProcRss => value.map(|value| value / 1_048_576.0),
            Self::Unknown => None,
            _ => value,
        };
        format_metric(value, self.labels().1)
    }
}

struct Snapshot {
    firing: usize,
    pending: usize,
    rows: Vec<Alert>,
}

impl Snapshot {
    fn new(alerts: Vec<Alert>) -> Self {
        let mut firing = 0;
        let mut pending = 0;
        let mut rows = Vec::new();
        let mut pending_rows = Vec::new();
        for alert in alerts {
            let (count, bucket) = match alert.state {
                State::Firing => (&mut firing, &mut rows),
                State::Pending => (&mut pending, &mut pending_rows),
                State::Unknown => continue,
            };
            *count += 1;
            if bucket.len() < MAX_RENDERED_ALERTS {
                bucket.push(alert);
            }
        }
        rows.extend(
            pending_rows
                .into_iter()
                .take(MAX_RENDERED_ALERTS - rows.len()),
        );
        Self {
            firing,
            pending,
            rows,
        }
    }
}

fn read_since<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    Ok(Option::<String>::deserialize(deserializer)?.filter(|since| is_utc_timestamp(since)))
}

fn is_utc_timestamp(value: &str) -> bool {
    let Some(stamp) = value.strip_suffix('Z') else {
        return false;
    };
    let (seconds, fraction) = match stamp.split_once('.') {
        Some((seconds, fraction)) => (seconds, Some(fraction)),
        None => (stamp, None),
    };
    // The server formats a UTC RFC 3339 timestamp with optional nanoseconds.
    seconds.len() == 19
        && seconds
            .bytes()
            .enumerate()
            .all(|(index, byte)| match index {
                4 | 7 => byte == b'-',
                10 => byte == b'T',
                13 | 16 => byte == b':',
                _ => byte.is_ascii_digit(),
            })
        && fraction.is_none_or(|digits| {
            (1..=9).contains(&digits.len()) && digits.bytes().all(|byte| byte.is_ascii_digit())
        })
}

#[component]
pub(super) fn PerfAlertsView() -> impl IntoView {
    let alerts = Action::new_local(|_: &()| async {
        api::get::<Vec<Alert>>(ALERTS_PATH)
            .await
            .map(Snapshot::new)
            .map_err(perf_notice)
    });
    view! {
        <section class="module-panel configuration-panel" aria-labelledby="perf-alerts-heading"
            aria-busy=move || if alerts.pending().get() { "true" } else { "false" }>
            <div class="overview-heading">
                <h2 id="perf-alerts-heading">"性能告警"</h2>
                <button type="button" class="quiet" disabled=move || alerts.pending().get()
                    on:click=move |_| {
                        if !alerts.pending().get_untracked() {
                            alerts.dispatch(());
                        }
                    }>"读取性能告警"</button>
            </div>
            <div aria-live="polite">
                {move || {
                    if alerts.pending().get() {
                        return Some(view! { <p class="list-empty">"正在读取性能告警…"</p> }.into_any());
                    }
                    alerts.value().with(|value| value.as_ref().map(|result| match result {
                        Ok(snapshot) => alert_summary(snapshot).into_any(),
                        Err(message) => view! { <p class="list-empty">{*message}</p> }.into_any(),
                    }))
                }}
            </div>
        </section>
    }
}

fn alert_summary(snapshot: &Snapshot) -> impl IntoView + use<> {
    let firing = snapshot.firing;
    let pending = snapshot.pending;
    let rows = snapshot
        .rows
        .iter()
        .map(|alert| {
            let metric = alert.metric.unwrap_or(Metric::Unknown);
            let level = alert.level.unwrap_or(Level::Unknown).label();
            let state = alert.state.label();
            let value = metric.reading(alert.value);
            let since = alert.since.clone();
            let duration = format_uptime(alert.duration_secs);
            view! {
                <tr>
                    <th scope="row">{metric.labels().0}</th><td>{state}</td><td>{level}</td>
                    <td>{value}</td>
                    <td>{since.map_or_else(|| "—".into_any(), |since| {
                        let datetime = since.clone();
                        view! { <time datetime=datetime>{since}</time> }.into_any()
                    })}</td>
                    <td>{duration}</td>
                </tr>
            }
        })
        .collect_view();
    let empty = snapshot.rows.is_empty();
    let truncated = firing + pending > MAX_RENDERED_ALERTS;
    view! {
        <dl class="metrics">
            <div><dt>"告警中"</dt><dd>{firing}</dd></div>
            <div><dt>"计时中"</dt><dd>{pending}</dd></div>
        </dl>
        {truncated.then(|| view! {
            <p class="list-empty">{format!("最多显示 {MAX_RENDERED_ALERTS} 条，告警中的记录优先。")}</p>
        })}
        {if empty {
            view! { <p class="list-empty">"暂无计时中或告警中的记录。"</p> }.into_any()
        } else {
            view! {
                <div class="table-scroll">
                    <table aria-label="性能告警明细">
                        <thead><tr>
                            <th scope="col">"指标"</th><th scope="col">"状态"</th>
                            <th scope="col">"级别"</th><th scope="col">"当前值"</th>
                            <th scope="col">"开始时间（UTC）"</th><th scope="col">"已持续"</th>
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
    fn summary_counts_all_alerts_and_keeps_firing_rows_first() {
        let pending = r#"{"state":"pending","value":1048576,"metric":"procRss","level":"warn",
            "ruleName":"fixture-secret","object":"192.0.2.33","since":"2026-12-01T02:03:04.1Z","durationSecs":1}"#;
        let mut alerts = (0..70)
            .map(|_| serde_json::from_str(pending).unwrap())
            .collect::<Vec<_>>();
        alerts.push(
            serde_json::from_str(
                r#"{"state":"firing","metric":"siteLatencyP95",
            "level":"error","value":22,"since":"/tmp/private","durationSecs":65}"#,
            )
            .unwrap(),
        );

        let snapshot = Snapshot::new(alerts);
        assert_eq!(
            (snapshot.firing, snapshot.pending, snapshot.rows.len()),
            (1, 70, 64)
        );
        assert!(matches!(snapshot.rows[0].state, State::Firing));
        assert_eq!(
            snapshot.rows[0]
                .metric
                .unwrap()
                .reading(snapshot.rows[0].value),
            "22.00 毫秒"
        );
        assert_eq!(snapshot.rows[0].since, None);
        assert_eq!(
            snapshot.rows[1].since.as_deref(),
            Some("2026-12-01T02:03:04.1Z")
        );
        assert_eq!(
            snapshot.rows[1]
                .metric
                .unwrap()
                .reading(snapshot.rows[1].value),
            "1.00 MiB"
        );
        assert_eq!(Metric::HostMem.reading(Some(f64::INFINITY)), "暂无数据");
    }
}
