use leptos::prelude::*;
use serde::Deserialize;

use super::{
    perf_alerts_view::{Level, Metric},
    perf_notice,
};
use crate::{
    api::{self, Error},
    list::{DEFAULT_PAGE_SIZE, paginate},
};

const RULES_PATH: &str = "api/perf/rules";
const MAX_RULES: usize = 200;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Rule {
    enable: bool,
    metric: Metric,
    level: Level,
    op: Option<Comparison>,
    threshold: Option<f64>,
    duration_minutes: u32,
    #[serde(default)]
    recovery_minutes: u32,
    min_requests: u32,
}

impl Rule {
    fn minimum_requests(&self) -> Option<u32> {
        matches!(self.metric, Metric::Site5xx | Metric::SiteLatencyP95).then_some(self.min_requests)
    }

    fn condition(&self) -> String {
        let (Some(symbol), Some(value)) = (
            self.op.and_then(Comparison::symbol),
            self.threshold.filter(|value| value.is_finite()),
        ) else {
            return "未知条件".to_owned();
        };
        let unit = match self.metric {
            Metric::ProcRss => " 字节",
            Metric::Unknown => return "未知条件".to_owned(),
            metric => metric.labels().1,
        };
        let magnitude = value.abs();
        let value = if magnitude != 0.0 && !(0.0001..=1e12).contains(&magnitude) {
            format!("{value:e}")
        } else {
            value.to_string()
        };
        format!("{symbol} {value}{unit}")
    }
}

#[derive(Clone, Copy, Deserialize)]
enum Comparison {
    #[serde(rename = ">")]
    Greater,
    #[serde(rename = ">=")]
    AtLeast,
    #[serde(rename = "<")]
    Less,
    #[serde(rename = "<=")]
    AtMost,
    #[serde(other)]
    Unknown,
}

impl Comparison {
    fn symbol(self) -> Option<&'static str> {
        match self {
            Self::Greater => Some(">"),
            Self::AtLeast => Some(">="),
            Self::Less => Some("<"),
            Self::AtMost => Some("<="),
            Self::Unknown => None,
        }
    }
}

#[component]
pub(super) fn PerfRulesView() -> impl IntoView {
    let rules = Action::new_local(|_: &()| async {
        let rules = api::get::<Vec<Rule>>(RULES_PATH)
            .await
            .map_err(perf_notice)?;
        if rules.len() > MAX_RULES {
            return Err(perf_notice(Error::BadResponse));
        }
        Ok(rules)
    });
    let page = RwSignal::new(1_usize);

    view! {
        <section class="module-panel configuration-panel perf-rules-view"
            aria-labelledby="perf-rules-heading" aria-busy=move || rules.pending().get().to_string()>
            <div class="overview-heading">
                <h2 id="perf-rules-heading">"告警策略"</h2>
                <button type="button" class="quiet" disabled=move || rules.pending().get()
                    on:click=move |_| {
                        if !rules.pending().get_untracked() {
                            rules.dispatch(());
                        }
                    }>
                    {move || if rules.value().with(Option::is_some) {
                        "刷新告警策略"
                    } else {
                        "读取告警策略"
                    }}
                </button>
            </div>
            {move || {
                if rules.pending().get() {
                    return message("正在读取告警策略…").into_any();
                }
                rules.value().with(|result| match result.as_ref() {
                    None => ().into_any(),
                    Some(Err(error)) => message(error).into_any(),
                    Some(Ok(rules)) => rule_summary(rules, page),
                })
            }}
        </section>
    }
}

fn rule_summary(rules: &[Rule], requested: RwSignal<usize>) -> AnyView {
    if rules.is_empty() {
        return message("暂无告警策略。").into_any();
    }
    let total = rules.len();
    let enabled = rules.iter().filter(|rule| rule.enable).count();
    let page = paginate(rules, requested.get(), DEFAULT_PAGE_SIZE);
    let (number, count) = (page.number, page.count);
    let rows = page
        .rows
        .iter()
        .map(|rule| {
            let (metric, _) = rule.metric.labels();
            let level = rule.level.label();
            let condition = rule.condition();
            let duration = format!("{} 分钟", rule.duration_minutes);
            let recovery = match rule.recovery_minutes {
                0 => "立即".to_owned(),
                minutes => format!("{minutes} 分钟"),
            };
            let minimum_requests = rule
                .minimum_requests()
                .map_or_else(|| "—".to_owned(), |minimum| format!("{minimum} 次"));
            let enabled = rule.enable;
            view! {
                <tr>
                    <th scope="row">{metric}</th><td>{level}</td>
                    <td>{condition}</td><td>{duration}</td><td>{recovery}</td>
                    <td>{minimum_requests}</td>
                    <td><span class="module-status" class:enabled=enabled>
                        {if enabled { "已启用" } else { "已停用" }}
                    </span></td>
                </tr>
            }
        })
        .collect_view();

    view! {
        <dl class="metrics system-details">
            <div><dt>"策略总数"</dt><dd>{total}</dd></div>
            <div><dt>"配置启用"</dt><dd>{enabled}</dd></div>
        </dl>
        <div class="configuration-table">
            <table aria-label="性能告警策略">
                <thead><tr><th scope="col">"指标"</th><th scope="col">"级别"</th>
                    <th scope="col">"触发条件"</th><th scope="col">"持续时间"</th>
                    <th scope="col">"恢复等待"</th>
                    <th scope="col">"最低请求数"</th>
                    <th scope="col">"配置状态"</th></tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
        {(count > 1).then(|| view! {
            <nav aria-label="告警策略分页" class="list-pagination">
                <button type="button" class="quiet" disabled={number <= 1}
                    on:click=move |_| requested.set(number.saturating_sub(1))>"上一页"</button>
                <span role="status">{format!("第 {number}/{count} 页")}</span>
                <button type="button" class="quiet" disabled={number >= count}
                    on:click=move |_| requested.set(number.saturating_add(1))>"下一页"</button>
            </nav>
        })}
    }
    .into_any()
}

fn message(text: &'static str) -> impl IntoView {
    view! { <p class="configuration-message" role="status">{text}</p> }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn projects_rule_metadata_and_only_applies_the_matching_request_guard() {
        let rules: Vec<Rule> = serde_json::from_str(
            r#"[
                {"name":"fixture-private-policy","enable":false,"metric":"site5xx","level":"warn",
                 "op":">","threshold":91,"durationMinutes":8,"recoveryMinutes":3,"minRequests":37,
                 "sites":["fixture-private-site"],"remark":"fixture-private-remark"},
                {"enable":true,"metric":"hostCpu","level":"error","durationMinutes":2,"minRequests":20}
            ]"#,
        )
        .unwrap();
        assert!(!rules[0].enable);
        assert_eq!(rules[0].metric.labels().0, "站点 5xx 比例");
        assert_eq!(rules[0].level.label(), "警告");
        assert_eq!(rules[0].duration_minutes, 8);
        assert_eq!(rules[0].recovery_minutes, 3);
        assert_eq!(rules[0].condition(), "> 91%");
        assert_eq!(rules[0].minimum_requests(), Some(37));
        assert_eq!(rules[1].minimum_requests(), None);
        assert_eq!(rules[1].recovery_minutes, 0);
        assert_eq!(rules[1].condition(), "未知条件");
    }

    #[test]
    fn condition_keeps_exact_thresholds_and_rejects_unknown_values() {
        for (metric, op, threshold, expected) in [
            ("hostCpu", ">=", 0.0, ">= 0%"),
            ("procCpu", "<=", -0.5, "<= -0.5%"),
            ("procRss", ">", 1_048_577.0, "> 1048577 字节"),
            ("siteQps", "<", 0.00000001, "< 1e-8 次/秒"),
            ("siteLatencyP95", ">", 1e14, "> 1e14 毫秒"),
            ("hostDisk", "unknown", 4.0, "未知条件"),
            ("custom", "<=", 4.0, "未知条件"),
        ] {
            let rule: Rule = serde_json::from_value(serde_json::json!({
                "enable":true, "metric":metric, "level":"warn", "op":op, "threshold":threshold,
                "durationMinutes":2, "minRequests":20
            }))
            .unwrap();
            assert_eq!(rule.condition(), expected);
        }
        let rule = Rule {
            enable: false,
            metric: Metric::HostMem,
            level: Level::Warn,
            op: Some(Comparison::AtLeast),
            threshold: Some(f64::INFINITY),
            duration_minutes: 1,
            recovery_minutes: 0,
            min_requests: 0,
        };
        assert_eq!(rule.condition(), "未知条件");
    }
}
