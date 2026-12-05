use leptos::prelude::*;
use serde::{Deserialize, Deserializer, de::IgnoredAny};
use web_sys::js_sys::Date;

use crate::api::{self, Error};

// Matches the production STUN rule limit.
const MAX_RULES: usize = 64;
const STATE_LABELS: [&str; ChannelState::Unknown as usize + 1] = [
    "已停用",
    "已停止",
    "正在绑定",
    "已获映射",
    "正在检查",
    "已就绪",
    "已丢失映射",
    "未知",
];
const PROTOCOL_LABELS: [&str; Protocol::Unknown as usize + 1] = ["TCP", "UDP", "未提供"];

#[derive(Deserialize)]
struct Rule {
    enable: bool,
    #[serde(default, deserialize_with = "read_metadata")]
    protocol: Protocol,
    #[serde(default, deserialize_with = "read_metadata")]
    status: Status,
}

impl Rule {
    fn observed_binding(&self) -> Option<&str> {
        if self.enable
            && self.protocol != Protocol::Unknown
            && !matches!(
                self.status.state,
                ChannelState::Disabled | ChannelState::Stopped | ChannelState::Unknown
            )
        {
            self.status.last_binding_at.as_deref()
        } else {
            None
        }
    }

    fn observed_binding_age_ms(&self) -> Option<u64> {
        self.observed_binding().and(self.status.last_binding_age_ms)
    }
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Status {
    state: ChannelState,
    nat_consistent: Option<bool>,
    #[serde(default, deserialize_with = "api::read_utc_timestamp")]
    last_binding_at: Option<String>,
    #[serde(default, deserialize_with = "read_metadata")]
    last_binding_age_ms: Option<u64>,
    #[serde(default, deserialize_with = "read_metadata")]
    gateway_mapping: Option<GatewayLease>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GatewayLease {
    backend: GatewayBackend,
    state: GatewayState,
    #[serde(default, deserialize_with = "read_metadata")]
    external_port: Option<u16>,
    #[serde(default, deserialize_with = "read_metadata")]
    lease_remaining_ms: Option<u64>,
    #[serde(default, deserialize_with = "read_metadata")]
    next_attempt_in_ms: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum GatewayBackend {
    Upnp,
    Natpmp,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum GatewayState {
    Disabled,
    Stopped,
    Waiting,
    Retrying,
    Active,
    RenewalRetry,
    Expired,
}

impl GatewayLease {
    fn summary(&self) -> String {
        let backend = match self.backend {
            GatewayBackend::Upnp => "UPnP",
            GatewayBackend::Natpmp => "NAT-PMP",
        };
        let state = match self.state {
            GatewayState::Disabled => "已停用",
            GatewayState::Stopped => "已停止",
            GatewayState::Waiting => "等待租约",
            GatewayState::Retrying => "正在重试",
            GatewayState::Active => "租约有效",
            GatewayState::RenewalRetry => "续租重试中",
            GatewayState::Expired => "租约已到期",
        };
        let mut parts = vec![format!("{backend} · {state}")];
        if matches!(
            self.state,
            GatewayState::Active | GatewayState::RenewalRetry
        ) {
            if let Some(port) = self.external_port.filter(|&port| port != 0) {
                parts.push(format!("外部端口 {port}"));
            }
            if let Some(ms) = self.lease_remaining_ms {
                parts.push(format!("剩余 {} 秒", ms.div_ceil(1_000)));
            }
        }
        if matches!(
            self.state,
            GatewayState::Active
                | GatewayState::RenewalRetry
                | GatewayState::Retrying
                | GatewayState::Expired
        ) && let Some(ms) = self.next_attempt_in_ms
        {
            parts.push(format!("距下次尝试 {} 秒", ms.div_ceil(1_000)));
        }
        parts.join("，")
    }
}

fn read_metadata<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Metadata<T> {
        Value(T),
        Unavailable(IgnoredAny),
    }

    Ok(match Metadata::deserialize(deserializer)? {
        Metadata::Value(value) => value,
        Metadata::Unavailable(_) => T::default(),
    })
}

#[derive(Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
#[repr(usize)]
enum Protocol {
    Tcp,
    Udp,
    #[default]
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
#[repr(usize)]
enum ChannelState {
    Disabled,
    Stopped,
    Binding,
    Mapped,
    Checking,
    Ready,
    Lost,
    #[default]
    #[serde(other)]
    Unknown,
}

#[derive(Default)]
struct ProtocolSummary {
    rules: usize,
    last_binding_at: Option<String>,
}

#[derive(Default)]
struct Summary {
    rules: Vec<Rule>,
    enabled: usize,
    states: [usize; STATE_LABELS.len()],
    protocols: [ProtocolSummary; PROTOCOL_LABELS.len()],
    nat_consistent: usize,
    nat_inconsistent: usize,
}

impl Summary {
    fn from_rules(rules: Vec<Rule>) -> Result<Self, Error> {
        if rules.len() > MAX_RULES {
            return Err(Error::BadResponse);
        }
        let mut summary = Self::default();
        for rule in &rules {
            summary.enabled += usize::from(rule.enable);
            summary.states[rule.status.state as usize] += 1;
            let protocol = &mut summary.protocols[rule.protocol as usize];
            protocol.rules += 1;
            if let Some(at) = rule.observed_binding()
                && protocol
                    .last_binding_at
                    .as_ref()
                    .is_none_or(|last| timestamp_key(at) > timestamp_key(last))
            {
                protocol.last_binding_at = Some(at.to_owned());
            }
            match rule.status.nat_consistent {
                Some(true) => summary.nat_consistent += 1,
                Some(false) => summary.nat_inconsistent += 1,
                None => {}
            }
        }
        summary.rules = rules;
        Ok(summary)
    }
}

fn timestamp_key(value: &str) -> (&str, &str) {
    let utc = value
        .strip_suffix('Z')
        .or_else(|| value.strip_suffix("+00:00"))
        .unwrap_or(value);
    utc.split_once('.')
        .map_or((utc, ""), |(seconds, fraction)| {
            (seconds, fraction.trim_end_matches('0'))
        })
}

fn notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "当前会话无 STUN 状态读取权限。",
        Error::Http(404) => "此实例未提供 STUN 规则状态。",
        _ => error.notice(),
    }
}

#[component]
pub fn StunView() -> impl IntoView {
    let status = Action::new_local(|_: &()| async {
        let summary = Summary::from_rules(api::get("api/stun/rules").await?)?;
        let read_at = Date::new_0()
            .to_iso_string()
            .as_string()
            .ok_or(Error::BadResponse)?;
        Ok::<_, Error>((summary, read_at))
    });

    view! {
        <section class="overview configuration-view stun-view" aria-labelledby="stun-status-heading"
            aria-busy=move || status.pending().get().to_string()>
            <div class="overview-heading">
                <h1 id="stun-status-heading">"STUN 状态"</h1>
                <button type="button" class="quiet" disabled=move || status.pending().get()
                    on:click=move |_| {
                        if !status.pending().get_untracked() {
                            status.dispatch(());
                        }
                    }>
                    {move || if status.value().with(Option::is_some) {
                        "刷新 STUN 状态"
                    } else {
                        "读取 STUN 状态"
                    }}
                </button>
            </div>
            <section class="module-panel configuration-panel">
                <h2>"通道状态汇总"</h2>
                <p class="help">"根据已读取的规则状态在本页汇总。"</p>
                {move || {
                    if status.pending().get() {
                        return message("正在读取 STUN 状态…").into_any();
                    }
                    status.value().with(|result| match result.as_ref() {
                        None => ().into_any(),
                        Some(Err(error)) => message(notice(error)).into_any(),
                        Some(Ok((summary, read_at))) => details(summary, read_at).into_any(),
                    })
                }}
            </section>
        </section>
    }
}

fn details(summary: &Summary, read_at: &str) -> impl IntoView + use<> {
    let (rules, enabled) = (summary.rules.len(), summary.enabled);
    let (consistent, inconsistent) = (summary.nat_consistent, summary.nat_inconsistent);
    let read_text = read_at
        .split('.')
        .next()
        .unwrap_or(read_at)
        .replace('T', " ");
    let read_at = read_at.to_owned();
    let states = STATE_LABELS
        .into_iter()
        .zip(summary.states)
        .filter(|&(_, count)| count != 0)
        .map(|(label, count)| {
            view! {
                <tr><th scope="row">{label}</th><td>{count}</td></tr>
            }
        })
        .collect_view();
    let protocols = PROTOCOL_LABELS
        .into_iter()
        .zip(&summary.protocols)
        .filter(|(_, protocol)| protocol.rules != 0)
        .map(|(label, protocol)| {
            let last_binding = binding_time(protocol.last_binding_at.as_deref());
            let rules = protocol.rules;
            view! {
                <tr>
                    <th scope="row">{label}</th>
                    <td>{rules}</td>
                    <td>{last_binding}</td>
                </tr>
            }
        })
        .collect_view();
    let observations = summary.rules.iter().enumerate().map(|(index, rule)| {
        let enabled = if rule.enable { "已启用" } else { "已停用" };
        let protocol = PROTOCOL_LABELS[rule.protocol as usize];
        let state = STATE_LABELS[rule.status.state as usize];
        let last_binding = binding_time(rule.observed_binding());
        let binding_age = rule.observed_binding_age_ms()
            .map_or_else(|| "未提供".to_owned(), |age| format!("{age} 毫秒"));
        let gateway = rule.status.gateway_mapping.as_ref()
            .filter(|lease| rule.enable || matches!(lease.state, GatewayState::Disabled))
            .map_or_else(|| "未提供".to_owned(), GatewayLease::summary);
        let consistency = match rule.status.nat_consistent {
            Some(true) => "一致",
            Some(false) => "不一致",
            None => "未提供",
        };
        let ordinal = index + 1;
        view! {
            <tr>
                <th scope="row">{ordinal}</th><td>{enabled}</td><td>{protocol}</td><td>{state}</td>
                <td>{last_binding}</td><td>{binding_age}</td><td>{consistency}</td><td>{gateway}</td>
            </tr>
        }
    }).collect_view();
    view! {
        <dl class="metrics system-details">
            <div><dt>"规则总数"</dt><dd>{rules}</dd></div>
            <div><dt>"配置启用"</dt><dd>{enabled}</dd></div>
            <div><dt>"映射一致的规则"</dt><dd>{consistent}</dd></div>
            <div><dt>"映射不一致的规则"</dt><dd>{inconsistent}</dd></div>
            <div><dt>"读取时间（UTC）"</dt><dd><time datetime=read_at>{read_text}</time></dd></div>
        </dl>
        {if rules == 0 {
            message("暂无 STUN 规则。").into_any()
        } else {
            view! {
                <div class="configuration-table">
                    <table aria-label="STUN 通道状态">
                        <thead><tr><th scope="col">"状态"</th><th scope="col">"规则数"</th></tr></thead>
                        <tbody>{states}</tbody>
                    </table>
                </div>
                <div class="configuration-table">
                    <table aria-label="STUN 协议观测">
                        <thead><tr>
                            <th scope="col">"配置协议"</th>
                            <th scope="col">"规则数"</th>
                            <th scope="col">"最近成功绑定（UTC）"</th>
                        </tr></thead>
                        <tbody>{protocols}</tbody>
                    </table>
                </div>
                <details>
                    <summary>"逐规则观测"</summary>
                    <p class="help">"序号和观测值来自本次读取的规则清单。"</p>
                    <div class="configuration-table">
                        <table aria-label="STUN 逐规则观测">
                            <thead><tr>
                                <th scope="col">"序号"</th>
                                <th scope="col">"配置启停"</th>
                                <th scope="col">"配置协议"</th>
                                <th scope="col">"服务端报告状态"</th>
                                <th scope="col">"最近成功绑定（UTC）"</th>
                                <th scope="col">"服务端读取时距最近成功绑定"</th>
                                <th scope="col">"映射一致性"</th>
                                <th scope="col">"网关租约（读取时）"</th>
                            </tr></thead>
                            <tbody>{observations}</tbody>
                        </table>
                    </div>
                </details>
            }.into_any()
        }}
    }
}

fn binding_time(at: Option<&str>) -> impl IntoView + use<> {
    match at.map(str::to_owned) {
        Some(at) => view! {
            <time datetime=at.clone()>{at.replace('T', " ")}</time>
        }
        .into_any(),
        None => "未提供".into_any(),
    }
}

fn message(text: &'static str) -> impl IntoView {
    view! { <p class="configuration-message" role="status">{text}</p> }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_lease_summary_hides_expired_ports_and_accepts_old_snapshots() {
        let status: Status = serde_json::from_str(
            r#"{"gatewayMapping":{"backend":"natpmp","state":"renewalRetry","externalPort":43000,"leaseRemainingMs":2200,"nextAttemptInMs":700}}"#,
        )
        .unwrap();
        assert_eq!(
            status.gateway_mapping.unwrap().summary(),
            "NAT-PMP · 续租重试中，外部端口 43000，剩余 3 秒，距下次尝试 1 秒"
        );
        let status: Status = serde_json::from_str(
            r#"{"gatewayMapping":{"backend":"upnp","state":"expired","externalPort":43000,"leaseRemainingMs":1,"nextAttemptInMs":4000}}"#,
        )
        .unwrap();
        assert_eq!(
            status.gateway_mapping.unwrap().summary(),
            "UPnP · 租约已到期，距下次尝试 4 秒"
        );
        let status: Status = serde_json::from_str(
            r#"{"gatewayMapping":{"backend":"upnp","state":"active","externalPort":43000}}"#,
        )
        .unwrap();
        assert_eq!(
            status.gateway_mapping.unwrap().summary(),
            "UPnP · 租约有效，外部端口 43000"
        );
        for json in [
            r#"{}"#,
            r#"{"gatewayMapping":{"backend":"unknown","state":"active"}}"#,
        ] {
            let status: Status = serde_json::from_str(json).unwrap();
            assert!(status.gateway_mapping.is_none());
        }
    }

    #[test]
    fn groups_snapshot_states_and_nat_consistency() {
        let rules: Vec<Rule> = serde_json::from_str(
            r#"[
                {"name":"fixture-private","enable":false,"status":{"state":"disabled","natConsistent":null}},
                {"enable":true,"status":{"state":"stopped","natConsistent":null}},
                {"enable":true,"status":{"state":"ready","publicAddr":"192.0.2.1:42","natConsistent":true}},
                {"enable":true,"status":{"state":"new-state","lastError":"fixture-error","natConsistent":false}}
            ]"#,
        )
        .unwrap();
        let report = Summary::from_rules(rules).unwrap();
        assert_eq!(report.rules.len(), 4);
        assert_eq!(report.enabled, 3);
        assert_eq!(report.states, [1, 1, 0, 0, 0, 1, 0, 1]);
        assert_eq!(report.nat_consistent, 1);
        assert_eq!(report.nat_inconsistent, 1);
    }

    #[test]
    fn groups_transport_and_keeps_latest_valid_binding_per_protocol() {
        let rules = serde_json::from_str(
            r#"[
                {"enable":true,"protocol":"tcp","status":{"state":"ready","lastBindingAt":"2026-12-03T09:00:00.1Z"}},
                {"enable":true,"protocol":"tcp","status":{"state":"lost","lastBindingAt":"2026-12-03T09:00:00.2+00:00"}},
                {"enable":true,"protocol":"tcp","status":{"state":"ready","lastBindingAt":"2026-12-03T09:00:00Z"}},
                {"enable":false,"protocol":"tcp","status":{"state":"disabled","lastBindingAt":"2026-12-04T09:00:00Z"}},
                {"enable":true,"protocol":"udp","status":{"state":"mapped","lastBindingAt":"2026-02-30T09:00:00Z"}},
                {"enable":true,"protocol":"udp","status":{"state":"stopped","lastBindingAt":"2026-12-03T09:00:00Z"}},
                {"enable":true,"protocol":"other","status":{"state":"ready","lastBindingAt":"2026-12-03T09:00:00Z"}},
                {"enable":true,"status":{"state":"ready"}}
            ]"#,
        )
        .unwrap();
        let report = Summary::from_rules(rules).unwrap();
        assert_eq!(report.protocols[Protocol::Tcp as usize].rules, 4);
        assert_eq!(
            report.protocols[Protocol::Tcp as usize]
                .last_binding_at
                .as_deref(),
            Some("2026-12-03T09:00:00.2+00:00")
        );
        for protocol in [Protocol::Udp, Protocol::Unknown] {
            let summary = &report.protocols[protocol as usize];
            assert_eq!(summary.rules, 2);
            assert_eq!(summary.last_binding_at, None);
        }
    }

    #[test]
    fn per_rule_observation_preserves_order_and_marks_unusable_status_unknown() {
        let rules = serde_json::from_str(
            r#"[
                {"name":"fixture-private","enable":true,"protocol":"udp","status":{"state":"mapped","natConsistent":false,"publicAddr":"192.0.2.1:42","lastBindingAt":"2026-12-03T09:00:01Z"}},
                {"enable":false,"protocol":"tcp","status":{"state":"disabled","lastBindingAt":"2026-12-03T09:00:02Z"}},
                {"enable":true,"protocol":"tcp","status":{"state":"unknown","lastBindingAt":"2026-12-03T09:00:03Z"}},
                {"enable":true,"protocol":"tcp","status":{"state":2,"lastBindingAt":"2026-12-03T09:00:04Z"}},
                {"enable":true,"protocol":false,"status":null},
                {"enable":true}
            ]"#,
        )
        .unwrap();
        let report = Summary::from_rules(rules).unwrap();
        let [mapped, disabled, unknown, invalid, missing, old] = report.rules.as_slice() else {
            panic!("expected one observation for each rule");
        };
        assert!(mapped.protocol == Protocol::Udp);
        assert!(mapped.status.state == ChannelState::Mapped);
        assert_eq!(mapped.status.nat_consistent, Some(false));
        assert_eq!(mapped.observed_binding(), Some("2026-12-03T09:00:01Z"));
        assert!(!disabled.enable);
        assert_eq!(disabled.observed_binding(), None);
        for rule in [unknown, invalid, missing, old] {
            assert!(rule.status.state == ChannelState::Unknown);
            assert_eq!(rule.observed_binding(), None);
            assert_eq!(rule.status.nat_consistent, None);
        }
    }

    #[test]
    fn per_rule_age_requires_observation_and_preserves_legacy_status() {
        let rules: Vec<Rule> = serde_json::from_str(
            r#"[
                {"enable":true,"protocol":"tcp","status":{"state":"ready","lastBindingAt":"2026-12-03T09:00:00Z","lastBindingAgeMs":0}},
                {"enable":true,"protocol":"udp","status":{"state":"lost","lastBindingAt":"2026-12-03T09:00:00Z","lastBindingAgeMs":804}},
                {"enable":true,"protocol":"udp","status":{"state":"ready","lastBindingAt":"2026-12-03T09:00:00Z"}},
                {"enable":true,"protocol":"udp","status":{"state":"ready","lastBindingAt":"2026-12-03T09:00:00Z","lastBindingAgeMs":-1}},
                {"enable":true,"protocol":"udp","status":{"state":"stopped","lastBindingAt":"2026-12-03T09:00:00Z","lastBindingAgeMs":42}},
                {"enable":true,"protocol":"udp","status":{"state":"ready","lastBindingAgeMs":42}}
            ]"#,
        )
        .unwrap();
        let ages: Vec<_> = rules.iter().map(Rule::observed_binding_age_ms).collect();
        assert_eq!(ages, [Some(0), Some(804), None, None, None, None]);
        for rule in &rules[2..=3] {
            assert!(rule.status.state == ChannelState::Ready);
            assert_eq!(rule.observed_binding(), Some("2026-12-03T09:00:00Z"));
        }
    }

    #[test]
    fn report_rejects_more_rows_than_the_rule_limit() {
        let rules = serde_json::from_value(serde_json::Value::Array(
            (0..=MAX_RULES)
                .map(|_| serde_json::json!({"enable": false}))
                .collect(),
        ))
        .unwrap();
        assert!(matches!(
            Summary::from_rules(rules),
            Err(Error::BadResponse)
        ));
    }
}
