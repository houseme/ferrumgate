use std::{
    cmp::Ordering,
    collections::HashSet,
    fmt::Write,
    net::{IpAddr, SocketAddr},
};

use leptos::prelude::*;
use serde::Deserialize;
use serde_json::{Value, json};
use wasm_bindgen_futures::spawn_local;

use crate::{
    api::{self, Error},
    list::{Pager, filter_sorted},
    listen_preview_view::CHECK_PATH,
};

const SETTINGS_PATH: &str = "api/portforward/settings";
const UDP_SESSION_USAGE: &str = "x-ferrumgate-udp-session-usage";
const TCP_ACTIVE_CONNECTIONS: &str = "x-ferrumgate-tcp-active-connections";
const TCP_STARTUP_LISTENERS: &str = "x-ferrumgate-tcp-startup-listeners";
const UDP_STARTUP_LISTENERS: &str = "x-ferrumgate-udp-startup-listeners";
const MAX_LOADED_UDP_SESSIONS: u32 = 4096;
const MAX_STARTUP_LISTENERS: u64 = 64;
const MAX_LISTENER_FINDINGS: usize = 128;
const MAX_PATH_FINDINGS: usize = 8;

#[derive(Deserialize)]
struct SavedPolicy {
    enable: Option<bool>,
    default_max_connections: Option<u32>,
    default_max_conns_per_source: Option<u32>,
    default_udp_session_timeout: Option<u32>,
    max_udp_sessions: Option<u32>,
    dial_timeout: Option<u32>,
    first_data_timeout: Option<u32>,
}

impl SavedPolicy {
    fn source_limit_label(&self) -> String {
        match self.default_max_conns_per_source {
            Some(0) => "按规则连接上限的一半计算，最少 1".to_owned(),
            limit => policy_value(limit, ""),
        }
    }
}

fn policy_value(value: Option<u32>, unit: &str) -> String {
    value
        .filter(|value| *value != 0)
        .map_or_else(|| "未提供".to_owned(), |value| format!("{value}{unit}"))
}

#[derive(Deserialize)]
struct Rule {
    key: String,
    name: String,
    enable: bool,
    protocols: Vec<Protocol>,
    listen_address: String,
    listen_ports: String,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Protocol {
    Tcp,
    Udp,
    #[serde(other)]
    Unknown,
}

impl Rule {
    fn label(&self) -> &str {
        match (self.name.trim(), self.key.trim()) {
            ("", "") => "未命名规则",
            ("", key) => key,
            (name, _) => name,
        }
    }

    fn protocol_label(&self) -> &'static str {
        match (
            self.protocols.contains(&Protocol::Tcp),
            self.protocols.contains(&Protocol::Udp),
        ) {
            (true, true) => "TCP / UDP",
            (true, false) => "TCP",
            (false, true) => "UDP",
            (false, false) => "未知",
        }
    }
}

enum Load {
    Pending,
    Ready {
        rules: Vec<Rule>,
        duplicate_keys: HashSet<String>,
    },
    Failed(&'static str),
}

fn duplicate_rule_keys(rules: &[Rule]) -> HashSet<String> {
    let mut seen = HashSet::with_capacity(rules.len());
    rules
        .iter()
        .filter(|rule| !seen.insert(rule.key.as_str()))
        .map(|rule| rule.key.clone())
        .collect()
}

fn load_rules(state: RwSignal<Load>, administrator: bool) {
    state.set(Load::Pending);
    spawn_local(async move {
        let result = match api::get::<Vec<Rule>>("api/portforward/rules").await {
            Ok(rules) => {
                let duplicate_keys = if administrator {
                    duplicate_rule_keys(&rules)
                } else {
                    HashSet::new()
                };
                Load::Ready {
                    rules,
                    duplicate_keys,
                }
            }
            Err(Error::Http(401)) => Load::Failed("会话已失效。请刷新页面后重新登录。"),
            Err(Error::Http(404)) => Load::Failed("此实例未提供端口转发规则接口。"),
            Err(error) => Load::Failed(error.notice()),
        };
        let _ = state.try_set(result);
    });
}

#[component]
pub fn ForwardView(administrator: bool) -> impl IntoView {
    let state = RwSignal::new(Load::Pending);
    let query = RwSignal::new(String::new());
    let preview = RwSignal::new(EnablePreview::Idle);
    let preview_busy = move || preview.with(EnablePreview::pending);
    let check = Callback::new(move |key: String| {
        if !administrator || preview.with_untracked(EnablePreview::pending) {
            return;
        }
        let selected = state.with_untracked(|load| {
            let Load::Ready {
                rules,
                duplicate_keys,
            } = load
            else {
                return None;
            };
            if duplicate_keys.contains(&key) {
                return None;
            }
            let rule = rules.iter().find(|rule| rule.key == key && !rule.enable)?;
            let name = rule.label();
            let label = if name == key {
                name.to_owned()
            } else {
                format!("{name}（{key}）")
            };
            Some((label, enable_candidate(&key)?))
        });
        let Some((name, candidate)) = selected else {
            return;
        };
        preview.set(EnablePreview::Pending);
        spawn_local(async move {
            let result = api::post::<Vec<EnableRisk>>(CHECK_PATH, &candidate)
                .await
                .and_then(|risks| EnableFindings::from_risks(&risks));
            let _ = preview.try_set(EnablePreview::Complete(name, result));
        });
    });
    let pager = Pager::new("gately.pageSize.portforward");
    Effect::new(move |_| {
        state.with(|load| {
            if let Load::Ready { rules, .. } = load {
                pager.clamp(|| query.with_untracked(|query| filter_rules(rules, query).len()));
            }
        });
    });
    load_rules(state, administrator);

    view! {
        <section class="overview configuration-view forward-view">
            <div class="overview-heading">
                <h1>"端口转发"</h1>
                <button type="button" class="quiet"
                    disabled=move || state.with(|load| matches!(load, Load::Pending)) || preview_busy()
                    on:click=move |_| {
                        if !preview.with_untracked(EnablePreview::pending)
                            && state.with_untracked(|load| !matches!(load, Load::Pending))
                        {
                            preview.set(EnablePreview::Idle);
                            load_rules(state, administrator);
                        }
                    }>"刷新规则"</button>
            </div>
            <section class="module-panel configuration-panel">
                <h2>"转发规则"</h2>
                <div class="configuration-toolbar">
                    <label for="forward-rule-filter">"筛选规则"</label>
                    <input id="forward-rule-filter" type="search" maxlength="128"
                        on:input=move |event| {
                            batch(|| {
                                query.set(event_target_value(&event));
                                pager.reset();
                            });
                        }/>
                </div>
                {move || state.with(|load| match load {
                    Load::Pending => status("正在读取转发规则…").into_any(),
                    Load::Failed(reason) => status(reason).into_any(),
                    Load::Ready { rules, .. } if rules.is_empty() => status("暂无转发规则。").into_any(),
                    Load::Ready { rules, duplicate_keys } => rules_table(
                        rules, duplicate_keys, &query.get(), pager, administrator.then_some(check), preview,
                    ),
                })}
                {administrator.then(|| view! {
                    <div aria-live="polite" aria-busy=move || preview_busy().to_string()>
                        {move || preview.with(enable_preview_result)}
                    </div>
                })}
            </section>
            <SavedPolicyPanel/>
        </section>
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PolicyRead {
    Idle,
    Pending,
    Ready,
    Failed(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct UdpSessionUsage {
    active: u32,
    limit: u32,
}

fn udp_session_usage(header: &str) -> Option<UdpSessionUsage> {
    let (active, limit) = header.split_once('/')?;
    if !active
        .bytes()
        .chain(limit.bytes())
        .all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let active = active.parse().ok()?;
    let limit = limit.parse().ok()?;
    ((1..=MAX_LOADED_UDP_SESSIONS).contains(&limit) && active <= limit)
        .then_some(UdpSessionUsage { active, limit })
}

fn unsigned_decimal_header(header: &str) -> Option<u64> {
    if !header.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    header.parse().ok()
}

fn startup_listener_count(header: &str) -> Option<u64> {
    unsigned_decimal_header(header).filter(|count| *count <= MAX_STARTUP_LISTENERS)
}

struct PolicySnapshot {
    saved: SavedPolicy,
    udp: Option<UdpSessionUsage>,
    tcp_active: Option<u64>,
    tcp_listeners: Option<u64>,
    udp_listeners: Option<u64>,
}

fn load_policy(snapshot: RwSignal<Option<PolicySnapshot>>, read: RwSignal<PolicyRead>) {
    if read.get_untracked() == PolicyRead::Pending {
        return;
    }
    read.set(PolicyRead::Pending);
    spawn_local(async move {
        let result = api::get_with_headers(
            SETTINGS_PATH,
            [
                UDP_SESSION_USAGE,
                TCP_ACTIVE_CONNECTIONS,
                TCP_STARTUP_LISTENERS,
                UDP_STARTUP_LISTENERS,
            ],
        )
        .await;
        batch(|| {
            let next = match result {
                Ok((saved, [udp, tcp, tcp_listeners, udp_listeners])) => {
                    let _ = snapshot.try_set(Some(PolicySnapshot {
                        saved,
                        udp: udp.as_deref().and_then(udp_session_usage),
                        tcp_active: tcp.as_deref().and_then(unsigned_decimal_header),
                        tcp_listeners: tcp_listeners.as_deref().and_then(startup_listener_count),
                        udp_listeners: udp_listeners.as_deref().and_then(startup_listener_count),
                    }));
                    PolicyRead::Ready
                }
                Err(error) => {
                    if !matches!(error, Error::Connection | Error::Http(429 | 500..=599)) {
                        let _ = snapshot.try_set(None);
                    }
                    let notice = match error {
                        Error::Http(401) => "会话已失效。请刷新页面后重新登录。",
                        Error::Http(403) => "端口转发模块未启用，或当前会话无读取权限。",
                        Error::Http(404) => "此实例未提供端口转发设置接口。",
                        _ => error.notice(),
                    };
                    PolicyRead::Failed(notice)
                }
            };
            let _ = read.try_set(next);
        });
    });
}

#[component]
fn SavedPolicyPanel() -> impl IntoView {
    let snapshot = RwSignal::new(None::<PolicySnapshot>);
    let read = RwSignal::new(PolicyRead::Idle);

    view! {
        <section class="module-panel configuration-panel" aria-labelledby="forward-policy-heading"
            aria-busy=move || (read.get() == PolicyRead::Pending).to_string()>
            <div class="overview-heading">
                <h2 id="forward-policy-heading">"已保存转发策略"</h2>
                <button type="button" class="quiet" disabled=move || read.get() == PolicyRead::Pending
                    on:click=move |_| load_policy(snapshot, read)>
                    {move || if read.get() == PolicyRead::Idle { "读取转发策略" } else { "刷新转发策略" }}
                </button>
            </div>
            <div aria-live="polite">
                {move || {
                    let message = match read.get() {
                        PolicyRead::Pending => "正在读取转发策略…",
                        PolicyRead::Failed(reason) => reason,
                        PolicyRead::Idle | PolicyRead::Ready => return None,
                    };
                    let stale = snapshot.with(Option::is_some);
                    Some(view! {
                        <p class="configuration-message" role="status">
                            {message}{stale.then_some(" 当前显示上次成功读取的快照。")}
                        </p>
                    })
                }}
                {move || snapshot.with(|value| value.as_ref().map(|snapshot| {
                    let active = snapshot.udp.map_or_else(|| "未提供".to_owned(), |usage| usage.active.to_string());
                    let limit = snapshot.udp.map_or_else(|| "未提供".to_owned(), |usage| usage.limit.to_string());
                    let tcp_active = snapshot.tcp_active
                        .map_or_else(|| "未提供".to_owned(), |active| active.to_string());
                    let tcp_listeners = snapshot.tcp_listeners
                        .map_or_else(|| "未提供".to_owned(), |count| count.to_string());
                    let udp_listeners = snapshot.udp_listeners
                        .map_or_else(|| "未提供".to_owned(), |count| count.to_string());
                    view! {
                        {saved_policy_view(&snapshot.saved)}
                        <h3>"TCP 转发（读取时）"</h3>
                        <dl class="perf-card-body perf-readings">
                            <div><dt>"启动时绑定的 TCP 监听数"</dt><dd>{tcp_listeners}</dd></div>
                            <div><dt>"活动中继连接"</dt><dd>{tcp_active}</dd></div>
                        </dl>
                        <h3>"UDP 会话池（读取时）"</h3>
                        <dl class="perf-card-body perf-readings">
                            <div><dt>"启动时绑定的 UDP 监听数"</dt><dd>{udp_listeners}</dd></div>
                            <div><dt>"已占用会话槽位"</dt><dd>{active}</dd></div>
                            <div><dt>"已加载会话上限"</dt><dd>{limit}</dd></div>
                        </dl>
                    }
                }))}
            </div>
        </section>
    }
}

fn saved_policy_view(policy: &SavedPolicy) -> impl IntoView + use<> {
    let enabled = match policy.enable {
        Some(true) => "已启用",
        Some(false) => "已停用",
        None => "未提供",
    };
    let fields = [
        ("模块配置", enabled.to_owned()),
        (
            "默认 TCP 每端口连接上限",
            policy_value(policy.default_max_connections, ""),
        ),
        ("默认 TCP 单来源上限", policy.source_limit_label()),
        ("目标连接超时", policy_value(policy.dial_timeout, " 秒")),
        (
            "首次数据超时",
            policy_value(policy.first_data_timeout, " 秒"),
        ),
        (
            "默认 UDP 会话空闲超时",
            policy_value(policy.default_udp_session_timeout, " 秒"),
        ),
        ("UDP 会话总上限", policy_value(policy.max_udp_sessions, "")),
    ];
    let rows = fields
        .into_iter()
        .map(|(label, value)| {
            view! { <div><dt>{label}</dt><dd>{value}</dd></div> }
        })
        .collect_view();
    view! { <dl class="perf-card-body perf-readings">{rows}</dl> }
}

fn filter_rules<'a>(rules: &'a [Rule], query: &str) -> Vec<&'a Rule> {
    // Keep the configured rule order when filtering the list.
    filter_sorted(
        rules,
        query,
        |rule| [rule.label(), rule.protocol_label()],
        |_, _| Ordering::Equal,
    )
}

fn rules_table(
    rules: &[Rule],
    duplicate_keys: &HashSet<String>,
    query: &str,
    pager: Pager,
    check: Option<Callback<String>>,
    preview: RwSignal<EnablePreview>,
) -> AnyView {
    let matching = filter_rules(rules, query);
    if matching.is_empty() {
        return status("没有匹配的转发规则。").into_any();
    }
    let page = pager.page(&matching);
    let rows = page
        .rows
        .iter()
        .map(|rule| {
            let name = rule.label().to_owned();
            let protocol = rule.protocol_label();
            let listen = listen_label(&rule.listen_address, &rule.listen_ports)
                .unwrap_or_else(|| "监听配置无效".into());
            let enabled = rule.enable;
            let check_button = check
                .filter(|_| {
                    !enabled && valid_rule_key(&rule.key) && !duplicate_keys.contains(&rule.key)
                })
                .map(|check| {
                    let key = rule.key.clone();
                    let label = format!("预检启用 {name}");
                    view! {
                        <button class="quiet" type="button" aria-label=label
                            disabled=move || preview.with(EnablePreview::pending)
                            on:click=move |_| check.run(key.clone())>"预检启用"</button>
                    }
                });
            view! {
                <tr>
                    <th scope="row">{name}</th>
                    <td class="forward-protocol">{protocol}</td>
                    <td>{listen}</td>
                    <td><span class="module-status" class:enabled=enabled>
                        {if enabled { "已启用" } else { "已停用" }}
                    </span></td>
                    {check.map(|_| view! { <td>{check_button}</td> })}
                </tr>
            }
        })
        .collect_view();
    view! {
        <div class="configuration-table">
            <table>
                <thead><tr><th scope="col">"名称"</th><th scope="col">"协议"</th>
                    <th scope="col">"配置监听"</th><th scope="col">"配置状态"</th>
                    {check.map(|_| view! { <th scope="col">"监听预检"</th> })}</tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
        {pager.controls("转发规则分页", matching.len(), page.number, page.count)}
    }
    .into_any()
}

fn status(message: &'static str) -> impl IntoView {
    view! { <p class="configuration-message" role="status">{message}</p> }
}

fn valid_rule_key(key: &str) -> bool {
    !key.is_empty()
        && key != "batch-delete"
        && key.len() <= 64
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

fn enable_candidate(key: &str) -> Option<Value> {
    valid_rule_key(key).then(|| {
        json!({
            "method": "PUT",
            "path": format!("/api/portforward/rules/{key}/enable"),
            "body": {"enable": true},
        })
    })
}

#[derive(Deserialize)]
struct EnableRisk {
    kind: EnableRiskKind,
    module: String,
    hop: i32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum EnableRiskKind {
    ListenUnavailable,
    Edit,
}

#[derive(Debug, PartialEq, Eq)]
struct EnableFindings {
    unavailable: usize,
    path_warning: bool,
}

impl EnableFindings {
    fn from_risks(risks: &[EnableRisk]) -> Result<Self, Error> {
        if risks.len() > MAX_LISTENER_FINDINGS + MAX_PATH_FINDINGS {
            return Err(Error::BadResponse);
        }
        let (mut unavailable, mut path) = (0, 0);
        for risk in risks {
            if risk.module != "portforward" {
                return Err(Error::BadResponse);
            }
            match risk.kind {
                EnableRiskKind::ListenUnavailable if risk.hop == 0 => unavailable += 1,
                EnableRiskKind::Edit if (1..=MAX_PATH_FINDINGS as i32).contains(&risk.hop) => {
                    path += 1;
                }
                _ => return Err(Error::BadResponse),
            }
        }
        if unavailable > MAX_LISTENER_FINDINGS || path > MAX_PATH_FINDINGS {
            return Err(Error::BadResponse);
        }
        Ok(Self {
            unavailable,
            path_warning: path != 0,
        })
    }
}

enum EnablePreview {
    Idle,
    Pending,
    Complete(String, Result<EnableFindings, Error>),
}

impl EnablePreview {
    fn pending(&self) -> bool {
        matches!(self, Self::Pending)
    }
}

fn enable_preview_result(preview: &EnablePreview) -> AnyView {
    match preview {
        EnablePreview::Idle => ().into_any(),
        EnablePreview::Pending => status("正在预检规则监听…").into_any(),
        EnablePreview::Complete(name, result) => {
            let message = match result {
                Ok(findings) if findings.unavailable == 0 && !findings.path_warning => {
                    "本次预检未报告风险。".to_owned()
                }
                Ok(findings) if findings.unavailable == 0 => {
                    "启用可能影响当前访问路径。".to_owned()
                }
                Ok(findings) => format!(
                    "{} 个 TCP 或 UDP 监听未通过预检。{}",
                    findings.unavailable,
                    if findings.path_warning {
                        "启用可能影响当前访问路径。"
                    } else {
                        ""
                    },
                ),
                Err(error) => match error {
                    Error::Http(401) => "会话已失效，请重新登录。",
                    Error::Http(403) => "当前会话无监听预检权限。",
                    Error::Http(404) => "规则或预检接口不可用。请刷新规则后重试。",
                    Error::Http(409) => "保存配置在预检期间发生变化。请刷新规则后重试。",
                    _ => error.notice(),
                }
                .to_owned(),
            };
            let name = name.clone();
            view! {
                <p class="configuration-message">
                    <strong>{name}</strong>" "{message}
                </p>
                {result.is_ok().then(|| view! {
                    <p class="help">"结果仅代表检查时刻。"</p>
                })}
            }
            .into_any()
        }
    }
}

fn listen_label(address: &str, ports: &str) -> Option<String> {
    // The GET handler can return a saved rule that is not active. Validate
    // the display fields using the listener grammar without expanding ranges.
    let socket = match address {
        "" => SocketAddr::from(([0, 0, 0, 0], 0)),
        _ => match address.parse::<IpAddr>() {
            Ok(ip) => SocketAddr::new(ip, 0),
            Err(_) => format!("{address}:0").parse().ok()?,
        },
    };
    let socket = socket.to_string();
    let (host, _) = socket.rsplit_once(':')?;
    let mut label = format!("{host}:");
    let mut count = 0_u32;
    for part in ports.trim().split([',', '，', ' ']) {
        let part = part.trim();
        let (start, end) = match part.split_once('-') {
            Some((start, end)) => (
                start.trim().parse::<u16>().ok()?,
                end.trim().parse::<u16>().ok()?,
            ),
            None => {
                let port = part.parse::<u16>().ok()?;
                (port, port)
            }
        };
        if start == 0 || end < start {
            return None;
        }
        if count > 0 {
            label.push(',');
        }
        count += u32::from(end) - u32::from(start) + 1;
        if count > 64 {
            return None;
        }
        write!(label, "{start}").ok()?;
        if end != start {
            write!(label, "-{end}").ok()?;
        }
    }
    Some(label)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_activity_header_requires_an_unsigned_decimal() {
        assert_eq!(unsigned_decimal_header("0"), Some(0));
        assert_eq!(unsigned_decimal_header("8"), Some(8));
        assert_eq!(
            unsigned_decimal_header("18446744073709551615"),
            Some(u64::MAX)
        );
        for invalid in ["", "-1", "+1", "1/2", " 1", "1, 2", "18446744073709551616"] {
            assert_eq!(unsigned_decimal_header(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn startup_listener_header_preserves_zero_and_rejects_unbounded_counts() {
        assert_eq!(startup_listener_count("0"), Some(0));
        assert_eq!(startup_listener_count("64"), Some(64));
        for invalid in ["", "-1", "65", "1, 2", "18446744073709551616"] {
            assert_eq!(startup_listener_count(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn udp_pool_usage_requires_a_bounded_pair_from_one_read() {
        assert_eq!(
            udp_session_usage("0/1024"),
            Some(UdpSessionUsage {
                active: 0,
                limit: 1024,
            })
        );
        assert_eq!(
            udp_session_usage("4096/4096"),
            Some(UdpSessionUsage {
                active: 4096,
                limit: 4096,
            })
        );
        for invalid in [
            "",
            "0",
            "1024/",
            "/1024",
            "1/0",
            "1/4097",
            "2/1",
            "+1/2",
            "1/2/3",
            " 1/2",
            "1/4294967296",
        ] {
            assert_eq!(udp_session_usage(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn saved_policy_projects_normalized_limits_and_distinguishes_automatic_source_limits() {
        let policy: SavedPolicy = serde_json::from_str(
            r#"{
            "enable":false,"default_max_connections":256,"default_max_conns_per_source":0,
            "default_udp_session_timeout":60,"max_udp_sessions":1024,"dial_timeout":9,
            "first_data_timeout":30,"per_source_exempt":["192.0.2.0/24"],
            "target_addresses":["private-fixture"]
        }"#,
        )
        .unwrap();
        assert_eq!(policy.enable, Some(false));
        assert_eq!(policy_value(policy.default_max_connections, ""), "256");
        assert_eq!(
            policy.source_limit_label(),
            "按规则连接上限的一半计算，最少 1"
        );
        assert_eq!(
            policy_value(policy.default_udp_session_timeout, " 秒"),
            "60 秒"
        );
        assert_eq!(policy_value(policy.max_udp_sessions, ""), "1024");
        assert_eq!(policy_value(policy.dial_timeout, " 秒"), "9 秒");
        assert_eq!(policy_value(policy.first_data_timeout, " 秒"), "30 秒");

        let explicit: SavedPolicy =
            serde_json::from_str(r#"{"default_max_conns_per_source":7}"#).unwrap();
        assert_eq!(explicit.source_limit_label(), "7");
        let legacy: SavedPolicy = serde_json::from_str(r#"{"dial_timeout":0}"#).unwrap();
        assert_eq!(legacy.source_limit_label(), "未提供");
        assert_eq!(policy_value(legacy.dial_timeout, " 秒"), "未提供");
    }

    #[test]
    fn rule_uses_the_saved_configuration_wire_format() {
        let rule = serde_json::from_str::<Rule>(
            r#"{"key":"loopback","name":"","enable":false,"protocols":["tcp","udp"],
                "listen_address":"127.0.0.1","listen_ports":"18080-18081",
                "target_addresses":["127.0.0.1:9"],"remark":"not displayed"}"#,
        )
        .unwrap();
        assert_eq!(rule.label(), "loopback");
        assert_eq!(rule.protocol_label(), "TCP / UDP");
        assert!(!rule.enable);
        assert_eq!(
            listen_label(&rule.listen_address, &rule.listen_ports).as_deref(),
            Some("127.0.0.1:18080-18081")
        );
    }

    #[test]
    fn enable_preview_candidate_is_a_single_fixed_operation() {
        assert_eq!(
            enable_candidate("local-TCP_42"),
            Some(json!({
                "method": "PUT",
                "path": "/api/portforward/rules/local-TCP_42/enable",
                "body": {"enable": true},
            })),
        );
        for key in [
            "",
            "batch-delete",
            "nested/key",
            "encoded%2Fkey",
            "a?b",
            "a#b",
        ] {
            assert!(enable_candidate(key).is_none(), "{key}");
        }
        assert!(enable_candidate(&"a".repeat(65)).is_none());
    }

    #[test]
    fn enable_preview_summarizes_only_bounded_forwarding_findings() {
        let unavailable = json!({
            "kind": "listenUnavailable", "module": "portforward", "hop": 0,
            "addr": "127.0.0.1:8080", "error": "TCP: operating-system message",
        });
        let path = json!({"kind": "edit", "module": "portforward", "hop": 2});
        let risks =
            serde_json::from_value::<Vec<EnableRisk>>(json!([unavailable, unavailable, path,]))
                .unwrap();
        assert_eq!(
            EnableFindings::from_risks(&risks).unwrap(),
            EnableFindings {
                unavailable: 2,
                path_warning: true,
            },
        );
        assert_eq!(
            EnableFindings::from_risks(&[]).unwrap(),
            EnableFindings {
                unavailable: 0,
                path_warning: false,
            },
        );
        let too_many = serde_json::from_value::<Vec<EnableRisk>>(Value::Array(vec![
            unavailable;
            MAX_LISTENER_FINDINGS
                + 1
        ]))
        .unwrap();
        assert!(matches!(
            EnableFindings::from_risks(&too_many),
            Err(Error::BadResponse)
        ));
        let other = serde_json::from_value::<Vec<EnableRisk>>(json!([{
            "kind": "listenUnavailable", "module": "settings", "hop": 0,
        }]))
        .unwrap();
        assert!(matches!(
            EnableFindings::from_risks(&other),
            Err(Error::BadResponse)
        ));
    }

    #[test]
    fn listener_labels_validate_addresses_and_limit_expanded_ports() {
        assert_eq!(listen_label("", "80").as_deref(), Some("0.0.0.0:80"));
        assert_eq!(
            listen_label("::1", "80，81-82 +8443").as_deref(),
            Some("[::1]:80,81-82,8443")
        );
        assert_eq!(
            listen_label("[fe80::1%3]", "1-64").as_deref(),
            Some("[fe80::1%3]:1-64")
        );
        for invalid in ["", "0", "1-65", "2-1", "80,,443", "65536", "80x"] {
            assert!(listen_label("", invalid).is_none(), "{invalid}");
        }
        assert!(listen_label("127.0.0.1:9", "80").is_none());
        assert!(listen_label("synthetic.invalid", "80").is_none());
    }
}
