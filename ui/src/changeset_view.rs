use std::{
    collections::{BTreeSet, HashSet},
    net::SocketAddr,
};

use leptos::prelude::*;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::api::{self, Error};
use crate::list::Pager;

const MAX_BATCH_KEYS: usize = 500;
const MAX_LISTENER_FINDINGS: usize = 128;

#[derive(Deserialize)]
struct HoldStatus {
    active: bool,
    pending: Vec<serde::de::IgnoredAny>,
}

#[component]
pub fn ChangesetView() -> impl IntoView {
    let status = Action::new_local(|_: &()| api::get::<HoldStatus>("api/system/access-path"));
    view! {
        <section class="module-panel" aria-labelledby="changeset-heading"
            aria-busy=move || if status.pending().get() { "true" } else { "false" }>
            <div class="overview-heading">
                <h2 id="changeset-heading">"批量变更暂缓状态"</h2>
                <button class="quiet" type="button" disabled=move || status.pending().get()
                    on:click=move |_| {
                        if !status.pending().get_untracked() {
                            status.dispatch(());
                        }
                    }>
                    {move || if status.version().get() == 0 { "查看暂缓状态" } else { "刷新暂缓状态" }}
                </button>
            </div>
            {move || {
                if status.pending().get() {
                    return view! { <p class="help" role="status">"正在读取暂缓状态…"</p> }.into_any();
                }
                status.value().with(|value| match value {
                    None => ().into_any(),
                    Some(Ok(status)) => {
                        let label = if status.active { "暂缓已开启" } else { "暂缓未开启" };
                        let pending = status.pending.len();
                        view! {
                            <dl class="metrics system-details">
                                <div><dt>"暂缓状态"</dt><dd>{label}</dd></div>
                                <div><dt>"待处理项"</dt><dd>{pending}</dd></div>
                            </dl>
                        }.into_any()
                    }
                    Some(Err(error)) => {
                        let message = match error {
                            Error::Http(401) => "会话已失效，请重新登录。",
                            _ => error.notice(),
                        };
                        view! { <p class="help" role="status">{message}</p> }.into_any()
                    }
                })
            }}
            <PortforwardBatchPreview/>
        </section>
    }
}

#[derive(Deserialize)]
struct PortforwardRule {
    key: String,
    name: String,
    enable: bool,
}

fn valid_rule_key(key: &str) -> bool {
    !key.is_empty()
        && key != "batch-delete"
        && key.len() <= 64
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

fn selectable_rules(rules: &[PortforwardRule]) -> Vec<&PortforwardRule> {
    let mut keys = HashSet::new();
    let mut duplicates = HashSet::new();
    for rule in rules {
        if !keys.insert(rule.key.as_str()) {
            duplicates.insert(rule.key.as_str());
        }
    }
    rules
        .iter()
        .filter(|rule| {
            !rule.enable && valid_rule_key(&rule.key) && !duplicates.contains(rule.key.as_str())
        })
        .collect()
}

fn batch_candidate(keys: &BTreeSet<String>) -> Option<Value> {
    (!keys.is_empty() && keys.len() <= MAX_BATCH_KEYS && keys.iter().all(|key| valid_rule_key(key)))
        .then(|| {
            json!({
                "method": "PUT",
                "path": "/api/portforward/rules-enable",
                "body": {"keys": keys, "enable": true},
            })
        })
}

#[derive(Deserialize)]
struct Risk {
    kind: String,
    module: String,
    addr: String,
    error: String,
}

struct ListenerFinding {
    transport: &'static str,
    address: SocketAddr,
}

fn listener_findings(risks: Vec<Risk>) -> Option<Vec<ListenerFinding>> {
    if risks.len() > MAX_LISTENER_FINDINGS {
        return None;
    }
    risks
        .into_iter()
        .map(|risk| {
            if risk.kind != "listenUnavailable" || risk.module != "portforward" {
                return None;
            }
            let transport = match risk.error.split_once(": ")?.0 {
                "TCP" => "TCP",
                "UDP" => "UDP",
                _ => return None,
            };
            Some(ListenerFinding {
                transport,
                address: risk.addr.parse().ok()?,
            })
        })
        .collect()
}

#[component]
fn PortforwardBatchPreview() -> impl IntoView {
    let rules =
        Action::new_local(|_: &()| api::get::<Vec<PortforwardRule>>("api/portforward/rules"));
    let preview = Action::new_local(|request: &Value| {
        let request = request.clone();
        async move {
            let risks = api::post::<Vec<Risk>>("api/system/access-path/check", &request).await?;
            listener_findings(risks).ok_or(Error::BadResponse)
        }
    });
    let selection = RwSignal::new(BTreeSet::<String>::new());
    let pager = Pager::new("ferrumgate-portforward-batch-page-size");
    let busy = move || rules.pending().get() || preview.pending().get();

    view! {
        <section class="configuration-panel" aria-labelledby="portforward-batch-preflight-heading"
            aria-busy=move || busy().to_string()>
            <div class="configuration-toolbar">
                <h3 id="portforward-batch-preflight-heading">"端口转发批量启用预检"</h3>
                <button type="button" class="quiet" disabled=busy on:click=move |_| {
                    if !busy() {
                        selection.update(BTreeSet::clear);
                        preview.value().set(None);
                        pager.reset();
                        rules.dispatch(());
                    }
                }>{move || if rules.version().get() == 0 { "读取停用规则" } else { "刷新停用规则" }}</button>
            </div>
            {move || {
                if rules.pending().get() {
                    return message("正在读取已保存的端口转发规则…").into_any();
                }
                rules.value().with(|result| match result {
                    None => ().into_any(),
                    Some(Err(error)) => message(preview_error(error)).into_any(),
                    Some(Ok(rules)) => {
                        let rules = selectable_rules(rules);
                        if rules.is_empty() {
                            return message("没有可预检的已停用规则。").into_any();
                        }
                        let page = pager.page(&rules);
                        let rows = page.rows.iter().map(|rule| {
                            let key = rule.key.clone();
                            let checked_key = key.clone();
                            let limit_key = key.clone();
                            let label = rule.name.trim().chars().take(80).collect::<String>();
                            let label = if label.is_empty() { "未命名规则".to_owned() } else { label };
                            let aria_label = format!("选择 {label}（{key}）");
                            view! {
                                <tr>
                                    <td><input type="checkbox" aria-label=aria_label
                                        prop:checked=move || selection.with(|keys| keys.contains(&checked_key))
                                        disabled=move || busy() || selection.with(|keys|
                                            keys.len() >= MAX_BATCH_KEYS && !keys.contains(&limit_key))
                                        on:change=move |event| {
                                            if !busy() {
                                                selection.update(|keys| {
                                                    if !event_target_checked(&event) {
                                                        keys.remove(&key);
                                                    } else if keys.len() < MAX_BATCH_KEYS {
                                                        keys.insert(key.clone());
                                                    }
                                                });
                                                preview.value().set(None);
                                            }
                                        }/></td>
                                    <th scope="row">{label}</th><td><code>{rule.key.clone()}</code></td>
                                </tr>
                            }
                        }).collect_view();
                        view! {
                            <p class="help">"按当前保存配置临时试绑所选规则的新增监听。"</p>
                            <div class="table-scroll">
                                <table aria-label="可预检的停用端口转发规则">
                                    <thead><tr><th scope="col">"选择"</th><th scope="col">"规则名称"</th>
                                        <th scope="col">"规则标识"</th></tr></thead>
                                    <tbody>{rows}</tbody>
                                </table>
                            </div>
                            {pager.controls("端口转发预检规则分页", rules.len(), page.number, page.count)}
                            <div class="configuration-toolbar">
                                <span role="status">{move || format!("已选 {} / {MAX_BATCH_KEYS} 条", selection.with(BTreeSet::len))}</span>
                                <button id="portforward-batch-check" type="button" class="quiet"
                                    disabled=move || busy() || selection.with(BTreeSet::is_empty)
                                    on:click=move |_| {
                                        if !busy() && let Some(request) = selection.with_untracked(batch_candidate) {
                                            preview.dispatch(request);
                                        }
                                    }>"预检所选规则"</button>
                            </div>
                        }.into_any()
                    }
                })
            }}
            <div id="portforward-batch-findings" aria-live="polite">
                {move || {
                    if preview.pending().get() {
                        return message("正在预检新增监听…").into_any();
                    }
                    preview.value().with(|result| match result {
                        None => ().into_any(),
                        Some(Err(error)) => message(preview_error(error)).into_any(),
                        Some(Ok(findings)) if findings.is_empty() => message("预检未报告不可用的新增监听。").into_any(),
                        Some(Ok(findings)) => findings_table(findings),
                    })
                }}
            </div>
        </section>
    }
}

fn preview_error(error: &Error) -> &'static str {
    match error {
        Error::Http(400) => "所选规则或当前配置无法预检，请刷新规则后核对。",
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "当前会话或管理入口无权预检。",
        Error::Http(404) => "规则或预检接口不可用，请刷新停用规则。",
        Error::Http(503) => "暂时无法预检所选规则，请稍后重试。",
        _ => error.notice(),
    }
}

fn message(text: &'static str) -> impl IntoView {
    view! { <p class="help" role="status">{text}</p> }
}

fn findings_table(findings: &[ListenerFinding]) -> AnyView {
    let rows = findings.iter().map(|finding| {
        let address = finding.address.to_string();
        let label = if finding.address.port() == 0 { "动态端口无法验证" } else { "临时绑定不可用" };
        view! { <tr><td>{finding.transport}</td><th scope="row">{address}</th><td>{label}</td></tr> }
    }).collect_view();
    view! {
        <div class="table-scroll">
            <table aria-label="不可用的端口转发候选监听">
                <thead><tr><th scope="col">"协议"</th><th scope="col">"候选监听"</th>
                    <th scope="col">"预检结果"</th></tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
    }
    .into_any()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preview_only_selects_unique_disabled_rules_with_valid_keys() {
        let rules: Vec<PortforwardRule> = serde_json::from_value(json!([
            {"key":"open","name":"enabled","enable": true},
            {"key":"a_01","name":"candidate","enable": false,"target_addresses":["hidden"]},
            {"key":"duplicate","name":"same key","enable": false},
            {"key":"duplicate","name":"same key","enable": true},
            {"key":"bad/key","name":"invalid","enable": false},
            {"key":"batch-delete","name":"reserved","enable": false}
        ]))
        .unwrap();

        assert_eq!(
            selectable_rules(&rules)
                .iter()
                .map(|rule| rule.key.as_str())
                .collect::<Vec<_>>(),
            ["a_01"]
        );
        assert_eq!(
            batch_candidate(&BTreeSet::from([String::from("a_01")])).unwrap(),
            json!({"method":"PUT","path":"/api/portforward/rules-enable",
                "body":{"keys":["a_01"],"enable":true}})
        );
        assert!(batch_candidate(&BTreeSet::new()).is_none());
        assert!(batch_candidate(&BTreeSet::from([String::from("other/path")])).is_none());
        let limit: BTreeSet<_> = (0..MAX_BATCH_KEYS).map(|n| n.to_string()).collect();
        assert!(batch_candidate(&limit).is_some());
        let excessive = limit.into_iter().chain(["extra".to_owned()]).collect();
        assert!(batch_candidate(&excessive).is_none());
    }

    #[test]
    fn listener_preflight_limits_and_projects_only_known_finding_metadata() {
        let risk = |kind, module, addr, error| Risk {
            kind,
            module,
            addr,
            error,
        };
        let tcp = || {
            risk(
                "listenUnavailable".into(),
                "portforward".into(),
                "127.0.0.1:43210".into(),
                "TCP: private operating system error".into(),
            )
        };
        let udp = risk(
            "listenUnavailable".into(),
            "portforward".into(),
            "[::1]:0".into(),
            "UDP: not verified".into(),
        );
        let findings = listener_findings(vec![tcp(), udp]).unwrap();
        assert_eq!(
            (findings[0].transport, findings[0].address.port()),
            ("TCP", 43_210)
        );
        assert_eq!(
            (findings[1].transport, findings[1].address.port()),
            ("UDP", 0)
        );
        assert!(listener_findings(Vec::new()).unwrap().is_empty());
        assert!(listener_findings((0..=MAX_LISTENER_FINDINGS).map(|_| tcp()).collect()).is_none());
        for altered in [
            Risk {
                kind: "futureRisk".into(),
                ..tcp()
            },
            Risk {
                module: "other".into(),
                ..tcp()
            },
            Risk {
                addr: "/private/path".into(),
                ..tcp()
            },
            Risk {
                error: "unknown: private diagnostic".into(),
                ..tcp()
            },
        ] {
            assert!(listener_findings(vec![tcp(), altered]).is_none());
        }
    }
}
