use std::{cmp::Ordering, net::IpAddr};

use leptos::prelude::*;
use serde::Deserialize;

use crate::{
    api::{self, Error},
    list::{Pager, filter_sorted},
};

mod listener_append;

use listener_append::{Editor, ListenerAppend};

const RULES_PATH: &str = "api/protoroute/rules";
type RuleSnapshot = RwSignal<Option<Result<Vec<Rule>, Error>>>;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Rule {
    #[serde(default)]
    key: String,
    name: String,
    enable: bool,
    protocols: Vec<Network>,
    listen_address: String,
    listen_ports: String,
    listening: Option<bool>,
    auto_firewall: Option<bool>,
    listeners: Option<Vec<Listener>>,
}

#[derive(Deserialize)]
struct Listener {
    protocol: Network,
    port: u16,
    listening: bool,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Network {
    Tcp,
    Tcp4,
    Tcp6,
    #[serde(other)]
    Unknown,
}

impl Network {
    fn label(&self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Tcp4 => "TCP4",
            Self::Tcp6 => "TCP6",
            Self::Unknown => "未知",
        }
    }
}

impl Rule {
    fn network_label(&self) -> String {
        self.protocols
            .iter()
            .map(Network::label)
            .collect::<Vec<_>>()
            .join(" / ")
    }

    fn listen_label(&self) -> String {
        // The management route reads the normalized configuration held by
        // the runtime manager, including canonical listener port ranges.
        let ports = &self.listen_ports;
        if self.listen_address.is_empty() {
            return format!("*:{ports}");
        }
        match self.listen_address.parse::<IpAddr>() {
            Ok(IpAddr::V4(address)) => format!("{address}:{ports}"),
            Ok(IpAddr::V6(address)) => format!("[{address}]:{ports}"),
            Err(_) => "监听配置无效".into(),
        }
    }
}

fn notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效。请刷新页面后重新登录。",
        Error::Http(404) => "当前实例未提供协议分流规则接口。",
        _ => error.notice(),
    }
}

#[component]
pub fn ProtocolView(administrator: bool) -> impl IntoView {
    let snapshot = RuleSnapshot::new(None);
    let rules = Action::new_local(move |_: &()| async move {
        let result = api::get::<Vec<Rule>>(RULES_PATH).await;
        let _ = snapshot.try_set(Some(result));
    });
    let query = RwSignal::new(String::new());
    let pager = Pager::new("gately.pageSize.protoroute");
    let editor = administrator.then(|| Editor::new(snapshot));
    Effect::new(move |_| {
        snapshot.with(|snapshot| {
            if let Some(Ok(rules)) = snapshot {
                pager.clamp(|| query.with_untracked(|query| filter_rules(rules, query).len()));
            }
        });
    });
    rules.dispatch(());

    view! {
        <section class="overview configuration-view protocol-view" aria-labelledby="protocol-heading">
            <div class="overview-heading">
                <h1 id="protocol-heading">"协议分流"</h1>
                <button type="button" class="quiet"
                    disabled=move || rules.pending().get() || editor.is_some_and(Editor::busy)
                    on:click=move |_| {
                        if !rules.pending().get_untracked() && !editor.is_some_and(Editor::busy_untracked) {
                            if let Some(editor) = editor {
                                editor.clear();
                            }
                            rules.dispatch(());
                        }
                    }>"刷新规则"</button>
            </div>
            <section class="module-panel configuration-panel" aria-labelledby="protocol-rules-heading"
                aria-busy=move || if rules.pending().get() { "true" } else { "false" }>
                <h2 id="protocol-rules-heading">"分流规则"</h2>
                <div class="configuration-toolbar">
                    <label for="protocol-rule-filter">"筛选规则"</label>
                    <input id="protocol-rule-filter" type="search" maxlength="128"
                        disabled=move || editor.is_some_and(Editor::busy)
                        on:input=move |event| {
                            if editor.is_some_and(Editor::busy_untracked) {
                                return;
                            }
                            batch(|| {
                                if let Some(editor) = editor {
                                    editor.clear();
                                }
                                query.set(event_target_value(&event));
                                pager.reset();
                            });
                        }/>
                </div>
                {move || snapshot.with(|snapshot| match snapshot.as_ref() {
                    None => status("正在读取分流规则…").into_any(),
                    Some(Err(error)) => status(notice(error)).into_any(),
                    Some(Ok(rules)) if rules.is_empty() => status("暂无分流规则。").into_any(),
                    Some(Ok(snapshot)) => rule_table(snapshot, &query.get(), pager, editor, rules.pending()),
                })}
            </section>
            {editor.map(|editor| view! { <ListenerAppend editor/> })}
        </section>
    }
}

fn filter_rules<'a>(rules: &'a [Rule], query: &str) -> Vec<&'a Rule> {
    filter_sorted(
        rules,
        query,
        |rule| {
            [
                rule.name.as_str(),
                rule.listen_address.as_str(),
                rule.listen_ports.as_str(),
            ]
        },
        |_, _| Ordering::Equal,
    )
}

fn rule_table(
    rules: &[Rule],
    query: &str,
    pager: Pager,
    editor: Option<Editor>,
    pending: Memo<bool>,
) -> AnyView {
    let matching = filter_rules(rules, query);
    if matching.is_empty() {
        return status("没有匹配的分流规则。").into_any();
    }
    let page = pager.page(&matching);
    let rows = page
        .rows
        .iter()
        .map(|rule| {
            let name = rule.name.clone();
            let network = rule.network_label();
            let listen = rule.listen_label();
            let enabled = rule.enable;
            let append = editor.and_then(|editor| {
                let selection = listener_append::selection(rule, rules)?;
                let accessible = format!("为 {} 追加回环端口", rule.name);
                Some(view! {
                    <button type="button" class="quiet" aria-label=accessible
                        disabled=move || pending.get() || editor.busy()
                        on:click=move |_| {
                            if !pending.get_untracked() && !editor.busy_untracked() {
                                editor.select(selection.clone());
                            }
                        }>"追加回环端口"</button>
                })
            });
            view! {
                <tr>
                    <th scope="row">{name}</th>
                    <td>{network}</td>
                    <td>{listen}</td>
                    <td><span class="module-status" class:enabled=enabled>
                        {if enabled { "已启用" } else { "已停用" }}
                    </span></td>
                    {editor.map(|_| view! { <td>{append}</td> })}
                </tr>
            }
        })
        .collect_view();

    view! {
        <div class="configuration-table">
            <table>
                <thead><tr><th scope="col">"名称"</th><th scope="col">"监听协议"</th>
                    <th scope="col">"配置监听"</th><th scope="col">"配置状态"</th>
                    {editor.map(|_| view! { <th scope="col">"操作"</th> })}
                </tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
        {pager.controls("分流规则分页", matching.len(), page.number, page.count)}
    }
    .into_any()
}

fn status(message: &'static str) -> impl IntoView {
    view! { <p class="configuration-message" role="status">{message}</p> }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_only_list_and_configured_listener_fields() {
        let rules: Vec<Rule> = serde_json::from_str(
            r#"[
                {"name":"fixture","enable":false,"protocols":["tcp6"],
                 "listenAddress":"::1","listenPorts":"443,8443-8444",
                 "targetAddresses":["192.0.2.31"],"routes":[],"listening":false},
                {"name":"all","enable":true,"protocols":["tcp4","tcp6"],
                 "listenAddress":"","listenPorts":"8443","listening":false}
            ]"#,
        )
        .unwrap();
        assert_eq!(rules[0].name, "fixture");
        assert_eq!(rules[0].network_label(), "TCP6");
        assert_eq!(rules[0].listen_label(), "[::1]:443,8443-8444");
        assert!(!rules[0].enable);
        assert_eq!(rules[1].network_label(), "TCP4 / TCP6");
        assert_eq!(rules[1].listen_label(), "*:8443");
        assert!(rules[1].enable);
    }
}
