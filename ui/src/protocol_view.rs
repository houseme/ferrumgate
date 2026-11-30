use std::{cmp::Ordering, net::IpAddr};

use leptos::prelude::*;
use serde::Deserialize;

use crate::{
    api::{self, Error},
    list::{DEFAULT_PAGE_SIZE, filter_sorted, paginate},
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Rule {
    name: String,
    enable: bool,
    protocols: Vec<Network>,
    listen_address: String,
    listen_ports: String,
}

#[derive(Deserialize)]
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
pub fn ProtocolView() -> impl IntoView {
    let rules =
        Action::new_local(|_: &()| async { api::get::<Vec<Rule>>("api/protoroute/rules").await });
    let query = RwSignal::new(String::new());
    let requested = RwSignal::new(1_usize);
    rules.dispatch(());

    view! {
        <section class="overview configuration-view protocol-view" aria-labelledby="protocol-heading">
            <div class="overview-heading">
                <h1 id="protocol-heading">"协议分流"</h1>
                <button type="button" class="quiet" disabled=move || rules.pending().get()
                    on:click=move |_| {
                        if !rules.pending().get_untracked() {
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
                        on:input=move |event| {
                            query.set(event_target_value(&event));
                            requested.set(1);
                        }/>
                </div>
                {move || rules.value().with(|snapshot| match snapshot.as_ref() {
                    None => status("正在读取分流规则…").into_any(),
                    Some(Err(error)) => status(notice(error)).into_any(),
                    Some(Ok(rules)) if rules.is_empty() => status("暂无分流规则。").into_any(),
                    Some(Ok(rules)) => rule_table(rules, &query.get(), requested),
                })}
            </section>
        </section>
    }
}

fn rule_table(rules: &[Rule], query: &str, requested: RwSignal<usize>) -> AnyView {
    let matching = filter_sorted(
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
    );
    if matching.is_empty() {
        return status("没有匹配的分流规则。").into_any();
    }
    let page = paginate(&matching, requested.get(), DEFAULT_PAGE_SIZE);
    let (number, count) = (page.number, page.count);
    let rows = page
        .rows
        .iter()
        .map(|rule| {
            let name = rule.name.clone();
            let network = rule.network_label();
            let listen = rule.listen_label();
            let enabled = rule.enable;
            view! {
                <tr>
                    <th scope="row">{name}</th>
                    <td>{network}</td>
                    <td>{listen}</td>
                    <td><span class="module-status" class:enabled=enabled>
                        {if enabled { "已启用" } else { "已停用" }}
                    </span></td>
                </tr>
            }
        })
        .collect_view();

    view! {
        <div class="configuration-table">
            <table>
                <thead><tr><th scope="col">"名称"</th><th scope="col">"监听协议"</th>
                    <th scope="col">"配置监听"</th><th scope="col">"配置状态"</th></tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
        {(count > 1).then(|| view! {
            <nav aria-label="分流规则分页" class="list-pagination">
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
