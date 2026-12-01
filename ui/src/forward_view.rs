use std::{
    cmp::Ordering,
    fmt::Write,
    net::{IpAddr, SocketAddr},
};

use leptos::prelude::*;
use serde::Deserialize;
use wasm_bindgen_futures::spawn_local;

use crate::{
    api::{self, Error},
    list::{Pager, filter_sorted},
};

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
    Ready(Vec<Rule>),
    Failed(&'static str),
}

fn load_rules(state: RwSignal<Load>) {
    state.set(Load::Pending);
    spawn_local(async move {
        let result = match api::get("api/portforward/rules").await {
            Ok(rules) => Load::Ready(rules),
            Err(Error::Http(401)) => Load::Failed("会话已失效。请刷新页面后重新登录。"),
            Err(Error::Http(404)) => Load::Failed("此实例未提供端口转发规则接口。"),
            Err(error) => Load::Failed(error.notice()),
        };
        let _ = state.try_set(result);
    });
}

#[component]
pub fn ForwardView() -> impl IntoView {
    let state = RwSignal::new(Load::Pending);
    let query = RwSignal::new(String::new());
    let pager = Pager::new("gately.pageSize.portforward");
    Effect::new(move |_| {
        state.with(|load| {
            if let Load::Ready(rules) = load {
                pager.clamp(|| query.with_untracked(|query| filter_rules(rules, query).len()));
            }
        });
    });
    load_rules(state);

    view! {
        <section class="overview configuration-view forward-view">
            <div class="overview-heading">
                <h1>"端口转发"</h1>
                <button type="button" class="quiet"
                    disabled=move || state.with(|load| matches!(load, Load::Pending))
                    on:click=move |_| {
                        if state.with_untracked(|load| !matches!(load, Load::Pending)) {
                            load_rules(state);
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
                    Load::Ready(rules) if rules.is_empty() => status("暂无转发规则。").into_any(),
                    Load::Ready(rules) => rules_table(rules, &query.get(), pager),
                })}
            </section>
        </section>
    }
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

fn rules_table(rules: &[Rule], query: &str, pager: Pager) -> AnyView {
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
            view! {
                <tr>
                    <th scope="row">{name}</th>
                    <td class="forward-protocol">{protocol}</td>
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
                <thead><tr><th scope="col">"名称"</th><th scope="col">"协议"</th>
                    <th scope="col">"配置监听"</th><th scope="col">"规则状态"</th></tr></thead>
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
