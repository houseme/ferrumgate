use std::net::{IpAddr, SocketAddr};

use leptos::prelude::*;
use wasm_bindgen_futures::spawn_local;

use crate::api::{self, Error};

use super::{Network, Rule, status};

#[derive(Clone)]
pub(super) struct Selection {
    name: String,
    key: String,
    address: IpAddr,
}

impl Selection {
    fn path(&self) -> String {
        format!("api/protoroute/rules/{}/listeners", self.key)
    }
}

pub(super) fn selection(rule: &Rule, rules: &[Rule]) -> Option<Selection> {
    let address = rule.listen_address.parse::<IpAddr>().ok()?;
    let key = &rule.key;
    if !rule.enable
        || rule.listening != Some(true)
        || rule.auto_firewall != Some(false)
        || !address.is_loopback()
        || !matches!(
            rule.protocols.as_slice(),
            [Network::Tcp | Network::Tcp4 | Network::Tcp6]
        )
        || !(1..=128).contains(&key.len())
        || !key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        || rules.iter().filter(|other| other.key == *key).count() != 1
    {
        return None;
    }
    Some(Selection {
        name: rule.name.clone(),
        key: key.clone(),
        address,
    })
}

enum Step {
    Edit(Option<&'static str>),
    Busy(&'static str),
    Confirm { port: u16, receipt: String },
    Staged,
}

#[derive(Clone, Copy)]
pub(super) struct Editor {
    selection: RwSignal<Option<Selection>>,
    port: RwSignal<String>,
    step: RwSignal<Step>,
}

impl Editor {
    pub(super) fn new() -> Self {
        Self {
            selection: RwSignal::new(None),
            port: RwSignal::new(String::new()),
            step: RwSignal::new(Step::Edit(None)),
        }
    }

    pub(super) fn select(self, selection: Selection) {
        batch(|| {
            self.selection.set(Some(selection));
            self.port.set(String::new());
            self.step.set(Step::Edit(None));
        });
    }

    pub(super) fn clear(self) {
        batch(|| {
            self.selection.set(None);
            self.port.set(String::new());
            self.step.set(Step::Edit(None));
        });
    }

    pub(super) fn busy(self) -> bool {
        self.step.with(|step| matches!(step, Step::Busy(_)))
    }

    pub(super) fn busy_untracked(self) -> bool {
        self.step
            .with_untracked(|step| matches!(step, Step::Busy(_)))
    }

    fn preview(self) {
        if !self
            .step
            .with_untracked(|step| matches!(step, Step::Edit(_)))
        {
            return;
        }
        let Some(selection) = self.selection.get_untracked() else {
            return;
        };
        let Some(port) = self.port.with_untracked(|input| parse_port(input)) else {
            self.step
                .set(Step::Edit(Some("请输入 1 至 65535 的端口整数。")));
            return;
        };
        self.step.set(Step::Busy("正在预检回环端口…"));
        spawn_local(async move {
            let step = match api::preview_protocol_listener(
                &format!("{}/preview", selection.path()),
                port,
            )
            .await
            {
                Ok(Some(receipt)) => Step::Confirm { port, receipt },
                Ok(None) => Step::Edit(Some("端口绑定预检未通过。请核对端口后重新预检。")),
                Err(error) => Step::Edit(Some(error_notice(error, false))),
            };
            let _ = self.step.try_set(step);
        });
    }

    fn stage(self) {
        let Some((port, receipt)) = self.step.with_untracked(|step| match step {
            Step::Confirm { port, receipt } => Some((*port, receipt.clone())),
            _ => None,
        }) else {
            return;
        };
        let Some(selection) = self.selection.get_untracked() else {
            return;
        };
        self.step.set(Step::Busy("正在暂存监听端口…"));
        spawn_local(async move {
            let step = match api::stage_protocol_listener(&selection.path(), port, receipt).await {
                Ok(()) => Step::Staged,
                Err(error) => Step::Edit(Some(error_notice(error, true))),
            };
            let _ = self.step.try_set(step);
        });
    }
}

fn parse_port(input: &str) -> Option<u16> {
    if !input.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    input.parse::<u16>().ok().filter(|port| *port != 0)
}

fn error_notice(error: Error, saving: bool) -> &'static str {
    match error {
        Error::Http(401 | 403) => "当前会话无法操作。暂存需要直接管理员会话。",
        Error::Http(404 | 405) => "当前实例未提供此操作，或规则已不存在。",
        Error::Http(409 | 412 | 428) => "端口、配置状态或预检票据已变化。请刷新规则并重新预检。",
        Error::Http(400) => "此规则或端口不符合条件。请核对回环监听和固定上游端口。",
        Error::Connection | Error::BadResponse if saving => {
            "无法确认暂存结果。请到系统页面查看是否有待确认变更。"
        }
        _ => "服务暂时无法处理请求。请重新预检。",
    }
}

#[component]
pub(super) fn ListenerAppend(editor: Editor) -> impl IntoView {
    move || {
        let Some(selection) = editor.selection.get() else {
            return ().into_any();
        };
        let name = selection.name;
        let address = selection.address;
        view! {
            <section class="module-panel configuration-panel" aria-labelledby="protocol-append-heading">
                <h2 id="protocol-append-heading">"追加回环监听端口"</h2>
                <p>"规则 "{name}</p>
                {move || editor.step.with(|step| match step {
                    Step::Edit(notice) => {
                        view! {
                            {notice.map(status)}
                            <form class="configuration-toolbar" on:submit=move |event: leptos::ev::SubmitEvent| {
                                event.prevent_default();
                                editor.preview();
                            }>
                                <label for="protocol-append-port">"新 TCP 端口"</label>
                                <input id="protocol-append-port" type="text" inputmode="numeric" maxlength="5" required
                                    prop:value=move || editor.port.get()
                                    on:input=move |event| editor.port.set(event_target_value(&event))/>
                                <button type="submit">"预检回环端口"</button>
                            </form>
                        }
                        .into_any()
                    }
                    Step::Busy(message) => status(message).into_any(),
                    Step::Confirm { port, .. } => {
                        let socket = SocketAddr::new(address, *port).to_string();
                        view! {
                            <p>{format!("预检通过。确认暂存 TCP 监听 {socket}？重启后生效，并须在系统页面确认。")}</p>
                            <button type="button" on:click=move |_| editor.stage()>"确认暂存监听"</button>
                            <button type="button" class="quiet"
                                on:click=move |_| editor.step.set(Step::Edit(None))>
                                "返回编辑"
                            </button>
                        }
                        .into_any()
                    }
                    Step::Staged => {
                        view! {
                            {status("回环监听已暂存。")}
                            <a href="#/system">"前往系统页面查看待确认变更"</a>
                        }
                        .into_any()
                    }
                })}
                <button type="button" class="quiet" disabled=move || editor.busy()
                    on:click=move |_| {
                        if !editor.busy_untracked() {
                            editor.clear();
                        }
                    }>"关闭监听编辑"</button>
            </section>
        }
        .into_any()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn rule(updates: serde_json::Value) -> Rule {
        let mut value = json!({
            "key":"local", "name":"local", "enable":true, "listening":true,
            "autoFirewall":false, "protocols":["tcp4"], "listenAddress":"127.0.0.1",
            "listenPorts":"8080"
        });
        value
            .as_object_mut()
            .unwrap()
            .extend(updates.as_object().unwrap().clone());
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn append_requires_unique_live_explicit_loopback_rule() {
        let eligible = [rule(json!({}))];
        assert_eq!(
            selection(&eligible[0], &eligible).unwrap().path(),
            "api/protoroute/rules/local/listeners"
        );
        for invalid in [
            json!({"key":"../local"}),
            json!({"listenAddress":"0.0.0.0"}),
            json!({"listening":null}),
            json!({"autoFirewall":true}),
            json!({"enable":false}),
            json!({"protocols":["tcp4","tcp6"]}),
        ] {
            let rules = [rule(invalid)];
            assert!(selection(&rules[0], &rules).is_none());
        }
        let duplicates = [rule(json!({})), rule(json!({}))];
        assert!(selection(&duplicates[0], &duplicates).is_none());
    }

    #[test]
    fn port_requires_nonzero_decimal_u16() {
        assert_eq!(parse_port("65535"), Some(u16::MAX));
        for invalid in ["", "0", "65536", "+123", "22/tcp", " 34"] {
            assert_eq!(parse_port(invalid), None);
        }
    }
}
