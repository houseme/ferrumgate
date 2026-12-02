use std::net::{IpAddr, SocketAddr};

use leptos::prelude::*;
use wasm_bindgen_futures::spawn_local;

use crate::api::{self, Error};

use super::{Network, RULES_PATH, Rule, RuleSnapshot, status};

#[derive(Clone)]
pub(super) struct Selection {
    name: String,
    key: String,
    address: IpAddr,
    network: Network,
}

impl Selection {
    fn path(&self) -> String {
        format!("api/protoroute/rules/{}/listeners", self.key)
    }

    fn observes_listener(&self, rules: &[Rule], port: u16) -> bool {
        let mut matches = rules.iter().filter(|rule| rule.key == self.key);
        let Some(rule) = matches.next() else {
            return false;
        };
        matches.next().is_none()
            && rule.enable
            && rule.listening == Some(true)
            && rule.listen_address.parse::<IpAddr>() == Ok(self.address)
            && rule.protocols == [self.network]
            && rule.listeners.as_ref().is_some_and(|listeners| {
                listeners.iter().any(|listener| {
                    listener.port == port && listener.protocol == self.network && listener.listening
                })
            })
    }
}

pub(super) fn selection(rule: &Rule, rules: &[Rule]) -> Option<Selection> {
    let address = rule.listen_address.parse::<IpAddr>().ok()?;
    let key = &rule.key;
    let [network @ (Network::Tcp | Network::Tcp4 | Network::Tcp6)] = rule.protocols.as_slice()
    else {
        return None;
    };
    if !rule.enable
        || rule.listening != Some(true)
        || rule.auto_firewall != Some(false)
        || !address.is_loopback()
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
        network: *network,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Activation {
    Restart,
    Live,
}

impl Activation {
    fn is_live(self) -> bool {
        self == Self::Live
    }

    fn from_option(value: &str) -> Option<Self> {
        match value {
            "restart" => Some(Self::Restart),
            "live" => Some(Self::Live),
            _ => None,
        }
    }
}

enum Step {
    Edit(Option<&'static str>),
    Busy(&'static str),
    Confirm {
        port: u16,
        activation: Activation,
        receipt: String,
    },
    Saved {
        activation: Activation,
        verified: bool,
    },
}

impl Step {
    fn receipt(&self, activation: Activation) -> Option<(u16, String)> {
        match self {
            Self::Confirm {
                port,
                activation: preview_activation,
                receipt,
            } if *preview_activation == activation => Some((*port, receipt.clone())),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Editor {
    rules: RuleSnapshot,
    selection: RwSignal<Option<Selection>>,
    port: RwSignal<String>,
    activation: RwSignal<Activation>,
    step: RwSignal<Step>,
}

impl Editor {
    pub(super) fn new(rules: RuleSnapshot) -> Self {
        Self {
            rules,
            selection: RwSignal::new(None),
            port: RwSignal::new(String::new()),
            activation: RwSignal::new(Activation::Restart),
            step: RwSignal::new(Step::Edit(None)),
        }
    }

    pub(super) fn select(self, selection: Selection) {
        batch(|| {
            self.selection.set(Some(selection));
            self.port.set(String::new());
            self.activation.set(Activation::Restart);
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

    fn change_activation(self, value: &str) {
        let Some(activation) = Activation::from_option(value) else {
            return;
        };
        if self.activation.get_untracked() != activation
            && self
                .step
                .with_untracked(|step| matches!(step, Step::Edit(_) | Step::Confirm { .. }))
        {
            batch(|| {
                self.activation.set(activation);
                self.step.set(Step::Edit(None));
            });
        }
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
        let activation = self.activation.get_untracked();
        self.step.set(Step::Busy("正在预检回环端口…"));
        spawn_local(async move {
            let step = match api::preview_protocol_listener(
                &format!("{}/preview", selection.path()),
                port,
                activation.is_live(),
            )
            .await
            {
                Ok(Some(receipt)) => Step::Confirm {
                    port,
                    activation,
                    receipt,
                },
                Ok(None) => Step::Edit(Some("端口绑定预检未通过。请核对端口后重新预检。")),
                Err(error) => Step::Edit(Some(error_notice(error, activation, false))),
            };
            let _ = self.step.try_set(step);
        });
    }

    fn stage(self) {
        let activation = self.activation.get_untracked();
        let Some((port, receipt)) = self.step.with_untracked(|step| step.receipt(activation))
        else {
            return;
        };
        let Some(selection) = self.selection.get_untracked() else {
            return;
        };
        self.step.set(Step::Busy(if activation.is_live() {
            "正在热追加监听端口并回读…"
        } else {
            "正在暂存监听端口并回读…"
        }));
        spawn_local(async move {
            let result = api::stage_protocol_listener(
                &selection.path(),
                port,
                activation.is_live(),
                receipt,
            )
            .await;
            let readback = api::get::<Vec<Rule>>(RULES_PATH).await;
            let step = match result {
                Ok(()) => Step::Saved {
                    activation,
                    verified: readback.as_ref().is_ok_and(|rules| {
                        !activation.is_live() || selection.observes_listener(rules, port)
                    }),
                },
                Err(error) => Step::Edit(Some(error_notice(error, activation, true))),
            };
            batch(|| {
                let _ = self.rules.try_set(Some(readback));
                let _ = self.step.try_set(step);
            });
        });
    }
}

fn parse_port(input: &str) -> Option<u16> {
    if !input.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    input.parse::<u16>().ok().filter(|port| *port != 0)
}

fn error_notice(error: Error, activation: Activation, saving: bool) -> &'static str {
    match error {
        Error::Http(401 | 403) => "当前会话无法操作。暂存需要直接管理员会话。",
        Error::Http(404 | 405) => "当前实例未提供此操作，或规则已不存在。",
        Error::Http(409 | 412 | 428) => "端口、配置状态或预检票据已变化。请刷新规则并重新预检。",
        Error::Http(400) if activation.is_live() => {
            "服务未接受热追加请求。请核对规则条件及当前服务是否支持热追加。"
        }
        Error::Http(400) => "此规则或端口不符合条件。请核对回环监听和固定上游端口。",
        Error::Connection | Error::BadResponse if saving => {
            "无法确认保存结果。请核对运行规则及系统页面的待确认变更。"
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
                {move || editor.step.with(|step| matches!(step, Step::Edit(_) | Step::Confirm { .. }))
                    .then(|| view! {
                        <div class="configuration-toolbar">
                            <label for="protocol-append-activation">"生效方式"</label>
                            <select id="protocol-append-activation"
                                prop:value=move || if editor.activation.get().is_live() { "live" } else { "restart" }
                                on:change=move |event| editor.change_activation(&event_target_value(&event))>
                                <option value="restart">"守护重启"</option>
                                <option value="live">"热追加"</option>
                            </select>
                        </div>
                    })}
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
                    Step::Confirm { port, activation, .. } => {
                        let socket = SocketAddr::new(address, *port).to_string();
                        let (prompt, submit) = if activation.is_live() {
                            (
                                format!("预检通过。确认立即热追加 TCP 监听 {socket}？"),
                                "确认热追加监听",
                            )
                        } else {
                            (
                                format!("预检通过。确认暂存 TCP 监听 {socket}？重启后生效，并须在系统页面确认。"),
                                "确认暂存监听",
                            )
                        };
                        view! {
                            <p>{prompt}</p>
                            <button type="button" on:click=move |_| editor.stage()>{submit}</button>
                            <button type="button" class="quiet"
                                on:click=move |_| editor.step.set(Step::Edit(None))>
                                "返回编辑"
                            </button>
                        }
                        .into_any()
                    }
                    Step::Saved { activation: Activation::Restart, verified } => {
                        let message = if *verified {
                            "回环监听已暂存，已回读当前运行规则。"
                        } else {
                            "回环监听已暂存。规则回读失败，请刷新规则。"
                        };
                        view! {
                            {status(message)}
                            <a href="#/system">"前往系统页面查看待确认变更"</a>
                        }
                        .into_any()
                    }
                    Step::Saved { activation: Activation::Live, verified } => {
                        status(if *verified {
                            "回环监听已热追加，并已核对运行状态。"
                        } else {
                            "服务返回热追加回执。请刷新规则核对新端口的运行状态。"
                        }).into_any()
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

    #[test]
    fn changing_activation_discards_the_previous_confirmation() {
        let owner = Owner::new();
        owner.with(|| {
            let editor = Editor::new(RuleSnapshot::new(None));
            editor.step.set(Step::Confirm {
                port: 8081,
                activation: Activation::Restart,
                receipt: "restart-receipt".into(),
            });
            assert!(
                editor
                    .step
                    .with(|step| step.receipt(Activation::Live).is_none())
            );

            editor.change_activation("live");
            editor.change_activation("restart");
            assert!(editor.step.with(|step| matches!(step, Step::Edit(None))));
            assert!(
                editor
                    .step
                    .with(|step| step.receipt(Activation::Restart).is_none())
            );
        });
    }

    #[test]
    fn live_result_requires_one_rule_with_the_matching_bound_listener() {
        let before = [rule(json!({}))];
        let selected = selection(&before[0], &before).unwrap();
        assert!(!selected.observes_listener(&before, 8081));

        let live = || {
            rule(json!({
                "listenPorts": "8080-8081",
                "listeners": [
                    {"port": 8080, "protocol": "tcp4", "listening": true},
                    {"port": 8081, "protocol": "tcp4", "listening": true}
                ]
            }))
        };
        assert!(selected.observes_listener(&[live()], 8081));
        assert!(!selected.observes_listener(&[live(), live()], 8081));

        for status in [
            json!({"port": 8081, "protocol": "tcp6", "listening": true}),
            json!({"port": 8081, "protocol": "tcp4", "listening": false}),
            json!({"port": 8082, "protocol": "tcp4", "listening": true}),
        ] {
            assert!(!selected.observes_listener(&[rule(json!({"listeners": [status]}))], 8081));
        }
        assert!(!selected.observes_listener(
            &[rule(json!({
                "listenAddress": "127.0.0.2",
                "listeners": [{"port": 8081, "protocol": "tcp4", "listening": true}]
            }))],
            8081
        ));
    }
}
