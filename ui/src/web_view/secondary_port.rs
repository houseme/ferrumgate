use std::net::{IpAddr, SocketAddr};

use leptos::prelude::*;
use serde::Deserialize;
use wasm_bindgen_futures::spawn_local;

use super::{LISTENERS_PATH, Listener, Load, site_stats::valid_key, status};
use crate::api::{self, Error};

#[derive(Clone)]
pub(super) struct Selection {
    key: String,
    name: String,
    address: SocketAddr,
    network: String,
}

impl Selection {
    pub(super) fn new(row: &Listener, rows: &[Listener]) -> Option<Self> {
        let first_enabled = rows.iter().find(|listener| listener.enable)?;
        if row.key == first_enabled.key
            || !row.enable
            || row.auto_firewall != Some(false)
            || row.port == 0
            || !valid_key(&row.key)
            || row.key == "batch-delete"
            || rows
                .iter()
                .filter(|listener| listener.key == row.key)
                .count()
                != 1
        {
            return None;
        }
        let ip: IpAddr = row.listen_ip.parse().ok()?;
        if !ip.is_loopback() {
            return None;
        }
        let network = row.network.as_deref()?;
        match network {
            "" | "tcp" => (),
            "tcp4" if ip.is_ipv4() => (),
            "tcp6" if ip.is_ipv6() => (),
            _ => return None,
        }
        Some(Self {
            key: row.key.clone(),
            name: row.label().to_owned(),
            address: SocketAddr::new(ip, row.port),
            network: network.to_owned(),
        })
    }

    fn path(&self) -> String {
        format!("{LISTENERS_PATH}/{}/secondary-port", self.key)
    }

    fn matches_saved(&self, rows: &[Listener], port: u16) -> bool {
        rows.iter()
            .find(|row| row.key == self.key)
            .and_then(|row| Self::new(row, rows))
            .is_some_and(|row| {
                row.address == SocketAddr::new(self.address.ip(), port)
                    && row.network == self.network
            })
    }
}

#[derive(Deserialize)]
struct Confirmation {
    active: bool,
    status: String,
    modules: Vec<String>,
}

impl Confirmation {
    fn waits_for_web_restart(&self) -> bool {
        self.active
            && self.status == "waitRestart"
            && self.modules.iter().any(|id| id == "webservice")
    }
}

enum Step {
    Edit(Option<&'static str>),
    Busy(&'static str),
    Confirm { port: u16, receipt: String },
    Outcome(&'static str),
}

fn proposed_port(value: &str, current: u16) -> Option<u16> {
    if value.len() > 5 || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value
        .parse()
        .ok()
        .filter(|&port| port != 0 && port != current)
}

fn request_notice(error: &Error, saving: bool) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效。请重新登录。",
        Error::Http(403) => "更改端口需要直接连接的管理员会话。",
        Error::Http(400 | 404 | 405) => "此启动模式或监听配置当前无法执行守护端口变更。",
        Error::Http(409 | 412 | 428) => {
            "监听配置、预检结果或待确认变更已变化。请刷新监听器后重新预检。"
        }
        _ if saving => "无法确认保存结果。请核对监听器及系统页面的待确认变更。",
        _ => "暂时无法预检端口。请重试。",
    }
}

fn save_notice(saved: Result<(), Error>, matches_port: bool, waiting: bool) -> &'static str {
    match saved {
        Ok(()) if matches_port && waiting => {
            "已核对保存的端口，变更等待重启。请前往系统页面核对并处理待确认变更。"
        }
        Ok(()) if matches_port => "已核对保存的端口。请前往系统页面核对变更状态和实际生效情况。",
        Ok(()) => "服务已返回保存回执，暂时无法核对保存的端口。请刷新监听器并查看系统页面。",
        Err(error) => request_notice(&error, true),
    }
}

#[component]
pub(super) fn SecondaryPort(
    target: Selection,
    listeners: RwSignal<Load<Vec<Listener>>>,
    busy: RwSignal<bool>,
    selection: RwSignal<Option<Selection>>,
) -> impl IntoView {
    let draft = RwSignal::new(String::new());
    let step = RwSignal::new(Step::Edit(None));
    let old = target.address;
    let name = target.name.clone();
    let preview = {
        let target = target.clone();
        move |event: leptos::ev::SubmitEvent| {
            event.prevent_default();
            if busy.get_untracked() || !step.with_untracked(|step| matches!(step, Step::Edit(_))) {
                return;
            }
            let Some(port) = draft.with_untracked(|value| proposed_port(value, old.port())) else {
                step.set(Step::Edit(Some(
                    "请输入不同于当前端口的 1 至 65535 之间的整数。",
                )));
                return;
            };
            busy.set(true);
            step.set(Step::Busy("正在预检次级回环端口…"));
            let target = target.clone();
            spawn_local(async move {
                let preview_path = format!("{}/preview", target.path());
                let next = match api::preview_web_listener_port(&preview_path, port).await {
                    Ok(Some(receipt)) => match api::get::<Vec<Listener>>(LISTENERS_PATH).await {
                        Ok(rows) if target.matches_saved(&rows, old.port()) => {
                            Step::Confirm { port, receipt }
                        }
                        Ok(rows) => {
                            let _ = listeners.try_set(Load::Ready(rows));
                            Step::Outcome("监听器已变化。请核对已保存的地址后重新选择监听器。")
                        }
                        Err(_) => Step::Edit(Some("暂时无法复核原端口。请重新预检。")),
                    },
                    Ok(None) => Step::Edit(Some("预检未通过。请核对端口是否可用。")),
                    Err(error) => Step::Edit(Some(request_notice(&error, false))),
                };
                batch(|| {
                    let _ = step.try_set(next);
                    let _ = busy.try_set(false);
                });
            });
        }
    };
    let save = move |_| {
        if busy.get_untracked() {
            return;
        }
        let Some((port, receipt)) = step.with_untracked(|step| match step {
            Step::Confirm { port, receipt } => Some((*port, receipt.clone())),
            _ => None,
        }) else {
            return;
        };
        busy.set(true);
        step.set(Step::Busy("正在保存并核对端口…"));
        let target = target.clone();
        spawn_local(async move {
            let saved = api::stage_web_listener_port(&target.path(), port, receipt).await;
            let observed = api::get::<Vec<Listener>>(LISTENERS_PATH).await;
            let matches_port = observed
                .as_ref()
                .is_ok_and(|rows| target.matches_saved(rows, port));
            let waiting = saved.is_ok()
                && matches_port
                && api::get::<Confirmation>("api/system/confirm")
                    .await
                    .is_ok_and(|status| status.waits_for_web_restart());
            batch(|| {
                if let Ok(rows) = observed {
                    let _ = listeners.try_set(Load::Ready(rows));
                }
                let _ = step.try_set(Step::Outcome(save_notice(saved, matches_port, waiting)));
                let _ = busy.try_set(false);
            });
        });
    };

    view! {
        <section class="configuration-panel" aria-labelledby="web-secondary-port-heading">
            <h3 id="web-secondary-port-heading">"次级回环端口 · "{name}</h3>
            <p>"选择时已保存的地址 "<code>{old.to_string()}</code></p>
            {move || step.with(|value| match value {
                Step::Edit(message) => view! {
                    {message.map(status)}
                    <form class="configuration-toolbar" on:submit=preview.clone()>
                        <label for="web-secondary-port-value">"新端口"</label>
                        <input id="web-secondary-port-value" type="text" inputmode="numeric" maxlength="5" required
                            prop:value=move || draft.get()
                            disabled=move || busy.get()
                            on:input=move |event| draft.set(event_target_value(&event))/>
                        <button type="submit" disabled=move || busy.get()>"预检次级回环端口"</button>
                    </form>
                }.into_any(),
                Step::Busy(message) => status(message).into_any(),
                Step::Confirm { port, .. } => view! {
                    <div role="group" aria-label="确认次级回环端口">
                        <p>{format!("预检通过。将暂存地址 {}，等待重启后生效。", SocketAddr::new(old.ip(), *port))}</p>
                        <button type="button" disabled=move || busy.get() on:click=save.clone()>"确认暂存次级回环端口"</button>
                        <button type="button" class="quiet" disabled=move || busy.get()
                            on:click=move |_| step.set(Step::Edit(None))>"返回编辑"</button>
                    </div>
                }.into_any(),
                Step::Outcome(message) => view! {
                    {status(message)}
                    <a href="#/system">"查看系统变更"</a>
                }.into_any(),
            })}
            <button type="button" class="quiet" disabled=move || busy.get()
                on:click=move |_| {
                    if !busy.get_untracked() { selection.set(None); }
                }>"关闭端口设置"</button>
        </section>
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn listeners() -> Vec<Listener> {
        serde_json::from_value(json!([
            {"key":"inactive","name":"","enable":false,"listenIp":"127.0.0.1","port":8080,"tls":false,"network":"tcp4","autoFirewall":false},
            {"key":"primary","name":"","enable":true,"listenIp":"0.0.0.0","port":8081,"tls":false,"network":"tcp","autoFirewall":false},
            {"key":"secondary","name":"","enable":true,"listenIp":"::1","port":8082,"tls":true,"network":"tcp6","autoFirewall":false}
        ])).unwrap()
    }

    #[test]
    fn only_a_unique_enabled_secondary_loopback_listener_is_eligible() {
        let mut rows = listeners();
        assert!(Selection::new(&rows[0], &rows).is_none());
        assert!(Selection::new(&rows[1], &rows).is_none());
        let selected = Selection::new(&rows[2], &rows).unwrap();
        assert_eq!(
            selected.path(),
            "api/webservice/listeners/secondary/secondary-port"
        );
        assert_eq!(selected.address.to_string(), "[::1]:8082");
        rows[2].auto_firewall = None;
        assert!(Selection::new(&rows[2], &rows).is_none());
        rows[2].auto_firewall = Some(false);
        rows[2].network = Some("tcp4".into());
        assert!(Selection::new(&rows[2], &rows).is_none());
        rows[2].network = Some("tcp6".into());
        rows[0].key = rows[2].key.clone();
        assert!(Selection::new(&rows[2], &rows).is_none());
    }

    #[test]
    fn readback_requires_the_same_secondary_binding_and_expected_port() {
        let mut rows = listeners();
        let selected = Selection::new(&rows[2], &rows).unwrap();
        assert!(selected.matches_saved(&rows, 8082));
        assert!(!selected.matches_saved(&rows, 8083));
        rows[2].port = 8083;
        assert!(selected.matches_saved(&rows, 8083));
        rows[1].enable = false;
        assert!(!selected.matches_saved(&rows, 8083));
    }

    #[test]
    fn port_and_save_outcomes_require_explicit_evidence() {
        assert_eq!(proposed_port("65535", 8082), Some(65_535));
        for input in ["", "0", "08082", "65536", "+8083", " 8083", "8083\n"] {
            assert_eq!(proposed_port(input, 8082), None);
        }
        let mut confirmation = Confirmation {
            active: true,
            status: "waitRestart".into(),
            modules: vec!["other".into()],
        };
        assert!(!confirmation.waits_for_web_restart());
        confirmation.modules.push("webservice".into());
        assert!(confirmation.waits_for_web_restart());
        assert!(save_notice(Ok(()), true, true).contains("等待重启"));
        assert!(!save_notice(Ok(()), true, false).contains("等待重启"));
        assert!(!save_notice(Ok(()), false, true).contains("等待重启"));
        assert!(!save_notice(Err(Error::BadResponse), true, true).contains("等待重启"));
    }
}
