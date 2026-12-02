use leptos::prelude::*;
use serde::{Deserialize, Serialize};
use wasm_bindgen_futures::spawn_local;

use crate::api::{self, Error};

const SETTINGS: &str = "api/ftp/settings";
const PREVIEW: &str = "api/ftp/settings/preview";
const DEFAULT_IDLE: u32 = 900;
const DEFAULT_CONNECTION: u32 = 30;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct Timeouts {
    idle_timeout: u32,
    connection_timeout: u32,
}

impl Timeouts {
    fn effective(self) -> Self {
        Self {
            idle_timeout: if self.idle_timeout == 0 {
                DEFAULT_IDLE
            } else {
                self.idle_timeout
            },
            connection_timeout: if self.connection_timeout == 0 {
                DEFAULT_CONNECTION
            } else {
                self.connection_timeout
            },
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
struct Policy {
    #[serde(flatten)]
    saved: Timeouts,
    status: Timeouts,
}

impl Policy {
    fn validated(self) -> Result<Self, Error> {
        if self.saved == self.saved.effective() && self.status == self.status.effective() {
            Ok(self)
        } else {
            Err(Error::BadResponse)
        }
    }
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
struct Update {
    #[serde(skip_serializing_if = "Option::is_none")]
    idle_timeout: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_idle_timeout: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    connection_timeout: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_connection_timeout: Option<u32>,
}

impl Update {
    fn from_draft(saved: Timeouts, requested: Timeouts) -> Option<Self> {
        let effective = requested.effective();
        if saved == effective {
            return None;
        }
        let idle_changed = saved.idle_timeout != effective.idle_timeout;
        let connection_changed = saved.connection_timeout != effective.connection_timeout;
        Some(Self {
            idle_timeout: idle_changed.then_some(requested.idle_timeout),
            expected_idle_timeout: idle_changed.then_some(saved.idle_timeout),
            connection_timeout: connection_changed.then_some(requested.connection_timeout),
            expected_connection_timeout: connection_changed.then_some(saved.connection_timeout),
        })
    }
}

#[derive(Clone, Copy)]
enum Step {
    Idle,
    Busy(&'static str),
    Ready(Policy),
    Review(Policy, Update, Timeouts),
}

impl Step {
    fn busy(self) -> bool {
        matches!(self, Self::Busy(_))
    }
}

async fn read_policy() -> Result<Policy, Error> {
    api::get::<Policy>(SETTINGS).await?.validated()
}

fn problem(error: &Error) -> &'static str {
    match error {
        Error::Http(404 | 405) | Error::BadResponse => "此实例未提供可核对的 FTP 超时设置。",
        Error::Http(409 | 412) => "FTP 超时或配置已变化，请核对重读结果并重新预检。",
        _ => super::saved_policy_notice(error),
    }
}

fn parse_draft(idle: &str, connection: &str) -> Option<Timeouts> {
    Some(Timeouts {
        idle_timeout: idle.parse().ok()?,
        connection_timeout: connection.parse().ok()?,
    })
}

fn finish(
    step: RwSignal<Step>,
    [idle, connection]: [RwSignal<String>; 2],
    notice: RwSignal<Option<&'static str>>,
    state: Result<Policy, Error>,
    message: Option<&'static str>,
) {
    batch(|| {
        let next = match state {
            Ok(policy) => {
                let _ = idle.try_set(policy.saved.idle_timeout.to_string());
                let _ = connection.try_set(policy.saved.connection_timeout.to_string());
                Step::Ready(policy)
            }
            Err(_) => Step::Idle,
        };
        let _ = step.try_set(next);
        let _ = notice.try_set(message);
    });
}

fn save_notice(
    receipt: Result<Policy, Error>,
    readback: &Result<Policy, Error>,
    target: Timeouts,
) -> &'static str {
    match receipt {
        Ok(policy)
            if policy.saved == target
                && readback
                    .as_ref()
                    .is_ok_and(|current| current.saved == target) =>
        {
            "FTP 超时已保存并核对。"
        }
        Err(error @ Error::Http(401 | 403 | 404 | 405 | 409 | 412 | 428 | 503)) => problem(&error),
        _ => "无法确认保存结果，请读取当前超时设置核对。",
    }
}

#[component]
pub(super) fn TimeoutPanel(administrator: bool) -> impl IntoView {
    let step = RwSignal::new(Step::Idle);
    let idle = RwSignal::new(String::new());
    let connection = RwSignal::new(String::new());
    let inputs = [idle, connection];
    let notice = RwSignal::new(None::<&'static str>);

    let read = move |_| {
        if step.get_untracked().busy() {
            return;
        }
        step.set(Step::Busy("正在读取 FTP 超时…"));
        notice.set(None);
        spawn_local(async move {
            let current = read_policy().await;
            let message = current.as_ref().err().map(problem);
            finish(step, inputs, notice, current, message);
        });
    };
    let preview = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        let Step::Ready(policy) = step.get_untracked() else {
            return;
        };
        if !administrator {
            return;
        }
        let Some(requested) = parse_draft(&idle.get_untracked(), &connection.get_untracked())
        else {
            notice.set(Some("请输入 0 至 4294967295 之间的整数秒数。"));
            return;
        };
        let Some(update) = Update::from_draft(policy.saved, requested) else {
            notice.set(Some("拟保存的有效超时与当前值相同。"));
            return;
        };
        let target = requested.effective();
        step.set(Step::Busy("正在预检 FTP 超时…"));
        notice.set(None);
        spawn_local(async move {
            let receipt = api::post::<Timeouts>(PREVIEW, &update).await;
            if receipt.as_ref().ok() == Some(&target) {
                let _ = step.try_set(Step::Review(policy, update, target));
            } else {
                let message = receipt
                    .as_ref()
                    .err()
                    .map_or("预检回执与拟生效超时不匹配，请重新核对。", problem);
                let current = read_policy().await;
                finish(step, inputs, notice, current, Some(message));
            }
        });
    };
    let save = move |_| {
        let Step::Review(observed, update, target) = step.get_untracked() else {
            return;
        };
        if !administrator {
            return;
        }
        step.set(Step::Busy("正在核对、保存及回读 FTP 超时…"));
        spawn_local(async move {
            let current = read_policy().await;
            if !matches!(step.try_get_untracked(), Some(Step::Busy(_))) {
                return;
            }
            if current.as_ref().ok() != Some(&observed) {
                let message = current
                    .as_ref()
                    .err()
                    .map_or("FTP 超时已变化，请重新预检。", problem);
                finish(step, inputs, notice, current, Some(message));
                return;
            }
            let receipt = api::put::<Policy>(SETTINGS, &update)
                .await
                .and_then(Policy::validated);
            let readback = read_policy().await;
            let message = save_notice(receipt, &readback, target);
            finish(step, inputs, notice, readback, Some(message));
        });
    };

    view! {
        <section class="configuration-panel" aria-labelledby="file-service-ftp-timeouts-heading"
            aria-busy=move || step.get().busy().to_string()>
            <div class="overview-heading">
                <h3 id="file-service-ftp-timeouts-heading">"FTP 超时"</h3>
                <button type="button" class="quiet" disabled=move || step.get().busy()
                    on:click=read>"读取 FTP 超时"</button>
            </div>
            <div aria-live="polite">
                {move || notice.get().map(|message| view! { <p class="help">{message}</p> })}
                {move || {
                    let current = step.get();
                    let policy = match current {
                        Step::Idle => return ().into_any(),
                        Step::Busy(message) => return view! { <p class="help">{message}</p> }.into_any(),
                        Step::Ready(policy) | Step::Review(policy, _, _) => policy,
                    };
                    view! {
                        <dl class="metrics">
                            <div><dt>"已保存空闲超时"</dt><dd>{policy.saved.idle_timeout}" 秒"</dd></div>
                            <div><dt>"已加载空闲超时"</dt><dd>{policy.status.idle_timeout}" 秒"</dd></div>
                            <div><dt>"已保存连接超时"</dt><dd>{policy.saved.connection_timeout}" 秒"</dd></div>
                            <div><dt>"已加载连接超时"</dt><dd>{policy.status.connection_timeout}" 秒"</dd></div>
                        </dl>
                        {(policy.saved != policy.status)
                            .then(|| view! { <p class="help">"已保存超时将在重启 FerrumGate 后生效。"</p> })}
                        {administrator.then(|| match current {
                            Step::Review(_, _, target) => view! {
                                <p class="help">{format!(
                                    "确认保存空闲超时 {} 秒、连接超时 {} 秒？重启 FerrumGate 后生效。",
                                    target.idle_timeout, target.connection_timeout
                                )}</p>
                                <button type="button" on:click=save>"确认保存 FTP 超时"</button>
                                <button type="button" class="quiet"
                                    on:click=move |_| step.set(Step::Ready(policy))>"取消"</button>
                            }.into_any(),
                            _ => view! {
                                <form class="configuration-toolbar" on:submit=preview>
                                    <label for="ftp-idle-timeout">"空闲超时（秒）"</label>
                                    <input id="ftp-idle-timeout" type="number" min="0" max="4294967295"
                                        step="1" required prop:value=move || idle.get()
                                        on:input=move |event| idle.set(event_target_value(&event))/>
                                    <label for="ftp-connection-timeout">"连接超时（秒）"</label>
                                    <input id="ftp-connection-timeout" type="number" min="0" max="4294967295"
                                        step="1" required prop:value=move || connection.get()
                                        on:input=move |event| connection.set(event_target_value(&event))/>
                                    <p class="help">"输入 0 使用默认值。空闲超时默认 900 秒，连接超时默认 30 秒。"</p>
                                    <button type="submit">"预检 FTP 超时"</button>
                                </form>
                            }.into_any(),
                        })}
                    }.into_any()
                }}
            </div>
        </section>
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn requires_saved_and_loaded_effective_timeouts_and_checks_input_range() {
        let policy = json!({"idleTimeout":900,"connectionTimeout":30,
            "status":{"idleTimeout":60,"connectionTimeout":30}});
        assert!(
            serde_json::from_value::<Policy>(policy.clone())
                .unwrap()
                .validated()
                .is_ok()
        );
        let mut incomplete = policy.clone();
        incomplete["status"]
            .as_object_mut()
            .unwrap()
            .remove("connectionTimeout");
        assert!(serde_json::from_value::<Policy>(incomplete).is_err());
        let mut invalid = policy;
        invalid["idleTimeout"] = json!(0);
        assert!(
            serde_json::from_value::<Policy>(invalid)
                .unwrap()
                .validated()
                .is_err()
        );
        assert!(parse_draft("0", "4294967295").is_some());
        for invalid in ["", "-1", "4294967296", "1.5"] {
            assert!(parse_draft(invalid, "30").is_none());
        }
    }

    #[test]
    fn sends_only_changed_pairs_with_effective_expected_values() {
        let saved = parse_draft("120", "30").unwrap();
        let reset_idle = parse_draft("0", "0").unwrap();
        let update = Update::from_draft(saved, reset_idle).unwrap();
        assert_eq!(
            serde_json::to_value(update).unwrap(),
            json!({"idleTimeout":0,"expectedIdleTimeout":120})
        );
        assert!(Update::from_draft(reset_idle.effective(), reset_idle).is_none());
        let connection = parse_draft("120", "60").unwrap();
        assert_eq!(
            serde_json::to_value(Update::from_draft(saved, connection).unwrap()).unwrap(),
            json!({"connectionTimeout":60,"expectedConnectionTimeout":30})
        );
    }

    #[test]
    fn save_success_requires_matching_receipt_and_fresh_readback() {
        let saved = parse_draft("900", "60").unwrap();
        let previous = Policy {
            saved,
            status: saved,
        };
        let target = parse_draft("900", "30").unwrap();
        let updated = Policy {
            saved: target,
            ..previous
        };
        assert_eq!(
            save_notice(Ok(updated), &Ok(updated), target),
            "FTP 超时已保存并核对。"
        );
        assert_ne!(
            save_notice(Ok(updated), &Ok(previous), target),
            "FTP 超时已保存并核对。"
        );
        assert_ne!(
            save_notice(Err(Error::Http(409)), &Ok(updated), target),
            "FTP 超时已保存并核对。"
        );
    }
}
