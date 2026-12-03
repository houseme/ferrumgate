use leptos::prelude::*;
use serde::{Deserialize, Serialize};
use wasm_bindgen_futures::spawn_local;

use crate::api::{self, Error};

const SETTINGS: &str = "api/ftp/settings";
const PREVIEW: &str = "api/ftp/settings/preview";
pub(super) const MAX_CONNECTIONS: u16 = 512;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct Limit {
    max_connections: u16,
}

impl Limit {
    fn matches(self, expected: u16) -> bool {
        self.max_connections == expected
    }

    fn valid(self) -> bool {
        (1..=MAX_CONNECTIONS).contains(&self.max_connections)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
struct Policy {
    #[serde(flatten)]
    saved: Limit,
    status: Limit,
}

impl Policy {
    fn validated(self) -> Result<Self, Error> {
        if self.saved.valid() && self.status.valid() {
            Ok(self)
        } else {
            Err(Error::BadResponse)
        }
    }
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
struct Update {
    max_connections: u16,
    expected_max_connections: u16,
}

#[derive(Clone, Copy)]
enum Step {
    Idle,
    Busy(&'static str),
    Ready(Policy),
    Review(Policy, Update),
}

impl Step {
    fn busy(self) -> bool {
        matches!(self, Self::Busy(_))
    }
}

async fn read_policy() -> Result<Policy, Error> {
    api::get::<Policy>(SETTINGS).await?.validated()
}

fn parse_limit(input: &str) -> Option<u16> {
    input
        .parse::<u16>()
        .ok()
        .filter(|value| (1..=MAX_CONNECTIONS).contains(value))
}

fn problem(error: &Error) -> &'static str {
    match error {
        Error::Http(404 | 405) | Error::BadResponse => "此实例未提供可核对的 FTP 连接额度。",
        Error::Http(409 | 412) => "FTP 额度或配置已变化，请核对重读结果并重新预检。",
        _ => super::saved_policy_notice(error),
    }
}

fn finish(
    step: RwSignal<Step>,
    draft: RwSignal<String>,
    notice: RwSignal<Option<&'static str>>,
    state: Result<Policy, Error>,
    message: Option<&'static str>,
) {
    batch(|| {
        let next = match state {
            Ok(policy) => {
                let _ = draft.try_set(policy.saved.max_connections.to_string());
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
    update: Update,
) -> &'static str {
    match receipt {
        Ok(policy)
            if policy.saved.matches(update.max_connections)
                && readback
                    .as_ref()
                    .is_ok_and(|saved| saved.saved.matches(update.max_connections)) =>
        {
            "FTP 连接额度已保存并核对。"
        }
        Err(error @ Error::Http(401 | 403 | 404 | 405 | 409 | 412 | 428 | 503)) => problem(&error),
        _ => "无法确认保存结果，请读取当前额度核对。",
    }
}

#[component]
pub(super) fn ConnectionLimitPanel(administrator: bool) -> impl IntoView {
    let step = RwSignal::new(Step::Idle);
    let draft = RwSignal::new(String::new());
    let notice = RwSignal::new(None::<&'static str>);
    let read = move |_| {
        if step.get_untracked().busy() {
            return;
        }
        batch(|| {
            step.set(Step::Busy("正在读取 FTP 连接额度…"));
            notice.set(None);
        });
        spawn_local(async move {
            let state = read_policy().await;
            let message = state.as_ref().err().map(problem);
            finish(step, draft, notice, state, message);
        });
    };
    let preview = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        let Step::Ready(policy) = step.get_untracked() else {
            return;
        };
        let Some(max_connections) = draft.with_untracked(|value| parse_limit(value)) else {
            notice.set(Some("请输入 1 至 512 之间的整数。"));
            return;
        };
        if policy.saved.matches(max_connections) {
            notice.set(Some("新额度与已保存值相同。"));
            return;
        }
        let update = Update {
            max_connections,
            expected_max_connections: policy.saved.max_connections,
        };
        batch(|| {
            step.set(Step::Busy("正在预检 FTP 连接额度…"));
            notice.set(None);
        });
        spawn_local(async move {
            let receipt = api::post::<Limit>(PREVIEW, &update).await;
            if receipt
                .as_ref()
                .is_ok_and(|limit| limit.matches(update.max_connections))
            {
                let _ = step.try_set(Step::Review(policy, update));
            } else {
                let message = receipt
                    .as_ref()
                    .err()
                    .map_or("预检回执与拟保存额度不匹配，请重新核对。", problem);
                let current = read_policy().await;
                finish(step, draft, notice, current, Some(message));
            }
        });
    };
    let save = move |_| {
        let Step::Review(observed, update) = step.get_untracked() else {
            return;
        };
        step.set(Step::Busy("正在核对、保存及回读 FTP 连接额度…"));
        spawn_local(async move {
            let current = read_policy().await;
            if !matches!(step.try_get_untracked(), Some(Step::Busy(_))) {
                return;
            }
            if current.as_ref().ok() != Some(&observed) {
                let message = current
                    .as_ref()
                    .err()
                    .map_or("FTP 连接额度已变化，请重新预检。", problem);
                finish(step, draft, notice, current, Some(message));
                return;
            }
            let receipt = api::put::<Policy>(SETTINGS, &update)
                .await
                .and_then(Policy::validated);
            let readback = read_policy().await;
            let message = save_notice(receipt, &readback, update);
            finish(step, draft, notice, readback, Some(message));
        });
    };
    view! {
        <section class="configuration-panel" aria-labelledby="file-service-ftp-limit-heading"
            aria-busy=move || step.get().busy().to_string()>
            <div class="overview-heading">
                <h3 id="file-service-ftp-limit-heading">"FTP 控制连接额度"</h3>
                <button type="button" class="quiet" disabled=move || step.get().busy()
                    on:click=read>"读取 FTP 连接额度"</button>
            </div>
            <div aria-live="polite">
                {move || notice.get().map(|message| view! { <p class="help">{message}</p> })}
                {move || {
                    let current = step.get();
                    let policy = match current {
                        Step::Idle => return ().into_any(),
                        Step::Busy(message) => return view! { <p class="help">{message}</p> }.into_any(),
                        Step::Ready(policy) | Step::Review(policy, _) => policy,
                    };
                    view! {
                        <dl class="metrics">
                            <div><dt>"已保存上限"</dt><dd>{policy.saved.max_connections}</dd></div>
                            <div><dt>"已加载上限"</dt><dd>{policy.status.max_connections}</dd></div>
                        </dl>
                        {(policy.saved != policy.status)
                            .then(|| view! { <p class="help">"已保存额度将在重启 FerrumGate 后生效。"</p> })}
                        {administrator.then(|| match current {
                            Step::Review(_, update) => view! {
                                <p class="help">{format!(
                                    "确认将 FTP 控制连接上限从 {} 改为 {}？重启 FerrumGate 后生效。",
                                    update.expected_max_connections, update.max_connections
                                )}</p>
                                <button type="button" on:click=save>"确认保存 FTP 连接额度"</button>
                                <button type="button" class="quiet"
                                    on:click=move |_| step.set(Step::Ready(policy))>"取消"</button>
                            }.into_any(),
                            _ => view! {
                                <form class="configuration-toolbar" on:submit=preview>
                                    <label for="ftp-connection-limit">"新连接额度"</label>
                                    <input id="ftp-connection-limit" type="number" min="1" max=MAX_CONNECTIONS
                                        step="1" required prop:value=move || draft.get()
                                        on:input=move |event| draft.set(event_target_value(&event))/>
                                    <button type="submit">"预检 FTP 连接额度"</button>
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
    fn requires_both_saved_and_loaded_capacity_and_bounds() {
        let snapshot: Policy = serde_json::from_value(
            json!({"maxConnections":512,"status":{"maxConnections":1,"running":true}}),
        )
        .unwrap();
        assert!(snapshot.validated().is_ok());
        assert!(serde_json::from_value::<Policy>(json!({"status":{"maxConnections":1}})).is_err());
        assert!(serde_json::from_value::<Policy>(json!({"maxConnections":1,"status":{}})).is_err());
        let invalid: Policy =
            serde_json::from_value(json!({"maxConnections":513,"status":{"maxConnections":1}}))
                .unwrap();
        assert!(matches!(invalid.validated(), Err(Error::BadResponse)));
        assert_eq!(parse_limit("1"), Some(1));
        assert_eq!(parse_limit("512"), Some(512));
        for value in ["", "0", "513", "-2", "12.0"] {
            assert_eq!(parse_limit(value), None);
        }
    }

    #[test]
    fn preview_and_save_use_only_the_observed_limit_and_new_limit() {
        let update = Update {
            max_connections: 64,
            expected_max_connections: 128,
        };
        assert_eq!(
            serde_json::to_value(update).unwrap(),
            json!({"maxConnections":64,"expectedMaxConnections":128})
        );
        assert!(serde_json::from_value::<Limit>(json!({"port":2121})).is_err());
        assert!(
            serde_json::from_value::<Limit>(json!({"maxConnections":64}))
                .unwrap()
                .matches(64)
        );
        assert!(
            !serde_json::from_value::<Limit>(json!({"maxConnections":128}))
                .unwrap()
                .matches(64)
        );
    }

    #[test]
    fn success_requires_both_save_receipt_and_readback() {
        let policy = Policy {
            saved: Limit {
                max_connections: 64,
            },
            status: Limit {
                max_connections: 128,
            },
        };
        let stale = Policy {
            saved: policy.status,
            ..policy
        };
        let update = Update {
            max_connections: 64,
            expected_max_connections: 128,
        };
        assert_eq!(
            save_notice(Ok(policy), &Ok(policy), update),
            "FTP 连接额度已保存并核对。"
        );
        assert!(save_notice(Ok(policy), &Ok(stale), update).contains("无法确认"));
        assert!(save_notice(Ok(stale), &Ok(policy), update).contains("无法确认"));
        assert!(save_notice(Err(Error::Http(409)), &Ok(stale), update).contains("配置已变化"));
    }
}
