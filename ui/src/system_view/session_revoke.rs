use leptos::prelude::*;
use serde::Deserialize;
use wasm_bindgen_futures::spawn_local;

use crate::api::{self, Error};

const PATH: &str = "api/account/sessions/revoke";
const CONFIRMED: &str = "所有设备已退出，请重新登录。";
const EXPIRED: &str = "当前会话已失效，请重新登录。";
const UNCERTAIN: &str = "无法确认退出结果，请重新加载会话状态。";

enum Step {
    Ready,
    Review,
    Sending,
    Reload(&'static str),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    ok: bool,
}

impl Reply {
    fn confirm(self) -> Result<(), Error> {
        self.ok.then_some(()).ok_or(Error::BadResponse)
    }
}

fn reload() {
    if let Some(window) = web_sys::window() {
        let _ = window.location().reload();
    }
}

fn outcome(
    result: Result<(), Error>,
    session: Option<Result<api::Session, Error>>,
) -> (&'static str, bool) {
    match (result, session) {
        (Ok(()), Some(Err(Error::Http(401)))) => (CONFIRMED, true),
        (Err(Error::Http(401)), _) => (EXPIRED, true),
        (Err(Error::Http(403)), _) => ("当前会话无权退出所有设备。", false),
        (Err(Error::Http(429)), _) => ("请求过于频繁，请稍后重试。", false),
        _ => (UNCERTAIN, false),
    }
}

#[component]
pub(super) fn SessionRevokeView() -> impl IntoView {
    let step = RwSignal::new(Step::Ready);
    let confirm = move |_| {
        if !step.with_untracked(|step| matches!(step, Step::Review)) {
            return;
        }
        step.set(Step::Sending);
        spawn_local(async move {
            let result = api::post_without_body::<Reply>(PATH)
                .await
                .and_then(Reply::confirm);
            let session = if result.is_ok() {
                Some(api::session().await)
            } else {
                None
            };
            let (message, reauthenticate) = outcome(result, session);
            let _ = step.try_set(Step::Reload(message));
            if reauthenticate {
                reload();
            }
        });
    };
    view! {
        <section class="module-panel configuration-panel" aria-labelledby="session-revoke-heading"
            aria-busy=move || step.with(|step| matches!(step, Step::Sending)).to_string()>
            <h2 id="session-revoke-heading">"账户会话"</h2>
            {move || step.with(|current| match current {
                Step::Ready => view! {
                    <button class="quiet" type="button" on:click=move |_| step.set(Step::Review)>
                        "退出所有设备"
                    </button>
                }.into_any(),
                Step::Review => view! {
                    <section class="perf-card-body" aria-labelledby="confirm-session-revoke-heading">
                        <h3 id="confirm-session-revoke-heading">"确认退出所有设备"</h3>
                        <p>"管理员和只读账号的管理会话都会失效，包括当前浏览器。"</p>
                        <div class="overview-heading">
                            <button class="quiet" type="button" on:click=move |_| {
                                if step.with_untracked(|step| matches!(step, Step::Review)) {
                                    step.set(Step::Ready);
                                }
                            }>"取消"</button>
                            <button type="button" on:click=confirm>"确认退出所有设备"</button>
                        </div>
                    </section>
                }.into_any(),
                Step::Sending => view! {
                    <p class="help" role="status">"正在退出所有设备…"</p>
                }.into_any(),
                Step::Reload(message) => {
                    let message = *message;
                    view! {
                        <p class="help" role="status">{message}</p>
                        <button class="quiet" type="button" on:click=move |_| reload()>"重新加载会话"</button>
                    }.into_any()
                }
            })}
        </section>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revocation_requires_exact_acknowledgement_and_absent_session() {
        assert!(
            serde_json::from_str::<Reply>(r#"{"ok":true}"#)
                .unwrap()
                .confirm()
                .is_ok()
        );
        assert!(
            serde_json::from_str::<Reply>(r#"{"ok":false}"#)
                .unwrap()
                .confirm()
                .is_err()
        );
        assert!(serde_json::from_str::<Reply>(r#"{"ok":"true"}"#).is_err());
        assert_eq!(
            outcome(Ok(()), Some(Err(Error::Http(401)))),
            (CONFIRMED, true)
        );
        assert_eq!(
            outcome(Ok(()), Some(Err(Error::Connection))),
            (UNCERTAIN, false)
        );
        assert_eq!(outcome(Err(Error::Http(401)), None), (EXPIRED, true));
        assert_eq!(outcome(Err(Error::BadResponse), None), (UNCERTAIN, false));
    }
}
