use std::num::NonZeroU16;

use leptos::{html, prelude::*};
use serde::Deserialize;
use serde_json::{Value, json};
use wasm_bindgen_futures::spawn_local;
use web_sys::SubmitEvent;

use crate::api::{self, Error};

const CHECK_PATH: &str = "api/system/access-path/check";

#[derive(Deserialize)]
struct Risk {
    kind: RiskKind,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum RiskKind {
    AdminListen,
    ListenUnavailable,
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Preview {
    Unchanged,
    Bindable,
    Unavailable,
}

impl Preview {
    fn from_risks(risks: &[Risk]) -> Result<Self, Error> {
        match risks {
            [] => Ok(Self::Unchanged),
            [
                Risk {
                    kind: RiskKind::AdminListen,
                },
            ] => Ok(Self::Bindable),
            [
                Risk {
                    kind: RiskKind::AdminListen,
                },
                Risk {
                    kind: RiskKind::ListenUnavailable,
                },
            ] => Ok(Self::Unavailable),
            _ => Err(Error::BadResponse),
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Unchanged => "候选与当前监听地址一致。",
            Self::Bindable => "当前可临时绑定。",
            Self::Unavailable => "当前无法绑定。",
        }
    }
}

enum State {
    Idle,
    Invalid,
    Pending,
    Complete(NonZeroU16, Result<Preview, Error>),
}

fn parse_port(input: &str) -> Option<NonZeroU16> {
    if input.len() > 5 || !input.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    input.parse().ok()
}

fn candidate(port: NonZeroU16) -> Value {
    json!({
        "method": "PUT",
        "path": "/api/system/settings",
        "body": { "listen": format!(":{port}") },
    })
}

fn notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "当前会话无监听预检权限。",
        Error::Http(404) => "此实例未提供监听预检。",
        _ => error.notice(),
    }
}

#[component]
pub fn ListenPreviewView() -> impl IntoView {
    let input = NodeRef::<html::Input>::new();
    let state = RwSignal::new(State::Idle);
    let pending = move || state.with(|value| matches!(value, State::Pending));
    let submit = move |event: SubmitEvent| {
        event.prevent_default();
        if state.with_untracked(|value| matches!(value, State::Pending)) {
            return;
        }
        let Some(port) = input
            .get_untracked()
            .and_then(|field| parse_port(&field.value()))
        else {
            state.set(State::Invalid);
            return;
        };

        state.set(State::Pending);
        spawn_local(async move {
            let result = api::post::<Vec<Risk>>(CHECK_PATH, &candidate(port))
                .await
                .and_then(|risks| Preview::from_risks(&risks));
            let _ = state.try_set(State::Complete(port, result));
        });
    };

    view! {
        <section class="module-panel configuration-panel listen-preview-view"
            aria-labelledby="listen-preview-heading" aria-busy=move || pending().to_string()>
            <h2 id="listen-preview-heading">"管理监听预检"</h2>
            <form class="configuration-toolbar" on:submit=submit>
                <label for="listen-preview-port">"候选回环端口"</label>
                <input type="text" id="listen-preview-port" inputmode="numeric"
                    autocomplete="off" node_ref=input disabled=pending
                    on:input=move |_| state.set(State::Idle)/>
                <button type="submit" class="quiet" disabled=pending>"预检监听端口"</button>
            </form>
            <p class="help">"对变更后的回环地址临时试绑，结果仅代表检查时刻。"</p>
            {move || state.with(|value| match value {
                State::Idle => ().into_any(),
                State::Invalid => status("请输入 1 至 65535 的端口号。").into_any(),
                State::Pending => status("正在预检监听端口…").into_any(),
                State::Complete(_, Err(error)) => status(notice(error)).into_any(),
                State::Complete(port, Ok(preview)) => details(*port, *preview).into_any(),
            })}
        </section>
    }
}

fn details(port: NonZeroU16, preview: Preview) -> impl IntoView {
    let address = format!("127.0.0.1:{port}");
    let changed = preview != Preview::Unchanged;
    view! {
        <div role="status">
            <dl class="metrics system-details">
                <div><dt>"候选地址"</dt><dd>{address}</dd></div>
                <div><dt>"预检结果"</dt><dd>{preview.label()}</dd></div>
            </dl>
            {changed.then(|| view! { <p class="help">"候选将变更管理监听地址。"</p> })}
        </div>
    }
}

fn status(message: &'static str) -> impl IntoView {
    view! { <p class="configuration-message" role="status">{message}</p> }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_one_port_and_only_proposes_the_known_loopback_setting() {
        assert_eq!(parse_port("65535").unwrap().get(), 65535);
        for invalid in ["", "0", "65536", "1-2", "1,2", "+12", " 12", "127.0.0.1:12"] {
            assert!(parse_port(invalid).is_none(), "{invalid}");
        }
        assert_eq!(
            candidate(parse_port("00123").unwrap()),
            json!({
                "method": "PUT",
                "path": "/api/system/settings",
                "body": {"listen": ":123"}
            })
        );
    }

    #[test]
    fn classifies_only_the_known_listener_preflight_results() {
        let previews = [
            ("[]", Some(Preview::Unchanged)),
            (r#"[{"kind":"adminListen"}]"#, Some(Preview::Bindable)),
            (
                r#"[{"kind":"adminListen","addr":"192.0.2.1:42"},
                    {"kind":"listenUnavailable","error":"fixture-private"}]"#,
                Some(Preview::Unavailable),
            ),
            (r#"[{"kind":"unexpected"}]"#, None),
        ];
        for (response, expected) in previews {
            let risks: Vec<Risk> = serde_json::from_str(response).unwrap();
            assert_eq!(Preview::from_risks(&risks).ok(), expected);
        }
    }
}
