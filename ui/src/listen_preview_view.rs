use std::num::NonZeroU16;

use leptos::{html, prelude::*};
use serde::Deserialize;
use serde_json::{Value, json};
use wasm_bindgen_futures::spawn_local;
use web_sys::SubmitEvent;

use crate::api::{self, Error};

pub(crate) const CHECK_PATH: &str = "api/system/access-path/check";

#[derive(Deserialize)]
struct Risk {
    kind: RiskKind,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum RiskKind {
    AdminListen,
    ListenUnavailable,
    LanOnly,
    ForceHttps,
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Candidate {
    port: Option<NonZeroU16>,
    lan_only: bool,
    force_https: bool,
}

impl Candidate {
    fn from_inputs(port: &str, lan_only: bool, force_https: bool) -> Result<Self, &'static str> {
        let port = if port.is_empty() {
            None
        } else {
            Some(parse_port(port).ok_or("请输入 1 至 65535 的端口号。")?)
        };
        if port.is_none() && !lan_only && !force_https {
            return Err("请输入候选端口或选择至少一项候选策略。");
        }
        Ok(Self {
            port,
            lan_only,
            force_https,
        })
    }

    fn request(self) -> Value {
        let mut body = serde_json::Map::new();
        if let Some(port) = self.port {
            body.insert("listen".to_owned(), Value::String(format!(":{port}")));
        }
        if self.lan_only {
            body.insert("lanOnly".to_owned(), Value::Bool(true));
        }
        if self.force_https {
            body.insert("forceHTTPS".to_owned(), Value::Bool(true));
        }
        json!({
            "method": "PUT",
            "path": "/api/system/settings",
            "body": body,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ListenerPreview {
    Unchanged,
    Bindable,
    Unavailable,
}

impl ListenerPreview {
    fn label(self) -> &'static str {
        match self {
            Self::Unchanged => "候选与当前监听地址一致。",
            Self::Bindable => "当前可临时绑定。",
            Self::Unavailable => "当前无法绑定。",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Preview {
    listener: ListenerPreview,
    lan_warning: bool,
    https_warning: bool,
}

impl Preview {
    fn from_risks(candidate: Candidate, risks: &[Risk]) -> Result<Self, Error> {
        let (mut changed, mut unavailable, mut lan_warning, mut https_warning) =
            (false, false, false, false);
        for risk in risks {
            let (present, allowed) = match risk.kind {
                RiskKind::AdminListen => (&mut changed, candidate.port.is_some()),
                RiskKind::ListenUnavailable => (&mut unavailable, candidate.port.is_some()),
                RiskKind::LanOnly => (&mut lan_warning, candidate.lan_only),
                RiskKind::ForceHttps => (&mut https_warning, candidate.force_https),
                RiskKind::Unknown => return Err(Error::BadResponse),
            };
            if !allowed || std::mem::replace(present, true) {
                return Err(Error::BadResponse);
            }
        }
        let listener = match (changed, unavailable) {
            (false, false) => ListenerPreview::Unchanged,
            (true, false) => ListenerPreview::Bindable,
            (true, true) => ListenerPreview::Unavailable,
            (false, true) => return Err(Error::BadResponse),
        };
        Ok(Self {
            listener,
            lan_warning,
            https_warning,
        })
    }
}

enum State {
    Idle,
    Invalid(&'static str),
    Pending,
    Complete(Candidate, Result<Preview, Error>),
}

fn parse_port(input: &str) -> Option<NonZeroU16> {
    if input.len() > 5 || !input.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    input.parse().ok()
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
    let lan_only = RwSignal::new(false);
    let force_https = RwSignal::new(false);
    let state = RwSignal::new(State::Idle);
    let pending = move || state.with(|value| matches!(value, State::Pending));
    let reset = move || {
        if !state.with_untracked(|value| matches!(value, State::Pending)) {
            state.set(State::Idle);
        }
    };
    let submit = move |event: SubmitEvent| {
        event.prevent_default();
        if state.with_untracked(|value| matches!(value, State::Pending)) {
            return;
        }
        let Some(field) = input.get_untracked() else {
            return;
        };
        let candidate = match Candidate::from_inputs(
            &field.value(),
            lan_only.get_untracked(),
            force_https.get_untracked(),
        ) {
            Ok(candidate) => candidate,
            Err(message) => {
                state.set(State::Invalid(message));
                return;
            }
        };

        state.set(State::Pending);
        spawn_local(async move {
            let result = api::post::<Vec<Risk>>(CHECK_PATH, &candidate.request())
                .await
                .and_then(|risks| Preview::from_risks(candidate, &risks));
            let _ = state.try_set(State::Complete(candidate, result));
        });
    };

    view! {
        <section class="module-panel configuration-panel listen-preview-view"
            aria-labelledby="listen-preview-heading" aria-busy=move || pending().to_string()>
            <h2 id="listen-preview-heading">"管理监听预检"</h2>
            <form class="configuration-toolbar" on:submit=submit>
                <label for="listen-preview-port">"候选回环端口（可选）"</label>
                <input type="text" id="listen-preview-port" inputmode="numeric"
                    autocomplete="off" node_ref=input disabled=pending
                    on:input=move |_| reset()/>
                <button type="button" class="quiet" id="listen-preview-lan-only" disabled=pending
                    aria-pressed=move || lan_only.get().to_string()
                    on:click=move |_| {
                        lan_only.update(|enabled| *enabled = !*enabled);
                        reset();
                    }>"仅内网访问"
                    <span aria-hidden="true">{move || if lan_only.get() { "（已选）" } else { "（未选）" }}</span>
                </button>
                <button type="button" class="quiet" id="listen-preview-force-https" disabled=pending
                    aria-pressed=move || force_https.get().to_string()
                    on:click=move |_| {
                        force_https.update(|enabled| *enabled = !*enabled);
                        reset();
                    }>"强制 HTTPS"
                    <span aria-hidden="true">{move || if force_https.get() { "（已选）" } else { "（未选）" }}</span>
                </button>
                <button type="submit" class="quiet" disabled=pending>"预检候选设置"</button>
            </form>
            <p class="help">"可单独预检访问策略。填写端口时只临时试绑回环地址，结果仅代表检查时刻。"</p>
            {move || state.with(|value| match value {
                State::Idle => ().into_any(),
                State::Invalid(message) => status(message).into_any(),
                State::Pending => status("正在预检候选设置…").into_any(),
                State::Complete(_, Err(error)) => status(notice(error)).into_any(),
                State::Complete(candidate, Ok(preview)) => details(*candidate, *preview).into_any(),
            })}
        </section>
    }
}

fn details(candidate: Candidate, preview: Preview) -> impl IntoView {
    let changed = candidate.port.is_some() && preview.listener != ListenerPreview::Unchanged;
    let lan = if preview.lan_warning {
        "当前来源未被认定为内网。启用后可能无法继续访问。"
    } else {
        "本次预检未报告内网来源风险。"
    };
    let https = if preview.https_warning {
        "服务端未验证当前 HTTPS 访问。启用后可能无法继续访问。"
    } else {
        "本次预检未验证 HTTPS 可达性。"
    };
    view! {
        <div role="status">
            <dl class="metrics system-details">
                {candidate.port.map(|port| {
                    let address = format!("127.0.0.1:{port}");
                    view! {
                        <div><dt>"候选地址"</dt><dd>{address}</dd></div>
                        <div><dt>"预检结果"</dt><dd>{preview.listener.label()}</dd></div>
                    }
                })}
                {candidate.lan_only.then(|| view! { <div><dt>"仅内网访问"</dt><dd>{lan}</dd></div> })}
                {candidate.force_https.then(|| view! { <div><dt>"强制 HTTPS"</dt><dd>{https}</dd></div> })}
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
            Candidate::from_inputs("00123", false, false)
                .unwrap()
                .request(),
            json!({
                "method": "PUT",
                "path": "/api/system/settings",
                "body": {"listen": ":123"}
            })
        );
    }

    #[test]
    fn optional_policies_do_not_propose_a_listener() {
        assert_eq!(
            Candidate::from_inputs("", true, true).unwrap().request(),
            json!({
                "method": "PUT",
                "path": "/api/system/settings",
                "body": {"lanOnly": true, "forceHTTPS": true},
            }),
        );
        assert!(Candidate::from_inputs("", false, false).is_err());
        assert!(Candidate::from_inputs("bad port", true, false).is_err());
        assert_eq!(
            Candidate::from_inputs("444", false, true)
                .unwrap()
                .request()["body"],
            json!({"listen": ":444", "forceHTTPS": true}),
        );
    }

    #[test]
    fn classifies_only_the_known_listener_preflight_results() {
        let candidate = Candidate::from_inputs("12345", false, false).unwrap();
        let previews = [
            ("[]", Some(ListenerPreview::Unchanged)),
            (
                r#"[{"kind":"adminListen"}]"#,
                Some(ListenerPreview::Bindable),
            ),
            (
                r#"[{"kind":"adminListen","addr":"192.0.2.1:42"},
                    {"kind":"listenUnavailable","error":"fixture-private"}]"#,
                Some(ListenerPreview::Unavailable),
            ),
            (r#"[{"kind":"unexpected"}]"#, None),
            (r#"[{"kind":"listenUnavailable"}]"#, None),
            (r#"[{"kind":"lanOnly"}]"#, None),
        ];
        for (response, expected) in previews {
            let risks: Vec<Risk> = serde_json::from_str(response).unwrap();
            assert_eq!(
                Preview::from_risks(candidate, &risks)
                    .ok()
                    .map(|view| view.listener),
                expected
            );
        }
    }

    #[test]
    fn handles_combined_warnings_and_rejects_unrequested_or_duplicate_risks() {
        let candidate = Candidate::from_inputs("12345", true, true).unwrap();
        let risks: Vec<Risk> = serde_json::from_str(
            r#"[{"kind":"adminListen"},{"kind":"lanOnly"},
                {"kind":"forceHttps"},{"kind":"listenUnavailable"}]"#,
        )
        .unwrap();
        let preview = Preview::from_risks(candidate, &risks).unwrap();
        assert_eq!(preview.listener, ListenerPreview::Unavailable);
        assert!(preview.lan_warning);
        assert!(preview.https_warning);
        let policy_only = Candidate::from_inputs("", true, true).unwrap();
        assert!(Preview::from_risks(policy_only, &risks).is_err());
        assert!(Preview::from_risks(policy_only, &risks[1..3]).is_ok());
        let repeated: Vec<Risk> =
            serde_json::from_str(r#"[{"kind":"lanOnly"},{"kind":"lanOnly"}]"#).unwrap();
        assert!(Preview::from_risks(policy_only, &repeated).is_err());
    }
}
