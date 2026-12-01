use leptos::prelude::*;
use serde::{Deserialize, Serialize};
use wasm_bindgen_futures::spawn_local;
use web_sys::SubmitEvent;

use super::{notice, valid_event};
use crate::api::{self, Error};

pub(super) fn valid_rule_key(key: &str) -> bool {
    !key.is_empty()
        && key != "batch-delete"
        && key.len() <= 64
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

pub(super) fn preview_path(key: &str) -> Option<String> {
    valid_rule_key(key).then(|| format!("api/notify/rules/{key}/preview"))
}

const LEVELS: [(&str, &str); 3] = [("info", "信息"), ("warn", "警告"), ("error", "错误")];

#[derive(Serialize)]
struct Request {
    event: String,
    level: &'static str,
}

impl Request {
    fn new(event: String, level: &str, catalog: &[String]) -> Option<Self> {
        let (level, _) = LEVELS.into_iter().find(|(value, _)| *value == level)?;
        (valid_event(&event) && catalog.contains(&event)).then_some(Self { event, level })
    }
}

#[derive(Deserialize)]
struct Reply {
    event: String,
    level: String,
    matched: bool,
}

impl Reply {
    fn for_request(self, request: &Request) -> Result<bool, Error> {
        (self.event == request.event && self.level == request.level)
            .then_some(self.matched)
            .ok_or(Error::BadResponse)
    }
}

#[component]
pub(super) fn RulePreviewView(
    path: String,
    name: String,
    events: Memo<Vec<String>>,
    pending: RwSignal<bool>,
) -> impl IntoView {
    let event = RwSignal::new(String::new());
    let level = RwSignal::new("info".to_owned());
    let result = RwSignal::new(None::<Result<bool, Error>>);
    let submit = move |submit: SubmitEvent| {
        submit.prevent_default();
        if pending.get_untracked() {
            return;
        }
        let Some(request) = events.with_untracked(|catalog| {
            level.with_untracked(|level| Request::new(event.get_untracked(), level, catalog))
        }) else {
            return;
        };
        batch(|| {
            result.set(None);
            pending.set(true);
        });
        let path = path.clone();
        spawn_local(async move {
            let response = api::post::<Reply>(&path, &request)
                .await
                .and_then(|reply| reply.for_request(&request));
            batch(|| {
                let _ = result.try_set(Some(response));
                let _ = pending.try_set(false);
            });
        });
    };

    view! {
        <section aria-labelledby="notify-rule-preview-heading">
            <h3 id="notify-rule-preview-heading">{format!("规则匹配预览 · {name}")}</h3>
            <p class="help">"按当前规则的启用状态、事件条件和最低级别判断匹配。"</p>
            {move || events.with(Vec::is_empty).then(|| view! {
                <p class="help">"等待可用的事件目录。"</p>
            })}
            <form method="post" class="list-toolbar" on:submit=submit>
                <label for="notify-preview-event">"事件"</label>
                <select id="notify-preview-event" required
                    prop:value=move || event.get()
                    disabled=move || pending.get() || events.with(Vec::is_empty)
                    on:change=move |input| batch(|| {
                        event.set(event_target_value(&input));
                        result.set(None);
                    })>
                    <option value="" disabled selected>"请选择事件"</option>
                    {move || events.with(|events| events.iter().map(|name| {
                        let name = name.clone();
                        let value = name.clone();
                        view! { <option value=value>{name}</option> }
                    }).collect_view())}
                </select>
                <label for="notify-preview-level">"事件级别"</label>
                <select id="notify-preview-level" disabled=move || pending.get()
                    on:change=move |input| batch(|| {
                        level.set(event_target_value(&input));
                        result.set(None);
                    })>
                    {LEVELS.into_iter().map(|(value, label)| view! {
                        <option value=value>{label}</option>
                    }).collect_view()}
                </select>
                <button class="quiet" type="submit" disabled=move || pending.get()
                    || events.with(|catalog| event.with(|event| !catalog.contains(event)))>
                    "运行匹配预览"
                </button>
            </form>
            <div role="status">
                {move || {
                    let message = if pending.get() {
                        Some("正在检查规则匹配…")
                    } else {
                        result.with(|result| match result.as_ref() {
                            None => None,
                            Some(Ok(true)) => Some("当前规则匹配所选事件和级别。"),
                            Some(Ok(false)) => Some("当前规则未匹配所选事件和级别。"),
                            Some(Err(Error::Http(403))) => Some("当前会话无权预览通知规则。"),
                            Some(Err(Error::Http(404))) => Some("规则或预览接口已不可用，请刷新规则。"),
                            Some(Err(error)) => Some(notice(error)),
                        })
                    };
                    message.map(|message| view! { <p class="help">{message}</p> })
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
    fn preview_targets_only_a_safe_rule_key_and_registered_inputs() {
        assert_eq!(
            preview_path("rule_1").as_deref(),
            Some("api/notify/rules/rule_1/preview")
        );
        for invalid in [
            "",
            "batch-delete",
            "../rule",
            "a%2f",
            "a?x=1",
            "a#b",
            "规则",
        ] {
            assert!(preview_path(invalid).is_none());
        }
        assert!(preview_path(&"a".repeat(65)).is_none());
        let catalog = vec!["ddns.changed".to_owned()];
        let request = Request::new("ddns.changed".into(), "warn", &catalog).unwrap();
        assert_eq!(
            serde_json::to_value(request).unwrap(),
            json!({"event":"ddns.changed","level":"warn"})
        );
        assert!(Request::new("unknown".into(), "warn", &catalog).is_none());
        assert!(Request::new("ddns.changed".into(), "custom", &catalog).is_none());
    }

    #[test]
    fn preview_reply_must_echo_the_exact_event_and_level() {
        let request = Request {
            event: "ddns.changed".into(),
            level: "warn",
        };
        let decode = |event, level, matched| {
            serde_json::from_value::<Reply>(
                json!({"event":event, "level":level, "matched":matched}),
            )
            .unwrap()
            .for_request(&request)
        };
        assert!(decode("ddns.changed", "warn", true).unwrap());
        assert!(!decode("ddns.changed", "warn", false).unwrap());
        assert!(decode("ddns.failed", "warn", true).is_err());
        assert!(decode("ddns.changed", "info", true).is_err());
    }
}
