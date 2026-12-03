use leptos::{html, prelude::*};
use serde::{Deserialize, Serialize};
use wasm_bindgen_futures::spawn_local;
use web_sys::{SubmitEvent, Url};

use super::{CHANNEL_LIMIT, CHANNELS_PATH};
use crate::api::{self, Error};
pub(super) const DRAFT_BODY_LIMIT: usize = 8 * 1024;
const NAME_LIMIT: usize = 128;

#[derive(Serialize)]
struct WebhookDraft {
    name: String,
    kind: &'static str,
    config: DraftConfig,
}

#[derive(Serialize)]
struct DraftConfig {
    url: String,
}

impl WebhookDraft {
    fn from_input(name: &str, url: &str) -> Option<Self> {
        let name = name.trim();
        let url = endpoint_input(url)?;
        if name.is_empty()
            || name.chars().count() > NAME_LIMIT
            || name.chars().any(char::is_control)
        {
            return None;
        }
        let draft = Self {
            name: name.to_owned(),
            kind: "webhook",
            config: DraftConfig {
                url: url.to_owned(),
            },
        };
        serde_json::to_vec(&draft)
            .is_ok_and(|bytes| bytes.len() <= DRAFT_BODY_LIMIT)
            .then_some(draft)
    }
}

#[derive(Deserialize)]
struct ChannelSummary {
    key: String,
    name: String,
    kind: String,
    enable: bool,
}

impl ChannelSummary {
    fn confirms(&self, name: &str) -> bool {
        self.kind == "webhook"
            && self.name == name
            && !self.enable
            && self.key.len() == 12
            && self.key.bytes().all(|byte| byte.is_ascii_hexdigit())
    }
}

enum Stage {
    Closed,
    Editing,
    Review(String),
    Saving,
    Verify(String),
    Denied,
}

fn read_draft(name: NodeRef<html::Input>, endpoint: NodeRef<html::Input>) -> Option<WebhookDraft> {
    let name = name.get_untracked()?.value();
    let url = endpoint.get_untracked()?.value();
    let draft = WebhookDraft::from_input(&name, &url)?;
    // Parsing checks the endpoint without loading it and preserves the input
    // text, including the path and query, for the management request.
    valid_browser_endpoint(&draft.config.url).then_some(draft)
}

pub(super) fn endpoint_input(value: &str) -> Option<&str> {
    let url = value.trim();
    (url.len() < DRAFT_BODY_LIMIT
        && (url.starts_with("https://") || url.starts_with("http://"))
        && !url.contains(['\\', '#'])
        && !url.chars().any(|ch| ch.is_whitespace() || ch.is_control()))
    .then_some(url)
}

pub(super) fn valid_browser_endpoint(url: &str) -> bool {
    Url::new(url).is_ok_and(|parsed| {
        !parsed.hostname().is_empty()
            && parsed.username().is_empty()
            && parsed.password().is_empty()
            && parsed.port() != "0"
    })
}

fn draft_error(error: &Error) -> Option<&'static str> {
    match error {
        Error::Http(400 | 413 | 422) => Some("草稿未通过校验。请检查名称、地址和提交大小。"),
        Error::Http(401) => Some("会话已失效，请重新登录。"),
        Error::Http(403) => Some("当前会话无权创建通知草稿。"),
        Error::Http(404 | 405) => Some("当前实例未提供通知草稿创建功能。"),
        Error::Http(429) => Some("请求过于频繁，请稍后再试。"),
        _ => None,
    }
}

#[component]
pub(super) fn WebhookDraftView() -> impl IntoView {
    let stage = RwSignal::new(Stage::Closed);
    let notice = RwSignal::new(None::<&'static str>);
    let name = NodeRef::<html::Input>::new();
    let endpoint = NodeRef::<html::Input>::new();
    let verify = Action::new_local(|name: &String| {
        let name = name.clone();
        async move {
            let channels: Vec<ChannelSummary> = api::get(CHANNELS_PATH).await?;
            if channels.len() > CHANNEL_LIMIT {
                return Err(Error::BadResponse);
            }
            Ok(channels
                .iter()
                .filter(|channel| channel.kind == "webhook" && channel.name == name)
                .count())
        }
    });
    let review = move |event: SubmitEvent| {
        event.prevent_default();
        if !stage.with_untracked(|stage| matches!(stage, Stage::Editing)) {
            return;
        }
        if let Some(draft) = read_draft(name, endpoint) {
            notice.set(None);
            stage.set(Stage::Review(draft.name));
        } else {
            notice.set(Some("请输入有效的名称和 HTTP 或 HTTPS Webhook 地址。"));
        }
    };
    let save = move |_| {
        let expected = stage.with_untracked(|stage| match stage {
            Stage::Review(name) => Some(name.clone()),
            _ => None,
        });
        let Some(expected) = expected else { return };
        let Some(draft) = read_draft(name, endpoint).filter(|draft| draft.name == expected) else {
            batch(|| {
                stage.set(Stage::Editing);
                notice.set(Some("草稿内容已变化，请重新检查。"));
            });
            return;
        };
        if let Some(endpoint) = endpoint.get_untracked() {
            endpoint.set_value("");
        }
        batch(|| {
            stage.set(Stage::Saving);
            notice.set(Some("正在保存停用草稿…"));
        });
        spawn_local(async move {
            let result = api::post::<ChannelSummary>(CHANNELS_PATH, &draft)
                .await
                .and_then(|channel| {
                    channel
                        .confirms(&expected)
                        .then_some(())
                        .ok_or(Error::BadResponse)
                });
            drop(draft);
            let (next, message) = match result {
                Ok(()) => (Stage::Closed, "停用的 Webhook 草稿已保存。"),
                Err(error) => match draft_error(&error) {
                    Some(message) if matches!(error, Error::Http(401 | 403)) => {
                        (Stage::Denied, message)
                    }
                    Some(message) => (Stage::Editing, message),
                    None => (
                        Stage::Verify(expected),
                        "无法确认保存结果。请核对现有渠道后再创建。",
                    ),
                },
            };
            batch(|| {
                let _ = stage.try_set(next);
                let _ = notice.try_set(Some(message));
            });
        });
    };

    view! {
        <section class="module-panel configuration-panel" aria-labelledby="webhook-draft-heading">
            <h2 id="webhook-draft-heading">"Webhook 草稿"</h2>
            <Show when=move || stage.with(|stage| matches!(stage, Stage::Closed))>
                <button type="button" class="quiet" on:click=move |_| {
                    if stage.with_untracked(|stage| matches!(stage, Stage::Closed)) {
                        notice.set(None);
                        stage.set(Stage::Editing);
                    }
                }>"新建停用草稿"</button>
            </Show>
            <Show when=move || stage.with(|stage| matches!(stage, Stage::Editing | Stage::Review(_)))>
                <form method="post" class="perf-card-body" autocomplete="off" on:submit=review>
                    <div hidden=move || stage.with(|stage| matches!(stage, Stage::Review(_)))>
                        <label for="webhook-draft-name">"渠道名称"</label>
                        <input id="webhook-draft-name" type="text" node_ref=name required autocomplete="off"/>
                        <label for="webhook-draft-endpoint">"Webhook 地址"</label>
                        <input id="webhook-draft-endpoint" type="password" node_ref=endpoint required
                            autocomplete="off" spellcheck="false"/>
                        <button type="submit" class="quiet">"检查草稿"</button>
                    </div>
                    {move || stage.with(|current| match current {
                        Stage::Review(name) => {
                            let label = name.clone();
                            Some(view! {
                                <p>"保存后渠道保持停用。"</p>
                                <dl class="metrics"><div><dt>"渠道名称"</dt><dd>{label}</dd></div></dl>
                                <button type="button" on:click=save>"保存停用草稿"</button>
                                <button type="button" class="quiet" on:click=move |_| {
                                    if stage.with_untracked(|stage| matches!(stage, Stage::Review(_))) {
                                        stage.set(Stage::Editing);
                                    }
                                }>"返回编辑"</button>
                            })
                        }
                        _ => None,
                    })}
                    <button type="button" class="quiet" on:click=move |_| {
                        if !stage.with_untracked(|stage| matches!(stage, Stage::Editing | Stage::Review(_))) {
                            return;
                        }
                        if let Some(endpoint) = endpoint.get_untracked() {
                            endpoint.set_value("");
                        }
                        batch(|| {
                            notice.set(None);
                            stage.set(Stage::Closed);
                        });
                    }>"取消"</button>
                </form>
            </Show>
            <Show when=move || stage.with(|stage| matches!(stage, Stage::Verify(_)))>
                <button type="button" class="quiet" disabled=move || verify.pending().get()
                    on:click=move |_| {
                        if !verify.pending().get_untracked()
                            && let Some(name) = stage.with_untracked(|stage| match stage {
                                Stage::Verify(name) => Some(name.clone()),
                                _ => None,
                            })
                        {
                            verify.value().set(None);
                            verify.dispatch(name);
                        }
                    }>"核对已保存渠道"</button>
                {move || {
                    if verify.pending().get() {
                        return view! { <p class="help" role="status">"正在核对渠道…"</p> }.into_any();
                    }
                    verify.value().with(|result| match result.as_ref() {
                        None => ().into_any(),
                        Some(Err(_)) => view! {
                            <p class="help" role="status">"暂时无法核对渠道，请稍后重试。"</p>
                        }.into_any(),
                        Some(Ok(matches)) => {
                            let summary = format!("当前清单中的同名 Webhook 渠道数为 {matches}。");
                            view! {
                                <p class="help" role="status">{summary}" 同名渠道可能在提交前已存在。"</p>
                                <button type="button" class="quiet" on:click=move |_| {
                                    if verify.pending().get_untracked()
                                        || !stage.with_untracked(|stage| matches!(stage, Stage::Verify(_)))
                                    {
                                        return;
                                    }
                                    batch(|| {
                                        verify.value().set(None);
                                        notice.set(None);
                                        stage.set(Stage::Closed);
                                    });
                                }>"结束核对"</button>
                            }.into_any()
                        }
                    })
                }}
            </Show>
            {move || notice.get().map(|message| view! { <p class="help" role="status">{message}</p> })}
        </section>
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn draft_preserves_endpoint_path_and_query_and_sends_only_supported_fields() {
        let url = "https://hooks.example.test/Exact%2fPath?b=2&a=Check%3d%3d";
        let draft = WebhookDraft::from_input(" 脱敏夹具 ", &format!(" {url} ")).unwrap();
        assert_eq!(
            serde_json::to_value(draft).unwrap(),
            json!({"name":"脱敏夹具", "kind":"webhook", "config":{"url":url}}),
        );
        for invalid in [
            "file:///fixture",
            "https://host /fixture",
            "https://host/fixture#fragment",
            "https://host/back\\slash",
        ] {
            assert!(WebhookDraft::from_input("Draft", invalid).is_none());
        }
        assert!(WebhookDraft::from_input(" ", url).is_none());
        assert!(WebhookDraft::from_input(&"字".repeat(NAME_LIMIT + 1), url).is_none());
        let oversized = format!(
            "https://hooks.example.test/{}",
            "\"".repeat(DRAFT_BODY_LIMIT / 2)
        );
        assert!(WebhookDraft::from_input("Draft", &oversized).is_none());
    }

    #[test]
    fn acknowledgements_require_expected_disabled_webhook_metadata() {
        let mut reply = json!({
            "key":"d1a2f13bc491","name":"Draft","kind":"webhook","enable":false,
            "config":{"url":"fixture ignored by projection"},
        });
        let parsed = |reply: &serde_json::Value| {
            serde_json::from_value::<ChannelSummary>(reply.clone()).unwrap()
        };
        assert!(parsed(&reply).confirms("Draft"));
        assert!(!parsed(&reply).confirms("Another draft"));
        reply["enable"] = json!(true);
        assert!(!parsed(&reply).confirms("Draft"));
        reply["enable"] = json!(false);
        reply["key"] = json!("bad-key");
        assert!(!parsed(&reply).confirms("Draft"));
        reply["key"] = json!("d1a2f13bc491");
        reply["kind"] = json!("slack");
        assert!(!parsed(&reply).confirms("Draft"));

        assert!(draft_error(&Error::Http(403)).is_some());
        for ambiguous in [
            Error::Connection,
            Error::BadResponse,
            Error::Http(409),
            Error::Http(503),
        ] {
            assert!(draft_error(&ambiguous).is_none());
        }
    }
}
