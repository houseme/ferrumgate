use leptos::{html, prelude::*};
use serde::{Deserialize, Serialize};
use wasm_bindgen_futures::spawn_local;
use web_sys::SubmitEvent;

use super::{CHANNELS_PATH, valid_item_key};
use crate::api::{self, Error};

const TOKEN_LIMIT: usize = 2048;

#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct CredentialView {
    configured: bool,
    revision: String,
}

impl CredentialView {
    fn validated(self) -> Result<Self, Error> {
        if self.revision.len() != 43
            || !self
                .revision
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        {
            return Err(Error::BadResponse);
        }
        Ok(self)
    }
}

#[derive(Serialize)]
struct CredentialUpdate<'a> {
    token: Option<&'a str>,
    revision: &'a str,
}

enum Step {
    Unavailable,
    Reading,
    Editing(CredentialView),
    Reviewing(CredentialView, Option<String>),
    Saving,
}

impl Step {
    fn busy(&self) -> bool {
        matches!(self, Self::Reading | Self::Saving)
    }
}

#[derive(Clone, Copy)]
pub(super) struct Editor {
    selection: RwSignal<Option<(String, String)>>,
    step: RwSignal<Step>,
    notice: RwSignal<Option<&'static str>>,
    input: NodeRef<html::Input>,
}

impl Editor {
    pub(super) fn new() -> Self {
        Self {
            selection: RwSignal::new(None),
            step: RwSignal::new(Step::Unavailable),
            notice: RwSignal::new(None),
            input: NodeRef::new(),
        }
    }

    pub(super) fn busy(self) -> bool {
        self.step.with(Step::busy)
    }

    pub(super) fn busy_untracked(self) -> bool {
        self.step.with_untracked(Step::busy)
    }

    pub(super) fn close(self) {
        if !self.busy_untracked() {
            if let Some(input) = self.input.get_untracked() {
                input.set_value("");
            }
            batch(|| {
                self.step.set(Step::Unavailable);
                self.selection.set(None);
                self.notice.set(None);
            });
        }
    }

    pub(super) fn open(self, key: String, name: String) {
        if !self.busy_untracked()
            && let Some(path) = credential_path(&key)
        {
            batch(|| {
                self.selection.set(Some((path.clone(), name)));
                self.read(path);
            });
        }
    }

    fn read(self, path: String) {
        if self.busy_untracked() {
            return;
        }
        batch(|| {
            self.step.set(Step::Reading);
            self.notice.set(None);
        });
        spawn_local(async move {
            let result = read_credential(&path).await;
            let notice = result.as_ref().err().map(read_notice);
            self.finish(result, notice);
        });
    }

    fn finish(self, result: Result<CredentialView, Error>, notice: Option<&'static str>) {
        batch(|| {
            let _ = self
                .step
                .try_set(result.map_or(Step::Unavailable, Step::Editing));
            let _ = self.notice.try_set(notice);
        });
    }

    fn review(self, token: Option<String>) {
        if let Some(input) = self.input.get_untracked() {
            input.set_value("");
        }
        let observed = self.step.with_untracked(|step| match step {
            Step::Editing(observed) => Some(observed.clone()),
            _ => None,
        });
        let Some(observed) = observed else {
            return;
        };
        if token.as_deref().is_some_and(|token| !valid_token(token)) {
            self.notice.set(Some("请输入有效的 Bearer 凭据。"));
            return;
        }
        if token.is_none() && !observed.configured {
            return;
        }
        batch(|| {
            self.notice.set(None);
            self.step.set(Step::Reviewing(observed, token));
        });
    }

    fn cancel_review(self) {
        self.step.update(|step| {
            *step = match std::mem::replace(step, Step::Unavailable) {
                Step::Reviewing(observed, _) => Step::Editing(observed),
                previous => previous,
            };
        });
    }

    fn save(self) {
        let Some(path) = self
            .selection
            .with_untracked(|selection| selection.as_ref().map(|(path, _)| path.clone()))
        else {
            return;
        };
        let Some((observed, token)) = self
            .step
            .try_update(|step| match std::mem::replace(step, Step::Saving) {
                Step::Reviewing(observed, token) => Some((observed, token)),
                previous => {
                    *step = previous;
                    None
                }
            })
            .flatten()
        else {
            return;
        };
        self.notice.set(None);
        spawn_local(async move {
            let latest = read_credential(&path).await;
            if self
                .step
                .try_with_untracked(|step| matches!(step, Step::Saving))
                != Some(true)
            {
                return;
            }
            if latest.as_ref().ok() != Some(&observed) {
                let notice = latest
                    .as_ref()
                    .err()
                    .map_or("草稿状态已变化，请重新核对和确认。", read_notice);
                self.finish(latest, Some(notice));
                return;
            }
            let configured = token.is_some();
            let outcome = api::put::<CredentialView>(
                &path,
                &CredentialUpdate {
                    token: token.as_deref(),
                    revision: &observed.revision,
                },
            )
            .await
            .and_then(CredentialView::validated);
            drop(token);
            if matches!(outcome, Err(Error::Http(401 | 403))) {
                let notice = outcome.as_ref().err().map(read_notice);
                self.finish(outcome, notice);
                return;
            }
            let readback = read_credential(&path).await;
            let notice = write_notice(&outcome, &readback, &observed, configured);
            self.finish(readback, Some(notice));
        });
    }

    pub(super) fn view(self) -> impl IntoView {
        let review_replacement = move |event: SubmitEvent| {
            event.prevent_default();
            if let Some(input) = self.input.get_untracked() {
                self.review(Some(input.value()));
            }
        };
        view! {
            <div id="notify-webhook-bearer">
                {move || self.selection.with(|selection| selection.as_ref().map(|(path, name)| {
                    let path = path.clone();
                    view! {
                        <section class="configuration-panel" aria-labelledby="notify-webhook-bearer-heading">
                            <h3 id="notify-webhook-bearer-heading">{format!("Webhook 凭据 · {name}")}</h3>
                            {move || self.notice.get().map(|message| view! { <p role="status">{message}</p> })}
                            {move || self.step.with(|step| match step {
                                Step::Reading => view! { <p role="status">"正在读取凭据状态…"</p> }.into_any(),
                                Step::Saving => view! { <p role="status">"正在核对、保存并回读凭据状态…"</p> }.into_any(),
                                Step::Unavailable => {
                                    let path = path.clone();
                                    view! {
                                        <button type="button" class="quiet"
                                            on:click=move |_| self.read(path.clone())>"重新读取凭据状态"</button>
                                    }.into_any()
                                }
                                Step::Editing(current) => {
                                    let configured = current.configured;
                                    view! {
                                        <p>{if configured { "已配置 Bearer 凭据" } else { "未配置 Bearer 凭据" }}</p>
                                        <form method="post" class="configuration-toolbar" autocomplete="off"
                                            on:submit=review_replacement>
                                            <label for="notify-webhook-bearer-input">"新 Bearer 凭据"</label>
                                            <input id="notify-webhook-bearer-input" type="password" node_ref=self.input
                                                required maxlength=TOKEN_LIMIT autocomplete="new-password" spellcheck="false"/>
                                            <button type="submit">"核对凭据更新"</button>
                                            {configured.then(|| view! {
                                                <button type="button" class="quiet"
                                                    on:click=move |_| self.review(None)>"核对清除凭据"</button>
                                            })}
                                        </form>
                                    }.into_any()
                                }
                                Step::Reviewing(_, token) => view! {
                                    <p>{if token.is_some() { "为当前停用草稿保存新的 Bearer 凭据。" } else { "清除当前停用草稿的 Bearer 凭据。" }}</p>
                                    <button type="button" on:click=move |_| self.save()>
                                        {if token.is_some() { "确认保存凭据" } else { "确认清除凭据" }}
                                    </button>
                                    <button type="button" class="quiet"
                                        on:click=move |_| self.cancel_review()>"返回编辑"</button>
                                }.into_any(),
                            })}
                            <button type="button" class="quiet" disabled=move || self.busy()
                                on:click=move |_| self.close()>"关闭凭据编辑"</button>
                        </section>
                    }
                }))}
            </div>
        }
    }
}

fn credential_path(key: &str) -> Option<String> {
    valid_item_key(key).then(|| format!("{CHANNELS_PATH}/{key}/webhook-bearer"))
}

fn valid_token(token: &str) -> bool {
    let unpadded = token.trim_end_matches('=');
    token.len() <= TOKEN_LIMIT
        && !unpadded.is_empty()
        && unpadded.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
        })
}

async fn read_credential(path: &str) -> Result<CredentialView, Error> {
    api::get::<CredentialView>(path)
        .await
        .and_then(CredentialView::validated)
}

fn read_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "当前会话无权编辑 Webhook 凭据。",
        Error::Http(404 | 405) => "渠道已移除，或此实例未提供 Webhook 凭据编辑。",
        Error::Http(409) => "此渠道不符合停用静态 HTTPS Webhook 草稿的凭据编辑条件。",
        _ => error.notice(),
    }
}

fn write_notice(
    outcome: &Result<CredentialView, Error>,
    readback: &Result<CredentialView, Error>,
    observed: &CredentialView,
    configured: bool,
) -> &'static str {
    match outcome {
        Ok(receipt)
            if receipt.configured == configured
                && (receipt.configured == observed.configured
                    || receipt.revision != observed.revision)
                && readback.as_ref().ok() == Some(receipt) =>
        {
            if !configured {
                "Webhook 凭据已清除并核对。"
            } else if receipt == observed {
                "Webhook 凭据已核对，草稿未变化。"
            } else {
                "Webhook 凭据已保存并核对。"
            }
        }
        Err(Error::Http(409 | 412)) => "草稿状态已变化或有待投递通知，请重新核对。",
        Err(Error::Http(400 | 413 | 422)) => "服务拒绝了凭据更新，请重新核对。",
        _ => "无法确认保存结果，请重新核对草稿后再编辑。",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const BEFORE: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const AFTER: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA";

    fn response(value: serde_json::Value) -> Result<CredentialView, Error> {
        serde_json::from_value::<CredentialView>(value)
            .map_err(|_| Error::BadResponse)?
            .validated()
    }

    #[test]
    fn credential_settings_require_a_safe_path_and_a_redacted_response() {
        assert_eq!(
            credential_path("draft_1").as_deref(),
            Some("api/notify/channels/draft_1/webhook-bearer")
        );
        for key in ["", "../draft", "draft%2Fother", "batch-delete"] {
            assert_eq!(credential_path(key), None);
        }
        assert!(response(json!({"configured":true,"revision":BEFORE})).is_ok());
        for value in [
            json!({"revision":BEFORE}),
            json!({"configured":"true","revision":BEFORE}),
            json!({"configured":true,"revision":"../draft"}),
            json!({"configured":true,"revision":BEFORE,"token":"private-fixture"}),
        ] {
            assert!(response(value).is_err());
        }
    }

    #[test]
    fn replacement_and_clear_obey_the_token_and_body_contract() {
        let fixture = "fixture_abc.-~+/0==";
        assert!(valid_token(fixture));
        assert!(valid_token(&"x".repeat(TOKEN_LIMIT)));
        assert!(!valid_token(&"x".repeat(TOKEN_LIMIT + 1)));
        for invalid in ["", "=", " Bearer", "a=b", "a\r\nb", "{name}", "中国"] {
            assert!(!valid_token(invalid));
        }
        assert_eq!(
            serde_json::to_value(CredentialUpdate {
                token: Some(fixture),
                revision: BEFORE
            })
            .unwrap(),
            json!({"token":fixture,"revision":BEFORE})
        );
        assert_eq!(
            serde_json::to_value(CredentialUpdate {
                token: None,
                revision: BEFORE
            })
            .unwrap(),
            json!({"token":null,"revision":BEFORE})
        );
        assert!(
            serde_json::to_vec(&CredentialUpdate {
                token: Some(&"/".repeat(TOKEN_LIMIT)),
                revision: BEFORE,
            })
            .unwrap()
            .len()
                <= 4096
        );
    }

    #[test]
    fn success_requires_expected_presence_and_matching_fresh_revision() {
        let before = || response(json!({"configured":false,"revision":BEFORE}));
        let after = || response(json!({"configured":true,"revision":AFTER}));
        let stale = || response(json!({"configured":true,"revision":BEFORE}));
        let observed = before().unwrap();
        let saved = "Webhook 凭据已保存并核对。";
        assert_eq!(write_notice(&after(), &after(), &observed, true), saved);
        assert_ne!(write_notice(&after(), &before(), &observed, true), saved);
        assert_ne!(write_notice(&stale(), &stale(), &observed, true), saved);
        assert_ne!(
            write_notice(&Err(Error::Connection), &after(), &observed, true),
            saved
        );
        let configured = after().unwrap();
        assert_eq!(
            write_notice(&before(), &before(), &configured, false),
            "Webhook 凭据已清除并核对。"
        );
    }
}
