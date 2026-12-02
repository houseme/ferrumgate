use leptos::prelude::*;
use serde::{Deserialize, Serialize};
use wasm_bindgen_futures::spawn_local;
use web_sys::SubmitEvent;

use super::{CHANNELS_PATH, valid_item_key};
use crate::api::{self, Error};

const TIMEOUT_MS: std::ops::RangeInclusive<u32> = 250..=10_000;

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TimeoutView {
    #[serde(deserialize_with = "Deserialize::deserialize")]
    timeout_ms: Option<u32>,
    revision: String,
}

impl TimeoutView {
    fn validated(self) -> Result<Self, Error> {
        let revision = self.revision.as_bytes();
        if revision.len() != 43
            || !revision
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
            || self
                .timeout_ms
                .is_some_and(|value| !TIMEOUT_MS.contains(&value))
        {
            return Err(Error::BadResponse);
        }
        Ok(self)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Update<'a> {
    timeout_ms: Option<u32>,
    revision: &'a str,
}

enum Step {
    Unavailable,
    Reading,
    Editing(TimeoutView),
    Reviewing(TimeoutView, Option<u32>),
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
    draft: RwSignal<String>,
    notice: RwSignal<Option<&'static str>>,
}

impl Editor {
    pub(super) fn new() -> Self {
        Self {
            selection: RwSignal::new(None),
            step: RwSignal::new(Step::Unavailable),
            draft: RwSignal::new(String::new()),
            notice: RwSignal::new(None),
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
            batch(|| {
                self.selection.set(None);
                self.step.set(Step::Unavailable);
                self.notice.set(None);
            });
        }
    }

    pub(super) fn open(self, key: String, name: String) {
        if !self.busy_untracked()
            && let Some(path) = timeout_path(&key)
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
            let result = read_timeout(&path).await;
            let notice = result.as_ref().err().map(read_notice);
            self.finish(result, notice);
        });
    }

    fn finish(self, result: Result<TimeoutView, Error>, notice: Option<&'static str>) {
        batch(|| {
            let step = match result {
                Ok(current) => {
                    let _ = self.draft.try_set(
                        current
                            .timeout_ms
                            .map(|value| value.to_string())
                            .unwrap_or_default(),
                    );
                    Step::Editing(current)
                }
                Err(_) => Step::Unavailable,
            };
            let _ = self.step.try_set(step);
            let _ = self.notice.try_set(notice);
        });
    }

    fn review(self, requested: Option<u32>) {
        let Some(current) = self.step.with_untracked(|step| match step {
            Step::Editing(current) => Some(current.clone()),
            _ => None,
        }) else {
            return;
        };
        if current.timeout_ms == requested {
            self.notice.set(Some("超时设置尚未修改。"));
            return;
        }
        self.notice.set(None);
        self.step.set(Step::Reviewing(current, requested));
    }

    fn save(self) {
        let Some((current, requested)) = self.step.with_untracked(|step| match step {
            Step::Reviewing(current, requested) => Some((current.clone(), *requested)),
            _ => None,
        }) else {
            return;
        };
        let Some(path) = self
            .selection
            .with_untracked(|selection| selection.as_ref().map(|(path, _)| path.clone()))
        else {
            return;
        };
        batch(|| {
            self.step.set(Step::Saving);
            self.notice.set(None);
        });
        spawn_local(async move {
            let update = Update {
                timeout_ms: requested,
                revision: &current.revision,
            };
            let outcome = api::put::<TimeoutView>(&path, &update)
                .await
                .and_then(TimeoutView::validated);
            if let Err(Error::Http(status @ (401 | 403 | 404 | 405))) = outcome {
                let error = Error::Http(status);
                self.finish(Err(Error::Http(status)), Some(read_notice(&error)));
                return;
            }
            let readback = read_timeout(&path).await;
            let notice = write_notice(outcome, &readback, requested);
            self.finish(readback, Some(notice));
        });
    }

    pub(super) fn view(self) -> impl IntoView {
        let prepare = move |event: SubmitEvent| {
            event.prevent_default();
            if let Some(value) = self.draft.with_untracked(|draft| parse_timeout(draft)) {
                self.review(Some(value));
            } else {
                self.notice
                    .set(Some("请输入 250 至 10000 之间的整数毫秒数。"));
            }
        };
        view! {
            <div id="notify-webhook-timeout">
                {move || self.selection.with(|selection| selection.as_ref().map(|(path, name)| {
                    let path = path.clone();
                    let title = format!("Webhook 超时 · {name}");
                    view! {
                        <section class="configuration-panel" aria-labelledby="notify-webhook-timeout-heading">
                            <h3 id="notify-webhook-timeout-heading">{title}</h3>
                            {move || self.notice.get().map(|message| view! { <p role="status">{message}</p> })}
                            {move || self.step.with(|step| match step {
                                Step::Reading => view! { <p role="status">"正在读取超时设置…"</p> }.into_any(),
                                Step::Saving => view! { <p role="status">"正在保存并重新读取超时设置…"</p> }.into_any(),
                                Step::Unavailable => {
                                    let path = path.clone();
                                    view! {
                                        <button type="button" class="quiet"
                                            on:click=move |_| self.read(path.clone())>"重新读取超时"</button>
                                    }.into_any()
                                }
                                Step::Editing(current) => {
                                    let saved = timeout_label(current.timeout_ms);
                                    let customized = current.timeout_ms.is_some();
                                    view! {
                                        <p>"当前超时 "{saved}</p>
                                        <form class="configuration-toolbar" on:submit=prepare>
                                            <label for="webhook-timeout-ms">"自定义超时（毫秒）"</label>
                                            <input id="webhook-timeout-ms" type="text" inputmode="numeric"
                                                required maxlength="5" prop:value=move || self.draft.get()
                                                on:input=move |event| {
                                                    self.draft.set(event_target_value(&event));
                                                    self.notice.set(None);
                                                }/>
                                            <button type="submit">"核对超时"</button>
                                            {customized.then(|| view! {
                                                <button type="button" class="quiet"
                                                    on:click=move |_| self.review(None)>"恢复默认超时"</button>
                                            })}
                                        </form>
                                    }.into_any()
                                }
                                Step::Reviewing(current, requested) => {
                                    let current_label = timeout_label(current.timeout_ms);
                                    let requested_label = timeout_label(*requested);
                                    let previous = current.clone();
                                    view! {
                                        <p>"将超时从 "{current_label}" 改为 "{requested_label}"。"</p>
                                        <button type="button" on:click=move |_| self.save()>"确认保存超时"</button>
                                        <button type="button" class="quiet"
                                            on:click=move |_| {
                                                if !self.busy_untracked() {
                                                    self.step.set(Step::Editing(previous.clone()));
                                                }
                                            }>"返回编辑"</button>
                                    }.into_any()
                                }
                            })}
                            <button type="button" class="quiet" disabled=move || self.busy()
                                on:click=move |_| self.close()>"关闭超时编辑"</button>
                        </section>
                    }
                }))}
            </div>
        }
    }
}

fn timeout_path(key: &str) -> Option<String> {
    valid_item_key(key).then(|| format!("{CHANNELS_PATH}/{key}/webhook-timeout"))
}

fn parse_timeout(input: &str) -> Option<u32> {
    if input.len() > 5 || !input.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    input
        .parse()
        .ok()
        .filter(|value| TIMEOUT_MS.contains(value))
}

fn timeout_label(value: Option<u32>) -> String {
    value.map_or_else(
        || "默认（10000 毫秒）".into(),
        |value| format!("{value} 毫秒"),
    )
}

async fn read_timeout(path: &str) -> Result<TimeoutView, Error> {
    api::get::<TimeoutView>(path)
        .await
        .and_then(TimeoutView::validated)
}

fn read_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "当前会话无权编辑 Webhook 超时。",
        Error::Http(404 | 405) => "渠道已移除，或此实例未提供 Webhook 超时编辑。",
        Error::Http(409) => "此渠道不符合停用静态 HTTPS Webhook 草稿的编辑条件。",
        _ => error.notice(),
    }
}

fn write_notice(
    outcome: Result<TimeoutView, Error>,
    readback: &Result<TimeoutView, Error>,
    requested: Option<u32>,
) -> &'static str {
    match outcome {
        Ok(receipt) if receipt.timeout_ms == requested => {
            if readback
                .as_ref()
                .is_ok_and(|current| current.timeout_ms == requested)
            {
                "Webhook 超时已保存并核对。"
            } else {
                "服务已确认保存，请重新读取并核对当前超时。"
            }
        }
        Err(Error::Http(409 | 412)) => "草稿状态已变化，请重新核对和确认。",
        Err(Error::Http(400 | 413 | 422)) => "服务拒绝了超时设置，请重新核对。",
        _ => "无法确认保存结果，请核对重新读取的设置后再编辑。",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const REVISION: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    fn response(value: serde_json::Value) -> Result<TimeoutView, Error> {
        serde_json::from_value::<TimeoutView>(value)
            .map_err(|_| Error::BadResponse)?
            .validated()
    }

    #[test]
    fn timeout_input_and_payload_use_the_backend_contract() {
        assert_eq!(
            timeout_path("draft_1").as_deref(),
            Some("api/notify/channels/draft_1/webhook-timeout")
        );
        for key in ["", "../draft", "draft%2Fother", "batch-delete"] {
            assert_eq!(timeout_path(key), None);
        }
        for (raw, expected) in [
            ("250", Some(250)),
            ("10000", Some(10000)),
            ("4000", Some(4000)),
        ] {
            assert_eq!(parse_timeout(raw), expected);
        }
        for value in [
            "",
            "249",
            "10001",
            "250.0",
            "+250",
            " 250",
            "２５０",
            "000250",
        ] {
            assert_eq!(parse_timeout(value), None, "{value}");
        }
        for value in [Some(250), None] {
            let body = serde_json::to_value(Update {
                timeout_ms: value,
                revision: REVISION,
            })
            .unwrap();
            assert_eq!(body, json!({"timeoutMs":value,"revision":REVISION}));
        }
    }

    #[test]
    fn incomplete_or_incompatible_reads_never_supply_an_update_revision() {
        for invalid in [
            json!({"revision":REVISION}),
            json!({"timeoutMs":null}),
            json!({"timeoutMs":249,"revision":REVISION}),
            json!({"timeoutMs":"250","revision":REVISION}),
            json!({"timeoutMs":250,"revision":"https://fixture.test/secret"}),
        ] {
            assert!(response(invalid).is_err());
        }
        assert!(response(json!({"timeoutMs":null,"revision":REVISION})).is_ok());
    }

    #[test]
    fn save_requires_a_matching_receipt_and_fresh_readback() {
        let current = || response(json!({"timeoutMs":250,"revision":REVISION}));
        assert_eq!(
            write_notice(current(), &current(), Some(250)),
            "Webhook 超时已保存并核对。"
        );
        assert_ne!(
            write_notice(current(), &Err(Error::Connection), Some(250)),
            "Webhook 超时已保存并核对。"
        );
        assert_ne!(
            write_notice(Err(Error::BadResponse), &current(), Some(250)),
            "Webhook 超时已保存并核对。"
        );
        for status in [409, 412] {
            assert_eq!(
                write_notice(Err(Error::Http(status)), &current(), Some(250)),
                "草稿状态已变化，请重新核对和确认。"
            );
        }
    }
}
