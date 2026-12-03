use leptos::{html, prelude::*};
use serde::{Deserialize, Serialize};
use wasm_bindgen_futures::spawn_local;
use web_sys::SubmitEvent;

use super::{
    CHANNELS_PATH, valid_item_key,
    webhook_draft::{DRAFT_BODY_LIMIT, endpoint_input, valid_browser_endpoint},
};
use crate::api::{self, Error};

const MASK: &str = "********";

#[derive(Clone, Deserialize, PartialEq, Eq)]
struct EndpointView {
    url: String,
    revision: String,
}

impl EndpointView {
    fn validated(self) -> Result<Self, Error> {
        if self.url == MASK
            && self.revision.len() == 43
            && self
                .revision
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        {
            Ok(self)
        } else {
            Err(Error::BadResponse)
        }
    }
}

#[derive(Serialize)]
struct EndpointUpdate<'a> {
    url: &'a str,
    revision: &'a str,
}

impl<'a> EndpointUpdate<'a> {
    fn checked(value: &'a str, revision: &'a str) -> Option<Self> {
        let update = Self {
            url: endpoint_input(value)?,
            revision,
        };
        serde_json::to_vec(&update)
            .is_ok_and(|bytes| bytes.len() <= DRAFT_BODY_LIMIT)
            .then_some(update)
    }
}

enum Step {
    Unavailable,
    Reading,
    Editing(EndpointView),
    Reviewing(EndpointView, String),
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
                self.selection.set(None);
                self.step.set(Step::Unavailable);
                self.notice.set(None);
            });
        }
    }

    pub(super) fn open(self, key: String, name: String) {
        if !self.busy_untracked()
            && let Some(path) = endpoint_path(&key)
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
            let result = read_endpoint(&path).await;
            let notice = result.as_ref().err().map(read_notice);
            self.finish(result, notice);
        });
    }

    fn finish(self, result: Result<EndpointView, Error>, notice: Option<&'static str>) {
        batch(|| {
            let _ = self
                .step
                .try_set(result.map_or(Step::Unavailable, Step::Editing));
            let _ = self.notice.try_set(notice);
        });
    }

    fn review(self) {
        let Some(input) = self.input.get_untracked() else {
            return;
        };
        let value = input.value();
        let review = self.step.with_untracked(|step| {
            let Step::Editing(observed) = step else {
                return None;
            };
            let update = EndpointUpdate::checked(&value, &observed.revision)?;
            valid_browser_endpoint(update.url)
                .then(|| Step::Reviewing(observed.clone(), update.url.to_owned()))
        });
        let Some(review) = review else {
            self.notice
                .set(Some("请输入有效的 HTTP 或 HTTPS 地址，并检查提交大小。"));
            return;
        };
        input.set_value("");
        batch(|| {
            self.step.set(review);
            self.notice.set(None);
        });
    }

    fn return_to_input(self) {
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
        let Some((observed, url)) = self
            .step
            .try_update(|step| match std::mem::replace(step, Step::Saving) {
                Step::Reviewing(observed, url) => Some((observed, url)),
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
            let latest = read_endpoint(&path).await;
            if latest.as_ref().ok() != Some(&observed) {
                let notice = latest
                    .as_ref()
                    .err()
                    .map_or("草稿状态已变化，请重新核对和确认。", read_notice);
                self.finish(latest, Some(notice));
                return;
            }
            let outcome = api::put::<EndpointView>(
                &path,
                &EndpointUpdate {
                    url: &url,
                    revision: &observed.revision,
                },
            )
            .await
            .and_then(EndpointView::validated);
            drop(url);
            if let Err(Error::Http(status @ (401 | 403))) = outcome {
                let error = Error::Http(status);
                let notice = read_notice(&error);
                self.finish(Err(error), Some(notice));
                return;
            }
            let readback = read_endpoint(&path).await;
            let notice = write_notice(&outcome, &readback, &observed);
            self.finish(readback, Some(notice));
        });
    }

    pub(super) fn view(self) -> impl IntoView {
        view! {
            <div id="notify-webhook-endpoint">
                {move || self.selection.with(|selection| selection.as_ref().map(|(path, name)| {
                    let path = path.clone();
                    let title = format!("Webhook 地址 · {name}");
                    view! {
                        <section class="configuration-panel" aria-labelledby="notify-webhook-endpoint-heading">
                            <h3 id="notify-webhook-endpoint-heading">{title}</h3>
                            {move || self.notice.get().map(|message| view! { <p role="status">{message}</p> })}
                            {move || self.step.with(|step| match step {
                                Step::Reading => view! { <p role="status">"正在读取停用草稿…"</p> }.into_any(),
                                Step::Saving => view! { <p role="status">"正在核对、保存并回读地址…"</p> }.into_any(),
                                Step::Unavailable => {
                                    let path = path.clone();
                                    view! {
                                        <button type="button" class="quiet"
                                            on:click=move |_| self.read(path.clone())>"重新读取地址"</button>
                                    }.into_any()
                                }
                                Step::Editing(_) => view! {
                                    <p>"当前地址 "{MASK}</p>
                                    <form method="post" class="configuration-toolbar" autocomplete="off"
                                        on:submit=move |event: SubmitEvent| {
                                            event.prevent_default();
                                            self.review();
                                        }>
                                        <label for="notify-webhook-endpoint-input">"新 Webhook 地址"</label>
                                        <input id="notify-webhook-endpoint-input" type="password"
                                            node_ref=self.input required autocomplete="new-password" spellcheck="false"/>
                                        <button type="submit">"核对地址更新"</button>
                                    </form>
                                }.into_any(),
                                Step::Reviewing(_, _) => view! {
                                    <p>"确认仅更新地址。渠道将继续停用，保存时不会投递通知。"</p>
                                    <button type="button" on:click=move |_| self.save()>"确认保存地址"</button>
                                    <button type="button" class="quiet"
                                        on:click=move |_| self.return_to_input()>"重新输入地址"</button>
                                }.into_any(),
                            })}
                            <button type="button" class="quiet" disabled=move || self.busy()
                                on:click=move |_| self.close()>"关闭地址编辑"</button>
                        </section>
                    }
                }))}
            </div>
        }
    }
}

fn endpoint_path(key: &str) -> Option<String> {
    valid_item_key(key).then(|| format!("{CHANNELS_PATH}/{key}/webhook-endpoint"))
}

async fn read_endpoint(path: &str) -> Result<EndpointView, Error> {
    api::get::<EndpointView>(path)
        .await
        .and_then(EndpointView::validated)
}

fn read_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "当前会话无权编辑 Webhook 地址。",
        Error::Http(404 | 405) => "渠道已移除，或此实例未提供 Webhook 地址编辑。",
        Error::Http(409) => "此渠道不符合停用 Webhook 草稿的地址编辑条件。",
        _ => error.notice(),
    }
}

fn write_notice(
    outcome: &Result<EndpointView, Error>,
    readback: &Result<EndpointView, Error>,
    observed: &EndpointView,
) -> &'static str {
    match outcome {
        Ok(receipt) if readback.as_ref().ok() == Some(receipt) => {
            if receipt == observed {
                "Webhook 地址已核对，草稿未变化。"
            } else {
                "Webhook 地址已保存并核对。"
            }
        }
        Err(Error::Http(409 | 412)) => "草稿状态已变化或有待投递通知，请重新核对。",
        Err(Error::Http(400 | 413 | 422)) => "服务拒绝了地址更新，请重新核对。",
        _ => "无法确认保存结果，请重新核对草稿后再编辑。",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const BEFORE: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const AFTER: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA";

    fn response(url: &str, revision: &str) -> Result<EndpointView, Error> {
        serde_json::from_value::<EndpointView>(json!({"url":url,"revision":revision}))
            .map_err(|_| Error::BadResponse)?
            .validated()
    }

    #[test]
    fn only_masked_responses_can_supply_a_revision() {
        assert!(response(MASK, BEFORE).is_ok());
        for (url, revision) in [
            ("https://fixture.test/secret", BEFORE),
            (MASK, "../draft"),
            (MASK, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/"),
        ] {
            assert!(response(url, revision).is_err());
        }
    }

    #[test]
    fn keyed_update_preserves_path_and_query_and_bounds_serialized_body() {
        assert_eq!(
            endpoint_path("draft_1").as_deref(),
            Some("api/notify/channels/draft_1/webhook-endpoint")
        );
        for invalid in ["", "../draft", "draft%2Fother", "batch-delete"] {
            assert_eq!(endpoint_path(invalid), None);
        }
        let url = "https://fixture.test/Exact%2fPath?b=2&a=Check%3d";
        let entered = format!(" {url} ");
        let update = EndpointUpdate::checked(&entered, BEFORE).unwrap();
        assert_eq!(
            serde_json::to_value(update).unwrap(),
            json!({"url": url, "revision": BEFORE})
        );
        assert!(EndpointUpdate::checked("https://fixture.test/a#fragment", BEFORE).is_none());
        let oversized = format!("https://fixture.test/{}", "\"".repeat(DRAFT_BODY_LIMIT / 2));
        assert!(EndpointUpdate::checked(&oversized, BEFORE).is_none());
    }

    #[test]
    fn readback_must_match_the_validated_save_receipt() {
        let observed = response(MASK, BEFORE).unwrap();
        let before = || response(MASK, BEFORE);
        let after = || response(MASK, AFTER);
        let saved = "Webhook 地址已保存并核对。";
        assert_eq!(write_notice(&after(), &after(), &observed), saved);
        assert_ne!(write_notice(&after(), &before(), &observed), saved);
        assert_ne!(
            write_notice(&Err(Error::Connection), &after(), &observed),
            saved
        );
        assert_eq!(
            write_notice(&before(), &before(), &observed),
            "Webhook 地址已核对，草稿未变化。"
        );
    }
}
