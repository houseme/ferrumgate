use leptos::prelude::*;
use serde::Deserialize;

use super::{Outcome, valid_item_key};
use crate::api::{self, Error};

const MAX_SAMPLE: usize = 20;

#[derive(Deserialize)]
struct Summary {
    key: String,
    count: usize,
    sent: usize,
    pending: usize,
    dropped: usize,
    last: Option<Delivery>,
}

#[derive(Deserialize)]
struct Delivery {
    #[serde(deserialize_with = "api::read_utc_timestamp")]
    at: Option<String>,
    outcome: Outcome,
    attempts: u32,
}

impl Summary {
    fn validate(self, key: &str) -> Result<Self, Error> {
        if self.key != key
            || self.count > MAX_SAMPLE
            || [self.sent, self.pending, self.dropped]
                .into_iter()
                .any(|count| count > self.count)
            || self.sent + self.pending + self.dropped != self.count
            || self.last.is_some() != (self.count != 0)
        {
            return Err(Error::BadResponse);
        }
        if let Some(last) = &self.last {
            let matching_count = match last.outcome {
                Outcome::Sent => self.sent,
                Outcome::Pending => self.pending,
                Outcome::Dropped => self.dropped,
                Outcome::Unknown => 0,
            };
            if last.at.is_none() || matching_count == 0 {
                return Err(Error::BadResponse);
            }
        }
        Ok(self)
    }
}

fn summary_path(key: &str) -> Option<String> {
    valid_item_key(key).then(|| format!("api/notify/channels/{key}/delivery-summary"))
}

#[derive(Clone, Copy)]
pub(super) struct Panel {
    selection: RwSignal<Option<String>>,
    read: Action<String, Result<Summary, Error>>,
}

impl Panel {
    pub(super) fn new() -> Self {
        Self {
            selection: RwSignal::new(None),
            read: Action::new_local(|key: &String| {
                let path = summary_path(key);
                let key = key.clone();
                async move {
                    let path = path.ok_or(Error::BadResponse)?;
                    api::get::<Summary>(&path).await?.validate(&key)
                }
            }),
        }
    }

    pub(super) fn busy(self) -> bool {
        self.read.pending().get()
    }

    pub(super) fn busy_untracked(self) -> bool {
        self.read.pending().get_untracked()
    }

    pub(super) fn close(self) {
        batch(|| {
            self.selection.set(None);
            self.read.value().set(None);
        });
    }

    pub(super) fn open(self, key: String, name: String) {
        if self.busy_untracked() {
            return;
        }
        batch(|| {
            self.selection.set(Some(name));
            self.read.value().set(None);
            self.read.dispatch(key);
        });
    }

    pub(super) fn view(self) -> impl IntoView {
        move || {
            let name = self.selection.get()?;
            Some(view! {
                <section id="notify-delivery-summary" class="configuration-panel"
                    aria-labelledby="notify-delivery-summary-heading">
                    <div class="overview-heading">
                        <h3 id="notify-delivery-summary-heading">{format!("投递摘要 · {name}")}</h3>
                        <button type="button" class="quiet" disabled=move || self.busy()
                            on:click=move |_| {
                                if !self.busy_untracked() {
                                    self.close();
                                }
                            }>"收起投递摘要"</button>
                    </div>
                    {move || {
                        if self.busy() {
                            return status("正在读取投递摘要…");
                        }
                        self.read.value().with(|result| match result {
                            None => ().into_any(),
                            Some(Ok(summary)) if summary.count == 0 => status("暂无常规投递记录。"),
                            Some(Ok(summary)) => summary_details(summary).into_any(),
                            Some(Err(error)) => status(notice(error)),
                        })
                    }}
                </section>
            })
        }
    }
}

fn summary_details(summary: &Summary) -> impl IntoView + use<> {
    let (count, sent, pending, dropped) = (
        summary.count,
        summary.sent,
        summary.pending,
        summary.dropped,
    );
    let last = summary.last.as_ref().and_then(|last| {
        let at = last.at.clone()?;
        Some((at, last.outcome.label(), last.attempts))
    });
    view! {
        <p class="help">"统计最近至多 20 条常规投递记录。"</p>
        <dl class="metrics">
            <div><dt>"样本记录"</dt><dd>{count}</dd></div>
            <div><dt>"已发送"</dt><dd>{sent}</dd></div>
            <div><dt>"待补推记录"</dt><dd>{pending}</dd></div>
            <div><dt>"已丢弃"</dt><dd>{dropped}</dd></div>
            {last.map(|(at, outcome, attempts)| {
                let datetime = at.clone();
                view! {
                    <div><dt>"最后记录时间"</dt><dd><time datetime=datetime>{at}</time></dd></div>
                    <div><dt>"最后记录结果"</dt><dd>{outcome}</dd></div>
                    <div><dt>"最后记录尝试次数"</dt><dd>{attempts}</dd></div>
                }
            })}
        </dl>
    }
}

fn status(message: &'static str) -> AnyView {
    view! { <p class="list-empty" role="status">{message}</p> }.into_any()
}

fn notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "当前会话无权读取投递摘要。",
        Error::Http(404) => "此渠道的投递摘要不可用。",
        _ => error.notice(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_safe_selected_channel_keys_form_request_paths() {
        assert_eq!(
            summary_path("ops-a").as_deref(),
            Some("api/notify/channels/ops-a/delivery-summary")
        );
        for key in ["", "batch-delete", "../ops", "ops?key=a"] {
            assert!(summary_path(key).is_none());
        }
    }

    #[test]
    fn summary_matches_the_selection_and_a_bounded_consistent_sample() {
        let parse = |value| {
            serde_json::from_value::<Summary>(value)
                .unwrap()
                .validate("ops")
        };
        let good = json!({
            "key":"ops","count":3,"sent":1,"pending":2,"dropped":0,
            "last":{"at":"2026-12-03T12:00:00Z","outcome":"pending","attempts":4}
        });
        assert!(parse(good.clone()).is_ok());
        assert!(
            parse(json!({
                "key":"ops","count":0,"sent":0,"pending":0,"dropped":0,"last":null
            }))
            .is_ok()
        );
        for (field, value) in [
            ("key", json!("other")),
            ("count", json!(21)),
            ("sent", json!(usize::MAX)),
            ("pending", json!(1)),
            ("last", serde_json::Value::Null),
            (
                "last",
                json!({"at":"secret", "outcome":"pending","attempts":4}),
            ),
            (
                "last",
                json!({"at":"2026-12-03T12:00:00Z","outcome":"unknown","attempts":4}),
            ),
            (
                "last",
                json!({"at":"2026-12-03T12:00:00Z","outcome":"dropped","attempts":4}),
            ),
        ] {
            let mut bad = good.clone();
            bad[field] = value;
            assert!(matches!(parse(bad), Err(Error::BadResponse)), "{field}");
        }
    }
}
