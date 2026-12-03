use leptos::prelude::*;
use serde::Deserialize;

use super::{Outcome, valid_item_key};
use crate::api::{self, Error};

const DEFAULT_SAMPLE: usize = 20;
const SAMPLE_SIZES: [usize; 3] = [5, 10, DEFAULT_SAMPLE];

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Summary {
    key: String,
    sample_limit: Option<usize>,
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
    fn validate(self, key: &str, sample: usize) -> Result<Self, Error> {
        if self.key != key
            || self.sample_limit.unwrap_or(DEFAULT_SAMPLE) != sample
            || self.count > sample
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

fn summary_path(key: &str, sample: usize) -> Option<String> {
    if !valid_item_key(key) || !SAMPLE_SIZES.contains(&sample) {
        return None;
    }
    let path = format!("api/notify/channels/{key}/delivery-summary");
    // Older instances support the default sample without a query or a limit echo.
    Some(if sample == DEFAULT_SAMPLE {
        path
    } else {
        format!("{path}?limit={sample}")
    })
}

#[derive(Clone)]
struct Selection {
    key: String,
    name: String,
    sample: usize,
}

#[derive(Clone, Copy)]
pub(super) struct Panel {
    selection: RwSignal<Option<Selection>>,
    read: Action<(String, usize), Result<Summary, Error>>,
}

impl Panel {
    pub(super) fn new() -> Self {
        Self {
            selection: RwSignal::new(None),
            read: Action::new_local(|(key, sample): &(String, usize)| {
                let sample = *sample;
                let path = summary_path(key, sample);
                let key = key.clone();
                async move {
                    let path = path.ok_or(Error::BadResponse)?;
                    api::get::<Summary>(&path).await?.validate(&key, sample)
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
        self.request(Selection {
            key,
            name,
            sample: DEFAULT_SAMPLE,
        });
    }

    fn request(self, selection: Selection) {
        if self.busy_untracked() {
            return;
        }
        let input = (selection.key.clone(), selection.sample);
        batch(|| {
            self.selection.set(Some(selection));
            self.read.value().set(None);
            self.read.dispatch(input);
        });
    }

    pub(super) fn view(self) -> impl IntoView {
        move || {
            let Selection { name, sample, .. } = self.selection.get()?;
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
                    <div class="list-toolbar">
                        <label for="notify-delivery-sample">"最近常规投递记录"</label>
                        <select id="notify-delivery-sample" disabled=move || self.busy()
                            on:change=move |event| {
                                let Ok(sample) = event_target_value(&event).parse::<usize>() else {
                                    return;
                                };
                                if let Some(mut current) = self.selection.get_untracked()
                                    && current.sample != sample
                                    && SAMPLE_SIZES.contains(&sample)
                                {
                                    current.sample = sample;
                                    self.request(current);
                                }
                            }>
                            {SAMPLE_SIZES.into_iter().map(|size| view! {
                                <option value=size.to_string() selected=size == sample>{format!("最多 {size} 条")}</option>
                            }).collect_view()}
                        </select>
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
            summary_path("ops-a", 20).as_deref(),
            Some("api/notify/channels/ops-a/delivery-summary")
        );
        assert_eq!(
            summary_path("ops-a", 5).as_deref(),
            Some("api/notify/channels/ops-a/delivery-summary?limit=5")
        );
        assert_eq!(
            summary_path("ops-a", 10).as_deref(),
            Some("api/notify/channels/ops-a/delivery-summary?limit=10")
        );
        assert!(summary_path("ops-a", 15).is_none());
        for key in ["", "batch-delete", "../ops", "ops?key=a"] {
            assert!(summary_path(key, 20).is_none());
        }
    }

    #[test]
    fn summary_matches_the_selection_and_a_bounded_consistent_sample() {
        let parse = |value, sample| {
            serde_json::from_value::<Summary>(value)
                .unwrap()
                .validate("ops", sample)
        };
        let good = json!({
            "key":"ops","count":3,"sent":1,"pending":2,"dropped":0,
            "last":{"at":"2026-12-03T12:00:00Z","outcome":"pending","attempts":4}
        });
        assert!(parse(good.clone(), 20).is_ok());
        assert!(
            parse(
                json!({
                    "key":"ops","count":0,"sent":0,"pending":0,"dropped":0,"last":null
                }),
                20
            )
            .is_ok()
        );
        for (field, value) in [
            ("key", json!("other")),
            ("sampleLimit", json!(5)),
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
            assert!(matches!(parse(bad, 20), Err(Error::BadResponse)), "{field}");
        }

        // A response from an older endpoint may happen to have fewer than five
        // rows even when the endpoint ignored the query parameter.
        assert!(parse(good.clone(), 5).is_err());
        let mut explicitly_limited = good;
        explicitly_limited["sampleLimit"] = json!(5);
        assert!(parse(explicitly_limited.clone(), 5).is_ok());
        assert!(parse(explicitly_limited.clone(), 10).is_err());
        explicitly_limited["count"] = json!(6);
        explicitly_limited["sent"] = json!(4);
        assert!(parse(explicitly_limited, 5).is_err());
    }
}
