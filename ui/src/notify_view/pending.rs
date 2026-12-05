use std::collections::BTreeSet;

use leptos::prelude::*;
use serde::Deserialize;

use super::{CHANNEL_LIMIT, channels::display_label, valid_item_key};
use crate::{
    api::{self, Error},
    list::Pager,
};

const SUMMARY: &str = "api/notify/pending?summary=true";
// Match the dispatcher limit per channel.
const MAX_COUNT: usize = 100;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PendingResponse {
    channels: Vec<Channel>,
    total: usize,
    unconfigured_count: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Channel {
    key: String,
    name: String,
    count: usize,
    #[serde(default, deserialize_with = "api::read_utc_timestamp")]
    next_attempt: Option<String>,
    #[serde(default)]
    retry_delay_seconds: serde_json::Value,
}

struct Snapshot {
    channels: Vec<PendingChannel>,
    total: usize,
    unconfigured_count: Option<u64>,
}

struct PendingChannel {
    key: String,
    name: String,
    count: usize,
    next_attempt: Option<String>,
    retry_delay_seconds: Option<u64>,
}

impl PendingResponse {
    fn project(self) -> Result<Snapshot, Error> {
        if self.channels.len() > CHANNEL_LIMIT {
            return Err(Error::BadResponse);
        }
        let mut keys = BTreeSet::new();
        let mut total = 0;
        let mut channels = Vec::with_capacity(self.channels.len());
        for channel in self.channels {
            if !valid_item_key(&channel.key)
                || !keys.insert(channel.key.clone())
                || !(1..=MAX_COUNT).contains(&channel.count)
            {
                return Err(Error::BadResponse);
            }
            total += channel.count;
            let retry_delay_seconds = channel
                .next_attempt
                .as_ref()
                .and(channel.retry_delay_seconds.as_u64());
            channels.push(PendingChannel {
                key: channel.key,
                name: display_label(channel.name, 128, "未命名渠道"),
                count: channel.count,
                next_attempt: channel.next_attempt,
                retry_delay_seconds,
            });
        }
        if self.total != total {
            return Err(Error::BadResponse);
        }
        Ok(Snapshot {
            channels,
            total,
            unconfigured_count: self.unconfigured_count,
        })
    }
}

fn notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "当前会话无权读取待补推摘要。",
        Error::Http(404) => "当前实例未提供待补推摘要。",
        _ => error.notice(),
    }
}

#[component]
pub(super) fn PendingDeliveries() -> impl IntoView {
    let summary =
        Action::new_local(|_: &()| async { api::get::<PendingResponse>(SUMMARY).await?.project() });
    let page = Pager::new("fg-notify-pending-page-size");
    let busy = move || summary.pending().get();
    view! {
        <section class="module-panel configuration-panel" aria-labelledby="notify-pending-heading"
            aria-busy=move || busy().to_string()>
            <div class="overview-heading">
                <h2 id="notify-pending-heading">"待补推摘要"</h2>
                <button type="button" class="quiet" disabled=busy on:click=move |_| {
                    if !summary.pending().get_untracked() {
                        page.reset();
                        summary.dispatch(());
                    }
                }>{move || if summary.value().with(Option::is_some) { "刷新待补推摘要" } else { "读取待补推摘要" }}</button>
            </div>
            {move || {
                if busy() {
                    return view! { <p class="list-empty" role="status">"正在读取待补推摘要…"</p> }.into_any();
                }
                summary.value().with(|value| match value {
                    None => ().into_any(),
                    Some(Ok(snapshot)) => {
                        let note = snapshot.unconfigured_count.map_or_else(
                            || "未配置渠道待补推数量不可用。".to_owned(),
                            |count| format!("未配置渠道待补推 {count} 条。"),
                        );
                        let configured = if snapshot.channels.is_empty() {
                            view! { <p class="list-empty" role="status">"已配置渠道暂无待补推。"</p> }.into_any()
                        } else {
                            queue_table(snapshot, page, Callback::new(move |()| {
                                summary.dispatch(());
                            })).into_any()
                        };
                        view! {
                            <p class="help" role="status">{note}</p>
                            {configured}
                        }.into_any()
                    }
                    Some(Err(error)) => {
                        view! { <p class="list-empty" role="status">{notice(error)}</p> }.into_any()
                    }
                })
            }}
        </section>
    }
}

fn queue_table(
    snapshot: &Snapshot,
    pager: Pager,
    refreshed: Callback<()>,
) -> impl IntoView + use<> {
    let page = pager.page(&snapshot.channels);
    let total = snapshot.total;
    let controls = pager.controls(
        "待补推渠道分页",
        snapshot.channels.len(),
        page.number,
        page.count,
    );
    let rows = page
        .rows
        .iter()
        .map(|channel| {
            let key = channel.key.clone();
            let name = channel.name.clone();
            let count = channel.count;
            let next_attempt = channel.next_attempt.clone();
            let retry_delay = match channel.retry_delay_seconds {
                Some(0) => "退避已到期".to_owned(),
                Some(seconds) => format!("{seconds} 秒"),
                None => "未提供".to_owned(),
            };
            view! {
                <tr>
                    <th scope="row">{name}</th>
                    <td>{count}</td>
                    <td>{match next_attempt {
                        Some(at) => {
                            let text = at.clone();
                            view! { <time datetime=at>{text}</time> }.into_any()
                        }
                        None => "—".into_any(),
                    }}</td>
                    <td>{retry_delay}</td>
                    <td><DiscardBacklog key=key refreshed=refreshed/></td>
                </tr>
            }
        })
        .collect_view();
    view! {
        <p class="help">{format!("已配置渠道待补推 {total} 条。")}</p>
        <div class="table-scroll">
            <table aria-label="待补推渠道">
                <thead><tr><th scope="col">"渠道"</th><th scope="col">"待补推"</th>
                    <th scope="col">"下次重试（UTC）"</th>
                    <th scope="col">"退避剩余时间（读取时）"</th>
                    <th scope="col">"操作"</th></tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
        {controls}
    }
}

#[derive(Deserialize)]
struct DiscardReview {
    count: usize,
    revision: Option<String>,
}

#[derive(Deserialize)]
struct DiscardReceipt {
    ok: bool,
    cleared: usize,
}

impl DiscardReview {
    fn validate(self) -> Result<Self, Error> {
        match (self.count, self.revision.as_deref()) {
            (0, None) => Ok(self),
            (1..=MAX_COUNT, Some(revision))
                if revision.len() == 43
                    && revision.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')
                    }) =>
            {
                Ok(self)
            }
            _ => Err(Error::BadResponse),
        }
    }
}

#[component]
fn DiscardBacklog(key: String, refreshed: Callback<()>) -> impl IntoView {
    let path = format!("api/notify/pending/channels/{key}");
    let discard_path = format!("{path}/discard");
    let review = Action::new_local(move |_: &()| {
        let path = path.clone();
        async move { api::get::<DiscardReview>(&path).await?.validate() }
    });
    let discard = Action::new_local(move |(revision, count): &(String, usize)| {
        let path = discard_path.clone();
        let payload = serde_json::json!({"revision": revision});
        let expected = *count;
        async move {
            let receipt = api::post::<DiscardReceipt>(&path, &payload).await?;
            if !receipt.ok || receipt.cleared != expected {
                return Err(Error::BadResponse);
            }
            refreshed.run(());
            Ok::<(), Error>(())
        }
    });
    let busy = move || review.pending().get() || discard.pending().get();
    view! {
        <button type="button" class="quiet" disabled=busy on:click=move |_| {
            discard.value().set(None);
            review.dispatch(());
        }>"检查待补推"</button>
        {move || {
            if busy() { return ().into_any(); }
            let failure = discard.value().with(|result| result.as_ref().and_then(|result| result.as_ref().err()).map(|error| match error {
                    Error::Http(409) => "有补推在途，请重新检查。",
                    Error::Http(412) => "队列已变化，请重新检查。",
                    _ => "无法确认放弃结果，请重新检查。",
            }));
            if let Some(message) = failure {
                return view! { <span role="status">{message}</span> }.into_any();
            }
            review.value().with(|result| match result {
                Some(Ok(DiscardReview { count, revision: Some(revision) })) => {
                    let revision = revision.clone();
                    let count = *count;
                    view! {
                    <button type="button" class="quiet" on:click=move |_| {
                        if !discard.pending().get_untracked() { discard.dispatch((revision.clone(), count)); }
                    }>{format!("确认放弃 {count} 条")}</button>
                    <button type="button" class="quiet" on:click=move |_| review.value().set(None)>"取消"</button>
                    }.into_any()
                }
                Some(Ok(_)) => view! { <span role="status">"队列已空"</span> }.into_any(),
                Some(Err(_)) => view! { <span role="status">"无法读取渠道队列"</span> }.into_any(),
                None => ().into_any(),
            })
        }}
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn response(total: usize, channels: Vec<Value>) -> PendingResponse {
        serde_json::from_value(json!({"channels": channels, "total": total})).unwrap()
    }

    #[test]
    fn retry_delay_preserves_zero_and_positive_seconds_with_a_valid_deadline() {
        let read = |deadline: Value, delay: Value| {
            response(
                2,
                vec![json!({"key":"channel_a","name":"运维提醒","count":2,
                    "nextAttempt":deadline,"retryDelaySeconds":delay})],
            )
            .project()
            .unwrap()
        };
        let deadline = json!("2026-12-03T12:34:56Z");
        assert_eq!(
            read(deadline.clone(), json!(0)).channels[0].retry_delay_seconds,
            Some(0)
        );
        assert_eq!(
            read(deadline.clone(), json!(17)).channels[0].retry_delay_seconds,
            Some(17)
        );
        assert_eq!(
            read(deadline.clone(), json!(-1)).channels[0].retry_delay_seconds,
            None
        );
        assert_eq!(
            read(deadline, Value::Null).channels[0].retry_delay_seconds,
            None
        );
        assert_eq!(
            read(json!("2026-12-03T99:34:56Z"), json!(17)).channels[0].retry_delay_seconds,
            None
        );
        assert_eq!(
            read(Value::Null, json!(0)).channels[0].retry_delay_seconds,
            None
        );
    }

    #[test]
    fn summary_projects_only_safe_label_count_and_utc_retry_time() {
        let snapshot = response(
            3,
            vec![
                json!({"key":"channel_a","name":"运维提醒","count":2,
                    "nextAttempt":"2026-12-03T12:34:56Z",
                    "messages":[{"title":"synthetic ignored"}]}),
                json!({"key":"channel_b","name":"https://example.invalid/private","count":1,
                    "nextAttempt":"2026-12-03T99:34:56Z"}),
            ],
        )
        .project()
        .unwrap();
        assert_eq!(snapshot.total, 3);
        assert_eq!(snapshot.channels[0].name, "运维提醒");
        assert_eq!(snapshot.channels[0].count, 2);
        assert_eq!(
            snapshot.channels[0].next_attempt.as_deref(),
            Some("2026-12-03T12:34:56Z")
        );
        assert_eq!(snapshot.channels[1].name, "内容不可显示");
        assert_eq!(snapshot.channels[1].next_attempt, None);
    }

    #[test]
    fn summary_requires_unique_valid_rows_and_consistent_bounded_counts() {
        let row = |key: &str, count: usize| json!({"key":key,"name":"Draft","count":count});
        for payload in [
            response(2, vec![row("duplicate", 1), row("duplicate", 1)]),
            response(1, vec![row("../bad", 1)]),
            response(0, vec![row("valid", 0)]),
            response(MAX_COUNT + 1, vec![row("valid", MAX_COUNT + 1)]),
            response(2, vec![row("valid", 1)]),
            response(CHANNEL_LIMIT + 1, vec![row("valid", 1); CHANNEL_LIMIT + 1]),
        ] {
            assert!(matches!(payload.project(), Err(Error::BadResponse)));
        }
        assert!(response(0, vec![]).project().unwrap().channels.is_empty());
    }

    #[test]
    fn unconfigured_counts_are_separate_from_the_configured_total() {
        let summary = |value| {
            serde_json::from_value::<PendingResponse>(value)
                .unwrap()
                .project()
                .unwrap()
        };
        let legacy = summary(json!({"channels":[],"total":0}));
        assert_eq!(legacy.unconfigured_count, None);
        let empty = summary(json!({"channels":[],"total":0,"unconfiguredCount":0}));
        assert_eq!(empty.unconfigured_count, Some(0));
        let unconfigured = summary(json!({"channels":[],"total":0,"unconfiguredCount":2}));
        assert_eq!(unconfigured.unconfigured_count, Some(2));
        assert_eq!(unconfigured.total, 0);
        assert!(unconfigured.channels.is_empty());
        assert!(
            serde_json::from_value::<PendingResponse>(
                json!({"channels":[],"total":0,"unconfiguredCount":-1})
            )
            .is_err()
        );
    }
}
