use leptos::prelude::*;
use serde::Deserialize;

use crate::{
    api::{self, Error},
    list,
};

const MAX_HISTORY: usize = 200;

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Outcome {
    Sent,
    Pending,
    Dropped,
    #[serde(other)]
    Unknown,
}

impl Outcome {
    const FILTERS: [Self; 3] = [Self::Sent, Self::Pending, Self::Dropped];

    fn tag(self) -> &'static str {
        match self {
            Self::Sent => "sent",
            Self::Pending => "pending",
            Self::Dropped => "dropped",
            Self::Unknown => "unknown",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Sent => "已发送",
            Self::Pending => "待补推",
            Self::Dropped => "已丢弃",
            Self::Unknown => "未知",
        }
    }
}

#[derive(Deserialize)]
struct EventType {
    name: String,
}

#[derive(Deserialize)]
struct Entry {
    at: String,
    event: String,
    outcome: Outcome,
}

#[derive(Clone)]
struct Filter {
    event: String,
    outcome: Option<Outcome>,
    limit: usize,
}

fn valid_event(event: &str) -> bool {
    !event.is_empty()
        && event.len() <= 64
        && event
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

impl Filter {
    fn path(&self) -> Option<String> {
        if !(1..=MAX_HISTORY).contains(&self.limit)
            || (!self.event.is_empty() && !valid_event(&self.event))
        {
            return None;
        }
        let mut path = format!("api/notify/history?limit={}", self.limit);
        if !self.event.is_empty() {
            path.push_str("&event=");
            path.push_str(&self.event);
        }
        if let Some(outcome) = self.outcome {
            path.push_str("&outcome=");
            path.push_str(outcome.tag());
        }
        Some(path)
    }
}

fn notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(404) => "通知历史在当前实例不可用。",
        _ => error.notice(),
    }
}

#[component]
pub fn NotifyView() -> impl IntoView {
    let entries = Action::new_local(|filter: &Filter| {
        let path = filter.path();
        let limit = filter.limit;
        async move {
            let path = path.ok_or(Error::BadResponse)?;
            let mut records = api::get::<Vec<Entry>>(&path).await?;
            // The service returns its latest matches in append order.
            records.reverse();
            records.truncate(limit);
            Ok::<_, Error>(records)
        }
    });
    let catalog = Action::new_local(|_: &()| api::get::<Vec<EventType>>("api/notify/event-types"));
    let event = RwSignal::new(String::new());
    let outcome = RwSignal::new(None);
    let limit = RwSignal::new(MAX_HISTORY.to_string());
    let page = RwSignal::new(1);

    catalog.dispatch(());
    entries.dispatch(Filter {
        event: String::new(),
        outcome: None,
        limit: MAX_HISTORY,
    });

    let busy = move || entries.pending().get();
    view! {
        <section class="overview" aria-labelledby="notify-history-heading">
            <div class="overview-heading">
                <h1 id="notify-history-heading">"通知历史"</h1>
            </div>
            <section class="module-panel configuration-panel"
                aria-busy=move || if busy() { "true" } else { "false" }>
                <form class="list-toolbar" role="search" aria-label="筛选通知历史"
                    on:submit=move |submit| {
                        submit.prevent_default();
                        if !entries.pending().get_untracked()
                            && let Ok(limit) = limit.with_untracked(|value| value.parse::<usize>())
                            && (1..=MAX_HISTORY).contains(&limit)
                        {
                            page.set(1);
                            entries.dispatch(Filter {
                                event: event.get_untracked(),
                                outcome: outcome.get_untracked(),
                                limit,
                            });
                        }
                    }>
                    <label for="notify-history-event">"事件"</label>
                    <select id="notify-history-event" disabled=busy
                        on:change=move |input| event.set(event_target_value(&input))>
                        <option value="">"全部"</option>
                        <option value="unknown">"未知事件"</option>
                        {move || catalog.value().with(|result| match result {
                            Some(Ok(events)) => events.iter()
                                .filter(|item| valid_event(&item.name) && item.name != "unknown")
                                .map(|item| view! {
                                    <option value=item.name.clone()>{item.name.clone()}</option>
                                }).collect_view().into_any(),
                            _ => ().into_any(),
                        })}
                    </select>
                    <label for="notify-history-outcome">"结果"</label>
                    <select id="notify-history-outcome" disabled=busy
                        on:change=move |input| {
                            let value = event_target_value(&input);
                            outcome.set(Outcome::FILTERS.into_iter().find(|item| item.tag() == value));
                        }>
                        <option value="">"全部"</option>
                        {Outcome::FILTERS.into_iter().map(|item| view! {
                            <option value=item.tag()>{item.label()}</option>
                        }).collect_view()}
                    </select>
                    <label for="notify-history-limit">"最近记录数"</label>
                    <input id="notify-history-limit" type="number" min="1" max=MAX_HISTORY
                        value=MAX_HISTORY required disabled=busy
                        on:input=move |input| limit.set(event_target_value(&input))/>
                    <button class="quiet" type="submit" disabled=busy>"查询"</button>
                </form>
                {move || catalog.value().with(|result| {
                    matches!(result, Some(Err(_))).then(|| view! {
                        <p class="list-empty" role="status">"事件目录暂不可用。"</p>
                    })
                })}
                {move || {
                    if busy() {
                        view! { <p class="list-empty" role="status">"正在读取通知历史…"</p> }.into_any()
                    } else {
                        entries.value().with(|result| match result {
                            Some(Ok(records)) => history_table(records, page).into_any(),
                            Some(Err(error)) => view! {
                                <p class="list-empty" role="status">{notice(error)}</p>
                            }.into_any(),
                            None => ().into_any(),
                        })
                    }
                }}
            </section>
        </section>
    }
}

fn history_table(records: &[Entry], page: RwSignal<usize>) -> impl IntoView + use<> {
    if records.is_empty() {
        return view! {
            <p class="list-empty" role="status">"暂无匹配的通知记录。"</p>
        }
        .into_any();
    }
    let selected = list::paginate(records, page.get(), list::DEFAULT_PAGE_SIZE);
    let current = selected.number;
    let pages = selected.count;
    let pagination = format!("第 {current} / {pages} 页，共 {} 条", records.len());
    let rows = selected
        .rows
        .iter()
        .map(|entry| {
            let time = entry.at.clone();
            let datetime = time.clone();
            let event = if valid_event(&entry.event) && entry.event != "unknown" {
                entry.event.clone()
            } else {
                "未知事件".to_owned()
            };
            view! {
                <tr>
                    <td><time datetime=datetime>{time}</time></td>
                    <th scope="row">{event}</th>
                    <td>{entry.outcome.label()}</td>
                </tr>
            }
        })
        .collect_view();
    view! {
        <div class="table-scroll">
            <table aria-label="通知历史">
                <thead><tr>
                    <th scope="col">"时间"</th>
                    <th scope="col">"事件"</th>
                    <th scope="col">"结果"</th>
                </tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
        <div class="list-pagination">
            <span role="status">{pagination}</span>
            <button class="quiet" type="button" disabled={current <= 1}
                on:click=move |_| page.set(current.saturating_sub(1))>"上一页"</button>
            <button class="quiet" type="button" disabled={current >= pages}
                on:click=move |_| page.set(current.saturating_add(1))>"下一页"</button>
        </div>
    }
    .into_any()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_filters_are_bounded_and_cannot_add_query_parameters() {
        let mut filter = Filter {
            event: "unknown".into(),
            outcome: Some(Outcome::Pending),
            limit: MAX_HISTORY,
        };
        assert_eq!(
            filter.path().as_deref(),
            Some("api/notify/history?limit=200&event=unknown&outcome=pending")
        );
        for limit in [0, MAX_HISTORY + 1] {
            filter.limit = limit;
            assert!(filter.path().is_none());
        }
        filter.limit = 1;
        filter.event = "upstream.down&outcome=sent".into();
        assert!(filter.path().is_none());
    }
}
