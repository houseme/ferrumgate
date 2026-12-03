use std::cmp::Reverse;

use leptos::prelude::*;
use serde::{Deserialize, de::IgnoredAny};

use crate::{
    api::{self, Error},
    list,
};

mod channels;
mod delivery_summary;
mod pending;
mod rule_preview;
mod webhook_bearer;
mod webhook_draft;
mod webhook_endpoint;
mod webhook_timeout;
use channels::NotifyChannels;
use rule_preview::{RulePreviewView, preview_path};
use webhook_draft::WebhookDraftView;

const MAX_HISTORY: usize = 200;
const CHANNELS_PATH: &str = "api/notify/channels";
const CHANNEL_LIMIT: usize = 100;

fn valid_item_key(key: &str) -> bool {
    !key.is_empty()
        && key != "batch-delete"
        && key.len() <= 64
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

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
    attempts: Option<u32>,
}

#[derive(Clone, Copy)]
enum HistoryOrder {
    Latest,
    MostAttempts,
    FewestAttempts,
}

impl HistoryOrder {
    fn indices(self, records: &[Entry]) -> Vec<usize> {
        let mut indices: Vec<_> = (0..records.len()).collect();
        match self {
            Self::Latest => {}
            Self::MostAttempts => indices.sort_by_key(|&index| {
                let attempts = records[index].attempts;
                (attempts.is_none(), Reverse(attempts.unwrap_or(0)))
            }),
            Self::FewestAttempts => indices.sort_by_key(|&index| {
                let attempts = records[index].attempts;
                (attempts.is_none(), attempts.unwrap_or(0))
            }),
        }
        indices
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Rule {
    #[serde(default)]
    key: String,
    name: String,
    enable: bool,
    min_level: RuleLevel,
    events: Vec<IgnoredAny>,
    channels: Vec<IgnoredAny>,
}

impl Rule {
    fn label(&self) -> &str {
        let name = self.name.trim();
        if name.is_empty() {
            "未命名规则"
        } else if name.contains(['/', '\\'])
            || name.chars().any(char::is_control)
            || name.chars().count() > 128
        {
            "规则名称不可显示"
        } else {
            name
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum RuleLevel {
    Info,
    Warn,
    Error,
    #[serde(other)]
    Unknown,
}

impl RuleLevel {
    fn label(&self) -> &'static str {
        match self {
            Self::Info => "信息",
            Self::Warn => "警告",
            Self::Error => "错误",
            Self::Unknown => "未知",
        }
    }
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
pub fn NotifyView(administrator: bool) -> impl IntoView {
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
    let preview_events = Memo::new(move |_| {
        catalog.value().with(|value| match value.as_ref() {
            Some(Ok(events)) => events
                .iter()
                .filter(|event| event.name != "unknown" && valid_event(&event.name))
                .take(128)
                .map(|event| event.name.clone())
                .collect::<Vec<_>>(),
            _ => Vec::new(),
        })
    });
    let event = RwSignal::new(String::new());
    let outcome = RwSignal::new(None);
    let limit = RwSignal::new(MAX_HISTORY.to_string());
    let page = RwSignal::new(1);
    let order = RwSignal::new(HistoryOrder::Latest);
    let ordered = Memo::new(move |_| {
        let order = order.get();
        entries.value().with(|result| {
            result
                .as_ref()
                .and_then(|result| result.as_ref().ok())
                .map_or_else(Vec::new, |records| order.indices(records))
        })
    });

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
                <div class="list-toolbar">
                    <label for="notify-history-order">"本地排序"</label>
                    <select id="notify-history-order" disabled=busy on:change=move |event| {
                        let next = match event_target_value(&event).as_str() {
                            "most" => HistoryOrder::MostAttempts,
                            "fewest" => HistoryOrder::FewestAttempts,
                            _ => HistoryOrder::Latest,
                        };
                        batch(|| {
                            order.set(next);
                            page.set(1);
                        });
                    }>
                        <option value="latest">"最新记录在前"</option>
                        <option value="most">"尝试次数最多优先"</option>
                        <option value="fewest">"尝试次数最少优先"</option>
                    </select>
                </div>
                {move || catalog.value().with(|result| {
                    matches!(result, Some(Err(_))).then(|| view! {
                        <p class="list-empty" role="status">"事件目录暂不可用。"</p>
                    })
                })}
                {move || {
                    if busy() {
                        view! { <p class="list-empty" role="status">"正在读取通知历史…"</p> }.into_any()
                    } else {
                        ordered.with(|ordered| entries.value().with(|result| match result {
                            Some(Ok(records)) => history_table(records, ordered, page, order).into_any(),
                            Some(Err(error)) => view! {
                                <p class="list-empty" role="status">{notice(error)}</p>
                            }.into_any(),
                            None => ().into_any(),
                        }))
                    }
                }}
            </section>
            <NotifyRules administrator preview_events/>
            <NotifyChannels administrator/>
            {administrator.then(|| view! { <pending::PendingDeliveries/> <WebhookDraftView/> })}
        </section>
    }
}

#[component]
fn NotifyRules(administrator: bool, preview_events: Memo<Vec<String>>) -> impl IntoView {
    let rules = Action::new_local(|_: &()| async {
        let rules: Vec<Rule> = api::get("api/notify/rules").await?;
        (rules.len() <= 100)
            .then_some(rules)
            .ok_or(Error::BadResponse)
    });
    let page = RwSignal::new(1_usize);
    let selected = RwSignal::new(None::<(String, String)>);
    let preview_pending = RwSignal::new(false);
    let choose = Callback::new(move |key: String| {
        if !administrator || rules.pending().get_untracked() || preview_pending.get_untracked() {
            return;
        }
        let chosen = rules.value().with_untracked(|value| {
            let rules = value.as_ref()?.as_ref().ok()?;
            let mut matching = rules.iter().filter(|rule| rule.key == key);
            let rule = matching.next()?;
            if matching.next().is_some() || !rule.enable {
                return None;
            }
            Some((preview_path(&rule.key)?, rule.label().to_owned()))
        });
        selected.set(chosen);
    });

    view! {
        <section id="notify-rules-panel" class="module-panel configuration-panel"
            aria-labelledby="notify-rules-heading" aria-busy=move || rules.pending().get().to_string()>
            <div class="overview-heading">
                <h2 id="notify-rules-heading">"通知规则"</h2>
                <button type="button" class="quiet" disabled=move || rules.pending().get() || preview_pending.get()
                    on:click=move |_| {
                        if !rules.pending().get_untracked() && !preview_pending.get_untracked() {
                            batch(|| {
                                selected.set(None);
                                page.set(1);
                                rules.dispatch(());
                            });
                        }
                    }>{move || if rules.value().with(Option::is_some) {
                        "刷新通知规则"
                    } else {
                        "读取通知规则"
                    }}</button>
            </div>
            {move || {
                if rules.pending().get() {
                    return view! {
                        <p class="list-empty" role="status">"正在读取通知规则…"</p>
                    }.into_any();
                }
                rules.value().with(|result| match result.as_ref() {
                    None => ().into_any(),
                    Some(Ok(rules)) if rules.is_empty() => view! {
                        <p class="list-empty" role="status">"暂无通知规则。"</p>
                    }.into_any(),
                    Some(Ok(rules)) => rules_table(rules, page, administrator.then_some(choose), preview_pending).into_any(),
                    Some(Err(error)) => {
                        let message = match error {
                            Error::Http(403) => "当前会话无权读取通知规则。",
                            Error::Http(404) => "通知规则在当前实例不可用。",
                            _ => notice(error),
                        };
                        view! { <p class="list-empty" role="status">{message}</p> }.into_any()
                    }
                })
            }}
            <div id="notify-rule-preview">
                {move || selected.with(|selected| selected.as_ref().map(|(path, name)| {
                    view! { <RulePreviewView path=path.clone() name=name.clone()
                        events=preview_events pending=preview_pending/> }
                }))}
            </div>
        </section>
    }
}

fn rules_table(
    rules: &[Rule],
    page: RwSignal<usize>,
    choose: Option<Callback<String>>,
    preview_pending: RwSignal<bool>,
) -> impl IntoView + use<> {
    let selected = list::paginate(rules, page.get(), list::DEFAULT_PAGE_SIZE);
    let current = selected.number;
    let pages = selected.count;
    let summary = format!("第 {current} / {pages} 页，共 {} 条", rules.len());
    let rows = selected
        .rows
        .iter()
        .map(|rule| {
            let name = rule.label().to_owned();
            let enabled = rule.enable;
            let level = rule.min_level.label();
            let event_count = rule.events.len();
            let channel_count = rule.channels.len();
            let key = rule.key.clone();
            let can_preview = enabled && valid_item_key(&key);
            let preview_label = format!("预览规则匹配 · {name}");
            view! {
                <tr>
                    <th scope="row">{name}</th>
                    <td><span class="module-status" class:enabled=enabled>
                        {if enabled { "已启用" } else { "已停用" }}
                    </span></td>
                    <td>{level}</td>
                    <td>{event_count}</td>
                    <td>{channel_count}</td>
                    {choose.map(|choose| view! {
                        <td>
                            {if can_preview {
                                view! {
                                    <button type="button" class="quiet" aria-label=preview_label
                                        aria-controls="notify-rule-preview" disabled=move || preview_pending.get()
                                        on:click=move |_| choose.run(key.clone())>"预览规则匹配"</button>
                                }.into_any()
                            } else {
                                "—".into_any()
                            }}
                        </td>
                    })}
                </tr>
            }
        })
        .collect_view();
    view! {
        <div class="table-scroll">
            <table aria-label="通知规则">
                <thead><tr>
                    <th scope="col">"规则名称"</th><th scope="col">"启用状态"</th>
                    <th scope="col">"最低级别"</th><th scope="col">"事件条件数"</th>
                    <th scope="col">"渠道数"</th>
                    {choose.is_some().then(|| view! { <th scope="col">"匹配预览"</th> })}
                </tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
        <nav class="list-pagination" aria-label="通知规则分页">
            <span role="status">{summary}</span>
            <button class="quiet" type="button" disabled={current <= 1}
                on:click=move |_| page.set(current.saturating_sub(1))>"上一页"</button>
            <button class="quiet" type="button" disabled={current >= pages}
                on:click=move |_| page.set(current.saturating_add(1))>"下一页"</button>
        </nav>
    }
}

fn history_counts(records: &[Entry]) -> [usize; 4] {
    let mut counts = [0; 4];
    for entry in records {
        let index = match entry.outcome {
            Outcome::Sent => 0,
            Outcome::Pending => 1,
            Outcome::Dropped => 2,
            Outcome::Unknown => 3,
        };
        counts[index] += 1;
    }
    counts
}

fn history_table(
    records: &[Entry],
    ordered: &[usize],
    page: RwSignal<usize>,
    order: RwSignal<HistoryOrder>,
) -> impl IntoView + use<> {
    if records.is_empty() {
        return view! {
            <p class="list-empty" role="status">"暂无匹配的通知记录。"</p>
        }
        .into_any();
    }
    let selected = list::paginate(ordered, page.get(), list::DEFAULT_PAGE_SIZE);
    let current = selected.number;
    let pages = selected.count;
    let pagination = format!("第 {current} / {pages} 页，共 {} 条", records.len());
    let [sent, pending, dropped, unknown] = history_counts(records);
    let rows = selected
        .rows
        .iter()
        .map(|&index| {
            let entry = &records[index];
            let time = entry.at.clone();
            let datetime = time.clone();
            let event = if valid_event(&entry.event) && entry.event != "unknown" {
                entry.event.clone()
            } else {
                "未知事件".to_owned()
            };
            let attempts = entry
                .attempts
                .map_or_else(|| "—".to_owned(), |attempts| attempts.to_string());
            view! {
                <tr>
                    <td><time datetime=datetime>{time}</time></td>
                    <th scope="row">{event}</th>
                    <td>{entry.outcome.label()}</td>
                    <td>{attempts}</td>
                </tr>
            }
        })
        .collect_view();
    view! {
        <dl class="metrics" aria-label="本次查询的历史结果">
            <div><dt>"已发送"</dt><dd>{sent}</dd></div>
            <div><dt>"待补推"</dt><dd>{pending}</dd></div>
            <div><dt>"已丢弃"</dt><dd>{dropped}</dd></div>
            {(unknown > 0).then(|| view! { <div><dt>"未知结果"</dt><dd>{unknown}</dd></div> })}
        </dl>
        <div class="table-scroll">
            <table aria-label="通知历史">
                <thead><tr>
                    <th scope="col">"时间"</th>
                    <th scope="col">"事件"</th>
                    <th scope="col">"结果"</th>
                    <th scope="col" aria-sort=move || match order.get() {
                        HistoryOrder::Latest => None,
                        HistoryOrder::MostAttempts => Some("descending"),
                        HistoryOrder::FewestAttempts => Some("ascending"),
                    }>"尝试次数"</th>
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
    fn history_order_keeps_newest_ties_and_places_missing_counts_after_zero() {
        let records = [Some(3), None, Some(0), Some(3), Some(1), None].map(|attempts| Entry {
            at: "2026-12-01T12:00:01Z".into(),
            event: "auth.failed".into(),
            outcome: Outcome::Dropped,
            attempts,
        });
        assert_eq!(HistoryOrder::Latest.indices(&records), [0, 1, 2, 3, 4, 5]);
        assert_eq!(
            HistoryOrder::MostAttempts.indices(&records),
            [0, 3, 4, 2, 1, 5]
        );
        assert_eq!(
            HistoryOrder::FewestAttempts.indices(&records),
            [2, 4, 0, 3, 1, 5]
        );
    }

    #[test]
    fn history_counts_outcomes_and_preserves_absent_and_zero_attempts() {
        let records: Vec<Entry> = serde_json::from_str(
            r#"[
                {"at":"2026-12-01T12:00:01Z","event":"auth.failed","outcome":"pending","attempts":0},
                {"at":"2026-12-01T12:00:02Z","event":"auth.failed","outcome":"sent","attempts":1},
                {"at":"2026-12-01T12:00:03Z","event":"auth.failed","outcome":"dropped","attempts":4,
                    "error":"fixture-private","channel":"fixture-channel","body":"fixture-body"},
                {"at":"2026-12-01T12:00:04Z","event":"auth.failed","outcome":"new","attempts":null},
                {"at":"2026-12-01T12:00:05Z","event":"auth.failed","outcome":"sent"}
            ]"#,
        )
        .unwrap();

        assert_eq!(history_counts(&records), [2, 1, 1, 1]);
        assert_eq!(
            records
                .iter()
                .map(|record| record.attempts)
                .collect::<Vec<_>>(),
            [Some(0), Some(1), Some(4), None, None],
        );
    }

    #[test]
    fn rules_only_keep_display_fields_and_count_references() {
        let mut rule = serde_json::from_value::<Rule>(serde_json::json!({
            "key": "fixture-private-rule", "name": "运维通知", "enable": false,
            "minLevel": "warn", "events": ["ddns.*", "upstream.*"],
            "channels": ["fixture-private-channel"], "template": "private {message}",
            "silence": {"dedupKey": "fixture-private-dedup", "windowMinutes": 5},
        }))
        .unwrap();
        assert_eq!(rule.label(), "运维通知");
        assert!(!rule.enable);
        assert_eq!(rule.min_level.label(), "警告");
        assert_eq!(rule.events.len(), 2);
        assert_eq!(rule.channels.len(), 1);
        rule.name = "https://example.invalid/fixture-private".into();
        assert_eq!(rule.label(), "规则名称不可显示");
    }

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
