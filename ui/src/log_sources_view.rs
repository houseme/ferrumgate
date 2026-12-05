use std::num::NonZeroU64;

use leptos::prelude::*;
use serde::Deserialize;

use crate::{
    api::{self, Error},
    audit_view::valid_date,
};

const SOURCE_LABELS: [(&str, &str); 7] = [
    ("fgate", "管理进程"),
    ("server", "网关运行"),
    ("dir_config", "网关配置"),
    ("fg_core::auth", "身份验证"),
    ("fg_core::cron", "计划任务"),
    ("fg_core::events", "内部事件"),
    ("fg_core::settings", "全局设置"),
];
const SOURCE_RECORD_LIMIT: usize = 25;
const LOGS_HAS_MORE: &str = "x-ferrumgate-logs-has-more";

struct ObservedSources {
    known: [bool; SOURCE_LABELS.len()],
    other: usize,
}

impl ObservedSources {
    fn from_names(sources: Vec<String>) -> Self {
        // Persisted source entries can contain arbitrary strings. Keep
        // only the presence of known sources and the count of other entries.
        let mut result = Self {
            known: [false; SOURCE_LABELS.len()],
            other: 0,
        };
        for source in sources {
            if let Some(index) = SOURCE_LABELS.iter().position(|(id, _)| *id == source) {
                result.known[index] = true;
            } else {
                result.other += 1;
            }
        }
        result
    }

    fn rows(&self) -> impl Iterator<Item = (usize, &'static str)> + '_ {
        SOURCE_LABELS
            .iter()
            .zip(&self.known)
            .enumerate()
            .filter_map(|(index, (&(_, label), &seen))| seen.then_some((index, label)))
    }
}

#[derive(Deserialize)]
struct SourceRecord {
    seq: Option<NonZeroU64>,
    time: String,
    level: SourceLevel,
}

struct SourcePage {
    records: Vec<SourceRecord>,
    has_more: Option<bool>,
}

#[derive(Deserialize)]
struct SourceWindow {
    earliest: Option<String>,
    latest: Option<String>,
}

impl SourceWindow {
    fn label(self) -> Result<String, Error> {
        match (self.earliest, self.latest) {
            (None, None) => Ok("此来源当前没有保留记录。".into()),
            (Some(earliest), Some(latest))
                if source_time_key(&earliest)
                    .zip(source_time_key(&latest))
                    .is_some_and(|(start, end)| start <= end) =>
            {
                Ok(format!("保留日志时间（UTC）：{earliest} 至 {latest}"))
            }
            _ => Err(Error::BadResponse),
        }
    }
}

impl SourcePage {
    fn from_response(
        records: Vec<SourceRecord>,
        has_more: Option<&str>,
        level: Option<SourceLevel>,
        before: Option<NonZeroU64>,
    ) -> Result<Self, Error> {
        let has_more = match has_more {
            Some("true") => Some(true),
            Some("false") => Some(false),
            None => None,
            _ => return Err(Error::BadResponse),
        };
        Ok(Self {
            records: validate_source_records(records, level, before)?,
            has_more,
        })
    }

    fn older_cursor(&self) -> Option<NonZeroU64> {
        if self.has_more == Some(false) {
            return None;
        }
        older_cursor(&self.records)
    }

    fn utc_bounds(&self) -> Option<(&str, &str)> {
        let first = self.records.first()?.time.as_str();
        let mut earliest = (source_time_key(first)?, first);
        let mut latest = earliest;
        for record in &self.records[1..] {
            let time = record.time.as_str();
            let key = source_time_key(time)?;
            if key < earliest.0 {
                earliest = (key, time);
            }
            if key > latest.0 {
                latest = (key, time);
            }
        }
        Some((earliest.1, latest.1))
    }
}

fn source_time_key(value: &str) -> Option<(&str, &str)> {
    let utc = api::utc_timestamp(value)?;
    let time = utc
        .strip_suffix('Z')
        .or_else(|| utc.strip_suffix("+00:00"))?;
    Some(
        time.split_once('.')
            .map_or((time, ""), |(seconds, fraction)| {
                (seconds, fraction.trim_end_matches('0'))
            }),
    )
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum SourceLevel {
    Debug,
    Info,
    Warn,
    Error,
    #[serde(other)]
    Unknown,
}

impl SourceLevel {
    const FILTERS: [Self; 4] = [Self::Debug, Self::Info, Self::Warn, Self::Error];

    fn key(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
            Self::Unknown => "unknown",
        }
    }

    fn from_filter(key: &str) -> Option<Self> {
        Self::FILTERS.into_iter().find(|level| level.key() == key)
    }

    fn label(&self) -> &'static str {
        match self {
            Self::Debug => "调试",
            Self::Info => "信息",
            Self::Warn => "警告",
            Self::Error => "错误",
            Self::Unknown => "未知",
        }
    }
}

fn encoded_source(index: usize) -> Option<String> {
    let (source, _) = SOURCE_LABELS.get(index)?;
    if !source
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b':'))
    {
        return None;
    }
    Some(source.replace(':', "%3A"))
}

#[derive(Clone, Default, PartialEq, Eq)]
struct SourceFilter {
    level: Option<SourceLevel>,
    from: String,
    from_time: String,
    to: String,
    to_time: String,
}

impl SourceFilter {
    fn validation_notice(&self) -> Option<&'static str> {
        if !valid_date(&self.from) || !valid_date(&self.to) {
            Some("请输入有效的 UTC 日期。")
        } else if !valid_minute(&self.from, &self.from_time)
            || !valid_minute(&self.to, &self.to_time)
        {
            Some("请先指定日期，再输入有效的 UTC 时间。")
        } else if !self.from.is_empty()
            && !self.to.is_empty()
            && (self.from.as_str(), bound_minute(&self.from_time, "00:00"))
                > (self.to.as_str(), bound_minute(&self.to_time, "23:59"))
        {
            Some("结束时间必须等于或晚于起始时间。")
        } else {
            None
        }
    }

    fn append_query(&self, path: &mut String) {
        if let Some(level) = self.level {
            path.push_str("&exactLevel=");
            path.push_str(level.key());
        }
        if !self.from.is_empty() {
            path.push_str("&from=");
            path.push_str(&self.from);
            path.push('T');
            path.push_str(bound_minute(&self.from_time, "00:00"));
            path.push_str(":00Z");
        }
        if !self.to.is_empty() {
            path.push_str("&to=");
            path.push_str(&self.to);
            path.push('T');
            path.push_str(bound_minute(&self.to_time, "23:59"));
            path.push_str(":59.999999999Z");
        }
    }

    fn label(&self) -> String {
        let level = self.level.map_or("全部级别", |level| level.label());
        let from = date_label(&self.from, &self.from_time);
        let to = date_label(&self.to, &self.to_time);
        let inclusive = if self.to_time.is_empty() {
            "（UTC）"
        } else {
            "（UTC，含结束分钟）"
        };
        match (from.as_ref(), to.as_ref()) {
            ("", "") => level.to_owned(),
            ("", to) => format!("{level}，截至 {to}{inclusive}"),
            (from, "") => format!("{level}，自 {from} 起（UTC）"),
            (from, to) => format!("{level}，{from} 至 {to}{inclusive}"),
        }
    }
}

fn valid_minute(date: &str, time: &str) -> bool {
    if time.is_empty() {
        return true;
    }
    let bytes = time.as_bytes();
    !date.is_empty()
        && matches!(
            bytes,
            [b'0'..=b'2', b'0'..=b'9', b':', b'0'..=b'5', b'0'..=b'9']
        )
        && bytes[..2] < b"24"[..]
}

fn bound_minute<'a>(time: &'a str, default: &'a str) -> &'a str {
    if time.is_empty() { default } else { time }
}

fn date_label<'a>(date: &'a str, time: &str) -> std::borrow::Cow<'a, str> {
    if time.is_empty() {
        date.into()
    } else {
        format!("{date} {time}").into()
    }
}

#[derive(Clone)]
struct SourceQuery {
    index: usize,
    filter: SourceFilter,
    before: Option<NonZeroU64>,
}

fn source_records_path(
    index: usize,
    filter: &SourceFilter,
    before: Option<NonZeroU64>,
) -> Option<String> {
    if filter.validation_notice().is_some() {
        return None;
    }
    let source = encoded_source(index)?;
    let mut path = format!("api/logs?source={source}&limit={SOURCE_RECORD_LIMIT}");
    filter.append_query(&mut path);
    if let Some(before) = before {
        path.push_str("&before=");
        path.push_str(&before.to_string());
    }
    Some(path)
}

fn export_paths(index: usize, filter: &SourceFilter) -> Option<[(&'static str, String); 2]> {
    if filter.level == Some(SourceLevel::Unknown) || filter.validation_notice().is_some() {
        return None;
    }
    let source = encoded_source(index)?;
    let mut query = format!("api/logs/export?source={source}");
    filter.append_query(&mut query);
    Some([
        ("CSV", format!("{query}&format=csv")),
        ("JSONL", format!("{query}&format=jsonl")),
    ])
}

fn export_links(index: usize, filter: &SourceFilter) -> Option<impl IntoView + use<>> {
    let window = web_sys::window()?;
    let base = window.document()?.base_uri().ok()??;
    let origin = window.location().origin().ok()?;
    let links = export_paths(index, filter)?
        .into_iter()
        .filter_map(|(format, path)| {
            let url = web_sys::Url::new_with_base(&path, &base).ok()?;
            (matches!(url.protocol().as_str(), "http:" | "https:")
                && url.origin() == origin
                && url.username().is_empty()
                && url.password().is_empty())
            .then(|| {
                view! {
                    <a href=url.href() target="_blank" rel="noopener noreferrer">{format}</a>
                }
            })
        })
        .collect_view();
    let title = format!("导出此来源的保留日志（{}）", filter.label());
    (!links.is_empty()).then(|| {
        view! {
            <div class="list-toolbar">
                <span>{title}</span>
                {links}
            </div>
        }
    })
}

fn older_cursor(records: &[SourceRecord]) -> Option<NonZeroU64> {
    let first = records.first()?.seq?;
    let mut previous = first;
    for record in &records[1..] {
        let seq = record.seq.filter(|seq| *seq > previous)?;
        previous = seq;
    }
    Some(first)
}

fn validate_source_records(
    records: Vec<SourceRecord>,
    level: Option<SourceLevel>,
    before: Option<NonZeroU64>,
) -> Result<Vec<SourceRecord>, Error> {
    if records.len() > SOURCE_RECORD_LIMIT
        || before.is_some_and(|cursor| {
            !records.is_empty()
                && (older_cursor(&records).is_none()
                    || records
                        .last()
                        .and_then(|record| record.seq)
                        .is_none_or(|seq| seq >= cursor))
        })
        || records.iter().any(|record| {
            let time = record.time.as_bytes();
            level.is_some_and(|level| level != record.level)
                || !(20..=35).contains(&time.len())
                || time[10] != b'T'
                || !time
                    .iter()
                    .all(|byte| byte.is_ascii_digit() || b"-T:.+Z".contains(byte))
        })
    {
        return Err(Error::BadResponse);
    }
    Ok(records)
}

fn finish_source_read(
    snapshot: RwSignal<Option<SourcePage>>,
    result: Result<SourcePage, Error>,
) -> Result<(), Error> {
    match result {
        Ok(records) => {
            let _ = snapshot.try_set(Some(records));
            Ok(())
        }
        Err(error) => {
            if !matches!(error, Error::Connection | Error::Http(429 | 500..=599)) {
                let _ = snapshot.try_set(None);
            }
            Err(error)
        }
    }
}

fn notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "当前会话无日志读取权限。",
        Error::Http(404) => "此实例未提供系统日志接口。",
        Error::Http(503) => "系统日志读取繁忙，请稍后重试。",
        _ => error.notice(),
    }
}

#[component]
pub fn LogSourcesView(administrator: bool) -> impl IntoView {
    let sources = Action::new_local(|_: &()| async {
        api::get::<Vec<String>>("api/logs/sources")
            .await
            .map(ObservedSources::from_names)
    });
    let selected = RwSignal::new(None::<usize>);
    let filter = RwSignal::new(SourceFilter::default());
    let applied = RwSignal::new(SourceFilter::default());
    let validation = RwSignal::new(None::<&'static str>);
    let snapshot = RwSignal::new(None::<SourcePage>);
    let records = Action::new_local(move |query: &SourceQuery| {
        let path = source_records_path(query.index, &query.filter, query.before);
        let before = query.before;
        let level = query.filter.level;
        async move {
            let result = match path {
                Some(path) => api::get_with_header(&path, LOGS_HAS_MORE).await.and_then(
                    |(records, has_more)| {
                        SourcePage::from_response(records, has_more.as_deref(), level, before)
                    },
                ),
                None => Err(Error::BadResponse),
            };
            batch(|| {
                let result = finish_source_read(snapshot, result);
                if let Err(Error::Http(code @ (401 | 403))) = &result {
                    let _ = sources.value().try_set(Some(Err(Error::Http(*code))));
                    let _ = selected.try_set(None);
                    let _ = filter.try_set(SourceFilter::default());
                    let _ = applied.try_set(SourceFilter::default());
                    let _ = validation.try_set(None);
                }
                result
            })
        }
    });
    let window = Action::new_local(move |index: &usize| {
        let path = encoded_source(*index).map(|source| format!("api/logs/window?source={source}"));
        async move {
            let result = match path {
                Some(path) => api::get::<SourceWindow>(&path)
                    .await
                    .and_then(SourceWindow::label),
                None => Err(Error::BadResponse),
            };
            if let Err(Error::Http(code @ (401 | 403))) = &result {
                batch(|| {
                    let _ = sources.value().try_set(Some(Err(Error::Http(*code))));
                    let _ = selected.try_set(None);
                    let _ = snapshot.try_set(None);
                });
            }
            result
        }
    });
    let busy = Memo::new(move |_| {
        sources.pending().get() || records.pending().get() || window.pending().get()
    });
    let stale = Memo::new(move |_| {
        records.pending().get()
            || records
                .value()
                .with(|result| matches!(result, Some(Err(_))))
    });
    let current_filter = Memo::new(move |_| filter.with(|value| applied.with(|old| value == old)));
    let before =
        Memo::new(move |_| snapshot.with(|page| page.as_ref().and_then(SourcePage::older_cursor)));
    let open = move |index: usize| {
        if !administrator || busy.get_untracked() || !sources.value().with_untracked(|result| {
            matches!(result, Some(Ok(sources)) if sources.known.get(index) == Some(&true))
        }) {
            return;
        }
        batch(|| {
            if selected.get_untracked() != Some(index) {
                selected.set(Some(index));
                filter.set(SourceFilter::default());
                snapshot.set(None);
                window.value().set(None);
            }
            let next_filter = filter.get_untracked();
            let notice = next_filter.validation_notice();
            validation.set(notice);
            if notice.is_some() {
                return;
            }
            if applied.with_untracked(|old| *old != next_filter) {
                applied.set(next_filter.clone());
                snapshot.set(None);
            }
            records.value().set(None);
            records.dispatch(SourceQuery {
                index,
                filter: next_filter,
                before: None,
            });
        });
    };

    view! {
        <section class="module-panel log-sources-view" aria-labelledby="log-sources-heading">
            <div class="overview-heading">
                <h2 id="log-sources-heading">"日志来源"</h2>
                <button type="button" class="quiet" disabled=move || busy.get()
                    on:click=move |_| {
                        if !busy.get_untracked() {
                            batch(|| {
                                selected.set(None);
                                filter.set(SourceFilter::default());
                                applied.set(SourceFilter::default());
                                validation.set(None);
                                snapshot.set(None);
                                records.value().set(None);
                                window.value().set(None);
                                sources.dispatch(());
                            });
                        }
                    }>
                    {move || if sources.value().with(Option::is_some) {
                        "刷新日志来源"
                    } else {
                        "查看日志来源"
                    }}
                </button>
            </div>
            {move || {
                if sources.pending().get() {
                    return status("正在读取日志来源…").into_any();
                }
                sources.value().with(|result| match result.as_ref() {
                    None => ().into_any(),
                    Some(Err(error)) => status(notice(error)).into_any(),
                    Some(Ok(sources)) => source_table(sources, administrator, busy, open),
                })
            }}
            {administrator.then(|| view! {
                <div id="log-source-records" aria-live="polite">
                    {move || selected.get().and_then(|index| SOURCE_LABELS.get(index).map(|&(_, label)| (index, label))).map(|(index, label)| view! {
                        <h3>{format!("保留记录 · {label}")}</h3>
                        <button type="button" class="quiet" disabled=move || busy.get()
                            on:click=move |_| {
                                if !busy.get_untracked() && selected.get_untracked() == Some(index) {
                                    window.value().set(None);
                                    window.dispatch(index);
                                }
                            }>
                            "查看保留时间范围"
                        </button>
                        {move || {
                            if window.pending().get() {
                                return status("正在核对保留时间范围…").into_any();
                            }
                            window.value().with(|result| match result.as_ref() {
                                Some(Ok(label)) => view! { <p class="help" role="status">{label.clone()}</p> }.into_any(),
                                Some(Err(error)) => status(notice(error)).into_any(),
                                None => ().into_any(),
                            })
                        }}
                        <div class="list-toolbar">
                            <label for="log-source-level">"日志级别"</label>
                            <select id="log-source-level" prop:value=move || filter.with(|filter| filter.level.map_or("", SourceLevel::key))
                                disabled=move || busy.get()
                                on:change=move |event| {
                                    let value = event_target::<web_sys::HtmlSelectElement>(&event).value();
                                    filter.update(|filter| filter.level = SourceLevel::from_filter(&value));
                                    validation.set(None);
                                }>
                                <option value="">"全部级别"</option>
                                {SourceLevel::FILTERS.into_iter().map(|level| view! {
                                    <option value=level.key()>{level.label()}</option>
                                }).collect_view()}
                            </select>
                            <label for="log-source-from">"起始日期（UTC）"</label>
                            <input id="log-source-from" type="date" min="0001-01-01" max="9999-12-31"
                                prop:value=move || filter.with(|filter| filter.from.clone())
                                disabled=move || busy.get()
                                on:input=move |event| {
                                    filter.update(|filter| {
                                        filter.from = event_target_value(&event);
                                        if filter.from.is_empty() {
                                            filter.from_time.clear();
                                        }
                                    });
                                    validation.set(None);
                                }/>
                            <label for="log-source-from-time">"起始时间（UTC）"</label>
                            <input id="log-source-from-time" type="time" step="60"
                                prop:value=move || filter.with(|filter| filter.from_time.clone())
                                disabled=move || busy.get() || filter.with(|filter| filter.from.is_empty())
                                on:input=move |event| {
                                    filter.update(|filter| filter.from_time = event_target_value(&event));
                                    validation.set(None);
                                }/>
                            <label for="log-source-to">"结束日期（UTC）"</label>
                            <input id="log-source-to" type="date" min="0001-01-01" max="9999-12-31"
                                prop:value=move || filter.with(|filter| filter.to.clone())
                                disabled=move || busy.get()
                                on:input=move |event| {
                                    filter.update(|filter| {
                                        filter.to = event_target_value(&event);
                                        if filter.to.is_empty() {
                                            filter.to_time.clear();
                                        }
                                    });
                                    validation.set(None);
                                }/>
                            <label for="log-source-to-time">"结束时间（UTC，含该分钟）"</label>
                            <input id="log-source-to-time" type="time" step="60"
                                prop:value=move || filter.with(|filter| filter.to_time.clone())
                                disabled=move || busy.get() || filter.with(|filter| filter.to.is_empty())
                                on:input=move |event| {
                                    filter.update(|filter| filter.to_time = event_target_value(&event));
                                    validation.set(None);
                                }/>
                            <button id="log-source-read" type="button" class="quiet"
                                disabled=move || busy.get() on:click=move |_| open(index)>
                                "读取所选条件"
                            </button>
                            {move || before.get().map(|cursor| view! {
                                <button id="log-source-older" type="button" class="quiet"
                                    disabled=move || busy.get() || stale.get()
                                        || !current_filter.get()
                                    on:click=move |_| {
                                        if !busy.get_untracked() && !stale.get_untracked()
                                            && current_filter.get_untracked()
                                            && selected.get_untracked() == Some(index)
                                            && before.get_untracked() == Some(cursor)
                                        {
                                            records.dispatch(SourceQuery {
                                                index, filter: applied.get_untracked(), before: Some(cursor),
                                            });
                                        }
                                    }>
                                    "读取更早记录"
                                </button>
                            })}
                        </div>
                        {move || validation.get().map(status)}
                        {move || {
                            let message = if records.pending().get() {
                                Some("正在读取所选来源的保留记录…")
                            } else {
                                records.value().with(|result| result.as_ref().and_then(|result| result.as_ref().err()).map(notice))
                            };
                            let has_snapshot = snapshot.with(Option::is_some);
                            message.map(|message| view! {
                                <p class="help" role="status">{message}
                                    {has_snapshot.then_some(" 当前显示上次成功读取的记录。")}
                                </p>
                            })
                        }}
                        {move || {
                            snapshot.with(|page| page.as_ref().map(|page| {
                                applied.with(|filter| source_record_table(page, filter, stale))
                            }))
                        }}
                        {move || {
                            (!busy.get() && !stale.get() && snapshot.with(Option::is_some)
                                && current_filter.get())
                                .then(|| applied.with(|filter| export_links(index, filter)))
                                .flatten()
                        }}
                    })}
                </div>
            })}
        </section>
    }
}

fn source_table(
    sources: &ObservedSources,
    administrator: bool,
    busy: Memo<bool>,
    open: impl Fn(usize) + Copy + 'static,
) -> AnyView {
    let mut observed = sources.rows().peekable();
    if observed.peek().is_none() && sources.other == 0 {
        return status("暂无已观测的日志来源。").into_any();
    }
    let rows = observed
        .map(|(index, label)| {
            let button_label = format!("查看最近记录 · {label}");
            view! {
                <tr>
                    <th scope="row">{label}</th><td>"1"</td>
                    {administrator.then(|| view! {
                        <td><button type="button" class="quiet" aria-label=button_label
                            aria-controls="log-source-records" disabled=move || busy.get()
                            on:click=move |_| open(index)>"查看最近记录"</button></td>
                    })}
                </tr>
            }
        })
        .collect_view();
    let other = sources.other;
    view! {
        <div class="table-scroll">
            <table aria-label="已观测的日志来源">
                <thead><tr><th scope="col">"来源"</th><th scope="col">"已观测来源数"</th>
                    {administrator.then(|| view! { <th scope="col">"最近记录"</th> })}
                </tr></thead>
                <tbody>
                    {rows}
                    {(other > 0).then(|| view! {
                        <tr><th scope="row">"其他来源"</th><td>{other}</td>
                            {administrator.then(|| view! { <td>"—"</td> })}
                        </tr>
                    })}
                </tbody>
            </table>
        </div>
    }
    .into_any()
}

fn source_record_table(page: &SourcePage, filter: &SourceFilter, stale: Memo<bool>) -> AnyView {
    let rows = page.records.iter().rev().map(|record| {
        let time = record.time.clone();
        let datetime = time.clone();
        view! { <tr><td><time datetime=datetime>{time}</time></td><td>{record.level.label()}</td></tr> }
    }).collect_view();
    let count = rows.len();
    let label = filter.label();
    let at_end = page.has_more == Some(false);
    let utc_bounds = page.utc_bounds().map(|(first, last)| {
        let first_label = first.to_owned();
        let first_datetime = first_label.clone();
        let last_label = last.to_owned();
        let last_datetime = last_label.clone();
        view! {
            <p class="help">
                {move || if stale.get() { "上次读取的本页时间范围（UTC）" } else { "本页时间范围（UTC）" }}
                " "
                <time datetime=first_datetime>{first_label}</time>
                " 至 "
                <time datetime=last_datetime>{last_label}</time>
            </p>
        }
    });
    let summary = move || {
        let read = if stale.get() {
            "上次读取"
        } else {
            "本次读取"
        };
        let end = if at_end && !stale.get() {
            "已到此条件下的保留记录边界。"
        } else {
            ""
        };
        format!("{read}（{label}）{count} 条，单次最多 {SOURCE_RECORD_LIMIT} 条。{end}")
    };
    view! {
        <p class="help" role="status">
            {summary}
        </p>
        {utc_bounds}
        {(count > 0).then(|| view! {
            <div class="table-scroll">
                <table class="system-log-table" aria-label="所选来源的保留日志记录">
                    <thead><tr><th scope="col">"时间"</th><th scope="col">"级别"</th></tr></thead>
                    <tbody>{rows}</tbody>
                </table>
            </div>
        })}
    }
    .into_any()
}

fn status(message: &'static str) -> impl IntoView {
    view! { <p class="help" role="status">{message}</p> }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retained_source_window_requires_a_pair_of_ordered_utc_times() {
        let bounds = |earliest: Option<&str>, latest: Option<&str>| SourceWindow {
            earliest: earliest.map(str::to_owned),
            latest: latest.map(str::to_owned),
        };
        let start = "2026-12-01T00:00:00.000000001Z";
        let end = "2026-12-01T00:00:00.1+00:00";
        assert!(
            bounds(Some(start), Some(end))
                .label()
                .unwrap()
                .contains(start)
        );
        assert!(bounds(None, None).label().is_ok());
        for invalid in [
            bounds(Some(end), Some(start)),
            bounds(Some(start), None),
            bounds(Some("2026-12-01T00:00:00+01:00"), Some(end)),
        ] {
            assert!(matches!(invalid.label(), Err(Error::BadResponse)));
        }
    }

    #[test]
    fn export_paths_use_the_fixed_source_and_only_selectable_exact_levels() {
        let index = SOURCE_LABELS
            .iter()
            .position(|(id, _)| *id == "fg_core::cron")
            .unwrap();
        let [csv, jsonl] = export_paths(index, &SourceFilter::default()).unwrap();
        assert_eq!(
            csv,
            (
                "CSV",
                "api/logs/export?source=fg_core%3A%3Acron&format=csv".into()
            )
        );
        assert_eq!(
            jsonl,
            (
                "JSONL",
                "api/logs/export?source=fg_core%3A%3Acron&format=jsonl".into()
            )
        );
        let mut filter = SourceFilter {
            level: Some(SourceLevel::Warn),
            ..Default::default()
        };
        let [csv, jsonl] = export_paths(index, &filter).unwrap();
        assert_eq!(
            csv.1,
            "api/logs/export?source=fg_core%3A%3Acron&exactLevel=warn&format=csv"
        );
        assert_eq!(
            jsonl.1,
            "api/logs/export?source=fg_core%3A%3Acron&exactLevel=warn&format=jsonl"
        );
        filter.level = Some(SourceLevel::Unknown);
        assert!(export_paths(index, &filter).is_none());
        assert!(export_paths(SOURCE_LABELS.len(), &SourceFilter::default()).is_none());
    }

    #[test]
    fn utc_window_is_shared_by_first_page_older_pages_and_exports() {
        let filter = SourceFilter {
            level: Some(SourceLevel::Warn),
            from: "2024-02-29".into(),
            to: "2024-02-29".into(),
            ..Default::default()
        };
        let query = "source=fgate&exactLevel=warn&from=2024-02-29T00:00:00Z&to=2024-02-29T23:59:59.999999999Z";
        assert_eq!(
            source_records_path(0, &filter, None).unwrap(),
            query.replace("source=fgate", "api/logs?source=fgate&limit=25")
        );
        assert_eq!(
            source_records_path(0, &filter, NonZeroU64::new(42)).unwrap(),
            format!(
                "{}&before=42",
                query.replace("source=fgate", "api/logs?source=fgate&limit=25")
            )
        );
        let [csv, jsonl] = export_paths(0, &filter).unwrap();
        assert_eq!(csv.1, format!("api/logs/export?{query}&format=csv"));
        assert_eq!(jsonl.1, format!("api/logs/export?{query}&format=jsonl"));

        let mut draft = filter.clone();
        draft.from.clear();
        assert!(draft != filter);
        assert_eq!(
            source_records_path(0, &draft, None).as_deref(),
            Some(
                "api/logs?source=fgate&limit=25&exactLevel=warn&to=2024-02-29T23:59:59.999999999Z"
            )
        );
        draft.from = "2024-02-29".into();
        draft.to.clear();
        assert_eq!(
            source_records_path(0, &draft, None).as_deref(),
            Some("api/logs?source=fgate&limit=25&exactLevel=warn&from=2024-02-29T00:00:00Z")
        );
    }

    #[test]
    fn minute_bounds_are_inclusive_and_shared_by_queries_paging_and_exports() {
        let filter = SourceFilter {
            from: "2024-02-29".into(),
            from_time: "07:09".into(),
            to: "2024-02-29".into(),
            to_time: "07:09".into(),
            ..Default::default()
        };
        let bounds = "&from=2024-02-29T07:09:00Z&to=2024-02-29T07:09:59.999999999Z";
        assert_eq!(
            source_records_path(0, &filter, None).unwrap(),
            format!("api/logs?source=fgate&limit=25{bounds}")
        );
        assert_eq!(
            source_records_path(0, &filter, NonZeroU64::new(42)).unwrap(),
            format!("api/logs?source=fgate&limit=25{bounds}&before=42")
        );
        let [csv, jsonl] = export_paths(0, &filter).unwrap();
        assert_eq!(
            csv.1,
            format!("api/logs/export?source=fgate{bounds}&format=csv")
        );
        assert_eq!(
            jsonl.1,
            format!("api/logs/export?source=fgate{bounds}&format=jsonl")
        );
        assert!(filter.label().contains("含结束分钟"));
    }

    #[test]
    fn minute_bounds_reject_orphan_malformed_and_reversed_input() {
        for (from, from_time, to, to_time) in [
            ("", "07:09", "", ""),
            ("", "", "", "07:09"),
            ("2024-02-29", "24:00", "", ""),
            ("2024-02-29", "07:60", "", ""),
            ("2024-02-29", "07:09:00", "", ""),
            ("2024-02-29", "07:09&x=1", "", ""),
            ("2024-02-29", "07:10", "2024-02-29", "07:09"),
        ] {
            let filter = SourceFilter {
                from: from.into(),
                from_time: from_time.into(),
                to: to.into(),
                to_time: to_time.into(),
                ..Default::default()
            };
            assert!(source_records_path(0, &filter, None).is_none());
            assert!(export_paths(0, &filter).is_none());
        }
    }

    #[test]
    fn impossible_reversed_or_untrusted_dates_cannot_build_a_query() {
        for (from, to) in [
            ("2025-02-29", ""),
            ("", "2024-02-30"),
            ("2024-03-01", "2024-02-29"),
            ("2024-02-29&limit=999", ""),
            ("", "2024-02-29T05:00:00Z"),
        ] {
            let filter = SourceFilter {
                from: from.into(),
                to: to.into(),
                ..Default::default()
            };
            assert!(filter.validation_notice().is_some());
            assert!(source_records_path(0, &filter, None).is_none());
            assert!(export_paths(0, &filter).is_none());
        }
    }

    #[test]
    fn repeated_reads_keep_a_valid_snapshot_only_on_transient_errors() {
        let sample = |time: &str, has_more| SourcePage {
            records: vec![SourceRecord {
                seq: NonZeroU64::new(12),
                time: time.into(),
                level: SourceLevel::Warn,
            }],
            has_more,
        };
        Owner::new().with(|| {
            let snapshot = RwSignal::new(Some(sample("2026-12-01T12:34:51Z", Some(true))));
            for error in [Error::Connection, Error::Http(429), Error::Http(503)] {
                assert!(finish_source_read(snapshot, Err(error)).is_err());
                assert!(snapshot.with_untracked(|page| {
                    page.as_ref().is_some_and(|page| {
                        page.records[0].time == "2026-12-01T12:34:51Z"
                            && page.has_more == Some(true)
                    })
                }));
            }
            assert!(
                finish_source_read(snapshot, Ok(sample("2026-12-01T12:34:52Z", Some(false))))
                    .is_ok()
            );
            assert!(snapshot.with_untracked(|page| {
                page.as_ref().is_some_and(|page| {
                    page.records[0].time == "2026-12-01T12:34:52Z" && page.has_more == Some(false)
                })
            }));
            for error in [
                Error::Http(401),
                Error::Http(403),
                Error::Http(404),
                Error::BadResponse,
            ] {
                snapshot.set(Some(sample("2026-12-01T12:34:51Z", Some(true))));
                assert!(finish_source_read(snapshot, Err(error)).is_err());
                assert!(snapshot.with_untracked(Option::is_none));
            }
        });
    }

    #[test]
    fn confirmed_retention_boundary_stops_paging_and_missing_header_keeps_legacy_cursor() {
        let records = || {
            serde_json::from_str(r#"[{"seq":4,"time":"2026-12-01T00:00:00Z","level":"warn"}]"#)
                .unwrap()
        };
        for flag in [Some("true"), None] {
            let page = SourcePage::from_response(records(), flag, None, None).unwrap();
            assert_eq!(page.older_cursor(), NonZeroU64::new(4));
        }
        let last = SourcePage::from_response(records(), Some("false"), None, None).unwrap();
        assert!(last.older_cursor().is_none());
        assert_eq!(last.records.len(), 1);
        for invalid in ["", "unknown", "FALSE", "true, false"] {
            assert!(SourcePage::from_response(records(), Some(invalid), None, None).is_err());
        }
    }

    #[test]
    fn source_page_time_bounds_follow_valid_utc_instants_without_reordering_records() {
        let page = |records| SourcePage::from_response(records, None, None, None).unwrap();
        let records = serde_json::from_str(
            r#"[
                {"seq":1,"time":"2026-12-01T00:00:01.9Z","level":"warn"},
                {"seq":2,"time":"2026-12-01T00:00:01Z","level":"warn"},
                {"seq":3,"time":"2026-12-01T00:00:01.01+00:00","level":"warn"},
                {"seq":4,"time":"2026-12-01T00:00:01.91+00:00","level":"warn"},
                {"seq":5,"time":"2026-12-01T00:00:01.9000Z","level":"warn"}
            ]"#,
        )
        .unwrap();
        let bounded = page(records);
        assert_eq!(
            bounded.utc_bounds(),
            Some(("2026-12-01T00:00:01Z", "2026-12-01T00:00:01.91+00:00"))
        );
        assert_eq!(older_cursor(&bounded.records), NonZeroU64::new(1));
        assert_eq!(page(vec![]).utc_bounds(), None);

        for unsupported in ["2026-02-30T00:00:01Z", "2026-12-01T08:00:01+08:00"] {
            let timestamps = serde_json::from_value(serde_json::json!([
                {"seq":1,"time":"2026-12-01T00:00:01Z","level":"warn"},
                {"seq":2,"time":unsupported,"level":"warn"}
            ]))
            .unwrap();
            let legacy = page(timestamps);
            assert_eq!(legacy.records.len(), 2);
            assert_eq!(legacy.utc_bounds(), None);
        }
    }

    #[test]
    fn display_contains_only_fixed_labels_and_a_count_of_other_sources() {
        let names: Vec<String> = serde_json::from_str(
            r#"["fg_core::cron","/private/service/logs",
                "https://user:fixture-secret@example.test","fg_core::auth",
                "fg_core::cron::unlisted_target","gtl_fixture_hidden"]"#,
        )
        .unwrap();
        let display = ObservedSources::from_names(names);
        assert_eq!(
            display.rows().map(|(_, label)| label).collect::<Vec<_>>(),
            ["身份验证", "计划任务"]
        );
        assert_eq!(display.other, 4);
    }

    #[test]
    fn recent_source_request_is_fixed_and_projects_bounded_time_and_level() {
        let chron = SOURCE_LABELS
            .iter()
            .position(|&(id, _)| id == "fg_core::cron")
            .unwrap();
        assert_eq!(
            source_records_path(chron, &SourceFilter::default(), None).as_deref(),
            Some("api/logs?source=fg_core%3A%3Acron&limit=25"),
        );
        assert_eq!(
            source_records_path(
                chron,
                &SourceFilter {
                    level: SourceLevel::from_filter("warn"),
                    ..Default::default()
                },
                None,
            )
            .as_deref(),
            Some("api/logs?source=fg_core%3A%3Acron&limit=25&exactLevel=warn"),
        );
        assert!(source_records_path(SOURCE_LABELS.len(), &SourceFilter::default(), None).is_none());

        let fixture = serde_json::json!({
            "time":"2026-12-01T12:34:56Z", "level":"warn",
            "source":"untrusted-source", "message":"private fixture", "fields":{"path":"hidden"},
        });
        let decode = |values| serde_json::from_value::<Vec<SourceRecord>>(values).unwrap();
        let records =
            validate_source_records(decode(serde_json::json!([fixture.clone()])), None, None)
                .unwrap();
        assert_eq!(records[0].time, "2026-12-01T12:34:56Z");
        assert_eq!(records[0].level.label(), "警告");
        assert!(
            validate_source_records(
                decode(serde_json::Value::Array(vec![
                    fixture.clone();
                    SOURCE_RECORD_LIMIT + 1
                ])),
                None,
                None,
            )
            .is_err()
        );
        assert!(
            validate_source_records(
                decode(serde_json::json!([fixture])),
                Some(SourceLevel::Error),
                None,
            )
            .is_err()
        );
        let malformed =
            decode(serde_json::json!([{"time":"https://example.test/private","level":"warn"}]));
        assert!(validate_source_records(malformed, None, None).is_err());
    }

    #[test]
    fn older_pages_require_increasing_sequences_below_the_requested_cursor() {
        let time = "2026-12-01T12:34:56Z";
        let make_page = |a, b| {
            vec![
                SourceRecord {
                    seq: NonZeroU64::new(a),
                    time: time.into(),
                    level: SourceLevel::Warn,
                },
                SourceRecord {
                    seq: NonZeroU64::new(b),
                    time: time.into(),
                    level: SourceLevel::Warn,
                },
            ]
        };
        let cursor = NonZeroU64::new(42);
        let page =
            validate_source_records(make_page(10, 20), Some(SourceLevel::Warn), cursor).unwrap();
        assert_eq!(older_cursor(&page), NonZeroU64::new(10));
        assert!(older_cursor(&make_page(0, 20)).is_none());
        assert!(validate_source_records(make_page(10, 42), None, cursor).is_err());
        assert!(validate_source_records(make_page(20, 10), None, cursor).is_err());
        assert!(validate_source_records(Vec::new(), None, cursor).is_ok());
        assert_eq!(
            source_records_path(
                0,
                &SourceFilter {
                    level: Some(SourceLevel::Warn),
                    ..Default::default()
                },
                cursor
            )
            .as_deref(),
            Some("api/logs?source=fgate&limit=25&exactLevel=warn&before=42")
        );
    }

    #[test]
    fn unknown_levels_are_displayable_but_are_not_a_server_filter() {
        let records: Vec<SourceRecord> = serde_json::from_str(
            r#"[{"time":"2026-12-01T12:34:51Z","level":"warn"},
                {"time":"2026-12-01T12:34:52Z","level":"error"},
                {"time":"2026-12-01T12:34:53Z","level":"future"},
                {"time":"2026-12-01T12:34:54Z","level":"warn"}]"#,
        )
        .unwrap();
        assert_eq!(
            validate_source_records(records, None, None).unwrap()[2]
                .level
                .label(),
            "未知"
        );
        assert!(SourceLevel::from_filter("unknown").is_none());
        assert!(SourceLevel::from_filter("warning").is_none());
    }
}
