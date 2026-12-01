use std::num::NonZeroU64;

use leptos::prelude::*;
use serde::Deserialize;

use crate::api::{self, Error};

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

#[derive(Clone, Copy)]
struct SourceQuery {
    index: usize,
    level: Option<SourceLevel>,
    before: Option<NonZeroU64>,
}

fn source_records_path(
    index: usize,
    level: Option<SourceLevel>,
    before: Option<NonZeroU64>,
) -> Option<String> {
    let source = encoded_source(index)?;
    let mut path = format!("api/logs?source={source}&limit={SOURCE_RECORD_LIMIT}");
    if let Some(level) = level {
        path.push_str("&exactLevel=");
        path.push_str(level.key());
    }
    if let Some(before) = before {
        path.push_str("&before=");
        path.push_str(&before.to_string());
    }
    Some(path)
}

fn export_paths(index: usize, level: Option<SourceLevel>) -> Option<[(&'static str, String); 2]> {
    if level == Some(SourceLevel::Unknown) {
        return None;
    }
    let source = encoded_source(index)?;
    let mut query = format!("api/logs/export?source={source}");
    if let Some(level) = level {
        query.push_str("&exactLevel=");
        query.push_str(level.key());
    }
    Some([
        ("CSV", format!("{query}&format=csv")),
        ("JSONL", format!("{query}&format=jsonl")),
    ])
}

fn export_links(index: usize, level: Option<SourceLevel>) -> Option<impl IntoView + use<>> {
    let window = web_sys::window()?;
    let base = window.document()?.base_uri().ok()??;
    let origin = window.location().origin().ok()?;
    let links = export_paths(index, level)?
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
    let title = match level {
        Some(level) => format!("导出此来源的{}级保留日志", level.label()),
        None => "导出此来源的全部保留日志".to_owned(),
    };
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
    snapshot: RwSignal<Option<Vec<SourceRecord>>>,
    result: Result<Vec<SourceRecord>, Error>,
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
    let level = RwSignal::new(None::<SourceLevel>);
    let requested_level = RwSignal::new(None::<SourceLevel>);
    let snapshot = RwSignal::new(None::<Vec<SourceRecord>>);
    let records = Action::new_local(move |query: &SourceQuery| {
        let query = *query;
        let path = source_records_path(query.index, query.level, query.before);
        async move {
            let result = match path {
                Some(path) => api::get(&path).await.and_then(|records| {
                    validate_source_records(records, query.level, query.before)
                }),
                None => Err(Error::BadResponse),
            };
            batch(|| {
                let result = finish_source_read(snapshot, result);
                if let Err(Error::Http(code @ (401 | 403))) = &result {
                    let _ = sources.value().try_set(Some(Err(Error::Http(*code))));
                    let _ = selected.try_set(None);
                    let _ = level.try_set(None);
                    let _ = requested_level.try_set(None);
                }
                result
            })
        }
    });
    let busy = Memo::new(move |_| sources.pending().get() || records.pending().get());
    let stale = Memo::new(move |_| {
        records.pending().get()
            || records
                .value()
                .with(|result| matches!(result, Some(Err(_))))
    });
    let before = Memo::new(move |_| snapshot.with(|page| page.as_deref().and_then(older_cursor)));
    let open = move |index: usize| {
        if !administrator || busy.get_untracked() || !sources.value().with_untracked(|result| {
            matches!(result, Some(Ok(sources)) if sources.known.get(index) == Some(&true))
        }) {
            return;
        }
        batch(|| {
            if selected.get_untracked() != Some(index) {
                selected.set(Some(index));
                level.set(None);
                snapshot.set(None);
            }
            let next_level = level.get_untracked();
            if requested_level.get_untracked() != next_level {
                requested_level.set(next_level);
                snapshot.set(None);
            }
            records.value().set(None);
            records.dispatch(SourceQuery {
                index,
                level: next_level,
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
                                level.set(None);
                                requested_level.set(None);
                                snapshot.set(None);
                                records.value().set(None);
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
                        <div class="list-toolbar">
                            <label for="log-source-level">"日志级别"</label>
                            <select id="log-source-level" prop:value=move || level.get().map_or("", SourceLevel::key)
                                disabled=move || busy.get()
                                on:change=move |event| {
                                    let value = event_target::<web_sys::HtmlSelectElement>(&event).value();
                                    level.set(SourceLevel::from_filter(&value));
                                }>
                                <option value="">"全部级别"</option>
                                {SourceLevel::FILTERS.into_iter().map(|level| view! {
                                    <option value=level.key()>{level.label()}</option>
                                }).collect_view()}
                            </select>
                            <button id="log-source-read" type="button" class="quiet"
                                disabled=move || busy.get() on:click=move |_| open(index)>
                                "读取所选级别"
                            </button>
                            {move || before.get().map(|cursor| view! {
                                <button id="log-source-older" type="button" class="quiet"
                                    disabled=move || busy.get() || stale.get()
                                        || level.get() != requested_level.get()
                                    on:click=move |_| {
                                        let applied = requested_level.get_untracked();
                                        if !busy.get_untracked() && !stale.get_untracked()
                                            && level.get_untracked() == applied
                                            && selected.get_untracked() == Some(index)
                                            && before.get_untracked() == Some(cursor)
                                        {
                                            records.dispatch(SourceQuery {
                                                index, level: applied, before: Some(cursor),
                                            });
                                        }
                                    }>
                                    "读取更早记录"
                                </button>
                            })}
                        </div>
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
                            snapshot.with(|records| records.as_ref().map(|records| {
                                source_record_table(records, requested_level.get(), stale)
                            }))
                        }}
                        {move || {
                            let applied = requested_level.get();
                            (!busy.get() && !stale.get() && snapshot.with(Option::is_some)
                                && level.get() == applied)
                                .then(|| export_links(index, applied))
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

fn source_record_table(
    records: &[SourceRecord],
    level: Option<SourceLevel>,
    stale: Memo<bool>,
) -> AnyView {
    let rows = records.iter().rev().map(|record| {
        let time = record.time.clone();
        let datetime = time.clone();
        view! { <tr><td><time datetime=datetime>{time}</time></td><td>{record.level.label()}</td></tr> }
    }).collect_view();
    let count = rows.len();
    let summary = move || {
        let read = if stale.get() {
            "上次读取"
        } else {
            "本次读取"
        };
        let label = level.map_or("全部级别", |level| level.label());
        format!("{read}（{label}）{count} 条。")
    };
    view! {
        <p class="help" role="status">
            {summary}
        </p>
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
    fn export_paths_use_the_fixed_source_and_only_selectable_exact_levels() {
        let index = SOURCE_LABELS
            .iter()
            .position(|(id, _)| *id == "fg_core::cron")
            .unwrap();
        let [csv, jsonl] = export_paths(index, None).unwrap();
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
        let [csv, jsonl] = export_paths(index, Some(SourceLevel::Warn)).unwrap();
        assert_eq!(
            csv.1,
            "api/logs/export?source=fg_core%3A%3Acron&exactLevel=warn&format=csv"
        );
        assert_eq!(
            jsonl.1,
            "api/logs/export?source=fg_core%3A%3Acron&exactLevel=warn&format=jsonl"
        );
        assert!(export_paths(index, Some(SourceLevel::Unknown)).is_none());
        assert!(export_paths(SOURCE_LABELS.len(), None).is_none());
    }

    #[test]
    fn repeated_reads_keep_a_valid_snapshot_only_on_transient_errors() {
        let sample = |time: &str| {
            vec![SourceRecord {
                seq: None,
                time: time.into(),
                level: SourceLevel::Warn,
            }]
        };
        Owner::new().with(|| {
            let snapshot = RwSignal::new(Some(sample("2026-12-01T12:34:51Z")));
            for error in [Error::Connection, Error::Http(429), Error::Http(503)] {
                assert!(finish_source_read(snapshot, Err(error)).is_err());
                assert!(snapshot.with_untracked(|records| {
                    records
                        .as_ref()
                        .is_some_and(|records| records[0].time == "2026-12-01T12:34:51Z")
                }));
            }
            assert!(finish_source_read(snapshot, Ok(sample("2026-12-01T12:34:52Z"))).is_ok());
            assert!(snapshot.with_untracked(|records| {
                records
                    .as_ref()
                    .is_some_and(|records| records[0].time == "2026-12-01T12:34:52Z")
            }));
            for error in [
                Error::Http(401),
                Error::Http(403),
                Error::Http(404),
                Error::BadResponse,
            ] {
                snapshot.set(Some(sample("2026-12-01T12:34:51Z")));
                assert!(finish_source_read(snapshot, Err(error)).is_err());
                assert!(snapshot.with_untracked(Option::is_none));
            }
        });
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
            source_records_path(chron, None, None).as_deref(),
            Some("api/logs?source=fg_core%3A%3Acron&limit=25"),
        );
        assert_eq!(
            source_records_path(chron, SourceLevel::from_filter("warn"), None).as_deref(),
            Some("api/logs?source=fg_core%3A%3Acron&limit=25&exactLevel=warn"),
        );
        assert!(source_records_path(SOURCE_LABELS.len(), None, None).is_none());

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
            source_records_path(0, Some(SourceLevel::Warn), cursor).as_deref(),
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
