use std::{cmp::Ordering, fmt::Write as _};

use leptos::prelude::*;
use serde::{Deserialize, Deserializer};

use crate::{
    api::{self, Error},
    list,
};

const AUDIT_LIMIT: usize = 50;
const AUDIT_PAGE_SIZE: usize = 15;
const MAX_SERVER_KEYWORD_CHARS: usize = 128;

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Category {
    Login,
    Change,
    Access,
    #[serde(other)]
    Unknown,
}

impl Category {
    fn query_value(self) -> Option<&'static str> {
        match self {
            Self::Login => Some("login"),
            Self::Change => Some("change"),
            Self::Access => Some("access"),
            Self::Unknown => None,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Login => "登录",
            Self::Change => "修改",
            Self::Access => "访问",
            Self::Unknown => "未知",
        }
    }
}

#[derive(Deserialize)]
struct Entry {
    time: String,
    actor: String,
    ip: String,
    category: Category,
    #[serde(default)]
    method: String,
    #[serde(default, deserialize_with = "decode_path")]
    path: String,
    #[serde(default)]
    status: u16,
}

#[derive(Deserialize)]
struct AuditPage {
    entries: Vec<Entry>,
    total: usize,
}

fn decode_path<'de, D: Deserializer<'de>>(decoder: D) -> Result<String, D::Error> {
    Ok(display_path(&String::deserialize(decoder)?))
}

fn display_path(path: &str) -> String {
    let path = path.split(['?', '#']).next().unwrap_or_default();
    if !path.starts_with("/api/") || path.chars().any(char::is_control) {
        return String::new();
    }
    match path.char_indices().nth(256) {
        Some((end, _)) => format!("{}…", &path[..end]),
        None => path.to_owned(),
    }
}

#[derive(Clone, Default)]
struct AuditFilters {
    category: Option<Category>,
    from: String,
    to: String,
    keyword: String,
}

impl AuditFilters {
    fn path(&self) -> Result<String, &'static str> {
        if let Some(message) = self.validation_notice() {
            return Err(message);
        }
        let mut path = format!("api/audit?limit={AUDIT_LIMIT}");
        if let Some(category) = self.category.and_then(Category::query_value) {
            path.push_str("&category=");
            path.push_str(category);
        }
        if !self.from.is_empty() {
            path.push_str("&from=");
            path.push_str(&self.from);
            path.push_str("T00:00:00Z");
        }
        if !self.to.is_empty() {
            path.push_str("&to=");
            path.push_str(&self.to);
            path.push_str("T23:59:59.999999999Z");
        }
        let keyword = self.keyword.trim();
        if !keyword.is_empty() {
            path.push_str("&q=");
            append_query_value(&mut path, keyword);
        }
        Ok(path)
    }

    fn validation_notice(&self) -> Option<&'static str> {
        if !valid_date(&self.from) || !valid_date(&self.to) {
            Some("请输入有效的 UTC 日期。")
        } else if !self.from.is_empty() && !self.to.is_empty() && self.from > self.to {
            Some("结束日期必须等于或晚于起始日期。")
        } else if self.keyword.chars().any(char::is_control)
            || self
                .keyword
                .trim()
                .chars()
                .take(MAX_SERVER_KEYWORD_CHARS + 1)
                .count()
                > MAX_SERVER_KEYWORD_CHARS
        {
            Some("审计关键词最多 128 个字符，不能含控制字符。")
        } else {
            None
        }
    }
}

fn append_query_value(path: &mut String, value: &str) {
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            path.push(char::from(byte));
        } else {
            let _ = write!(path, "%{byte:02X}");
        }
    }
}

fn valid_date(date: &str) -> bool {
    if date.is_empty() {
        return true;
    }
    let bytes = date.as_bytes();
    if bytes.len() != 10
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| index == 4 || index == 7 || byte.is_ascii_digit())
    {
        return false;
    }
    let year = date[..4].parse::<u16>().unwrap_or(0);
    let month = date[5..7].parse::<u8>().unwrap_or(0);
    let day = date[8..].parse::<u8>().unwrap_or(0);
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let max_day = match month {
        2 => 28 + u8::from(leap),
        4 | 6 | 9 | 11 => 30,
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        _ => 0,
    };
    year != 0 && (1..=max_day).contains(&day)
}

fn notice(error: &Error) -> &'static str {
    match error {
        Error::Http(400) => "无法应用审计筛选。",
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "操作审计需要管理员会话。",
        Error::Http(503) => "审计读取繁忙，请稍后重试。",
        _ => error.notice(),
    }
}

#[component]
pub fn AuditView() -> impl IntoView {
    let records = Action::new_local(|filters: &AuditFilters| {
        let path = filters.path();
        async move {
            let path = path.map_err(|_| Error::BadResponse)?;
            api::get::<AuditPage>(&path).await.map(|mut page| {
                page.entries.truncate(AUDIT_LIMIT);
                page
            })
        }
    });
    let query = RwSignal::new(String::new());
    let filters = RwSignal::new(AuditFilters::default());
    let applied = RwSignal::new(AuditFilters::default());
    let validation = RwSignal::new(None::<&'static str>);
    let page = RwSignal::new(1_usize);
    records.dispatch(AuditFilters::default());

    view! {
        <section class="overview" aria-labelledby="audit-heading">
            <div class="overview-heading">
                <h1 id="audit-heading">"操作审计"</h1>
                <button type="button" class="quiet" disabled=move || records.pending().get()
                    on:click=move |_| {
                        if !records.pending().get_untracked() {
                            page.set(1);
                            records.dispatch(applied.get_untracked());
                        }
                    }>"刷新审计"</button>
            </div>
            <section class="module-panel configuration-panel"
                aria-busy=move || if records.pending().get() { "true" } else { "false" }>
                <div class="list-toolbar">
                    <label for="audit-filter">"筛选已读取的审计记录"</label>
                    <input id="audit-filter" type="search" maxlength="128"
                        on:input=move |event| {
                            query.set(event_target_value(&event));
                            page.set(1);
                        }/>
                </div>
                <form class="list-toolbar" on:submit=move |event: leptos::ev::SubmitEvent| {
                    event.prevent_default();
                    if !records.pending().get_untracked() {
                        let chosen = filters.get_untracked();
                        let message = chosen.validation_notice();
                        validation.set(message);
                        if message.is_some() {
                            return;
                        }
                        applied.set(chosen.clone());
                        page.set(1);
                        records.dispatch(chosen);
                    }
                }>
                    <label for="audit-category">"类别"</label>
                    <select id="audit-category" disabled=move || records.pending().get()
                        on:change=move |event| {
                            filters.update(|filters| {
                                filters.category = match event_target_value(&event).as_str() {
                                    "login" => Some(Category::Login),
                                    "change" => Some(Category::Change),
                                    "access" => Some(Category::Access),
                                    _ => None,
                                };
                            });
                        }>
                        <option value="">"全部"</option>
                        <option value="login">"登录"</option>
                        <option value="change">"修改"</option>
                        <option value="access">"访问"</option>
                    </select>
                    <label for="audit-from">"起始日期（UTC）"</label>
                    <input id="audit-from" type="date" min="0001-01-01" max="9999-12-31"
                        disabled=move || records.pending().get()
                        on:input=move |event| {
                            filters.update(|filters| filters.from = event_target_value(&event));
                            validation.set(None);
                        }/>
                    <label for="audit-to">"结束日期（UTC）"</label>
                    <input id="audit-to" type="date" min="0001-01-01" max="9999-12-31"
                        disabled=move || records.pending().get()
                        on:input=move |event| {
                            filters.update(|filters| filters.to = event_target_value(&event));
                            validation.set(None);
                        }/>
                    <label for="audit-server-keyword">"服务端关键词"</label>
                    <input id="audit-server-keyword" type="search" maxlength="256"
                        placeholder="操作者、路径或来源地址"
                        disabled=move || records.pending().get()
                        on:input=move |event| {
                            filters.update(|filters| filters.keyword = event_target_value(&event));
                            validation.set(None);
                        }/>
                    <button type="submit" class="quiet"
                        disabled=move || records.pending().get()>"应用筛选"</button>
                </form>
                {move || validation.get().map(|message| view! {
                    <p class="list-empty" role="status">{message}</p>
                })}
                {move || {
                    if records.pending().get() {
                        return view! { <p class="list-empty" role="status">"正在读取审计记录…"</p> }.into_any();
                    }
                    records.value().with(|result| match result {
                        None => view! { <p class="list-empty" role="status">"正在读取审计记录…"</p> }.into_any(),
                        Some(Err(error)) => view! { <p class="list-empty" role="status">{notice(error)}</p> }.into_any(),
                        Some(Ok(result)) => {
                            applied.with(|filters| audit_table(result, &query.get(), filters, page))
                                .into_any()
                        }
                    })
                }}
            </section>
        </section>
    }
}

fn audit_table(
    result: &AuditPage,
    query: &str,
    filters: &AuditFilters,
    page: RwSignal<usize>,
) -> impl IntoView + use<> {
    // The service returns the most recent records first.
    let matching = list::filter_sorted(
        &result.entries,
        query,
        |entry| {
            [
                entry.actor.as_str(),
                entry.ip.as_str(),
                entry.path.as_str(),
                entry.category.label(),
            ]
        },
        |_, _| Ordering::Equal,
    );
    let summary = match (filters.keyword.trim().is_empty(), filters.category) {
        (false, _) => format!(
            "服务端关键词匹配 {} 条，本次读取 {} 条。",
            result.total,
            result.entries.len()
        ),
        (true, Some(category)) => format!(
            "最近 {} 条{}记录，共 {} 条",
            result.entries.len(),
            category.label(),
            result.total
        ),
        (true, None) => format!(
            "最近 {} 条记录，共 {} 条",
            result.entries.len(),
            result.total
        ),
    };
    let window = list::paginate(&matching, page.get(), AUDIT_PAGE_SIZE);
    let current = window.number;
    let pages = window.count;
    let pagination = format!("第 {current} / {pages} 页，共 {} 项", matching.len());
    let rows = window
        .rows
        .iter()
        .map(|entry| {
            let status = (entry.status != 0).then(|| entry.status.to_string());
            view! {
                <tr>
                    <td>{entry.time.clone()}</td>
                    <td>{entry.actor.clone()}</td>
                    <td>{entry.category.label()}</td>
                    <td>{entry.ip.clone()}</td>
                    <td>{entry.method.clone()}" "{entry.path.clone()}</td>
                    <td>{status.unwrap_or_else(|| "—".to_owned())}</td>
                </tr>
            }
        })
        .collect_view();

    view! {
        <p class="list-empty">{summary}</p>
        {if matching.is_empty() {
            view! { <p class="list-empty" role="status">"没有匹配的审计记录。"</p> }.into_any()
        } else {
            view! {
                <div class="table-scroll">
                    <table class="system-log-table" aria-label="操作审计记录">
                        <thead><tr>
                            <th scope="col">"时间"</th><th scope="col">"操作者"</th>
                            <th scope="col">"类别"</th><th scope="col">"来源"</th>
                            <th scope="col">"操作"</th><th scope="col">"状态"</th>
                        </tr></thead>
                        <tbody>{rows}</tbody>
                    </table>
                </div>
                <div class="list-pagination">
                    <span role="status">{pagination}</span>
                    <button type="button" class="quiet" disabled={current <= 1}
                        on:click=move |_| page.set(current.saturating_sub(1))>"上一页"</button>
                    <button type="button" class="quiet" disabled={current >= pages}
                        on:click=move |_| page.set(current.saturating_add(1))>"下一页"</button>
                </div>
            }.into_any()
        }}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_projection_keeps_only_the_api_path() {
        let page: AuditPage = serde_json::from_str(
            r#"{"total":1,"entries":[{"time":"2026-12-01T00:00:00Z","actor":"admin","ip":"127.0.0.1","category":"access","path":"/api/audit?q=fixture#anchor","detail":"fixture"}]}"#,
        )
        .unwrap();
        assert_eq!(page.total, 1);
        assert_eq!(page.entries[0].path, "/api/audit");
        assert!(display_path("https://fixture.invalid/api/audit").is_empty());
        assert!(display_path("/api/\naudit").is_empty());
        let path = display_path(&format!("/api/{}", "页".repeat(300)));
        assert_eq!(path.chars().count(), 257);
        assert!(path.ends_with('…'));
    }

    #[test]
    fn audit_query_only_sends_fixed_categories_and_keeps_the_limit() {
        let filters = |category| AuditFilters {
            category,
            ..AuditFilters::default()
        };
        assert_eq!(filters(None).path().unwrap(), "api/audit?limit=50");
        assert_eq!(
            filters(Some(Category::Unknown)).path(),
            filters(None).path()
        );
        for (category, value) in [
            (Category::Login, "login"),
            (Category::Change, "change"),
            (Category::Access, "access"),
        ] {
            assert_eq!(
                filters(Some(category)).path().unwrap(),
                format!("api/audit?limit=50&category={value}")
            );
        }
    }

    #[test]
    fn audit_dates_use_inclusive_utc_days_and_reject_invalid_ranges() {
        let mut filters = AuditFilters {
            category: Some(Category::Login),
            from: "2024-02-29".into(),
            to: "2024-02-29".into(),
            ..AuditFilters::default()
        };
        assert_eq!(filters.validation_notice(), None);
        assert_eq!(
            filters.path().unwrap(),
            "api/audit?limit=50&category=login&from=2024-02-29T00:00:00Z&to=2024-02-29T23:59:59.999999999Z"
        );
        filters.from.clear();
        assert_eq!(filters.validation_notice(), None);
        assert!(!filters.path().unwrap().contains("&from="));
        filters.from = "2024-03-01".into();
        assert!(filters.path().is_err());
        for date in [
            "2025-02-29",
            "2100-02-29",
            "2026-04-31",
            "2026-99-01",
            "2026-07-&x",
            "0000-01-01",
            "٢٠٢٦-١٢-٠١",
        ] {
            assert!(!valid_date(date), "{date}");
        }
        assert!(valid_date("2000-02-29"));
    }

    #[test]
    fn audit_server_keyword_is_encoded_once_with_existing_filters() {
        let filters = AuditFilters {
            category: Some(Category::Change),
            from: "2026-12-01".into(),
            to: String::new(),
            keyword: "  审 🚀+/a?b=#&%  ".into(),
        };
        assert_eq!(
            filters.path().unwrap(),
            "api/audit?limit=50&category=change&from=2026-12-01T00:00:00Z&q=%E5%AE%A1%20%F0%9F%9A%80%2B%2Fa%3Fb%3D%23%26%25"
        );
        let no_keyword = AuditFilters {
            keyword: "   ".into(),
            ..filters.clone()
        };
        assert!(!no_keyword.path().unwrap().contains("&q="));
        assert_eq!(filters.clone().path(), filters.path());
    }

    #[test]
    fn audit_server_keyword_rejects_control_characters_and_bounds_unicode() {
        for keyword in [
            "actor\n".into(),
            "127.0.0.1\u{0000}".into(),
            "审".repeat(129),
        ] {
            let filters = AuditFilters {
                keyword,
                ..AuditFilters::default()
            };
            assert!(filters.path().is_err());
        }
        let valid = AuditFilters {
            keyword: "🚀".repeat(MAX_SERVER_KEYWORD_CHARS),
            ..AuditFilters::default()
        };
        let path = valid.path().unwrap();
        assert_eq!(
            path.strip_prefix("api/audit?limit=50&q=").unwrap().len(),
            MAX_SERVER_KEYWORD_CHARS * 12
        );
        let invalid_date = AuditFilters {
            from: "2026-12-02&limit=1000".into(),
            ..valid
        };
        assert!(invalid_date.path().is_err());
    }
}
