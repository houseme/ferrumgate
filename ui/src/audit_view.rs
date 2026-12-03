use std::{cmp::Ordering, net::IpAddr};

use leptos::prelude::*;
use serde::{Deserialize, Deserializer, Serialize};
use wasm_bindgen::JsValue;
use wasm_bindgen_futures::spawn_local;
use web_sys::AbortController;

use crate::{
    api::{self, Error},
    list,
};

const AUDIT_PAGE_SIZE: usize = 15;
const AUDIT_REPORT_LIMIT: usize = 100;
const MAX_QUERY_CHARS: usize = 128;
const MAX_EXPORT_ACTOR_BYTES: usize = 256;
const MAX_MODULE_BYTES: usize = 64;
const HTTP_METHODS: [&str; 9] = [
    "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT",
];
const UNKNOWN_METHOD: &str = "unknown";

#[derive(Clone, Copy, Deserialize, PartialEq, Eq, Serialize)]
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

#[derive(Clone, Copy)]
enum StatusClass {
    Informational,
    Success,
    Redirect,
    ClientError,
    ServerError,
    Unknown,
}

impl StatusClass {
    const OPTIONS: [Self; 6] = [
        Self::Informational,
        Self::Success,
        Self::Redirect,
        Self::ClientError,
        Self::ServerError,
        Self::Unknown,
    ];

    fn query_value(self) -> &'static str {
        match self {
            Self::Informational => "1xx",
            Self::Success => "2xx",
            Self::Redirect => "3xx",
            Self::ClientError => "4xx",
            Self::ServerError => "5xx",
            Self::Unknown => "unknown",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Informational => "HTTP 1xx",
            Self::Success => "HTTP 2xx",
            Self::Redirect => "HTTP 3xx",
            Self::ClientError => "HTTP 4xx",
            Self::ServerError => "HTTP 5xx",
            Self::Unknown => "未记录或非标准状态",
        }
    }

    fn matches(self, status: u16) -> bool {
        match self {
            Self::Informational => status / 100 == 1,
            Self::Success => status / 100 == 2,
            Self::Redirect => status / 100 == 3,
            Self::ClientError => status / 100 == 4,
            Self::ServerError => status / 100 == 5,
            Self::Unknown => !(100..600).contains(&status),
        }
    }
}

#[derive(Deserialize)]
struct Entry {
    #[serde(default, deserialize_with = "api::read_utc_timestamp")]
    time: Option<String>,
    actor: String,
    ip: String,
    category: Category,
    #[serde(default)]
    module: String,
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
    #[serde(rename = "pageAnchor", default, deserialize_with = "read_page_anchor")]
    page_anchor: Option<String>,
}

fn read_page_anchor<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    if value.len() != 128
        || !value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(serde::de::Error::custom("invalid audit page anchor"));
    }
    Ok(Some(value))
}

impl AuditPage {
    fn fits(&self, offset: usize, filters: &AuditFilters) -> bool {
        self.fits_limit(offset, AUDIT_PAGE_SIZE, filters)
    }

    fn fits_limit(&self, offset: usize, limit: usize, filters: &AuditFilters) -> bool {
        self.entries.len() == self.total.saturating_sub(offset).min(limit)
            && self.entries.iter().all(|row| {
                filters
                    .status_class
                    .is_none_or(|class| class.matches(row.status))
                    && filters.method.is_none_or(|method| match method {
                        UNKNOWN_METHOD => !HTTP_METHODS.contains(&row.method.as_str()),
                        selected => selected == row.method,
                    })
                    && (filters.module.is_empty() || row.module == filters.module)
            })
    }

    fn matches_anchor(&self, offset: usize, requested: Option<&str>) -> bool {
        match requested {
            Some(anchor) => self.page_anchor.as_deref() == Some(anchor),
            None => offset == 0 || self.page_anchor.is_none(),
        }
    }
}

struct Snapshot {
    filters: AuditFilters,
    offset: usize,
    page: AuditPage,
}

#[derive(Default)]
struct AuditState {
    snapshot: Option<Snapshot>,
    loading: bool,
    error: Option<&'static str>,
    export_failed: bool,
    report: ReportState,
}

#[derive(Default)]
enum ReportState {
    #[default]
    Idle,
    Loading,
    Notice(&'static str),
}

impl AuditState {
    fn busy(&self) -> bool {
        self.loading || matches!(self.report, ReportState::Loading)
    }

    fn report_snapshot(&self) -> Option<&Snapshot> {
        if self.busy() || self.error.is_some() {
            return None;
        }
        self.snapshot
            .as_ref()
            .filter(|snapshot| snapshot.page.total != 0 && snapshot.page.page_anchor.is_some())
    }

    fn export_rows(&self, query: &str) -> Option<(usize, Vec<&Entry>)> {
        if self.busy() || self.error.is_some() {
            return None;
        }
        let snapshot = self.snapshot.as_ref()?;
        if snapshot.page.entries.len() > AUDIT_PAGE_SIZE {
            return None;
        }
        let rows = matching_rows(&snapshot.page.entries, query);
        (!rows.is_empty()).then_some((snapshot.offset / AUDIT_PAGE_SIZE + 1, rows))
    }
}

#[derive(Serialize)]
struct AuditExport<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    page: Option<usize>,
    entries: Vec<AuditExportEntry<'a>>,
}

#[derive(Serialize)]
struct AuditExportEntry<'a> {
    time: Option<&'a str>,
    actor: Option<&'a str>,
    category: Category,
    ip: Option<IpAddr>,
    method: Option<&'a str>,
    path: Option<&'a str>,
    status: Option<u16>,
}

impl<'a> From<&'a Entry> for AuditExportEntry<'a> {
    fn from(entry: &'a Entry) -> Self {
        Self {
            time: entry.time.as_deref(),
            actor: (!entry.actor.is_empty()
                && entry.actor.len() <= MAX_EXPORT_ACTOR_BYTES
                && !entry.actor.chars().any(char::is_control))
            .then_some(entry.actor.as_str()),
            category: entry.category,
            ip: entry.ip.parse().ok(),
            method: HTTP_METHODS
                .contains(&entry.method.as_str())
                .then_some(entry.method.as_str()),
            path: (!entry.path.is_empty()).then_some(entry.path.as_str()),
            status: (entry.status != 0).then_some(entry.status),
        }
    }
}

fn matching_rows<'a>(entries: &'a [Entry], query: &str) -> Vec<&'a Entry> {
    list::filter_sorted(
        entries,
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
    )
}

fn export_json(state: &AuditState, query: &str) -> Option<Result<String, serde_json::Error>> {
    let (page, rows) = state.export_rows(query)?;
    Some(serde_json::to_string_pretty(&AuditExport {
        page: Some(page),
        entries: rows.into_iter().map(AuditExportEntry::from).collect(),
    }))
}

fn download_page(state: RwSignal<AuditState>, query: &str) {
    let Some(json) = state.with_untracked(|state| export_json(state, query)) else {
        return;
    };
    let saved = json.is_ok_and(|json| save_json(&json, "ferrumgate-audit-page.json").is_ok());
    let _ = state.try_update(|state| state.export_failed = !saved);
}

fn save_json(json: &str, filename: &str) -> Result<(), Error> {
    let parts = web_sys::js_sys::Array::of1(&JsValue::from_str(json));
    let blob =
        web_sys::Blob::new_with_str_sequence(parts.as_ref()).map_err(|_| Error::Connection)?;
    api::save_blob(&blob, filename)
}

fn report_json(
    page: &AuditPage,
    filters: &AuditFilters,
    total: usize,
    anchor: &str,
) -> Result<String, Error> {
    if page.total != total
        || page.page_anchor.as_deref() != Some(anchor)
        || !page.fits_limit(0, AUDIT_REPORT_LIMIT, filters)
    {
        return Err(Error::BadResponse);
    }
    serde_json::to_string_pretty(&AuditExport {
        page: None,
        entries: page.entries.iter().map(AuditExportEntry::from).collect(),
    })
    .map_err(|_| Error::BadResponse)
}

fn download_report(
    state: RwSignal<AuditState>,
    active: StoredValue<Option<AbortController>, LocalStorage>,
) {
    let Some((filters, total, anchor)) = state.with_untracked(|state| {
        let snapshot = state.report_snapshot()?;
        Some((
            snapshot.filters.clone(),
            snapshot.page.total,
            snapshot.page.page_anchor.clone()?,
        ))
    }) else {
        return;
    };
    let Ok(controller) = AbortController::new() else {
        state.update(|state| {
            state.report = ReportState::Notice("此浏览器无法启动可取消的导出请求。");
        });
        return;
    };
    let signal = controller.signal();
    active.set_value(Some(controller));
    state.update(|state| state.report = ReportState::Loading);
    spawn_local(async move {
        let path = filters.report_path(&anchor);
        let response = api::get_with_signal::<AuditPage>(&path, signal.clone()).await;
        if signal.aborted() || active.try_update_value(Option::take).flatten().is_none() {
            return;
        }
        let result = response.and_then(|page| report_json(&page, &filters, total, &anchor));
        let save_failed = result
            .as_ref()
            .is_ok_and(|json| save_json(json, "ferrumgate-audit-report.json").is_err());
        let _ = state.try_update(|state| {
            state.report = if save_failed {
                ReportState::Notice("无法下载筛选后的审计记录。")
            } else {
                ReportState::Idle
            };
            if let Err(error) = result {
                if matches!(error, Error::Http(401 | 403 | 409)) {
                    if matches!(error, Error::Http(401 | 403)) {
                        state.snapshot = None;
                    }
                    state.error = Some(notice(&error));
                } else {
                    state.report = ReportState::Notice(notice(&error));
                }
            }
        });
    });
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
    status_class: Option<StatusClass>,
    method: Option<&'static str>,
    module: String,
    text: String,
    from: String,
    to: String,
}

impl AuditFilters {
    fn path(&self, offset: usize) -> String {
        self.path_with_limit(offset, AUDIT_PAGE_SIZE)
    }

    fn path_with_limit(&self, offset: usize, limit: usize) -> String {
        let mut path = format!("api/audit?limit={limit}&offset={offset}");
        if let Some(category) = self.category.and_then(Category::query_value) {
            path.push_str("&category=");
            path.push_str(category);
        }
        if let Some(class) = self.status_class {
            path.push_str("&statusClass=");
            path.push_str(class.query_value());
        }
        if let Some(method) = self.method {
            path.push_str("&method=");
            path.push_str(method);
        }
        if valid_module(&self.module) {
            path.push_str("&module=");
            path.push_str(&self.module);
        }
        let text = self.text.trim();
        if !text.is_empty() {
            path.push_str("&q=");
            push_query_value(&mut path, text);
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
        path
    }

    fn request_path(&self, offset: usize, anchor: Option<&str>) -> String {
        let mut path = self.path(offset);
        if let Some(value) = anchor.or((offset == 0).then_some("latest")) {
            path.push_str("&anchor=");
            path.push_str(value);
        }
        path
    }

    fn report_path(&self, anchor: &str) -> String {
        let mut path = self.path_with_limit(0, AUDIT_REPORT_LIMIT);
        path.push_str("&anchor=");
        path.push_str(anchor);
        path
    }

    fn validation_notice(&self) -> Option<&'static str> {
        if !self.module.is_empty() && !valid_module(&self.module) {
            Some(
                "模块名以小写字母或数字开头，最多 64 个字符，可包含小写字母、数字、点、下划线和连字符。",
            )
        } else if !valid_date(&self.from) || !valid_date(&self.to) {
            Some("请输入有效的 UTC 日期。")
        } else if !self.from.is_empty() && !self.to.is_empty() && self.from > self.to {
            Some("结束日期必须等于或晚于起始日期。")
        } else if self.text.chars().take(MAX_QUERY_CHARS + 1).count() > MAX_QUERY_CHARS
            || self.text.chars().any(char::is_control)
        {
            Some("搜索词最多 128 个字符，且不能包含控制字符。")
        } else {
            None
        }
    }
}

fn valid_module(module: &str) -> bool {
    let canonical = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    let mut bytes = module.bytes();
    module.len() <= MAX_MODULE_BYTES
        && bytes.next().is_some_and(canonical)
        && bytes.all(|byte| canonical(byte) || matches!(byte, b'.' | b'_' | b'-'))
}

fn push_query_value(path: &mut String, value: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            path.push(char::from(byte));
        } else {
            path.push('%');
            path.push(char::from(HEX[usize::from(byte >> 4)]));
            path.push(char::from(HEX[usize::from(byte & 15)]));
        }
    }
}

pub(super) fn valid_date(date: &str) -> bool {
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
        Error::Http(409) => "分页锚点已失效，请刷新审计。",
        Error::Http(503) => "审计读取繁忙，请稍后重试。",
        _ => error.notice(),
    }
}

fn request_page(
    state: RwSignal<AuditState>,
    filters: AuditFilters,
    offset: usize,
    anchor: Option<String>,
) {
    if state.try_update(|state| {
        if state.busy() {
            return false;
        }
        state.loading = true;
        state.error = None;
        state.export_failed = false;
        state.report = ReportState::Idle;
        true
    }) != Some(true)
    {
        return;
    }
    spawn_local(async move {
        let result = api::get::<AuditPage>(&filters.request_path(offset, anchor.as_deref()))
            .await
            .and_then(|page| {
                if page.fits(offset, &filters) && page.matches_anchor(offset, anchor.as_deref()) {
                    Ok(page)
                } else {
                    Err(Error::BadResponse)
                }
            });
        let _ = state.try_update(|state| {
            state.loading = false;
            match result {
                Ok(page) => {
                    state.snapshot = Some(Snapshot {
                        filters,
                        offset,
                        page,
                    })
                }
                Err(error) => {
                    if matches!(error, Error::Http(401 | 403)) {
                        state.snapshot = None;
                    }
                    state.error = Some(notice(&error));
                }
            }
        });
    });
}

#[component]
pub fn AuditView() -> impl IntoView {
    let state = RwSignal::new(AuditState::default());
    let busy = move || state.with(AuditState::busy);
    let active = StoredValue::new_local(None::<AbortController>);
    let stop_report = move || {
        if let Some(controller) = active.try_update_value(Option::take).flatten() {
            controller.abort();
            true
        } else {
            false
        }
    };
    on_cleanup(move || {
        stop_report();
    });
    let filters = RwSignal::new(AuditFilters::default());
    let local_query = RwSignal::new(String::new());
    let validation = RwSignal::new(None::<&'static str>);
    request_page(state, AuditFilters::default(), 0, None);

    view! {
        <section class="overview" aria-labelledby="audit-heading">
            <div class="overview-heading">
                <h1 id="audit-heading">"操作审计"</h1>
                <button type="button" class="quiet" disabled=busy
                    on:click=move |_| {
                        let active = state.with_untracked(|state| {
                            state.snapshot.as_ref().map(|snapshot| snapshot.filters.clone()).unwrap_or_default()
                        });
                        request_page(state, active, 0, None);
                    }>"刷新审计"</button>
            </div>
            <section class="module-panel configuration-panel"
                aria-busy=move || busy().to_string()>
                <div class="list-toolbar">
                    <label for="audit-filter">"筛选本页审计记录"</label>
                    <input id="audit-filter" type="search" maxlength="128"
                        on:input=move |event| {
                            local_query.set(event_target_value(&event));
                            state.update(|state| state.export_failed = false);
                        }/>
                    <button type="button" class="quiet"
                        disabled=move || {
                            let query = local_query.get();
                            state.with(|state| state.export_rows(&query).is_none())
                        }
                        on:click=move |_| download_page(state, &local_query.get_untracked())>
                        "下载本页 JSON"
                    </button>
                </div>
                {move || state.with(|state| state.export_failed).then(|| view! {
                    <p class="list-empty" role="status">"无法下载本页审计记录。"</p>
                })}
                <div class="list-toolbar">
                    <button type="button" class="quiet"
                        disabled=move || state.with(|state| state.report_snapshot().is_none())
                        on:click=move |_| download_report(state, active)>
                        {format!("下载服务端筛选结果（最多 {AUDIT_REPORT_LIMIT} 条）")}
                    </button>
                    {move || state.with(|current| match current.report {
                        ReportState::Loading => view! {
                            <button type="button" class="quiet"
                                on:click=move |_| {
                                    if stop_report() {
                                        state.update(|state| state.report =
                                            ReportState::Notice("已取消导出。"));
                                    }
                                }>"取消导出"</button>
                            <span role="status">"正在读取筛选结果…"</span>
                        }.into_any(),
                        ReportState::Notice(message) => view! {
                            <span role="status">{message}</span>
                        }.into_any(),
                        ReportState::Idle => ().into_any(),
                    })}
                </div>
                <form class="list-toolbar" on:submit=move |event: leptos::ev::SubmitEvent| {
                    event.prevent_default();
                    let chosen = filters.get_untracked();
                    let message = chosen.validation_notice();
                    validation.set(message);
                    if message.is_none() {
                        request_page(state, chosen, 0, None);
                    }
                }>
                    <label for="audit-keyword">"搜索全部审计记录"</label>
                    <input id="audit-keyword" type="search" maxlength="128" placeholder="操作者、路径或 IP 地址"
                        disabled=busy
                        on:input=move |event| {
                            filters.update(|filters| filters.text = event_target_value(&event));
                            validation.set(None);
                        }/>
                    <label for="audit-category">"类别"</label>
                    <select id="audit-category" disabled=busy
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
                    <label for="audit-status-class">"状态类别"</label>
                    <select id="audit-status-class" disabled=busy
                        on:change=move |event| {
                            let value = event_target_value(&event);
                            filters.update(|filters| {
                                filters.status_class = StatusClass::OPTIONS
                                    .into_iter()
                                    .find(|class| class.query_value() == value);
                            });
                        }>
                        <option value="">"全部状态"</option>
                        {StatusClass::OPTIONS.into_iter().map(|class| view! {
                            <option value=class.query_value()>{class.label()}</option>
                        }).collect_view()}
                    </select>
                    <label for="audit-method">"请求方法"</label>
                    <select id="audit-method" disabled=busy
                        on:change=move |event| {
                            let value = event_target_value(&event);
                            filters.update(|filters| {
                                filters.method = HTTP_METHODS
                                    .into_iter()
                                    .chain([UNKNOWN_METHOD])
                                    .find(|method| *method == value);
                            });
                        }>
                        <option value="">"全部方法"</option>
                        {HTTP_METHODS.into_iter().map(|method| view! {
                            <option value=method>{method}</option>
                        }).collect_view()}
                        <option value=UNKNOWN_METHOD>"未记录或非标准方法"</option>
                    </select>
                    <label for="audit-module">"模块"</label>
                    <input id="audit-module" type="text" maxlength=MAX_MODULE_BYTES placeholder="如 storage"
                        disabled=busy
                        on:input=move |event| {
                            filters.update(|filters| filters.module = event_target_value(&event));
                            validation.set(None);
                        }/>
                    <label for="audit-from">"起始日期（UTC）"</label>
                    <input id="audit-from" type="date" min="0001-01-01" max="9999-12-31"
                        disabled=busy
                        on:input=move |event| {
                            filters.update(|filters| filters.from = event_target_value(&event));
                            validation.set(None);
                        }/>
                    <label for="audit-to">"结束日期（UTC）"</label>
                    <input id="audit-to" type="date" min="0001-01-01" max="9999-12-31"
                        disabled=busy
                        on:input=move |event| {
                            filters.update(|filters| filters.to = event_target_value(&event));
                            validation.set(None);
                        }/>
                    <button type="submit" class="quiet"
                        disabled=busy>"应用筛选"</button>
                </form>
                {move || validation.get().map(|message| view! {
                    <p class="list-empty" role="status">{message}</p>
                })}
                {move || state.with(|current| {
                    let loading = current.loading;
                    let error = current.error;
                    let retained = current.snapshot.is_some();
                    let query = local_query.get();
                    view! {
                        {loading.then(|| view! {
                            <p class="list-empty" role="status">"正在读取审计记录…"</p>
                        })}
                        {error.map(|message| view! {
                            <p class="list-empty" role="status">
                                {message}{retained.then_some(" 保留上次成功读取的记录。")}
                            </p>
                        })}
                        {current.snapshot.as_ref().map(|snapshot| audit_table(snapshot, state, current.busy(), &query))}
                    }
                })}
            </section>
        </section>
    }
}

fn audit_table(
    snapshot: &Snapshot,
    state: RwSignal<AuditState>,
    loading: bool,
    query: &str,
) -> impl IntoView + use<> {
    let result = &snapshot.page;
    let matching = matching_rows(&result.entries, query);
    let mut summary = match snapshot.filters.category {
        Some(category) => format!(
            "本页 {} 条{}记录，共 {} 条",
            result.entries.len(),
            category.label(),
            result.total
        ),
        None => format!(
            "本页 {} 条记录，共 {} 条",
            result.entries.len(),
            result.total
        ),
    };
    if let Some(class) = snapshot.filters.status_class {
        summary.push_str(" · ");
        summary.push_str(class.label());
    }
    if let Some(method) = snapshot.filters.method {
        summary.push_str(" · ");
        summary.push_str(if method == UNKNOWN_METHOD {
            "未记录或非标准方法"
        } else {
            method
        });
    }
    if valid_module(&snapshot.filters.module) {
        summary.push_str(" · ");
        summary.push_str(&snapshot.filters.module);
    }
    let offset = snapshot.offset;
    let outside = offset > 0 && offset >= result.total;
    let current = offset / AUDIT_PAGE_SIZE + 1;
    let pages = result.total.div_ceil(AUDIT_PAGE_SIZE).max(1);
    let pagination = format!("第 {current} / {pages} 页");
    let next = offset
        .checked_add(AUDIT_PAGE_SIZE)
        .filter(|&next| next < result.total);
    let filters = snapshot.filters.clone();
    let anchor = result.page_anchor.clone();
    let rows_empty = matching.is_empty();
    let rows = matching
        .into_iter()
        .map(|entry| {
            let status = (entry.status != 0).then(|| entry.status.to_string());
            view! {
                <tr>
                    <td>{entry.time.clone().unwrap_or_else(|| "—".to_owned())}</td>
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
        {if outside {
            view! {
                <div class="list-pagination" aria-label="审计记录分页">
                    <span role="status">"当前页超出最新记录范围。"</span>
                    <button type="button" class="quiet" disabled=loading
                        on:click=move |_| request_page(state, filters.clone(), 0, None)>"返回首页"</button>
                </div>
            }.into_any()
        } else if result.entries.is_empty() {
            view! { <p class="list-empty" role="status">"没有匹配的审计记录。"</p> }.into_any()
        } else {
            let previous_filters = filters.clone();
            let previous_anchor = anchor.clone();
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
                {rows_empty.then(|| view! {
                    <p class="list-empty" role="status">"本页没有匹配的审计记录。"</p>
                })}
                {(pages > 1).then(|| view! {
                    <div class="list-pagination" aria-label="审计记录分页">
                        <span role="status">{pagination}</span>
                        <button type="button" class="quiet" disabled={loading || offset == 0}
                            on:click=move |_| {
                                if offset > 0 {
                                    request_page(state, previous_filters.clone(), offset.saturating_sub(AUDIT_PAGE_SIZE), previous_anchor.clone());
                                }
                            }>"上一页"</button>
                        <button type="button" class="quiet" disabled={loading || next.is_none()}
                            on:click=move |_| {
                                if let Some(next) = next {
                                    request_page(state, filters.clone(), next, anchor.clone());
                                }
                            }>"下一页"</button>
                    </div>
                })}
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
    fn audit_export_uses_the_visible_page_and_projects_only_displayed_fields() {
        let page: AuditPage = serde_json::from_value(serde_json::json!({
            "total": 17,
            "entries": [
                {"time":"2026-12-01T00:00:00Z","actor":"operator","ip":"127.0.0.1",
                 "category":"change","method":"POST","status":503,
                 "path":"/api/example?q=private#anchor","detail":"private detail","via":"private proxy"},
                {"time":"2026-12-01T00:00:01Z","actor":"other","ip":"127.0.0.2",
                 "category":"access","method":"POST","status":503,"path":"/api/other"}
            ]
        }))
        .unwrap();
        let filters = AuditFilters {
            status_class: Some(StatusClass::ServerError),
            method: Some("POST"),
            ..Default::default()
        };
        assert!(page.fits(15, &filters));
        let state = AuditState {
            snapshot: Some(Snapshot {
                filters,
                offset: 15,
                page,
            }),
            ..Default::default()
        };
        let json = export_json(&state, "OPERATOR").unwrap().unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&json).unwrap(),
            serde_json::json!({
                "page":2,
                "entries":[{
                    "time":"2026-12-01T00:00:00Z","actor":"operator","ip":"127.0.0.1",
                    "category":"change","method":"POST","status":503,"path":"/api/example"
                }]
            })
        );
        assert!(export_json(&state, "unmatched").is_none());
    }

    #[test]
    fn audit_export_rejects_unavailable_pages_and_omits_unusable_values() {
        let page: AuditPage = serde_json::from_value(serde_json::json!({
            "total": 1,
            "entries": [{
                "time": "not a UTC timestamp",
                "actor": "name\nprivate",
                "ip": "invalid IP",
                "category": "legacy",
                "method": "CUSTOM",
                "path": "https://fixture.invalid/api/example"
            }]
        }))
        .unwrap();
        let mut state = AuditState {
            snapshot: Some(Snapshot {
                filters: AuditFilters::default(),
                offset: 0,
                page,
            }),
            ..Default::default()
        };
        let json = export_json(&state, "").unwrap().unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&json).unwrap()["entries"][0],
            serde_json::json!({
                "time":null,"actor":null,"ip":null,"category":"unknown",
                "method":null,"status":null,"path":null
            })
        );
        state.loading = true;
        assert!(export_json(&state, "").is_none());
        state.loading = false;
        state.error = Some("read failed");
        assert!(export_json(&state, "").is_none());
        state.error = None;
        state.snapshot = None;
        assert!(export_json(&state, "").is_none());
    }

    #[test]
    fn audit_report_requires_the_full_bounded_anchored_projection() {
        let anchor = "ab".repeat(64);
        let filter = AuditFilters {
            status_class: Some(StatusClass::ServerError),
            method: Some("POST"),
            module: "storage".into(),
            ..Default::default()
        };
        assert_eq!(
            filter.report_path(&anchor),
            format!(
                "api/audit?limit=100&offset=0&statusClass=5xx&method=POST&module=storage&anchor={anchor}"
            )
        );
        let entry = serde_json::json!({
            "time":"2026-12-01T00:00:00Z","actor":"operator","ip":"127.0.0.1",
            "category":"change","method":"POST","status":503,"module":"storage",
            "path":"/api/storage?q=private","detail":"private detail"
        });
        let page = |len, total, anchor: &str| {
            serde_json::from_value::<AuditPage>(serde_json::json!({
                "total": total, "entries": vec![entry.clone(); len], "pageAnchor": anchor
            }))
            .unwrap()
        };
        let matched = page(100, 103, &anchor);
        let result: serde_json::Value =
            serde_json::from_str(&report_json(&matched, &filter, 103, &anchor).unwrap()).unwrap();
        let shown = serde_json::json!({
            "time":"2026-12-01T00:00:00Z","actor":"operator","ip":"127.0.0.1",
            "category":"change","method":"POST","status":503,"path":"/api/storage"
        });
        assert_eq!(result, serde_json::json!({"entries": vec![shown; 100]}));

        assert!(report_json(&page(2, 2, &anchor), &filter, 2, &anchor).is_ok());
        for invalid in [
            page(99, 103, &anchor),
            page(101, 103, &anchor),
            page(100, 104, &anchor),
            page(100, 103, &"cd".repeat(64)),
        ] {
            assert!(report_json(&invalid, &filter, 103, &anchor).is_err());
        }
        let mut wrong_filter = filter.clone();
        wrong_filter.module = "audit".into();
        assert!(report_json(&matched, &wrong_filter, 103, &anchor).is_err());
    }

    #[test]
    fn audit_report_is_available_only_for_the_current_successful_anchored_read() {
        let mut state = AuditState {
            snapshot: Some(Snapshot {
                filters: AuditFilters::default(),
                offset: 15,
                page: AuditPage {
                    entries: Vec::new(),
                    total: 18,
                    page_anchor: None,
                },
            }),
            ..Default::default()
        };
        assert!(state.report_snapshot().is_none());
        state.snapshot.as_mut().unwrap().page.page_anchor = Some("ab".repeat(64));
        assert!(state.report_snapshot().is_some());
        state.report = ReportState::Loading;
        assert!(state.report_snapshot().is_none());
        state.report = ReportState::Idle;
        state.loading = true;
        assert!(state.report_snapshot().is_none());
        state.loading = false;
        state.error = Some("read failed");
        assert!(state.report_snapshot().is_none());
        state.error = None;
        state.snapshot.as_mut().unwrap().page.total = 0;
        assert!(state.report_snapshot().is_none());
    }

    #[test]
    fn audit_query_only_sends_fixed_categories_and_keeps_the_limit() {
        let filters = |category| AuditFilters {
            category,
            ..AuditFilters::default()
        };
        assert_eq!(filters(None).path(0), "api/audit?limit=15&offset=0");
        assert_eq!(
            filters(Some(Category::Unknown)).path(0),
            filters(None).path(0)
        );
        for (category, value) in [
            (Category::Login, "login"),
            (Category::Change, "change"),
            (Category::Access, "access"),
        ] {
            assert_eq!(
                filters(Some(category)).path(15),
                format!("api/audit?limit=15&offset=15&category={value}")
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
            filters.path(0),
            "api/audit?limit=15&offset=0&category=login&from=2024-02-29T00:00:00Z&to=2024-02-29T23:59:59.999999999Z"
        );
        filters.from.clear();
        assert_eq!(filters.validation_notice(), None);
        assert!(!filters.path(0).contains("&from="));
        filters.from = "2024-03-01".into();
        assert!(filters.validation_notice().is_some());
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
    fn audit_text_is_trimmed_and_encoded_for_the_same_server_query() {
        let mut filters = AuditFilters {
            text: "  a+b &q=监控#%  ".into(),
            ..AuditFilters::default()
        };
        assert_eq!(filters.validation_notice(), None);
        assert_eq!(
            filters.path(30),
            "api/audit?limit=15&offset=30&q=a%2Bb%20%26q%3D%E7%9B%91%E6%8E%A7%23%25"
        );
        filters.text = "监".repeat(MAX_QUERY_CHARS + 1);
        assert!(filters.validation_notice().is_some());
        filters.text = "text\u{0000}".into();
        assert!(filters.validation_notice().is_some());
    }

    #[test]
    fn audit_page_accepts_an_empty_offset_after_rotation() {
        let filters = AuditFilters::default();
        let page = AuditPage {
            entries: Vec::new(),
            total: 9,
            page_anchor: None,
        };
        assert!(page.fits(15, &filters));
        assert!(!page.fits(0, &filters));
        assert!(
            AuditPage {
                entries: Vec::new(),
                total: 0,
                page_anchor: None,
            }
            .fits(0, &filters)
        );
    }

    #[test]
    fn audit_page_reuses_exact_anchor_and_never_falls_back_mid_session() {
        let filters = AuditFilters {
            to: "2026-12-02".into(),
            ..Default::default()
        };
        let anchor = "ab".repeat(64);
        let page: AuditPage = serde_json::from_value(serde_json::json!({
            "total":0, "entries":[], "pageAnchor":anchor
        }))
        .unwrap();
        let legacy: AuditPage = serde_json::from_str(r#"{"total":0,"entries":[]}"#).unwrap();
        assert_eq!(
            filters.request_path(0, None),
            "api/audit?limit=15&offset=0&to=2026-12-02T23:59:59.999999999Z&anchor=latest"
        );
        assert_eq!(
            filters.request_path(15, page.page_anchor.as_deref()),
            format!(
                "api/audit?limit=15&offset=15&to=2026-12-02T23:59:59.999999999Z&anchor={anchor}"
            )
        );
        assert!(page.matches_anchor(0, None));
        assert!(page.matches_anchor(0, Some(&anchor)));
        assert!(page.matches_anchor(15, Some(&anchor)));
        assert!(!page.matches_anchor(15, Some(&"cd".repeat(64))));
        assert!(legacy.matches_anchor(0, None));
        assert!(legacy.matches_anchor(15, None));
        assert!(!legacy.matches_anchor(15, Some(&anchor)));
        for invalid in [serde_json::Value::Null, serde_json::json!("Ab".repeat(64))] {
            assert!(
                serde_json::from_value::<AuditPage>(serde_json::json!({
                    "total":0, "entries":[], "pageAnchor":invalid
                }))
                .is_err()
            );
        }
    }

    #[test]
    fn audit_status_selection_requires_matching_page_rows() {
        for (class, value) in StatusClass::OPTIONS
            .into_iter()
            .zip(["1xx", "2xx", "3xx", "4xx", "5xx", "unknown"])
        {
            let filters = AuditFilters {
                status_class: Some(class),
                ..AuditFilters::default()
            };
            assert_eq!(
                filters.path(15),
                format!("api/audit?limit=15&offset=15&statusClass={value}")
            );
        }
        let page = |status| {
            serde_json::from_value::<AuditPage>(serde_json::json!({
                "total": 1,
                "entries": [{
                    "time": "2026-12-01T00:00:00Z",
                    "actor": "admin",
                    "ip": "127.0.0.1",
                    "category": "change",
                    "status": status
                }]
            }))
            .unwrap()
        };
        let fits = |status, class| {
            page(status).fits(
                0,
                &AuditFilters {
                    status_class: Some(class),
                    ..Default::default()
                },
            )
        };
        assert!(fits(101, StatusClass::Informational));
        assert!(!fits(101, StatusClass::Success));
        assert!(!fits(200, StatusClass::ServerError));
        assert!(fits(503, StatusClass::ServerError));
        assert!(fits(0, StatusClass::Unknown));
        assert!(fits(600, StatusClass::Unknown));
    }

    #[test]
    fn audit_module_filter_uses_canonical_names_and_checks_returned_rows() {
        let mut filters = AuditFilters {
            method: Some("POST"),
            status_class: Some(StatusClass::ServerError),
            module: "openapi.json".into(),
            ..Default::default()
        };
        assert_eq!(filters.validation_notice(), None);
        assert_eq!(
            filters.path(15),
            "api/audit?limit=15&offset=15&statusClass=5xx&method=POST&module=openapi.json"
        );
        let page = |module: Option<&str>| {
            let mut entry = serde_json::json!({
                "actor":"admin", "ip":"127.0.0.1", "category":"change",
                "path":"/api/openapi.json", "method":"POST", "status":503
            });
            if let Some(module) = module {
                entry["module"] = serde_json::json!(module);
            }
            serde_json::from_value::<AuditPage>(serde_json::json!({
                "total":1, "entries":[entry]
            }))
            .unwrap()
        };
        assert!(page(Some("openapi.json")).fits(0, &filters));
        assert!(!page(Some("openapi")).fits(0, &filters));
        assert!(!page(None).fits(0, &filters));
        for invalid in [
            ".hidden",
            "Storage",
            "a/b",
            "a&offset=1",
            "中文",
            &"a".repeat(65),
        ] {
            filters.module = invalid.into();
            assert!(filters.validation_notice().is_some(), "{invalid}");
            assert!(!filters.path(15).contains("&module="));
        }
        filters.module.clear();
        assert!(page(None).fits(0, &filters));
    }

    #[test]
    fn audit_method_selection_composes_with_status_and_rejects_unfiltered_rows() {
        let mut filters = AuditFilters {
            status_class: Some(StatusClass::ServerError),
            method: Some("POST"),
            ..Default::default()
        };
        assert_eq!(
            filters.path(15),
            "api/audit?limit=15&offset=15&statusClass=5xx&method=POST"
        );
        let page = |method, status| {
            serde_json::from_value::<AuditPage>(serde_json::json!({
                "total": 1,
                "entries": [{
                    "time": "2026-12-01T00:00:00Z",
                    "actor": "admin",
                    "ip": "127.0.0.1",
                    "category": "change",
                    "method": method,
                    "status": status
                }]
            }))
            .unwrap()
        };
        assert!(page("POST", 503).fits(0, &filters));
        assert!(!page("GET", 503).fits(0, &filters));
        assert!(!page("POST", 200).fits(0, &filters));
        filters.method = Some(UNKNOWN_METHOD);
        assert!(page("", 503).fits(0, &filters));
        assert!(page("CUSTOM", 503).fits(0, &filters));
        assert!(!page("POST", 503).fits(0, &filters));
    }
}
