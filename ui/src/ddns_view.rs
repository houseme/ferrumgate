use std::collections::HashSet;

use leptos::{html, prelude::*};
use serde::{Deserialize, Serialize};
use wasm_bindgen_futures::spawn_local;
use web_sys::SubmitEvent;

use crate::{
    api::{self, Error},
    list::{DEFAULT_PAGE_SIZE, filter_sorted, paginate},
};

mod activation;
mod credentials;
mod provider_catalog;
mod record_edit;
mod task_draft;

const TASKS_PATH: &str = "api/ddns/tasks";
const SETTINGS_COMPARISON_PATH: &str = "api/ddns/settings/compare";
const DEFAULTS_PATH: &str = "api/ddns/defaults";
const RECORD_LIMIT: usize = 1_000;
const DNS_RECORD_TYPES: [&str; 8] = ["A", "AAAA", "CNAME", "TXT", "NS", "MX", "SRV", "CAA"];
const RECORD_CHANGE_LABELS: [&str; 3] = ["新增", "移除", "已修改"];
const SAVED_TASK_SEARCH_MAX_CHARS: usize = 64;
const TASK_NAME_MAX_CHARS: usize = 128;
const TASK_REMARK_MAX_CHARS: usize = 512;
const TASK_GROUP_MAX_CHARS: usize = 64;
const INVALID_SAVED_SEARCH: &str = "筛选词限 64 个字符，请移除控制字符后重试。";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GlobalSettings {
    enable: bool,
    delete_remote: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GlobalSettingsComparison {
    active: GlobalSettings,
    saved: GlobalSettings,
    pending_changes: GlobalSettings,
}

impl GlobalSettingsComparison {
    fn validate(self) -> Result<Self, Error> {
        if self.pending_changes.enable != (self.active.enable != self.saved.enable)
            || self.pending_changes.delete_remote
                != (self.active.delete_remote != self.saved.delete_remote)
        {
            return Err(Error::BadResponse);
        }
        Ok(self)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TimingDefaults {
    interval: u32,
    interval_min: u32,
    force_interval: u32,
    http_timeout: u32,
    webhook_timeout: u32,
}

impl TimingDefaults {
    fn validate(self) -> Result<Self, Error> {
        if self.interval_min == 0
            || self.interval < self.interval_min
            || self.http_timeout == 0
            || self.webhook_timeout == 0
        {
            return Err(Error::BadResponse);
        }
        Ok(self)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Task {
    key: String,
    name: String,
    enable: bool,
    group: String,
    provider: String,
    record_count: usize,
    remark: Option<String>,
    status: Option<TaskRuntime>,
    interval: Option<u32>,
    force_interval: Option<u32>,
    http_timeout: Option<u32>,
    records_reference_stun: Option<bool>,
}

#[derive(Clone, Copy, Default, PartialEq)]
struct TaskTiming {
    interval: Option<u32>,
    force_interval: Option<u32>,
    http_timeout: Option<u32>,
}

#[derive(Clone, Copy)]
enum StunReferenceFilter {
    All,
    Referenced,
    Unreferenced,
    Unknown,
}

impl StunReferenceFilter {
    fn value(self) -> &'static str {
        match self {
            Self::All => "",
            Self::Referenced => "referenced",
            Self::Unreferenced => "unreferenced",
            Self::Unknown => "unknown",
        }
    }

    fn matches(self, references: Option<bool>) -> bool {
        match self {
            Self::All => true,
            Self::Referenced => references == Some(true),
            Self::Unreferenced => references == Some(false),
            Self::Unknown => references.is_none(),
        }
    }
}

impl Task {
    fn label(&self) -> &str {
        if self.name.is_empty() {
            &self.key
        } else {
            &self.name
        }
    }

    fn timing(&self) -> TaskTiming {
        TaskTiming {
            interval: self.interval,
            force_interval: self.force_interval,
            http_timeout: self.http_timeout,
        }
    }

    fn metadata_expectation(&self) -> Option<MetadataExpectation> {
        let remark = self.remark.as_deref()?;
        if MetadataField::Remark.normalize(remark) != Some(remark)
            || MetadataField::Name.normalize(&self.name) != Some(self.name.as_str())
        {
            return None;
        }
        Some(MetadataExpectation {
            name: self.name.clone(),
            remark: remark.to_owned(),
            group: self.group.clone(),
        })
    }
}

#[derive(Clone, Serialize)]
struct MetadataExpectation {
    name: String,
    remark: String,
    #[serde(skip)]
    group: String,
}

#[derive(Serialize)]
struct MetadataUpdate<'a> {
    #[serde(flatten)]
    change: MetadataChange<'a>,
    expected: &'a MetadataExpectation,
}

#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
enum MetadataChange<'a> {
    Name(&'a str),
    Remark(&'a str),
}

#[derive(Deserialize)]
struct MetadataAck {
    ok: bool,
}

#[derive(Serialize)]
struct TaskGroupUpdate<'a> {
    keys: [&'a str; 1],
    group: &'a str,
    expected: GroupExpectation<'a>,
}

#[derive(Serialize)]
struct GroupExpectation<'a> {
    #[serde(flatten)]
    metadata: &'a MetadataExpectation,
    group: &'a str,
}

#[derive(Clone, Copy)]
struct GroupEditState {
    current_busy: RwSignal<bool>,
    saving: RwSignal<bool>,
    refresh_needed: RwSignal<bool>,
}

#[derive(Clone, Copy)]
enum MetadataField {
    Name,
    Remark,
    Group,
}

impl MetadataField {
    fn label(self) -> &'static str {
        match self {
            Self::Name => "名称",
            Self::Remark => "备注",
            Self::Group => "分组",
        }
    }

    fn max_chars(self) -> usize {
        match self {
            Self::Name => TASK_NAME_MAX_CHARS,
            Self::Remark => TASK_REMARK_MAX_CHARS,
            Self::Group => TASK_GROUP_MAX_CHARS,
        }
    }

    fn normalize(self, value: &str) -> Option<&str> {
        let value = value.trim();
        ((!value.is_empty() || !matches!(self, Self::Name))
            && value.chars().count() <= self.max_chars()
            && !value.chars().any(char::is_control))
        .then_some(value)
    }

    fn value(self, expected: &MetadataExpectation) -> &str {
        match self {
            Self::Name => &expected.name,
            Self::Remark => &expected.remark,
            Self::Group => &expected.group,
        }
    }
}

enum MetadataEdit {
    Closed,
    Editing(MetadataField),
    Review(MetadataField, String),
}

#[derive(Clone, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
struct TaskRuntime {
    invalid_config: Option<bool>,
    last_check: Option<String>,
    last_success: Option<String>,
    next_check: Option<String>,
    last_error: Option<TaskRuntimeError>,
}

#[derive(Clone, Deserialize, PartialEq)]
struct TaskRuntimeError {
    time: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TaskComparison {
    active_task: bool,
    pending_changes: Option<TaskChanges>,
}

impl TaskComparison {
    fn validate(self) -> Result<Self, Error> {
        if self.active_task != self.pending_changes.is_some() {
            return Err(Error::BadResponse);
        }
        Ok(self)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TaskChanges {
    name: bool,
    provider: bool,
    group: bool,
    remark: bool,
    enable: bool,
    interval: bool,
    force_interval: bool,
    http_timeout: bool,
    record_count: bool,
}

impl TaskChanges {
    fn labels(&self) -> Vec<&'static str> {
        [
            (self.name, "名称"),
            (self.provider, "DNS 提供商"),
            (self.group, "分组"),
            (self.remark, "备注"),
            (self.enable, "启用状态"),
            (self.interval, "检查间隔"),
            (self.force_interval, "强制同步间隔"),
            (self.http_timeout, "HTTP 超时"),
            (self.record_count, "记录数"),
        ]
        .into_iter()
        .filter_map(|(changed, label)| changed.then_some(label))
        .collect()
    }
}

#[derive(Deserialize)]
struct SavedTasksPage {
    items: Vec<Task>,
    offset: usize,
    limit: usize,
    total: usize,
    omitted: usize,
}

impl SavedTasksPage {
    fn validate(self, offset: usize) -> Result<Self, Error> {
        if self.offset != offset
            || self.limit != DEFAULT_PAGE_SIZE
            || self.items.len() != self.total.saturating_sub(offset).min(DEFAULT_PAGE_SIZE)
            || !self.items.iter().all(|task| valid_task_key(&task.key))
        {
            return Err(Error::BadResponse);
        }
        Ok(self)
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq, Serialize)]
struct Record {
    key: String,
    enable: bool,
    zone: String,
    sub: String,
    typ: String,
    ttl: u32,
    group: String,
}

#[derive(Default)]
struct RecordInventory {
    snapshot: Option<Vec<Record>>,
    reading: bool,
    error: Option<Error>,
}

impl RecordInventory {
    fn finish(
        &mut self,
        response: Result<Vec<Record>, Error>,
        requested: usize,
        count_matches: impl FnOnce(&[Record]) -> usize,
    ) -> usize {
        self.reading = false;
        let response = response.and_then(|records| {
            (records.len() <= RECORD_LIMIT)
                .then_some(records)
                .ok_or(Error::BadResponse)
        });
        match response {
            Ok(records) => {
                let page = if requested > 1 {
                    let count = count_matches(&records);
                    requested.min(count.div_ceil(DEFAULT_PAGE_SIZE).max(1))
                } else {
                    requested
                };
                self.snapshot = Some(records);
                self.error = None;
                page
            }
            Err(error) => {
                if !matches!(error, Error::Connection | Error::Http(429 | 502..=504)) {
                    self.snapshot = None;
                }
                self.error = Some(error);
                requested
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RecordComparison {
    active_task: bool,
    added: Vec<String>,
    removed: Vec<String>,
    changed: Vec<String>,
    order_changed: bool,
}

impl RecordComparison {
    fn validate(self) -> Result<Self, Error> {
        if self.added.len() + self.changed.len() > RECORD_LIMIT
            || self.removed.len() + self.changed.len() > RECORD_LIMIT
            || (!self.active_task
                && (!self.removed.is_empty() || !self.changed.is_empty() || self.order_changed))
        {
            return Err(Error::BadResponse);
        }
        let mut keys = HashSet::with_capacity(self.change_count());
        if !self
            .groups("")
            .flat_map(|(_, keys)| keys)
            .all(|key| valid_task_key(key) && keys.insert(key.as_str()))
        {
            return Err(Error::BadResponse);
        }
        Ok(self)
    }

    fn groups<'a>(&'a self, filter: &str) -> impl Iterator<Item = (&'static str, &'a [String])> {
        [
            (RECORD_CHANGE_LABELS[0], self.added.as_slice()),
            (RECORD_CHANGE_LABELS[1], self.removed.as_slice()),
            (RECORD_CHANGE_LABELS[2], self.changed.as_slice()),
        ]
        .into_iter()
        .filter(move |(label, _)| filter.is_empty() || *label == filter)
    }

    fn change_count(&self) -> usize {
        self.added.len() + self.removed.len() + self.changed.len()
    }

    fn matching_count(&self, filter: &str) -> usize {
        self.groups(filter).map(|(_, keys)| keys.len()).sum()
    }
}

enum Load<T> {
    Pending,
    Ready(T),
    Failed(&'static str),
}

#[derive(Clone, PartialEq)]
struct SelectedTask {
    key: String,
    name: String,
    path: String,
    runtime: Option<TaskRuntime>,
    timing: TaskTiming,
    records_reference_stun: Option<bool>,
}

impl SelectedTask {
    fn new(task: &Task, path: String) -> Self {
        Self {
            key: task.key.clone(),
            name: task.label().to_owned(),
            path,
            runtime: task.status.clone(),
            timing: task.timing(),
            records_reference_stun: task.records_reference_stun,
        }
    }
}

fn valid_task_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 64
        && key != "batch-delete"
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

fn records_path(key: &str) -> Option<String> {
    valid_task_key(key).then(|| format!("{TASKS_PATH}/{key}/records"))
}

fn saved_task_path(key: &str) -> Option<String> {
    valid_task_key(key).then(|| format!("{TASKS_PATH}/{key}/saved"))
}

fn task_metadata_path(key: &str) -> Option<String> {
    valid_task_key(key).then(|| format!("{TASKS_PATH}/{key}/metadata"))
}

fn saved_task_comparison_path(key: &str) -> Option<String> {
    saved_task_path(key).map(|path| path + "/compare")
}

fn saved_records_path(key: &str) -> Option<String> {
    valid_task_key(key).then(|| format!("{TASKS_PATH}/{key}/saved/records"))
}

fn saved_records_comparison_path(key: &str) -> Option<String> {
    saved_records_path(key).map(|path| path + "/compare")
}

fn ddns_notice(error: Error, not_found: &'static str) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效。请刷新页面后重新登录。",
        Error::Http(404) => not_found,
        _ => error.notice(),
    }
}

fn load_record_inventory(
    inventory: RwSignal<RecordInventory>,
    busy: RwSignal<bool>,
    page: RwSignal<usize>,
    path: String,
    count_matches: impl FnOnce(&[Record]) -> usize + 'static,
) {
    if busy.get_untracked() {
        return;
    }
    batch(|| {
        busy.set(true);
        inventory.update(|state| state.reading = true);
    });
    spawn_local(async move {
        let response = api::get::<Vec<Record>>(&path).await;
        finish_record_inventory(inventory, busy, page, response, count_matches);
    });
}

fn finish_record_inventory(
    inventory: RwSignal<RecordInventory>,
    busy: RwSignal<bool>,
    page: RwSignal<usize>,
    response: Result<Vec<Record>, Error>,
    count_matches: impl FnOnce(&[Record]) -> usize,
) {
    batch(|| {
        if let Some(requested) = page.try_get_untracked()
            && let Some(current) =
                inventory.try_update(|state| state.finish(response, requested, count_matches))
            && current != requested
        {
            let _ = page.try_set(current);
        }
        let _ = busy.try_set(false);
    });
}

#[component]
pub fn DdnsView(administrator: bool) -> impl IntoView {
    let tasks = RwSignal::new(Load::<Vec<Task>>::Pending);
    let records = RwSignal::new(RecordInventory::default());
    let busy = RwSignal::new(false);
    let group_edit = GroupEditState {
        current_busy: busy,
        saving: RwSignal::new(false),
        refresh_needed: RwSignal::new(false),
    };
    let selected = RwSignal::new(None::<SelectedTask>);
    let task_query = RwSignal::new(String::new());
    let task_stun_filter = RwSignal::new(StunReferenceFilter::All);
    let record_query = RwSignal::new(String::new());
    let record_type = RwSignal::new(String::new());
    let task_page = RwSignal::new(1_usize);
    let record_page = RwSignal::new(1_usize);
    let record_type_disabled = Memo::new(move |_| {
        records.with(|state| state.reading || state.snapshot.as_ref().is_none_or(Vec::is_empty))
    });
    let clear_records = move || {
        let _ = records.try_set(RecordInventory::default());
        let _ = record_query.try_set(String::new());
        let _ = record_type.try_set(String::new());
        let _ = record_page.try_set(1);
    };
    let load_active_records = move |path: String| {
        if !selected.with_untracked(|task| task.as_ref().is_some_and(|task| task.path == path)) {
            return;
        }
        load_record_inventory(records, busy, record_page, path, move |rows| {
            record_query.with_untracked(|query| {
                record_type.with_untracked(|typ| {
                    if typ.is_empty() && query.trim().is_empty() {
                        rows.len()
                    } else {
                        filter_records(rows, query, typ).len()
                    }
                })
            })
        });
    };
    let refresh_tasks = move || {
        if busy.get_untracked() || group_edit.saving.get_untracked() {
            return;
        }
        batch(|| {
            busy.set(true);
            tasks.set(Load::Pending);
        });
        spawn_local(async move {
            let result = api::get::<Vec<Task>>(TASKS_PATH).await;
            batch(|| {
                let result = match result {
                    Ok(tasks) => {
                        let _ = group_edit.refresh_needed.try_set(false);
                        Load::Ready(tasks)
                    }
                    Err(error) => {
                        if matches!(
                            error,
                            Error::Http(401 | 403 | 404 | 409) | Error::BadResponse
                        ) {
                            clear_records();
                            let _ = selected.try_set(None);
                        }
                        Load::Failed(ddns_notice(error, "当前 DDNS 数据不可用。"))
                    }
                };
                let _ = tasks.try_set(result);
                let _ = busy.try_set(false);
            });
        });
    };

    Effect::new(move |_| {
        let previous = selected.get_untracked();
        let requested = task_page.get_untracked();
        let updated = tasks.with(|result| {
            let Load::Ready(rows) = result else {
                return None;
            };
            let next = previous.as_ref().and_then(|previous| {
                rows.iter()
                    .find(|task| task.key == previous.key)
                    .map(|task| SelectedTask::new(task, previous.path.clone()))
            });
            let page = if requested > 1 {
                task_query.with_untracked(|query| {
                    let matching = filter_tasks(rows, query, task_stun_filter.get_untracked());
                    paginate(&matching, requested, DEFAULT_PAGE_SIZE).number
                })
            } else {
                1
            };
            Some((next, page))
        });
        let Some((next, page)) = updated else { return };
        batch(|| {
            if page != requested {
                task_page.set(page);
            }
            if next != previous {
                if next.is_none() {
                    clear_records();
                }
                selected.set(next);
            }
        });
    });
    refresh_tasks();

    view! {
        <section class="overview configuration-view">
            <div class="overview-heading">
                <h1>"动态域名"</h1>
                <button class="quiet" type="button" disabled=move || busy.get() || group_edit.saving.get()
                    on:click=move |_| refresh_tasks()
                >"刷新任务"</button>
            </div>
            <GlobalSettingsView/>
            <provider_catalog::ProviderCatalog tasks/>
            <section class="module-panel configuration-panel">
                <h2>"当前 DDNS 任务"</h2>
                {move || group_edit.refresh_needed.get().then(|| {
                    status("分组可能已变更。请刷新当前任务列表核对。")
                })}
                <div class="configuration-toolbar">
                    {filter_input("ddns-task-filter", "筛选任务", task_query, task_page)}
                    <label for="ddns-task-stun-filter">"记录 STUN 引用"</label>
                    <select id="ddns-task-stun-filter" prop:value=move || task_stun_filter.get().value()
                        on:change=move |event| {
                            let filter = match event_target_value(&event).as_str() {
                                "" => StunReferenceFilter::All,
                                "referenced" => StunReferenceFilter::Referenced,
                                "unreferenced" => StunReferenceFilter::Unreferenced,
                                "unknown" => StunReferenceFilter::Unknown,
                                _ => return,
                            };
                            batch(|| {
                                task_stun_filter.set(filter);
                                task_page.set(1);
                            });
                        }>
                        <option value="">"全部任务"</option>
                        <option value="referenced">"已配置引用"</option>
                        <option value="unreferenced">"未配置引用"</option>
                        <option value="unknown">"未知"</option>
                    </select>
                </div>
                {move || tasks.with(|result| {
                    let rows = match result {
                        Load::Pending => return status("正在读取 DDNS 任务…"),
                        Load::Failed(reason) => return status(reason),
                        Load::Ready(rows) if rows.is_empty() => return status("暂无 DDNS 任务。"),
                        Load::Ready(rows) => rows,
                    };
                    let filtered = task_query.with(|query| filter_tasks(rows, query, task_stun_filter.get()));
                    let page = paginate(&filtered, task_page.get(), DEFAULT_PAGE_SIZE);
                    if page.rows.is_empty() {
                        return status("没有匹配的 DDNS 任务。");
                    }
                    let rendered = page.rows.iter().map(|task| {
                        let key = task.key.clone();
                        let name = task.label().to_owned();
                        let selection = records_path(&key).map(|path| SelectedTask::new(task, path));
                        let unavailable = selection.is_none();
                        view! {
                            <tr>
                                <th scope="row">
                                    <button type="button" class="quiet"
                                        disabled=move || unavailable || busy.get()
                                        aria-pressed=move || selected.with(|item| {
                                            item.as_ref().is_some_and(|item| item.key == key)
                                        }).to_string()
                                        on:click=move |_| {
                                            if !busy.get_untracked() && let Some(item) = &selection {
                                                batch(|| {
                                                    if !selected.with_untracked(|current| {
                                                        current.as_ref().is_some_and(|current| current.key == item.key)
                                                    }) {
                                                        clear_records();
                                                        selected.set(Some(item.clone()));
                                                    }
                                                    load_active_records(item.path.clone());
                                                });
                                            }
                                        }>{name}</button>
                                    {unavailable.then(|| view! { <div class="help">"记录无法读取"</div> })}
                                </th>
                                <td>{task.provider.clone()}</td>
                                <td>{task.group.clone()}</td>
                                <td>{task.record_count}</td>
                                <td>{stun_reference_label(task.records_reference_stun)}</td>
                                <td>{enabled_badge(task.enable)}</td>
                            </tr>
                        }
                    }).collect_view();
                    view! {
                        <div class="configuration-table">
                            <table>
                                <thead><tr><th scope="col">"名称"</th><th scope="col">"DNS 提供商"</th>
                                    <th scope="col">"分组"</th><th scope="col">"记录数"</th>
                                    <th scope="col">"STUN 引用"</th><th scope="col">"状态"</th></tr></thead>
                                <tbody>{rendered}</tbody>
                            </table>
                        </div>
                        {page_controls("任务分页", page.number, page.count, None, move |number| task_page.set(number))}
                    }.into_any()
                })}
            </section>
            {move || selected.with(|selection| {
                let Some(item) = selection else { return ().into_any(); };
                let snapshot = tasks.with(|result| match result {
                    Load::Pending => status("正在刷新运行状态…"),
                    Load::Failed(_) => status("当前运行状态无法读取。"),
                    Load::Ready(_) => view! {
                        {task_timing_details(item.timing, "当前生效的时间选项", "—")}
                        <p class="help">"记录 STUN 引用 "{stun_reference_label(item.records_reference_stun)}</p>
                        {task_runtime_summary(item.runtime.as_ref())}
                    }.into_any(),
                });
                view! {
                    <section class="module-panel configuration-panel" aria-labelledby="ddns-runtime-heading">
                        <h2 id="ddns-runtime-heading">"任务运行状态 · "{item.name.clone()}</h2>
                        {snapshot}
                    </section>
                }.into_any()
            })}
            <section class="module-panel configuration-panel">
                <h2>"DNS 记录"</h2>
                {move || selected.with(|selection| {
                    let Some(item) = selection else {
                        return status("请选择任务查看 DNS 记录。");
                    };
                    let path = item.path.clone();
                    view! {
                        <div class="configuration-toolbar">
                            <p>{item.name.clone()}</p>
                            <button type="button" class="quiet" disabled=move || busy.get()
                                on:click=move |_| load_active_records(path.clone())>"刷新记录"</button>
                            {filter_input("ddns-record-filter", "筛选记录", record_query, record_page)}
                            {record_type_filter("ddns-active-record-type", "当前记录类型", record_type, record_page, record_type_disabled)}
                        </div>
                        {move || records.with(|state| record_inventory_view(state, RecordSource::Active, |rows| {
                            record_query.with(|query| record_type.with(|typ| records_table(rows, query, typ, record_page)))
                        }))}
                    }.into_any()
                })}
            </section>
            <SavedTasksView administrator group_edit/>
        </section>
    }
}

#[component]
fn GlobalSettingsView() -> impl IntoView {
    let result = RwSignal::new(None::<Load<GlobalSettingsComparison>>);
    let load = move |_| {
        if result.with_untracked(|result| matches!(result, Some(Load::Pending))) {
            return;
        }
        result.set(Some(Load::Pending));
        spawn_local(async move {
            let outcome = api::get(SETTINGS_COMPARISON_PATH)
                .await
                .and_then(GlobalSettingsComparison::validate);
            let response = match outcome {
                Ok(comparison) => Load::Ready(comparison),
                Err(Error::Http(503)) => Load::Failed("已保存配置读取繁忙，请稍后重试。"),
                Err(error) => Load::Failed(ddns_notice(error, "此实例未提供 DDNS 全局设置对比。")),
            };
            let _ = result.try_set(Some(response));
        });
    };

    view! {
        <section class="module-panel configuration-panel" aria-labelledby="ddns-global-settings-heading">
            <h2 id="ddns-global-settings-heading">"DDNS 全局设置"</h2>
            <button type="button" class="quiet"
                disabled=move || result.with(|result| matches!(result, Some(Load::Pending)))
                on:click=load>
                {move || if result.with(Option::is_none) { "读取全局设置" } else { "刷新全局设置" }}
            </button>
            {move || result.with(|result| match result {
                None => ().into_any(),
                Some(Load::Pending) => status("正在读取 DDNS 全局设置…"),
                Some(Load::Failed(reason)) => status(reason),
                Some(Load::Ready(comparison)) => {
                    let rows = [
                        ("DDNS 全局开关", comparison.active.enable, comparison.saved.enable,
                            comparison.pending_changes.enable, ["已停用", "已启用"]),
                        ("默认勾选删除提供商记录", comparison.active.delete_remote, comparison.saved.delete_remote,
                            comparison.pending_changes.delete_remote, ["未勾选", "已勾选"]),
                    ].into_iter().map(|(name, active, saved, pending, labels)| {
                        view! {
                            <tr>
                                <th scope="row">{name}</th>
                                <td>{labels[usize::from(active)]}</td>
                                <td>{labels[usize::from(saved)]}</td>
                                <td>{if pending { "待生效" } else { "一致" }}</td>
                            </tr>
                        }
                    }).collect_view();
                    view! {
                        <div class="configuration-table">
                            <table aria-label="DDNS 全局设置对比">
                                <thead><tr><th scope="col">"设置"</th><th scope="col">"当前配置"</th>
                                    <th scope="col">"已保存"</th><th scope="col">"状态"</th></tr></thead>
                                <tbody>{rows}</tbody>
                            </table>
                        </div>
                    }.into_any()
                }
            })}
            <TimingDefaultsView/>
        </section>
    }
}

#[component]
fn TimingDefaultsView() -> impl IntoView {
    let result = RwSignal::new(None::<Load<TimingDefaults>>);
    let load = move |_| {
        if result.with_untracked(|state| matches!(state, Some(Load::Pending))) {
            return;
        }
        result.set(Some(Load::Pending));
        spawn_local(async move {
            let response = match api::get(DEFAULTS_PATH)
                .await
                .and_then(TimingDefaults::validate)
            {
                Ok(defaults) => Load::Ready(defaults),
                Err(error) => Load::Failed(ddns_notice(error, "此实例未提供 DDNS 默认值。")),
            };
            let _ = result.try_set(Some(response));
        });
    };

    view! {
        <section aria-labelledby="ddns-timing-defaults-heading">
            <h3 id="ddns-timing-defaults-heading">"时间默认值"</h3>
            <button type="button" class="quiet"
                disabled=move || result.with(|state| matches!(state, Some(Load::Pending)))
                on:click=load>
                {move || if result.with(Option::is_none) { "读取时间默认值" } else { "刷新时间默认值" }}
            </button>
            {move || result.with(|state| match state {
                None => ().into_any(),
                Some(Load::Pending) => status("正在读取 DDNS 时间默认值…"),
                Some(Load::Failed(reason)) => status(reason),
                Some(Load::Ready(defaults)) => {
                    let rows = [
                        ("检查间隔", defaults.interval, "—"),
                        ("最短检查间隔", defaults.interval_min, "—"),
                        ("强制同步间隔", defaults.force_interval, "关闭周期性强制同步"),
                        ("HTTP 超时", defaults.http_timeout, "—"),
                        ("Webhook 超时", defaults.webhook_timeout, "—"),
                    ].into_iter().map(|(label, seconds, zero)| view! {
                        <div><dt>{label}</dt><dd>{format_timing_value(Some(seconds), zero)}</dd></div>
                    }).collect_view();
                    view! { <dl class="metrics">{rows}</dl> }.into_any()
                }
            })}
        </section>
    }
}

#[component]
fn SavedTasksView(administrator: bool, group_edit: GroupEditState) -> impl IntoView {
    let list = RwSignal::new(None::<Load<SavedTasksPage>>);
    let requested_page = RwSignal::new(1_usize);
    let search_input = NodeRef::<html::Input>::new();
    let applied_search = RwSignal::new(String::new());
    let input = NodeRef::<html::Input>::new();
    let result = RwSignal::new(None::<Load<Task>>);
    let detail_pending = RwSignal::new(false);
    let saving_metadata = RwSignal::new(false);
    let metadata_notice = RwSignal::new(None::<(String, &'static str)>);
    let draft_verification = RwSignal::new(None::<task_draft::TaskDraft>);
    let busy = Memo::new(move |_| {
        list.with(|state| matches!(state, Some(Load::Pending)))
            || result.with(|state| matches!(state, Some(Load::Pending)))
            || detail_pending.get()
            || saving_metadata.get()
    });
    let read_page = move |page: usize| {
        if busy.get_untracked() {
            return;
        }
        let Some(offset) = page
            .checked_sub(1)
            .and_then(|index| index.checked_mul(DEFAULT_PAGE_SIZE))
        else {
            return;
        };
        batch(|| {
            requested_page.set(page);
            result.set(None);
            metadata_notice.set(None);
            list.set(Some(Load::Pending));
        });
        spawn_local(async move {
            let mut path =
                format!("api/ddns/tasks-saved?offset={offset}&limit={DEFAULT_PAGE_SIZE}");
            applied_search.with_untracked(|query| {
                if !query.is_empty() {
                    path.push_str("&q=");
                    path.push_str(&String::from(web_sys::js_sys::encode_uri_component(query)));
                }
            });
            let response = api::get::<SavedTasksPage>(&path)
                .await
                .and_then(|page| page.validate(offset));
            let _ = list.try_set(Some(match response {
                Ok(page) => Load::Ready(page),
                Err(Error::Http(400)) => Load::Failed(INVALID_SAVED_SEARCH),
                Err(error) => {
                    Load::Failed(ddns_notice(error, "此实例未提供已保存的 DDNS 任务列表。"))
                }
            }));
        });
    };
    let submit_search = move |event: SubmitEvent| {
        event.prevent_default();
        if busy.get_untracked() {
            return;
        }
        let Some(search_input) = search_input.get_untracked() else {
            return;
        };
        let query = search_input.value();
        if query.chars().count() > SAVED_TASK_SEARCH_MAX_CHARS
            || query.chars().any(char::is_control)
        {
            batch(|| {
                result.set(None);
                metadata_notice.set(None);
                list.set(Some(Load::Failed(INVALID_SAVED_SEARCH)));
            });
            return;
        }
        let query = query.trim();
        batch(|| {
            let page = if applied_search.with_untracked(|applied| applied == query) {
                requested_page.get_untracked()
            } else {
                applied_search.set(query.to_owned());
                1
            };
            read_page(page);
        });
    };
    let lookup = move |key: String| {
        if busy.get_untracked() {
            return;
        }
        metadata_notice.set(None);
        let Some(path) = saved_task_path(&key) else {
            result.set(Some(Load::Failed("任务标识无效。")));
            return;
        };
        if let Some(input) = input.get_untracked() {
            input.set_value(&key);
            let _ = input.focus();
        }
        result.set(Some(Load::Pending));
        spawn_local(async move {
            let response = match api::get::<Task>(&path).await {
                Ok(task) if task.key == key => Load::Ready(task),
                Ok(_) => Load::Failed(Error::BadResponse.notice()),
                Err(Error::Http(409)) => Load::Failed("已保存的任务标识重复或配置无效。"),
                Err(error) => Load::Failed(ddns_notice(
                    error,
                    "找不到已保存的 DDNS 任务，或此实例未提供检视接口。",
                )),
            };
            let _ = result.try_set(Some(response));
        });
    };
    let submit = move |event: SubmitEvent| {
        event.prevent_default();
        if let Some(input) = input.get_untracked() {
            lookup(input.value());
        }
    };

    view! {
        <section class="module-panel configuration-panel" aria-labelledby="ddns-saved-heading">
            <h2 id="ddns-saved-heading">"已保存的 DDNS 任务"</h2>
            {administrator.then(|| view! {
                <task_draft::TaskDraftView busy saving=saving_metadata list loaded=result notice=metadata_notice verification=draft_verification/>
            })}
            <form class="configuration-toolbar" method="get" on:submit=submit_search>
                <label for="ddns-saved-search">"筛选已保存任务"</label>
                <input id="ddns-saved-search" node_ref=search_input type="search" maxlength="128"
                    placeholder="名称、任务标识、DNS 提供商或分组" readonly=move || busy.get()/>
                <button type="submit" class="quiet" disabled=move || busy.get()>
                    "查询已保存列表"
                </button>
            </form>
            {move || list.with(|list| match list {
                None => ().into_any(),
                Some(Load::Pending) => status("正在读取已保存的 DDNS 任务列表…"),
                Some(Load::Failed(reason)) => status(reason),
                Some(Load::Ready(page)) => saved_tasks_table(
                    page, applied_search.with(|query| !query.is_empty()), read_page, lookup, busy
                ),
            })}
            <h3>"已保存任务摘要"</h3>
            <p class="help">"按任务标识查看已保存的配置，包括尚未加载的草稿。"</p>
            <form class="configuration-toolbar" method="get" on:submit=submit>
                <label for="ddns-saved-key">"任务标识（key）"</label>
                <input id="ddns-saved-key" node_ref=input type="text" required
                    pattern=r"[A-Za-z0-9_\-]{1,64}" autocomplete="off" spellcheck="false"
                    readonly=move || busy.get() on:input=move |_| {
                        if !busy.get_untracked() {
                            batch(|| {
                                result.set(None);
                                metadata_notice.set(None);
                            });
                        }
                    }/>
                <button type="submit" class="quiet" disabled=move || busy.get()>"查看已保存任务"</button>
            </form>
            {move || metadata_notice.with(|notice| notice.as_ref().map(|(key, message)| {
                let key = key.clone();
                let message = *message;
                view! {
                    <div class="configuration-toolbar">
                        <p class="configuration-message" role="status">{message}</p>
                        <button type="button" class="quiet" disabled=move || busy.get()
                            on:click=move |_| lookup(key.clone())>"重新读取该任务"</button>
                    </div>
                }
            }))}
            {move || result.with(|loaded| match loaded {
                None => ().into_any(),
                Some(Load::Pending) => status("正在读取已保存的 DDNS 任务…"),
                Some(Load::Failed(reason)) => status(reason),
                Some(Load::Ready(task)) => view! {
                    <dl class="metrics">
                        <div><dt>"名称"</dt><dd>{task.label().to_owned()}</dd></div>
                        <div><dt>"任务标识"</dt><dd>{task.key.clone()}</dd></div>
                        <div><dt>"DNS 提供商"</dt><dd>{task.provider.clone()}</dd></div>
                        <div><dt>"分组"</dt><dd>{task.group.clone()}</dd></div>
                        <div><dt>"备注"</dt><dd>{task.remark.as_deref().filter(|remark| !remark.is_empty()).unwrap_or("—").to_owned()}</dd></div>
                        <div><dt>"记录数"</dt><dd>{task.record_count}</dd></div>
                        <div><dt>"记录 STUN 引用"</dt><dd>{stun_reference_label(task.records_reference_stun)}</dd></div>
                        <div><dt>"启用状态"</dt><dd>{enabled_badge(task.enable)}</dd></div>
                    </dl>
                    {draft_verification.with(|draft| {
                        draft.as_ref().map(|draft| draft.verification_view(task))
                    })}
                    {task_timing_details(task.timing(), "已保存时间选项", "自动")}
                    {administrator.then(|| saved_metadata_editor(task, busy, saving_metadata, result, list, metadata_notice, group_edit))}
                    {administrator.then(|| view! {
                        <activation::SavedTaskActivation task_key=task.key.clone() saved_enabled=task.enable
                            busy pending=detail_pending loaded=result list notice=metadata_notice/>
                    })}
                    {(administrator && !task.enable && task.provider == "cloudflare").then(|| view! {
                        <credentials::CloudflareCredentials task_key=task.key.clone() busy pending=detail_pending/>
                    })}
                    <SavedTaskComparison task_key=task.key.clone() summary_busy=busy pending=detail_pending/>
                    <SavedRecords task_key=task.key.clone() administrator summary_busy=busy pending=detail_pending/>
                    <SavedRecordsComparison task_key=task.key.clone() summary_busy=busy pending=detail_pending/>
                }.into_any(),
            })}
        </section>
    }
}

fn saved_metadata_editor(
    task: &Task,
    busy: Memo<bool>,
    saving: RwSignal<bool>,
    loaded: RwSignal<Option<Load<Task>>>,
    list: RwSignal<Option<Load<SavedTasksPage>>>,
    notice: RwSignal<Option<(String, &'static str)>>,
    group_edit: GroupEditState,
) -> AnyView {
    let (Some(path), Some(expected)) = (task_metadata_path(&task.key), task.metadata_expectation())
    else {
        return ().into_any();
    };
    let can_edit_group =
        MetadataField::Group.normalize(&expected.group) == Some(expected.group.as_str());
    let draft = RwSignal::new(String::new());
    let expected = StoredValue::new(expected);
    let key = StoredValue::new(task.key.clone());
    let path = StoredValue::new(path);
    let edit = RwSignal::new(MetadataEdit::Closed);
    let validation = RwSignal::new(None::<&'static str>);
    let review = move |event: SubmitEvent| {
        event.prevent_default();
        if busy.get_untracked() {
            return;
        }
        let Some(field) = edit.with_untracked(|state| match state {
            MetadataEdit::Editing(field) => Some(*field),
            _ => None,
        }) else {
            return;
        };
        let Some(proposed) =
            draft.with_untracked(|value| field.normalize(value).map(str::to_owned))
        else {
            validation.set(Some(match field {
                MetadataField::Name => "请输入名称，最多 128 个字符，且不可包含控制字符。",
                MetadataField::Remark => "备注最多 512 个字符，请移除控制字符。",
                MetadataField::Group => "分组最多 64 个字符，请移除控制字符。",
            }));
            return;
        };
        if expected.with_value(|expected| field.value(expected) == proposed) {
            validation.set(Some("尚未修改。"));
            return;
        }
        edit.set(MetadataEdit::Review(field, proposed));
    };
    let save = move |_| {
        if saving.get_untracked() || busy.get_untracked() {
            return;
        }
        let Some((field, proposed)) = edit.with_untracked(|state| match state {
            MetadataEdit::Review(field, proposed) => Some((*field, proposed.clone())),
            _ => None,
        }) else {
            return;
        };
        let changing_group = matches!(field, MetadataField::Group);
        if changing_group && group_edit.current_busy.get_untracked() {
            return;
        }
        let expected = expected.get_value();
        let key = key.get_value();
        if !loaded.with_untracked(|result| {
            matches!(result, Some(Load::Ready(task)) if task.key == key
                && task.name == expected.name && task.remark.as_deref() == Some(expected.remark.as_str())
                && (!changing_group || task.group == expected.group))
        }) {
            return;
        }
        let path = path.get_value();
        batch(|| {
            saving.set(true);
            if changing_group {
                group_edit.saving.set(true);
            }
        });
        spawn_local(async move {
            let change = match field {
                MetadataField::Name => Some(MetadataChange::Name(&proposed)),
                MetadataField::Remark => Some(MetadataChange::Remark(&proposed)),
                MetadataField::Group => None,
            };
            let outcome = if let Some(change) = change {
                api::put::<MetadataAck>(
                    &path,
                    &MetadataUpdate {
                        change,
                        expected: &expected,
                    },
                )
                .await
            } else {
                api::put::<MetadataAck>(
                    "api/ddns/tasks-group",
                    &TaskGroupUpdate {
                        keys: [&key],
                        group: &proposed,
                        expected: GroupExpectation {
                            metadata: &expected,
                            group: &expected.group,
                        },
                    },
                )
                .await
            };
            let message = match outcome {
                Ok(ack) if ack.ok => match field {
                    MetadataField::Name => "名称已保存，将在重启后生效。请重新读取任务核对。",
                    MetadataField::Remark => "备注已保存，将在重启后生效。请重新读取任务核对。",
                    MetadataField::Group => "分组已保存，无需重启。请重新读取任务核对。",
                },
                Ok(_) => Error::BadResponse.notice(),
                Err(Error::Http(409)) if changing_group => {
                    "任务名称、备注或分组已变更，或任务标识不再唯一。请重新读取任务。"
                }
                Err(Error::Http(409)) => "任务名称或备注已变更。请重新读取后再编辑。",
                Err(Error::Http(403)) => "当前会话无权保存任务元数据。",
                Err(error) => ddns_notice(error, "已保存任务不存在或无法编辑。"),
            };
            batch(|| {
                let _ = loaded.try_set(None);
                if !matches!(field, MetadataField::Remark) {
                    let _ = list.try_set(None);
                }
                if changing_group {
                    let _ = group_edit.refresh_needed.try_set(true);
                    let _ = group_edit.saving.try_set(false);
                }
                let _ = notice.try_set(Some((key, message)));
                let _ = saving.try_set(false);
            });
        });
    };

    view! {
        <section aria-labelledby="ddns-metadata-edit-heading">
            <h3 id="ddns-metadata-edit-heading">"编辑任务元数据"</h3>
            {move || {
                if saving.get() {
                    return status("正在保存任务…");
                }
                edit.with(|state| match state {
                    MetadataEdit::Closed => [MetadataField::Name, MetadataField::Remark, MetadataField::Group].into_iter().filter(|field| {
                        !matches!(field, MetadataField::Group) || can_edit_group
                    }).map(|field| {
                        let label = format!("编辑{}", field.label());
                        view! {
                            <button type="button" class="quiet" disabled=move || busy.get()
                                on:click=move |_| {
                                    if !busy.get_untracked() {
                                        draft.set(expected.with_value(|expected| field.value(expected).to_owned()));
                                        validation.set(None);
                                        edit.set(MetadataEdit::Editing(field));
                                    }
                                }>{label}</button>
                        }
                    }).collect_view().into_any(),
                    MetadataEdit::Editing(field) => {
                        let label = format!("新{}", field.label());
                        let maxlength = (field.max_chars() * 2).to_string();
                        let id = match field {
                            MetadataField::Name => "ddns-task-name",
                            MetadataField::Remark => "ddns-task-remark",
                            MetadataField::Group => "ddns-task-group",
                        };
                        view! {
                            <form class="perf-card-body" on:submit=review>
                                <label for=id>{label}</label>
                                <input id=id type="text" maxlength=maxlength
                                    prop:value=move || draft.get() disabled=move || busy.get()
                                    on:input=move |event| {
                                        draft.set(event_target_value(&event));
                                        validation.set(None);
                                    }/>
                                {move || validation.get().map(status)}
                                <button type="submit" disabled=move || busy.get()>"核对修改"</button>
                                <button type="button" class="quiet" disabled=move || busy.get()
                                    on:click=move |_| edit.set(MetadataEdit::Closed)>"取消"</button>
                            </form>
                        }.into_any()
                    }
                    MetadataEdit::Review(field, proposed) => {
                        let field = *field;
                        let previous = expected.with_value(|expected| field.value(expected).to_owned());
                        let proposed = proposed.clone();
                        let before = format!("原{}", field.label());
                        let after = format!("新{}", field.label());
                        let confirm = format!("确认保存{}", field.label());
                        view! {
                            <dl class="metrics">
                                <div><dt>{before}</dt><dd>{if previous.is_empty() { "—".to_owned() } else { previous }}</dd></div>
                                <div><dt>{after}</dt><dd>{if proposed.is_empty() { "—".to_owned() } else { proposed }}</dd></div>
                            </dl>
                            <button type="button" disabled=move || busy.get()
                                || (matches!(field, MetadataField::Group) && group_edit.current_busy.get())
                                on:click=save>{confirm}</button>
                            <button type="button" class="quiet" disabled=move || busy.get()
                                on:click=move |_| edit.set(MetadataEdit::Editing(field))>"返回编辑"</button>
                        }.into_any()
                    }
                })
            }}
        </section>
    }.into_any()
}

#[component]
fn SavedTaskComparison(
    task_key: String,
    summary_busy: Memo<bool>,
    pending: RwSignal<bool>,
) -> impl IntoView {
    let result = RwSignal::new(None::<Load<TaskComparison>>);
    let path = saved_task_comparison_path(&task_key);
    let has_path = path.is_some();
    let compare = move |_| {
        if summary_busy.get_untracked() || pending.get_untracked() {
            return;
        }
        let Some(path) = path.clone() else { return };
        batch(|| {
            pending.set(true);
            result.set(Some(Load::Pending));
        });
        spawn_local(async move {
            let outcome = api::get(&path).await.and_then(TaskComparison::validate);
            let response = match outcome {
                Ok(comparison) => Load::Ready(comparison),
                Err(Error::Http(409)) => Load::Failed("任务标识重复或任务配置无效。"),
                Err(Error::Http(503)) => Load::Failed("已保存配置读取繁忙，请稍后重试。"),
                Err(error) => Load::Failed(ddns_notice(
                    error,
                    "找不到已保存任务，或此实例未提供任务对比接口。",
                )),
            };
            batch(|| {
                let _ = result.try_set(Some(response));
                let _ = pending.try_set(false);
            });
        });
    };

    view! {
        <section aria-labelledby="ddns-task-comparison-heading">
            <h3 id="ddns-task-comparison-heading">"任务字段差异"</h3>
            <button type="button" class="quiet" disabled=move || !has_path || summary_busy.get() || pending.get()
                on:click=compare>
                {move || if result.with(Option::is_none) { "对比已保存与当前任务" } else { "重新对比任务字段" }}
            </button>
            {move || result.with(|result| match result {
                None => ().into_any(),
                Some(Load::Pending) => status("正在对比已保存与当前任务的字段…"),
                Some(Load::Failed(reason)) => status(reason),
                Some(Load::Ready(comparison)) => {
                    let Some(changes) = &comparison.pending_changes else {
                        return status("当前配置中没有此任务。");
                    };
                    let labels = changes.labels();
                    if labels.is_empty() {
                        return status("已保存与当前任务的字段一致。");
                    }
                    view! {
                        <div role="status">
                            <dl class="metrics">
                                <div><dt>"已变更字段"</dt><dd>{labels.join("、")}</dd></div>
                            </dl>
                        </div>
                    }.into_any()
                }
            })}
        </section>
    }
}

#[component]
fn SavedRecords(
    task_key: String,
    administrator: bool,
    summary_busy: Memo<bool>,
    pending: RwSignal<bool>,
) -> impl IntoView {
    let inventory = RwSignal::new(RecordInventory::default());
    let page = RwSignal::new(1_usize);
    let record_type = RwSignal::new(String::new());
    let query = RwSignal::new(String::new());
    let filter_disabled = Memo::new(move |_| {
        inventory.with(|state| state.reading || state.snapshot.as_ref().is_none_or(Vec::is_empty))
    });
    let path = saved_records_path(&task_key);
    let has_path = path.is_some();
    let count_matches = move |records: &[Record]| {
        record_type.with_untracked(|typ| {
            query.with_untracked(|query| {
                if typ.is_empty() && query.trim().is_empty() {
                    records.len()
                } else {
                    matching_saved_records(records, typ, query).count()
                }
            })
        })
    };
    let editor = (administrator && has_path).then(|| record_edit::Editor::new(summary_busy));
    let editor_view = editor.zip(path.as_ref()).map(|(editor, path)| {
        editor.view(
            task_key,
            path.clone(),
            inventory,
            pending,
            page,
            count_matches,
        )
    });
    let load = move |_| {
        if summary_busy.get_untracked() || pending.get_untracked() {
            return;
        }
        let Some(path) = path.clone() else { return };
        if let Some(editor) = editor {
            editor.clear();
        }
        load_record_inventory(inventory, pending, page, path, count_matches);
    };

    view! {
        <section aria-labelledby="ddns-saved-records-heading">
            <h3 id="ddns-saved-records-heading">"已保存 DNS 记录"</h3>
            <div class="configuration-toolbar">
                <button type="button" class="quiet" disabled=move || !has_path || summary_busy.get() || pending.get()
                    on:click=load>
                    {move || if inventory.with(|state| state.snapshot.is_none() && state.error.is_none()) {
                        "读取已保存记录"
                    } else {
                        "刷新已保存记录"
                    }}
                </button>
                <label for="ddns-saved-record-query">"查找已保存记录"</label>
                <input id="ddns-saved-record-query" type="search" maxlength="253"
                    placeholder="主机名、主域或记录标识" prop:value=move || query.get()
                    disabled=move || filter_disabled.get()
                    on:input=move |event| {
                        if !filter_disabled.get_untracked() {
                            batch(|| {
                                query.set(event_target_value(&event));
                                page.set(1);
                            });
                        }
                    }/>
                {record_type_filter("ddns-saved-record-type", "已保存记录类型", record_type, page, filter_disabled)}
            </div>
            {move || inventory.with(|state| record_inventory_view(state, RecordSource::Saved, |records| {
                let row_editor = state.error.is_none().then_some(editor).flatten();
                record_type.with(|selected| query.with(|query| saved_records_table(records, selected, query, page, row_editor)))
            }))}
            {editor_view}
        </section>
    }
}

fn matching_saved_records<'a>(
    records: &'a [Record],
    typ: &str,
    query: &str,
) -> impl Iterator<Item = &'a Record> {
    let query = query.trim().as_bytes();
    records.iter().filter(move |record| {
        (typ.is_empty() || record.typ == typ)
            && (query.is_empty() || matches_record_name(record, query))
    })
}

fn matches_record_name(record: &Record, query: &[u8]) -> bool {
    let zone = record.zone.as_bytes();
    let sub = record.sub.as_bytes();
    if [record.key.as_bytes(), zone, sub].into_iter().any(|field| {
        field
            .windows(query.len())
            .any(|part| part.eq_ignore_ascii_case(query))
    }) {
        return true;
    }

    // Compare an absolute hostname without allocating a combined name per row.
    let host = query.strip_suffix(b".").unwrap_or(query);
    if sub.is_empty() || sub == b"@" {
        return host.eq_ignore_ascii_case(zone);
    }
    host.get(..sub.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(sub))
        && host.get(sub.len()) == Some(&b'.')
        && host
            .get(sub.len() + 1..)
            .is_some_and(|suffix| suffix.eq_ignore_ascii_case(zone))
}

fn saved_records_table(
    records: &[Record],
    typ: &str,
    query: &str,
    requested: RwSignal<usize>,
    editor: Option<record_edit::Editor>,
) -> AnyView {
    let page = requested.get();
    let (grid, number, count) = if typ.is_empty() && query.trim().is_empty() {
        let window = paginate(records, page, DEFAULT_PAGE_SIZE);
        (
            record_grid(window.rows.iter(), "已保存 DNS 记录", editor),
            window.number,
            window.count,
        )
    } else {
        let matched: Vec<_> = matching_saved_records(records, typ, query).collect();
        if matched.is_empty() {
            return status("没有符合筛选条件的已保存 DNS 记录。");
        }
        let window = paginate(&matched, page, DEFAULT_PAGE_SIZE);
        (
            record_grid(window.rows.iter().copied(), "已保存 DNS 记录", editor),
            window.number,
            window.count,
        )
    };
    view! {
        {grid}
        {page_controls("已保存记录分页", number, count, None, move |number| requested.set(number))}
    }
    .into_any()
}

#[component]
fn SavedRecordsComparison(
    task_key: String,
    summary_busy: Memo<bool>,
    pending: RwSignal<bool>,
) -> impl IntoView {
    let result = RwSignal::new(None::<Load<RecordComparison>>);
    let page = RwSignal::new(1_usize);
    let filter = RwSignal::new(String::new());
    let filter_disabled = Memo::new(move |_| {
        !result.with(|state| matches!(state, Some(Load::Ready(diff)) if diff.change_count() > 0))
    });
    let path = saved_records_comparison_path(&task_key);
    let has_path = path.is_some();
    let compare = move |_| {
        if summary_busy.get_untracked() || pending.get_untracked() {
            return;
        }
        let Some(path) = path.clone() else { return };
        let requested = page.get_untracked();
        batch(|| {
            pending.set(true);
            result.set(Some(Load::Pending));
        });
        spawn_local(async move {
            let response = match api::get::<RecordComparison>(&path)
                .await
                .and_then(RecordComparison::validate)
            {
                Ok(diff) => Load::Ready(diff),
                Err(Error::Http(409)) => Load::Failed("任务或记录配置无效，或记录数超过对比上限。"),
                Err(Error::Http(503)) => Load::Failed("已保存配置读取繁忙，请稍后重试。"),
                Err(error) => Load::Failed(ddns_notice(
                    error,
                    "找不到已保存任务，或此实例未提供记录对比接口。",
                )),
            };
            batch(|| {
                if let Load::Ready(diff) = &response {
                    let pages = filter.with_untracked(|filter| {
                        diff.matching_count(filter)
                            .div_ceil(DEFAULT_PAGE_SIZE)
                            .max(1)
                    });
                    let current = requested.min(pages);
                    if current != requested {
                        let _ = page.try_set(current);
                    }
                }
                let _ = result.try_set(Some(response));
                let _ = pending.try_set(false);
            });
        });
    };

    view! {
        <section aria-labelledby="ddns-record-comparison-heading">
            <h3 id="ddns-record-comparison-heading">"DNS 记录差异"</h3>
            <p class="help">"以当前配置为基准，比较已保存记录的元数据和顺序。"</p>
            <div class="configuration-toolbar">
                <button type="button" class="quiet" disabled=move || !has_path || summary_busy.get() || pending.get()
                    on:click=compare>
                    {move || if result.with(Option::is_none) { "对比已保存与当前记录" } else { "重新对比记录" }}
                </button>
                <label for="ddns-record-comparison-filter">"记录差异类型"</label>
                <select id="ddns-record-comparison-filter" prop:value=move || filter.get()
                    disabled=move || filter_disabled.get()
                    on:change=move |event| {
                        if !filter_disabled.get_untracked() {
                            let label = event_target_value(&event);
                            if label.is_empty() || RECORD_CHANGE_LABELS.contains(&label.as_str()) {
                                batch(|| {
                                    filter.set(label);
                                    page.set(1);
                                });
                            }
                        }
                    }>
                    <option value="">"全部差异"</option>
                    {RECORD_CHANGE_LABELS.into_iter().map(|label| view! { <option value=label>{label}</option> }).collect_view()}
                </select>
            </div>
            {move || result.with(|result| match result {
                None => ().into_any(),
                Some(Load::Pending) => status("正在对比已保存与当前 DNS 记录…"),
                Some(Load::Failed(reason)) => status(reason),
                Some(Load::Ready(diff)) => filter.with(|filter| record_comparison_view(diff, page, filter)),
            })}
        </section>
    }
}

fn record_comparison_view(diff: &RecordComparison, page: RwSignal<usize>, filter: &str) -> AnyView {
    let matched = diff.matching_count(filter);
    let count = matched.div_ceil(DEFAULT_PAGE_SIZE).max(1);
    let number = page.get().clamp(1, count);
    let changes = diff
        .groups(filter)
        .flat_map(|(label, keys)| keys.iter().map(move |key| (label, key)));
    let rows = changes
        .skip((number - 1) * DEFAULT_PAGE_SIZE)
        .take(DEFAULT_PAGE_SIZE)
        .map(|(label, key)| view! { <tr><th scope="row">{key.clone()}</th><td>{label}</td></tr> })
        .collect_view();
    let added = diff.added.len();
    let removed = diff.removed.len();
    let changed = diff.changed.len();
    let task = if diff.active_task {
        "存在"
    } else {
        "不存在"
    };
    let order = if !diff.active_task {
        "无当前任务可比较"
    } else if diff.order_changed {
        "有变更"
    } else {
        "无变更"
    };
    view! {
        <dl class="metrics">
            <div><dt>"当前配置中的任务"</dt><dd>{task}</dd></div>
            <div><dt>"新增记录"</dt><dd>{added}</dd></div>
            <div><dt>"移除记录"</dt><dd>{removed}</dd></div>
            <div><dt>"元数据变更"</dt><dd>{changed}</dd></div>
            <div><dt>"共同记录顺序"</dt><dd>{order}</dd></div>
        </dl>
        {(matched > 0).then(|| view! {
            <div class="configuration-table">
                <table aria-label="已保存与当前 DNS 记录的差异">
                    <thead><tr><th scope="col">"记录标识"</th><th scope="col">"差异"</th></tr></thead>
                    <tbody>{rows}</tbody>
                </table>
            </div>
            {page_controls("记录差异分页", number, count, None, move |number| page.set(number))}
        })}
        {(matched == 0 && !filter.is_empty() && diff.change_count() > 0)
            .then(|| status("没有符合所选类型的 DNS 记录差异。"))}
    }.into_any()
}

fn saved_tasks_table(
    page: &SavedTasksPage,
    filtered: bool,
    read_page: impl Fn(usize) + Copy + 'static,
    lookup: impl Fn(String) + Copy + 'static,
    busy: Memo<bool>,
) -> AnyView {
    let number = page.offset / page.limit + 1;
    let count = page.total.div_ceil(page.limit).max(1);
    let rows = if number > count {
        view! {
            {status("已保存列表发生变更，该页已无任务。")}
            <button type="button" class="quiet" disabled=move || busy.get()
                on:click=move |_| read_page(count)>"查看最后一页"</button>
        }
        .into_any()
    } else if page.items.is_empty() {
        status(if filtered {
            "没有匹配的已保存任务。"
        } else {
            "暂无可查看的已保存任务。"
        })
    } else {
        let rendered = page.items.iter().map(|task| {
            let key = task.key.clone();
            let key_label = key.clone();
            let name = task.label().to_owned();
            let label = format!("查看已保存任务 · {key}");
            view! {
                <tr>
                    <th scope="row"><button type="button" class="quiet" aria-label=label
                        disabled=move || busy.get() on:click=move |_| lookup(key.clone())>{name}</button></th>
                    <td>{key_label}</td>
                    <td>{task.provider.clone()}</td>
                    <td>{task.group.clone()}</td>
                    <td>{task.record_count}</td>
                    <td>{enabled_badge(task.enable)}</td>
                </tr>
            }
        }).collect_view();
        view! {
            <div class="configuration-table">
                <table aria-label="已保存的 DDNS 任务">
                    <thead><tr><th scope="col">"名称"</th><th scope="col">"任务标识"</th>
                        <th scope="col">"DNS 提供商"</th><th scope="col">"分组"</th>
                        <th scope="col">"记录数"</th><th scope="col">"启用状态"</th></tr></thead>
                    <tbody>{rendered}</tbody>
                </table>
            </div>
            {page_controls("已保存任务分页", number, count, Some(busy), read_page)}
        }
        .into_any()
    };
    let omitted = page.omitted;
    view! {
        {(omitted > 0).then(|| view! {
            <p class="help" role="status">{format!("已跳过 {omitted} 项无法查看的任务。")}</p>
        })}
        {rows}
    }
    .into_any()
}

fn filter_tasks<'a>(rows: &'a [Task], query: &str, stun: StunReferenceFilter) -> Vec<&'a Task> {
    let mut filtered = filter_sorted(
        rows,
        query,
        |task| [task.label(), &task.key, &task.provider, &task.group],
        |left, right| {
            left.label()
                .cmp(right.label())
                .then(left.key.cmp(&right.key))
        },
    );
    if !matches!(stun, StunReferenceFilter::All) {
        filtered.retain(|task| stun.matches(task.records_reference_stun));
    }
    filtered
}

fn filter_records<'a>(rows: &'a [Record], query: &str, typ: &str) -> Vec<&'a Record> {
    let mut filtered = filter_sorted(
        rows,
        query,
        |record| {
            [
                &record.zone,
                &record.sub,
                &record.typ,
                &record.group,
                &record.key,
            ]
        },
        |left, right| {
            left.zone
                .cmp(&right.zone)
                .then(left.sub.cmp(&right.sub))
                .then(left.key.cmp(&right.key))
        },
    );
    if !typ.is_empty() {
        filtered.retain(|record| record.typ == typ);
    }
    filtered
}

fn records_table(rows: &[Record], query: &str, typ: &str, requested: RwSignal<usize>) -> AnyView {
    let filtered = filter_records(rows, query, typ);
    let page = paginate(&filtered, requested.get(), DEFAULT_PAGE_SIZE);
    if page.rows.is_empty() {
        return status("没有匹配的 DNS 记录。");
    }
    view! {
        {record_grid(page.rows.iter().copied(), "当前 DNS 记录", None)}
        {page_controls("记录分页", page.number, page.count, None, move |number| requested.set(number))}
    }.into_any()
}

#[derive(Clone, Copy)]
enum RecordSource {
    Active,
    Saved,
}

fn record_inventory_view(
    state: &RecordInventory,
    source: RecordSource,
    table: impl FnOnce(&[Record]) -> AnyView,
) -> AnyView {
    if state.reading {
        return status(match source {
            RecordSource::Active => "正在读取 DNS 记录…",
            RecordSource::Saved => "正在读取已保存的 DNS 记录…",
        });
    }
    let snapshot = state.snapshot.as_deref();
    let notice = state.error.as_ref().map(|error| view! {
        <p class="configuration-message" role="status">
            {record_read_notice(error, source)}
            {snapshot.is_some_and(|rows| !rows.is_empty()).then_some(" 当前显示上次成功读取的清单。")}
        </p>
    });
    let content = snapshot.map(|rows| {
        if rows.is_empty() {
            return status(match (source, state.error.is_some()) {
                (RecordSource::Active, false) => "当前任务暂无 DNS 记录。",
                (RecordSource::Active, true) => "上次读取时此任务尚无活动 DNS 记录。",
                (RecordSource::Saved, false) => "此任务尚无已保存的 DNS 记录。",
                (RecordSource::Saved, true) => "上次读取时此任务尚无已保存的 DNS 记录。",
            });
        }
        table(rows)
    });
    view! {{notice}{content}}.into_any()
}

fn record_read_notice(error: &Error, source: RecordSource) -> &'static str {
    match (error, source) {
        (Error::Http(401), _) => "会话已失效。请刷新页面后重新登录。",
        (Error::Http(403), RecordSource::Saved) => "当前会话无权读取已保存的 DNS 记录。",
        (Error::Http(403), RecordSource::Active) => "当前会话无权读取活动 DNS 记录。",
        (Error::Http(404), RecordSource::Saved) => "找不到已保存任务，或此实例未提供记录检视接口。",
        (Error::Http(404), RecordSource::Active) => "找不到活动任务，或此实例未提供记录检视接口。",
        (Error::Http(409), RecordSource::Saved) => "已保存记录超限，或任务及记录配置无效。",
        (Error::Http(409), RecordSource::Active) => "活动记录超限，或任务及记录配置无效。",
        (Error::Http(503), RecordSource::Saved) => "已保存配置读取繁忙，请稍后重试。",
        (error, _) => error.notice(),
    }
}

fn record_grid<'a>(
    rows: impl Iterator<Item = &'a Record>,
    label: &'static str,
    editor: Option<record_edit::Editor>,
) -> AnyView {
    let rendered = rows.map(|record| {
        view! {
            <tr>
                <th scope="row">
                    {record.zone.clone()}
                    {valid_task_key(&record.key).then(|| view! {
                        <div class="help"><small>"记录标识 "{record.key.clone()}</small></div>
                    })}
                </th>
                <td>{if record.sub.is_empty() { "@".to_owned() } else { record.sub.clone() }}</td>
                <td>{record.typ.clone()}</td>
                <td>{record.ttl}</td>
                <td>{record.group.clone()}</td>
                <td>{enabled_badge(record.enable)}</td>
                {editor.map(|editor| view! { <td>{editor.action(record)}</td> })}
            </tr>
        }
    }).collect_view();
    view! {
        <div class="configuration-table">
            <table aria-label=label>
                <thead><tr><th scope="col">"区域"</th><th scope="col">"主机记录"</th>
                    <th scope="col">"类型"</th><th scope="col">"TTL（秒）"</th>
                    <th scope="col">"分组"</th><th scope="col">"状态"</th>
                    {editor.map(|_| view! { <th scope="col">"操作"</th> })}
                </tr></thead>
                <tbody>{rendered}</tbody>
            </table>
        </div>
    }
    .into_any()
}

fn filter_input(
    id: &'static str,
    label: &'static str,
    query: RwSignal<String>,
    page: RwSignal<usize>,
) -> impl IntoView {
    view! {
        <label for=id>{label}</label>
        <input id=id type="search" maxlength="128" prop:value=move || query.get()
            on:input=move |event| batch(|| {
                query.set(event_target_value(&event));
                page.set(1);
            })/>
    }
}

fn record_type_filter(
    id: &'static str,
    label: &'static str,
    selected: RwSignal<String>,
    page: RwSignal<usize>,
    disabled: Memo<bool>,
) -> impl IntoView {
    let initial = selected.get_untracked();
    view! {
        <label for=id>{label}</label>
        <select id=id prop:value=move || selected.get() disabled=move || disabled.get()
            on:change=move |event| {
                if disabled.get_untracked() {
                    return;
                }
                let typ = event_target_value(&event);
                if typ.is_empty() || DNS_RECORD_TYPES.contains(&typ.as_str()) {
                    batch(|| {
                        selected.set(typ);
                        page.set(1);
                    });
                }
            }>
            <option value="" selected=initial.is_empty()>"全部类型"</option>
            {DNS_RECORD_TYPES.into_iter().map(|typ| {
                let initially_selected = initial == typ;
                view! { <option value=typ selected=initially_selected>{typ}</option> }
            }).collect_view()}
        </select>
    }
}

fn enabled_badge(enabled: bool) -> impl IntoView {
    view! {
        <span class:enabled=enabled class="module-status">
            {if enabled { "已启用" } else { "已停用" }}
        </span>
    }
}

fn stun_reference_label(references: Option<bool>) -> &'static str {
    match references {
        Some(true) => "已配置引用",
        Some(false) => "未配置引用",
        None => "未知",
    }
}

fn task_timing_details(
    timing: TaskTiming,
    heading: &'static str,
    automatic: &'static str,
) -> AnyView {
    if timing == TaskTiming::default() {
        return ().into_any();
    }
    view! {
        <h3>{heading}</h3>
        <dl class="metrics">
            <div><dt>"检查间隔"</dt><dd>{format_timing_value(timing.interval, automatic)}</dd></div>
            <div><dt>"强制同步间隔"</dt><dd>{format_timing_value(timing.force_interval, "关闭周期性强制同步")}</dd></div>
            <div><dt>"HTTP 超时"</dt><dd>{format_timing_value(timing.http_timeout, automatic)}</dd></div>
        </dl>
    }.into_any()
}

fn format_timing_value(seconds: Option<u32>, zero: &'static str) -> String {
    match seconds {
        Some(0) => zero.to_owned(),
        Some(seconds) => format!("{seconds} 秒"),
        None => "—".to_owned(),
    }
}

fn task_runtime_summary(runtime: Option<&TaskRuntime>) -> AnyView {
    let Some(runtime) = runtime else {
        return status("尚无此任务的运行状态。");
    };
    let config = match runtime.invalid_config {
        Some(true) => "配置校验发现问题",
        Some(false) => "未记录配置校验问题",
        None => "暂无校验状态",
    };
    let times = [
        ("最近检查（UTC）", runtime.last_check.as_deref()),
        ("最近成功（UTC）", runtime.last_success.as_deref()),
        ("下次检查（UTC）", runtime.next_check.as_deref()),
        (
            "最近错误（UTC）",
            runtime
                .last_error
                .as_ref()
                .and_then(|error| error.time.as_deref()),
        ),
    ]
    .into_iter()
    .map(|(label, time)| {
        let value = match time.and_then(utc_runtime_time) {
            Some(time) => view! {
                <time datetime=time.to_owned()>{time.to_owned()}</time>
            }
            .into_any(),
            None => "—".into_any(),
        };
        view! { <div><dt>{label}</dt><dd>{value}</dd></div> }
    })
    .collect_view();
    view! {
        <dl class="metrics">
            <div><dt>"配置校验"</dt><dd>{config}</dd></div>
            {times}
        </dl>
    }
    .into_any()
}

fn utc_runtime_time(value: &str) -> Option<&str> {
    let stamp = value.strip_suffix('Z')?;
    let (seconds, fraction) = stamp
        .split_once('.')
        .map_or((stamp, None), |(whole, nanos)| (whole, Some(nanos)));
    (seconds.len() == 19
        && seconds
            .bytes()
            .enumerate()
            .all(|(index, byte)| match index {
                4 | 7 => byte == b'-',
                10 => byte == b'T',
                13 | 16 => byte == b':',
                _ => byte.is_ascii_digit(),
            })
        && fraction.is_none_or(|nanos| {
            (1..=9).contains(&nanos.len()) && nanos.bytes().all(|byte| byte.is_ascii_digit())
        }))
    .then_some(value)
}

fn status(message: &'static str) -> AnyView {
    view! { <p class="configuration-message" role="status">{message}</p> }.into_any()
}

fn page_controls(
    label: &'static str,
    current: usize,
    count: usize,
    busy: Option<Memo<bool>>,
    go_to: impl Fn(usize) + Copy + 'static,
) -> AnyView {
    if count <= 1 {
        return ().into_any();
    }
    view! {
        <nav aria-label=label class="list-pagination">
            <button type="button" class="quiet" disabled=move || { current <= 1 || busy.is_some_and(|busy| busy.get()) }
                on:click=move |_| go_to(current - 1)>"上一页"</button>
            <span role="status">{format!("第 {current}/{count} 页")}</span>
            <button type="button" class="quiet" disabled=move || { current >= count || busy.is_some_and(|busy| busy.get()) }
                on:click=move |_| go_to(current + 1)>"下一页"</button>
        </nav>
    }
    .into_any()
}

#[cfg(test)]
mod tests {
    use super::{
        Error, GlobalSettingsComparison, MetadataChange, MetadataField, MetadataUpdate,
        RECORD_LIMIT, Record, RecordComparison, RecordInventory, SavedTasksPage, SelectedTask,
        StunReferenceFilter, Task, TaskComparison, TaskTiming, TimingDefaults, filter_records,
        filter_tasks, format_timing_value, matching_saved_records, records_path,
        saved_records_comparison_path, saved_records_path, saved_task_comparison_path,
        saved_task_path, task_metadata_path, utc_runtime_time,
    };
    use serde_json::json;

    #[test]
    fn timing_defaults_accept_only_coherent_display_values() {
        let mut response = json!({
            "interval":300,"intervalMin":30,"forceInterval":3600,"httpTimeout":20,
            "webhookTimeout":10,"ipv4Urls":["https://fixture.invalid/ignore"],
        });
        let parse = |value: &serde_json::Value| {
            serde_json::from_value::<TimingDefaults>(value.clone())
                .map_err(|_| Error::BadResponse)
                .and_then(TimingDefaults::validate)
        };
        let defaults = parse(&response).unwrap();
        assert_eq!(
            (
                defaults.interval,
                defaults.interval_min,
                defaults.force_interval,
                defaults.http_timeout,
                defaults.webhook_timeout,
            ),
            (300, 30, 3600, 20, 10)
        );
        response["forceInterval"] = json!(0);
        assert_eq!(parse(&response).unwrap().force_interval, 0);
        for (key, value) in [
            ("interval", json!(29)),
            ("intervalMin", json!(0)),
            ("httpTimeout", json!(0)),
            ("webhookTimeout", json!(0)),
            ("httpTimeout", json!("20")),
        ] {
            let mut invalid = response.clone();
            invalid[key] = value;
            assert!(matches!(parse(&invalid), Err(Error::BadResponse)));
        }
    }

    #[test]
    fn active_task_stun_filter_combines_with_text_and_keeps_unknown_distinct() {
        let task = |key: &str, name: &str, group: &str, stun: Option<bool>| -> Task {
            serde_json::from_value(json!({
                "key":key,"name":name,"enable":false,"group":group,"provider":"cloudflare",
                "recordCount":1,"recordsReferenceStun":stun,
            }))
            .unwrap()
        };
        let tasks = [
            task("wan-z", "Z WAN", "Étage", Some(true)),
            task("wan-unknown", "C WAN", "Étage", None),
            task("wan-local", "B WAN", "Étage", Some(false)),
            task("wan-a", "A WAN", "Étage", Some(true)),
            task("lab", "Lab", "Lab", Some(true)),
        ];
        let keys = |query: &str, stun| {
            filter_tasks(&tasks, query, stun)
                .into_iter()
                .map(|task| task.key.as_str())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            keys(" étage ", StunReferenceFilter::Referenced),
            ["wan-a", "wan-z"]
        );
        assert_eq!(
            keys("wan", StunReferenceFilter::Unreferenced),
            ["wan-local"]
        );
        assert_eq!(keys("wan", StunReferenceFilter::Unknown), ["wan-unknown"]);
        assert_eq!(
            keys("wan", StunReferenceFilter::All),
            ["wan-a", "wan-local", "wan-unknown", "wan-z"]
        );
        assert!(keys("lab", StunReferenceFilter::Unknown).is_empty());
    }

    #[test]
    fn task_stun_projection_distinguishes_absence_from_unknown() {
        let mut response = json!({
            "key":"edge","name":"Edge","enable":false,"group":"","provider":"cloudflare","recordCount":1,
        });
        let older: Task = serde_json::from_value(response.clone()).unwrap();
        assert_eq!(
            super::stun_reference_label(older.records_reference_stun),
            "未知"
        );
        response["recordsReferenceStun"] = json!(null);
        let incomplete: Task = serde_json::from_value(response.clone()).unwrap();
        assert_eq!(
            super::stun_reference_label(incomplete.records_reference_stun),
            "未知"
        );
        response["recordsReferenceStun"] = json!(false);
        let without_stun: Task = serde_json::from_value(response.clone()).unwrap();
        let selected = SelectedTask::new(&without_stun, records_path("edge").unwrap());
        assert_eq!(
            super::stun_reference_label(selected.records_reference_stun),
            "未配置引用"
        );
        response["recordsReferenceStun"] = json!(true);
        let with_stun: Task = serde_json::from_value(response).unwrap();
        assert_eq!(
            super::stun_reference_label(with_stun.records_reference_stun),
            "已配置引用"
        );
        assert!(SelectedTask::new(&with_stun, selected.path.clone()) != selected);
    }

    #[test]
    fn saved_timing_keeps_automatic_and_disabled_values_distinct_from_active_timing() {
        let mut response = json!({
            "key":"edge","name":"Edge","enable":false,"group":"","provider":"cloudflare",
            "recordCount":0,"interval":0,"forceInterval":0,"httpTimeout":0,
        });
        let saved: Task = serde_json::from_value(response.clone()).unwrap();
        let timing = saved.timing();
        assert_eq!(format_timing_value(timing.interval, "自动"), "自动");
        assert_eq!(format_timing_value(timing.http_timeout, "自动"), "自动");
        assert_eq!(
            format_timing_value(timing.force_interval, "关闭周期性强制同步"),
            "关闭周期性强制同步"
        );

        response["interval"] = json!(300);
        response["httpTimeout"] = json!(20);
        let active: Task = serde_json::from_value(response.clone()).unwrap();
        let selection = SelectedTask::new(&active, records_path(&active.key).unwrap());
        assert_eq!(
            format_timing_value(selection.timing.interval, "—"),
            "300 秒"
        );
        assert_eq!(
            format_timing_value(selection.timing.http_timeout, "—"),
            "20 秒"
        );
        assert_eq!(selection.timing.force_interval, Some(0));

        response["interval"] = json!(60);
        let updated: Task = serde_json::from_value(response.clone()).unwrap();
        assert!(SelectedTask::new(&updated, selection.path.clone()) != selection);
        for key in ["interval", "forceInterval", "httpTimeout"] {
            response.as_object_mut().unwrap().remove(key);
        }
        let legacy: Task = serde_json::from_value(response).unwrap();
        assert!(legacy.timing() == TaskTiming::default());
        assert_eq!(format_timing_value(legacy.interval, "自动"), "—");
    }

    #[test]
    fn record_refresh_retains_only_transient_snapshots() {
        let record = |key: &str, typ: &str| Record {
            key: key.into(),
            typ: typ.into(),
            enable: false,
            zone: "example.test".into(),
            sub: "@".into(),
            ttl: 60,
            group: String::new(),
        };
        let all = |records: &[Record]| records.len();
        let current_matches = |records: &[Record]| filter_records(records, "before", "A").len();
        let mut inventory = RecordInventory::default();
        assert_eq!(inventory.finish(Err(Error::Connection), 1, all), 1);
        assert!(inventory.snapshot.is_none());
        inventory.finish(Ok(vec![record("before", "A")]), 1, current_matches);
        for error in [
            Error::Connection,
            Error::Http(429),
            Error::Http(502),
            Error::Http(503),
            Error::Http(504),
        ] {
            inventory.reading = true;
            assert_eq!(inventory.finish(Err(error), 2, current_matches), 2);
            assert!(!inventory.reading);
            assert!(inventory.error.is_some());
            assert_eq!(inventory.snapshot.as_ref().unwrap()[0].key, "before");
        }

        assert_eq!(
            inventory.finish(Ok(vec![record("after", "AAAA")]), 2, current_matches),
            1
        );
        assert!(inventory.error.is_none());
        assert_eq!(inventory.snapshot.as_ref().unwrap()[0].key, "after");
        for error in [
            Error::Http(400),
            Error::Http(401),
            Error::Http(403),
            Error::Http(404),
            Error::Http(409),
            Error::Http(500),
            Error::BadResponse,
        ] {
            inventory.finish(Ok(vec![record("before", "A")]), 1, all);
            inventory.finish(Err(error), 1, all);
            assert!(inventory.snapshot.is_none());
            assert!(inventory.error.is_some());
        }

        inventory.finish(Ok(vec![]), 1, all);
        let oversized = std::iter::repeat_with(|| record("oversized", "A"))
            .take(RECORD_LIMIT + 1)
            .collect();
        inventory.finish(Ok(oversized), 1, all);
        assert!(inventory.snapshot.is_none());
        assert!(matches!(inventory.error, Some(Error::BadResponse)));
    }

    #[test]
    fn active_record_filter_combines_exact_type_and_existing_text_order() {
        let record = |key: &str, typ: &str, sub: &str, group: &str| Record {
            key: key.into(),
            typ: typ.into(),
            enable: false,
            zone: "example.test".into(),
            sub: sub.into(),
            ttl: 60,
            group: group.into(),
        };
        let rows = [
            record("record-z", "A", "zeta", "仓库 Étage"),
            record("record-middle", "AAAA", "alpha", "仓库 Étage"),
            record("record-caa", "CAA", "mail", "仓库 Étage"),
            record("record-a", "A", "alpha", "仓库 Étage"),
            record("record-other", "A", "spare", "lab"),
        ];
        let keys = |query: &str, typ: &str| {
            filter_records(&rows, query, typ)
                .into_iter()
                .map(|record| record.key.as_str())
                .collect::<Vec<_>>()
        };
        assert_eq!(keys(" étage ", "A"), ["record-a", "record-z"]);
        assert_eq!(keys("alpha", "AAAA"), ["record-middle"]);
        assert_eq!(keys("", "CAA"), ["record-caa"]);
        assert_eq!(keys("alpha", ""), ["record-a", "record-middle"]);
        assert!(keys("lab", "AAAA").is_empty());
    }

    #[test]
    fn saved_record_filters_combine_type_and_public_name_in_saved_order() {
        let record = |key: &str, typ: &str, sub: &str| Record {
            key: key.into(),
            typ: typ.into(),
            enable: false,
            zone: "example.test".into(),
            sub: sub.into(),
            ttl: 60,
            group: "leave-me".into(),
        };
        let rows = [
            record("record-z", "A", "edge.name"),
            record("record-middle", "AAAA", "edge.name"),
            record("record-caa", "CAA", "edge.other"),
            record("record-a", "A", "edge.other"),
            record("apex", "NS", "@"),
        ];
        let filtered_keys = |typ: &str, query: &str| {
            matching_saved_records(&rows, typ, query)
                .map(|record| record.key.as_str())
                .collect::<Vec<_>>()
        };
        assert_eq!(filtered_keys("A", ""), ["record-z", "record-a"]);
        assert_eq!(filtered_keys("A", " EdGe "), ["record-z", "record-a"]);
        assert_eq!(filtered_keys("AAAA", "example"), ["record-middle"]);
        assert_eq!(filtered_keys("", "CORD-CAA"), ["record-caa"]);
        assert_eq!(filtered_keys("A", "EDGE.NAME.EXAMPLE.TEST."), ["record-z"]);
        assert_eq!(filtered_keys("", "EXAMPLE.TEST."), ["apex"]);
        assert!(filtered_keys("TXT", "edge").is_empty());
        assert!(filtered_keys("", "leave-me").is_empty());
    }

    #[test]
    fn global_settings_comparison_checks_both_flags_against_the_snapshots() {
        let mut response = json!({
            "active":{"enable":false,"deleteRemote":true},
            "saved":{"enable":true,"deleteRemote":true},
            "pendingChanges":{"enable":true,"deleteRemote":false},
        });
        let decode = |response: &serde_json::Value| {
            serde_json::from_value::<GlobalSettingsComparison>(response.clone())
                .unwrap()
                .validate()
        };
        let comparison = decode(&response).unwrap();
        assert!(!comparison.active.enable);
        assert!(comparison.saved.enable);
        assert!(!comparison.pending_changes.delete_remote);

        response["pendingChanges"]["deleteRemote"] = json!(true);
        assert!(decode(&response).is_err());
        response["saved"]["deleteRemote"] = json!(false);
        assert!(decode(&response).is_ok());
        response["pendingChanges"]["enable"] = json!(false);
        assert!(decode(&response).is_err());
    }

    #[test]
    fn record_requests_require_a_valid_task_key() {
        assert_eq!(
            records_path("wan_1-edge").as_deref(),
            Some("api/ddns/tasks/wan_1-edge/records")
        );
        assert_eq!(
            saved_task_path("wan_1-edge").as_deref(),
            Some("api/ddns/tasks/wan_1-edge/saved")
        );
        assert_eq!(
            task_metadata_path("wan_1-edge").as_deref(),
            Some("api/ddns/tasks/wan_1-edge/metadata")
        );
        assert_eq!(
            saved_task_comparison_path("wan_1-edge").as_deref(),
            Some("api/ddns/tasks/wan_1-edge/saved/compare")
        );
        assert_eq!(
            saved_records_path("wan_1-edge").as_deref(),
            Some("api/ddns/tasks/wan_1-edge/saved/records")
        );
        assert_eq!(
            saved_records_comparison_path("wan_1-edge").as_deref(),
            Some("api/ddns/tasks/wan_1-edge/saved/records/compare")
        );
        assert!(records_path(&"a".repeat(64)).is_some());
        assert!(saved_task_path(&"a".repeat(64)).is_some());
        assert!(saved_records_path(&"a".repeat(64)).is_some());
        for key in [
            "",
            "batch-delete",
            "../edge",
            "a%2fb",
            "a?x=1",
            "a#b",
            "a.b",
            "a b",
            "域名",
        ] {
            assert!(
                records_path(key).is_none(),
                "unexpected accepted key {key:?}"
            );
            assert!(
                saved_task_path(key).is_none(),
                "unexpected accepted key {key:?}"
            );
            assert!(
                task_metadata_path(key).is_none(),
                "unexpected accepted key {key:?}"
            );
            assert!(
                saved_task_comparison_path(key).is_none(),
                "unexpected accepted key {key:?}"
            );
            assert!(
                saved_records_path(key).is_none(),
                "unexpected accepted key {key:?}"
            );
            assert!(
                saved_records_comparison_path(key).is_none(),
                "unexpected accepted key {key:?}"
            );
        }
        assert!(records_path(&"a".repeat(65)).is_none());
        assert!(saved_task_path(&"a".repeat(65)).is_none());
        assert!(saved_records_path(&"a".repeat(65)).is_none());
    }

    #[test]
    fn saved_task_projection_keeps_disabled_draft_metadata() {
        let task: Task = serde_json::from_str(
            r#"{"key":"new-edge","name":"Edge draft","provider":"cloudflare","group":"sites",
                "enable":false,"recordCount":0,"remark":"Standby uplink","interval":300}"#,
        )
        .unwrap();
        assert_eq!(task.key, "new-edge");
        assert_eq!(task.label(), "Edge draft");
        assert_eq!(task.provider, "cloudflare");
        assert_eq!(task.group, "sites");
        assert_eq!(task.record_count, 0);
        assert_eq!(task.remark.as_deref(), Some("Standby uplink"));
        assert!(!task.enable);
        assert!(task.status.is_none());
    }

    #[test]
    fn metadata_update_uses_saved_baseline_and_edits_only_one_field() {
        let mut response = json!({
            "key":"wan","name":"WAN","enable":false,"group":"ops","provider":"cloudflare",
            "recordCount":1,"remark":"Old remark","credentials":{"secret":"fixture-ignored"},
        });
        let saved: Task = serde_json::from_value(response.clone()).unwrap();
        let expected = saved.metadata_expectation().unwrap();
        let regroup = super::TaskGroupUpdate {
            keys: [&saved.key],
            group: MetadataField::Group.normalize("  Core  ").unwrap(),
            expected: super::GroupExpectation {
                metadata: &expected,
                group: &expected.group,
            },
        };
        assert_eq!(
            serde_json::to_value(regroup).unwrap(),
            json!({"keys":["wan"],"group":"Core","expected":{"name":"WAN","remark":"Old remark","group":"ops"}})
        );
        let rename = MetadataUpdate {
            change: MetadataChange::Name(MetadataField::Name.normalize("  新网关  ").unwrap()),
            expected: &expected,
        };
        assert_eq!(
            serde_json::to_value(rename).unwrap(),
            json!({"name":"新网关","expected":{"name":"WAN","remark":"Old remark"}})
        );
        let update = MetadataUpdate {
            change: MetadataChange::Remark(
                MetadataField::Remark.normalize("  备用接入  ").unwrap(),
            ),
            expected: &expected,
        };
        assert_eq!(
            serde_json::to_value(update).unwrap(),
            json!({"remark":"备用接入","expected":{"name":"WAN","remark":"Old remark"}})
        );
        assert_eq!(MetadataField::Remark.normalize(" \t "), Some(""));
        assert_eq!(
            MetadataField::Remark
                .normalize(&"界".repeat(512))
                .map(str::len),
            Some(1536)
        );
        assert!(MetadataField::Remark.normalize(&"界".repeat(513)).is_none());
        assert!(MetadataField::Remark.normalize("line\nline").is_none());
        assert_eq!(MetadataField::Name.normalize(" \t "), None);
        assert_eq!(
            MetadataField::Name
                .normalize(&"界".repeat(128))
                .map(str::len),
            Some(384)
        );
        assert!(MetadataField::Name.normalize(&"界".repeat(129)).is_none());
        assert!(MetadataField::Name.normalize("name\0name").is_none());
        assert_eq!(MetadataField::Group.normalize(" "), Some(""));
        assert!(MetadataField::Group.normalize(&"界".repeat(64)).is_some());
        assert!(MetadataField::Group.normalize(&"界".repeat(65)).is_none());
        assert!(MetadataField::Group.normalize("group\0name").is_none());

        response["remark"] = json!(null);
        let without_remark: Task = serde_json::from_value(response.clone()).unwrap();
        assert!(without_remark.metadata_expectation().is_none());
        response["remark"] = json!("");
        response["name"] = json!(" invalid baseline ");
        let invalid_name: Task = serde_json::from_value(response).unwrap();
        assert!(invalid_name.metadata_expectation().is_none());
    }

    #[test]
    fn selected_task_uses_the_latest_runtime_summary() {
        let mut response = json!({
            "key":"wan","name":"WAN","enable":true,"group":"","provider":"cloudflare","recordCount":1,
            "status":{
                "invalidConfig":true,
                "lastCheck":"2026-12-01T01:02:03Z",
                "lastSuccess":null,
                "nextCheck":"2026-12-01T01:02:33.123456789Z",
                "lastError":{"time":"2026-12-01T01:02:02Z","message":"fixture-private-error"},
                "ipv4":"192.0.2.1",
            },
        });
        let active: Task = serde_json::from_value(response.clone()).unwrap();
        let selection = SelectedTask::new(&active, records_path(&active.key).unwrap());
        let runtime = selection.runtime.as_ref().unwrap();
        assert_eq!(runtime.invalid_config, Some(true));
        assert_eq!(
            runtime.last_check.as_deref().and_then(utc_runtime_time),
            Some("2026-12-01T01:02:03Z")
        );
        assert_eq!(
            runtime.next_check.as_deref().and_then(utc_runtime_time),
            Some("2026-12-01T01:02:33.123456789Z")
        );
        assert_eq!(
            runtime
                .last_error
                .as_ref()
                .and_then(|error| error.time.as_deref())
                .and_then(utc_runtime_time),
            Some("2026-12-01T01:02:02Z")
        );
        assert!(runtime.last_success.is_none());

        response["status"]["invalidConfig"] = json!(false);
        response["status"]["lastSuccess"] = json!("2026-12-01T01:02:40Z");
        let updated: Task = serde_json::from_value(response).unwrap();
        let updated = SelectedTask::new(&updated, selection.path.clone());
        assert!(updated != selection);
        assert_eq!((updated.key, updated.path), (selection.key, selection.path));
    }

    #[test]
    fn invalid_runtime_times_are_omitted() {
        for input in [
            "fixture-private-error",
            "2026-12-01T01:02:03+08:00",
            "2026-12-01T01:02:03.Z",
            "2026-12-01T01:02:03.1234567890Z",
            "2026-12-01T01:02:03Z\n",
        ] {
            assert!(utc_runtime_time(input).is_none());
        }
    }

    #[test]
    fn task_comparison_projects_only_changed_field_labels() {
        let mut response = json!({"activeTask":true,"pendingChanges":{
            "name":true,"provider":false,"group":false,"remark":false,"enable":true,
            "interval":false,"forceInterval":true,"httpTimeout":false,"recordCount":true,
        }});
        let decode = |response: &serde_json::Value| {
            serde_json::from_value::<TaskComparison>(response.clone())
                .unwrap()
                .validate()
        };
        let diff = decode(&response).unwrap();
        assert_eq!(
            diff.pending_changes.unwrap().labels(),
            ["名称", "启用状态", "强制同步间隔", "记录数"]
        );
        response["pendingChanges"]
            .as_object_mut()
            .unwrap()
            .values_mut()
            .for_each(|flag| *flag = json!(false));
        assert!(
            decode(&response)
                .unwrap()
                .pending_changes
                .unwrap()
                .labels()
                .is_empty()
        );
        response["pendingChanges"] = serde_json::Value::Null;
        assert!(decode(&response).is_err());
        response["activeTask"] = json!(false);
        assert!(decode(&response).unwrap().pending_changes.is_none());
    }

    #[test]
    fn saved_task_page_requires_the_requested_window_and_addressable_keys() {
        let mut page = json!({
            "items": [{"key":"draft-51","name":"Draft","provider":"cloudflare","group":"",
                "enable":false,"recordCount":0}],
            "offset": 50, "limit": 50, "total": 51, "omitted": 3,
        });
        let parse = |page: &serde_json::Value| {
            serde_json::from_value::<SavedTasksPage>(page.clone()).unwrap()
        };
        let result = parse(&page).validate(50).unwrap();
        assert_eq!(result.items[0].key, "draft-51");
        assert_eq!(result.omitted, 3);
        assert!(parse(&page).validate(0).is_err());

        page["items"][0]["key"] = json!("unsafe/key");
        assert!(parse(&page).validate(50).is_err());
        page["items"] = json!([]);
        assert!(parse(&page).validate(50).is_err());
        page["total"] = json!(10);
        assert!(parse(&page).validate(50).is_ok());
        page["limit"] = json!(1);
        assert!(parse(&page).validate(50).is_err());
    }

    #[test]
    fn record_comparison_validates_bounded_disjoint_changes() {
        let parse = |body: &str| serde_json::from_str::<RecordComparison>(body).unwrap();
        let response = r#"{"activeTask":true,"added":["new-2","new-1"],"removed":["old"],
            "changed":["existing"],"orderChanged":true}"#;
        let diff = parse(response).validate().unwrap();
        assert_eq!(diff.added, ["new-2", "new-1"]);
        assert_eq!(diff.change_count(), 4);
        let keys = |filter: &str| {
            diff.groups(filter)
                .flat_map(|(_, keys)| keys.iter().map(String::as_str))
                .collect::<Vec<_>>()
        };
        assert_eq!(keys(""), ["new-2", "new-1", "old", "existing"]);
        assert_eq!(keys("新增"), ["new-2", "new-1"]);
        assert_eq!(keys("移除"), ["old"]);
        assert_eq!(keys("已修改"), ["existing"]);
        assert_eq!(diff.matching_count("移除"), 1);
        assert!(diff.order_changed);
        assert!(
            parse(&response.replace("existing", "new-1"))
                .validate()
                .is_err()
        );
        assert!(
            parse(&response.replace("existing", "bad/key"))
                .validate()
                .is_err()
        );
        assert!(
            parse(&response.replace("activeTask\":true", "activeTask\":false"))
                .validate()
                .is_err()
        );

        let mut diff = parse(
            r#"{"activeTask":false,"added":[],"removed":[],"changed":[],"orderChanged":false}"#,
        );
        diff.added = (0..1_000).map(|key| format!("new-{key}")).collect();
        let mut diff = diff.validate().unwrap();
        assert_eq!(
            diff.matching_count("新增")
                .div_ceil(super::DEFAULT_PAGE_SIZE),
            20
        );
        assert_eq!(diff.matching_count("移除"), 0);
        diff.added.push("new-1000".into());
        assert!(diff.validate().is_err());
    }
}
