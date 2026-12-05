use std::cmp::Ordering;

use leptos::prelude::*;
use serde::{Deserialize, Deserializer, Serialize};
use wasm_bindgen_futures::spawn_local;

use crate::{
    api::{self, Error},
    list::{DEFAULT_PAGE_SIZE, filter_sorted, paginate},
};

mod cleanup;
mod execution;
mod history_filter;
mod schedule_editor;
mod timeout_editor;

const TASKS_PATH: &str = "api/cron/tasks";
const RUN_LOG_SOURCE: &str = "fg_core::cron";
const RUN_LOG_LIMIT: usize = 20;
const REMARK_MAX_CHARS: usize = 512;
const PREVIEW_MAX_OCCURRENCES: u8 = 5;
const TASK_HISTORY_LIMIT: usize = 20;
const SPEC_MAX_BYTES: usize = 256;
const EXECUTION_TIMEOUT_MAX: u16 = 600;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Task {
    key: String,
    name: String,
    remark: String,
    spec: String,
    #[serde(default)]
    group: String,
    #[serde(rename = "type", default)]
    kind: TaskKind,
    enable: bool,
    #[serde(default)]
    next_run: Timer,
    history: Vec<HistoryRecord>,
}

impl Task {
    fn enabled_label(&self) -> &'static str {
        if self.enable {
            "已启用"
        } else {
            "已停用"
        }
    }

    fn group_label(&self) -> &str {
        let group = self.group.trim();
        if group.is_empty() {
            "未分组"
        } else if group.len() > 256
            || group.chars().count() > 64
            || group.contains(['/', '\\'])
            || group.chars().any(char::is_control)
        {
            "分组不可显示"
        } else {
            group
        }
    }

    fn timer(&self) -> &Timer {
        if self.enable {
            &self.next_run
        } else {
            &Timer::Disabled
        }
    }

    fn deadline_order(&self) -> (bool, Option<(&str, u32)>) {
        let deadline = match self.timer() {
            Timer::Armed(at) => utc_timestamp_key(at),
            _ => None,
        };
        (deadline.is_none(), deadline)
    }
}

#[derive(Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum TaskKind {
    Command,
    Http,
    #[default]
    #[serde(other)]
    Unknown,
}

impl TaskKind {
    fn label(&self) -> &'static str {
        match self {
            Self::Command => "命令",
            Self::Http => "HTTP",
            Self::Unknown => "未提供",
        }
    }
}

#[derive(Default)]
enum Timer {
    Armed(String),
    Disabled,
    Unarmed,
    #[default]
    Unavailable,
}

impl<'de> Deserialize<'de> for Timer {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(deserializer)?;
        if value.is_null() {
            return Ok(Self::Unarmed);
        }
        let timestamp = api::read_utc_timestamp(value).map_err(serde::de::Error::custom)?;
        match timestamp {
            Some(mut at) => {
                if let Some(utc) = at.strip_suffix("+00:00") {
                    at.truncate(utc.len());
                    at.push('Z');
                }
                Ok(Self::Armed(at))
            }
            None => Ok(Self::Unavailable),
        }
    }
}

impl Timer {
    fn view(&self) -> AnyView {
        match self {
            Self::Armed(at) => {
                let text = at.clone();
                let attribute = text.clone();
                view! { <time datetime=attribute>{text}</time> }.into_any()
            }
            Self::Disabled => "任务已停用".into_any(),
            Self::Unarmed => "尚未安排".into_any(),
            Self::Unavailable => "时间不可用".into_any(),
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HistoryRecord {
    started: String,
    duration_ms: u64,
    success: bool,
    manual: bool,
    skipped: bool,
    #[serde(default)]
    cancelled: bool,
}

impl HistoryRecord {
    fn outcome(&self) -> &'static str {
        history_filter::Outcome::from(self).label()
    }
}

#[derive(Deserialize)]
struct RunLogEntry {
    time: String,
    #[serde(default)]
    source: String,
    #[serde(default)]
    fields: RunLogFields,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RunLogFields {
    kind: String,
    source: String,
    status: String,
}

impl RunLogEntry {
    fn summary(&self) -> Option<(&str, [&'static str; 3])> {
        if self.source != RUN_LOG_SOURCE || utc_timestamp_key(&self.time).is_none() {
            return None;
        }
        let kind = match self.fields.kind.as_str() {
            "command" => "命令",
            "http" => "HTTP",
            _ => return None,
        };
        let trigger = match self.fields.source.as_str() {
            "manual" => "手动",
            "scheduled" => "定时",
            _ => return None,
        };
        let outcome = match self.fields.status.as_str() {
            "succeeded" => "成功",
            "failed" => "失败",
            "skipped" => "已跳过",
            "cancelled" => "已取消",
            _ => return None,
        };
        Some((&self.time, [kind, trigger, outcome]))
    }
}

fn utc_timestamp_key(value: &str) -> Option<(&str, u32)> {
    let stamp = value.strip_suffix('Z')?;
    let (seconds, fraction) = stamp
        .split_once('.')
        .map_or((stamp, None), |(whole, nanos)| (whole, Some(nanos)));
    if seconds.len() != 19
        || !seconds
            .bytes()
            .enumerate()
            .all(|(index, byte)| match index {
                4 | 7 => byte == b'-',
                10 => byte == b'T',
                13 | 16 => byte == b':',
                _ => byte.is_ascii_digit(),
            })
    {
        return None;
    }
    let nanos = match fraction {
        Some(fraction)
            if (1..=9).contains(&fraction.len())
                && fraction.bytes().all(|byte| byte.is_ascii_digit()) =>
        {
            fraction.parse::<u32>().ok()? * 10_u32.pow((9 - fraction.len()) as u32)
        }
        Some(_) => return None,
        None => 0,
    };
    Some((seconds, nanos))
}

#[derive(Serialize)]
struct Remark<'a> {
    remark: &'a str,
}

#[derive(Deserialize)]
struct TaskAck {
    ok: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SchedulePreviewRequest<'a> {
    spec: &'a str,
    after: &'a str,
    count: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    time_zone: Option<&'a str>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SchedulePreviewResult {
    ok: bool,
    description: String,
    next_run: Option<String>,
    next_runs: Vec<String>,
}

impl SchedulePreviewResult {
    fn validate(self, request: &SchedulePreviewRequest<'_>) -> Result<Self, Error> {
        if !self.ok
            || self.next_runs.len() > usize::from(request.count)
            || self.next_run.as_ref() != self.next_runs.first()
        {
            return Err(Error::BadResponse);
        }
        let mut previous = utc_timestamp_key(request.after).ok_or(Error::BadResponse)?;
        for value in &self.next_runs {
            let current = utc_timestamp_key(value).ok_or(Error::BadResponse)?;
            if current <= previous {
                return Err(Error::BadResponse);
            }
            previous = current;
        }
        Ok(self)
    }
}

struct SchedulePreviewSnapshot {
    after: String,
    time_zone: Option<String>,
    schedule: SchedulePreviewResult,
}

async fn fetch_preview(
    spec: &str,
    after: String,
    time_zone: Option<&str>,
) -> Result<SchedulePreviewSnapshot, Error> {
    let request = SchedulePreviewRequest {
        spec,
        after: &after,
        count: PREVIEW_MAX_OCCURRENCES,
        time_zone,
    };
    let schedule = api::post::<SchedulePreviewResult>("api/cron/parse", &request)
        .await?
        .validate(&request)?;
    Ok(SchedulePreviewSnapshot {
        after,
        time_zone: time_zone.map(str::to_owned),
        schedule,
    })
}

type TaskList = RwSignal<Option<Result<Vec<Task>, Error>>>;

#[derive(Clone)]
enum TaskEdit {
    Remark(usize),
    Schedule(String),
    Timeout {
        key: String,
        kind: TaskKind,
        observed: u16,
    },
    Cleanup(String),
}

fn task_path(key: &str, action: &str) -> Option<String> {
    (!key.is_empty()
        && key != "batch-delete"
        && key.len() <= 64
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')))
    .then(|| format!("{TASKS_PATH}/{key}/{action}"))
}

fn remark_path(key: &str) -> Option<String> {
    task_path(key, "remark")
}

fn task_by_key<'a>(tasks: &'a [Task], key: &str) -> Option<&'a Task> {
    let mut matched = tasks.iter().filter(|task| task.key == key);
    let task = matched.next()?;
    matched.next().is_none().then_some(task)
}

fn close_cleanup(editing: RwSignal<Option<TaskEdit>>, notice: RwSignal<Option<&'static str>>) {
    if matches!(editing.get_untracked(), Some(TaskEdit::Cleanup(_))) {
        editing.set(None);
        notice.set(None);
    }
}

fn read_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "当前会话无权读取计划任务。",
        Error::Http(404) => "此实例未提供计划任务接口。",
        _ => error.notice(),
    }
}

fn load_tasks(tasks: TaskList) {
    tasks.set(None);
    spawn_local(async move {
        let result = api::get(TASKS_PATH).await;
        let _ = tasks.try_set(Some(result));
    });
}

#[component]
pub fn CronView(administrator: bool) -> impl IntoView {
    let tasks = TaskList::new(None);
    let query = RwSignal::new(String::new());
    let order_by_deadline = RwSignal::new(false);
    let requested = RwSignal::new(1_usize);
    let expanded = RwSignal::new(None::<String>);
    let editing = RwSignal::new(None::<TaskEdit>);
    let saving = RwSignal::new(false);
    let notice = RwSignal::new(None::<&'static str>);
    let matching = Memo::new(move |_| {
        let query = query.get();
        let order_by_deadline = order_by_deadline.get();
        tasks.with(|value| {
            let Some(Ok(rows)) = value else {
                return Vec::new();
            };
            let indexed = rows.iter().enumerate().collect::<Vec<_>>();
            filter_sorted(
                &indexed,
                &query,
                |(_, task)| [&task.name, &task.remark, &task.spec, task.enabled_label()],
                |(_, left), (_, right)| {
                    if order_by_deadline {
                        left.deadline_order().cmp(&right.deadline_order())
                    } else {
                        Ordering::Equal
                    }
                },
            )
            .into_iter()
            .map(|(index, _)| *index)
            .collect()
        })
    });
    load_tasks(tasks);

    view! {
        <section class="overview configuration-view" aria-labelledby="cron-heading">
            <div class="overview-heading">
                <h1 id="cron-heading">"计划任务"</h1>
                <button type="button" class="quiet"
                    disabled=move || saving.get() || tasks.with(Option::is_none)
                    on:click=move |_| {
                        if !saving.get_untracked() && tasks.with_untracked(Option::is_some) {
                            editing.set(None);
                            expanded.set(None);
                            notice.set(None);
                            load_tasks(tasks);
                        }
                    }>"刷新计划任务"</button>
            </div>
            <p class="notice" role="status">{move || notice.get()}</p>
            <section class="module-panel configuration-panel" aria-label="任务列表">
                <div class="list-toolbar">
                    <label for="cron-task-filter">"筛选任务"</label>
                    <input id="cron-task-filter" type="search" maxlength="128"
                        on:input=move |event| {
                            query.set(event_target_value(&event));
                            requested.set(1);
                            expanded.set(None);
                            close_cleanup(editing, notice);
                        }/>
                    <label for="cron-task-order">"排序"</label>
                    <select id="cron-task-order" disabled=move || saving.get()
                        prop:value=move || if order_by_deadline.get() { "deadline" } else { "saved" }
                        on:change=move |event| {
                            if !saving.get_untracked() {
                                order_by_deadline.set(event_target_value(&event) == "deadline");
                                requested.set(1);
                                expanded.set(None);
                                close_cleanup(editing, notice);
                            }
                        }>
                        <option value="saved">"保存顺序"</option>
                        <option value="deadline">"下次运行时间（升序）"</option>
                    </select>
                </div>
                {move || matching.with(|matched| tasks.with(|result| match result {
                    None => view! { <p class="list-empty" role="status">"正在读取计划任务…"</p> }.into_any(),
                    Some(Err(error)) => view! { <p class="list-empty" role="status">{read_notice(error)}</p> }.into_any(),
                    Some(Ok(rows)) if rows.is_empty() => view! { <p class="list-empty" role="status">"暂无计划任务。"</p> }.into_any(),
                    Some(Ok(_)) if matched.is_empty() => view! { <p class="list-empty" role="status">"没有匹配的计划任务。"</p> }.into_any(),
                    Some(Ok(rows)) => {
                        let page = paginate(matched, requested.get(), DEFAULT_PAGE_SIZE);
                        let current = page.number;
                        let count = page.count;
                        let body = page.rows.iter().map(|&index| {
                            task_row(&rows[index], index, expanded, editing, saving, notice, administrator)
                        }).collect_view();
                        let summary = format!("第 {current} / {count} 页，共 {} 项", matched.len());
                        view! {
                            <div class="table-scroll configuration-panel">
                                <table>
                                    <thead><tr>
                                        <th scope="col">"名称"</th><th scope="col">"备注"</th>
                                        <th scope="col">"排程"</th><th scope="col">"状态"</th>
                                        <th scope="col">"下次运行（UTC，读取时）"</th><th scope="col">"详情"</th>
                                    </tr></thead>
                                    <tbody>{body}</tbody>
                                </table>
                            </div>
                            <div class="list-pagination" aria-label="计划任务分页">
                                <span role="status">{summary}</span>
                                <button type="button" class="quiet" disabled={current <= 1}
                                    on:click=move |_| {
                                        expanded.set(None);
                                        close_cleanup(editing, notice);
                                        requested.set(current.saturating_sub(1));
                                    }>"上一页"</button>
                                <button type="button" class="quiet" disabled={current >= count}
                                    on:click=move |_| {
                                        expanded.set(None);
                                        close_cleanup(editing, notice);
                                        requested.set(current.saturating_add(1));
                                    }>"下一页"</button>
                            </div>
                        }.into_any()
                    }
                }))}
            </section>
            {move || expanded.get().and_then(|key| tasks.with(|value| {
                let task = task_by_key(value.as_ref()?.as_ref().ok()?, &key)?;
                Some(history_view(task, administrator, expanded, saving))
            }))}
            {move || editing.get().and_then(|edit| tasks.with_untracked(|value| {
                let rows = value.as_ref()?.as_ref().ok()?;
                match edit {
                    TaskEdit::Remark(index) => {
                        let task = rows.get(index)?;
                        let path = remark_path(&task.key)?;
                        Some(remark_editor(task, path, index, tasks, editing, saving, notice).into_any())
                    }
                    TaskEdit::Schedule(key) => {
                        let task = task_by_key(rows, &key)?;
                        schedule_editor::editor(task, tasks, editing, saving, notice)
                    }
                    TaskEdit::Timeout { key, kind, observed } => {
                        let task = task_by_key(rows, &key)?;
                        (task.kind == kind).then_some(())?;
                        timeout_editor::editor(task, observed, tasks, editing, saving, notice)
                    }
                    TaskEdit::Cleanup(key) => {
                        let task = task_by_key(rows, &key)?;
                        cleanup::editor(task, tasks, editing, saving, notice)
                    }
                }
            }))}
            {administrator.then(|| view! { <SchedulePreview/> })}
            <RunLogView/>
        </section>
    }
}

#[component]
fn RunLogView() -> impl IntoView {
    let logs = Action::new_local(|_: &()| async {
        let path = format!("api/logs?source=fg_core%3A%3Acron&limit={RUN_LOG_LIMIT}");
        let entries: Vec<RunLogEntry> = api::get(&path).await?;
        if entries.len() > RUN_LOG_LIMIT {
            return Err(Error::BadResponse);
        }
        Ok(entries)
    });
    view! {
        <section class="module-panel configuration-panel" aria-labelledby="cron-run-log-heading"
            aria-busy=move || if logs.pending().get() { "true" } else { "false" }>
            <div class="overview-heading">
                <h2 id="cron-run-log-heading">"计划任务运行事件"</h2>
                <button type="button" class="quiet" disabled=move || logs.pending().get()
                    on:click=move |_| {
                        if !logs.pending().get_untracked() {
                            logs.dispatch(());
                        }
                    }>
                    {move || if logs.value().with(Option::is_none) { "读取运行事件" } else { "刷新运行事件" }}
                </button>
            </div>
            {move || {
                if logs.pending().get() {
                    return run_log_notice("正在读取计划任务运行事件…");
                }
                logs.value().with(|value| match value.as_ref() {
                    None => ().into_any(),
                    Some(Err(Error::Http(403))) => run_log_notice("当前会话无权读取系统日志。"),
                    Some(Err(Error::Http(404))) => run_log_notice("此实例未提供系统日志接口。"),
                    Some(Err(error)) => run_log_notice(read_notice(error)),
                    Some(Ok(entries)) => run_log_table(entries),
                })
            }}
        </section>
    }
}

fn run_log_notice(message: &'static str) -> AnyView {
    view! { <p class="list-empty" role="status">{message}</p> }.into_any()
}

fn run_log_table(entries: &[RunLogEntry]) -> AnyView {
    let mut rows = entries
        .iter()
        .rev()
        .filter_map(RunLogEntry::summary)
        .peekable();
    if rows.peek().is_none() {
        return run_log_notice("最近保留的计划任务日志中没有运行事件。");
    }
    let body = rows.map(|(time, [kind, trigger, outcome])| {
        let time = time.to_owned();
        let date = time.clone();
        view! { <tr><td><time datetime=date>{time}</time></td><td>{kind}</td><td>{trigger}</td><td>{outcome}</td></tr> }
    }).collect_view();
    view! {
        <div class="table-scroll">
            <table aria-label="计划任务运行事件">
                <thead><tr><th scope="col">"记录时间 (UTC)"</th><th scope="col">"任务类型"</th>
                   <th scope="col">"触发方式"</th><th scope="col">"结果"</th></tr></thead>
                <tbody>{body}</tbody>
            </table>
        </div>
    }
    .into_any()
}

fn task_row(
    task: &Task,
    index: usize,
    expanded: RwSignal<Option<String>>,
    editing: RwSignal<Option<TaskEdit>>,
    saving: RwSignal<bool>,
    notice: RwSignal<Option<&'static str>>,
    administrator: bool,
) -> impl IntoView + use<> {
    let name = task.name.clone();
    let remark = task.remark.clone();
    let spec = task.spec.clone();
    let next_run = task.timer().view();
    let enabled_label = task.enabled_label();
    let status_class = if task.enable {
        "module-status enabled"
    } else {
        "module-status"
    };
    let history_label = format!("执行记录 · {name}");
    let key = task.key.clone();
    let selected_key = key.clone();
    let edit = (administrator && remark_path(&task.key).is_some()).then(|| {
        let label = format!("编辑备注 · {name}");
        view! {
            <button type="button" class="quiet" aria-label=label disabled=move || saving.get()
                on:click=move |_| {
                    if !saving.get_untracked() {
                        notice.set(None);
                        editing.set(Some(TaskEdit::Remark(index)));
                    }
                }>"编辑备注"</button>
        }
    });
    let schedule = administrator.then(|| schedule_editor::button(task, editing, saving, notice));
    let timeout = administrator.then(|| timeout_editor::button(task, editing, saving, notice));
    let cleanup = administrator.then(|| cleanup::button(task, editing, saving, notice));
    view! {
        <tr>
            <th scope="row">{name}</th><td>{remark}</td><td>{spec}</td>
            <td><span class=status_class>{enabled_label}</span></td>
            <td>{next_run}</td>
            <td>
                <button type="button" class="quiet" aria-label=history_label
                    aria-expanded=move || if expanded.with(|value| value.as_ref() == Some(&selected_key)) { "true" } else { "false" }
                    on:click=move |_| {
                        close_cleanup(editing, notice);
                        expanded.update(|current| {
                            *current = (current.as_ref() != Some(&key)).then(|| key.clone());
                        });
                    }>"执行记录"</button>
                {edit}
                {schedule}
                {timeout}
                {cleanup}
            </td>
        </tr>
    }
}

fn history_view(
    task: &Task,
    administrator: bool,
    expanded: RwSignal<Option<String>>,
    saving: RwSignal<bool>,
) -> impl IntoView + use<> {
    let title = format!("执行记录 · {}", task.name);
    let kind = task.kind.label();
    let group = task.group_label().to_owned();
    let timer = task.timer().view();
    let execution = execution::panel(task, administrator, expanded, saving);
    let body = history_filter::panel(task, expanded);
    view! {
        <section class="module-panel configuration-panel" aria-labelledby="cron-history-heading">
            <h2 id="cron-history-heading">{title}</h2>
            <p class="help">"状态取自本次读取的任务清单。"</p>
            <dl class="metrics">
                <div><dt>"任务类型"</dt><dd>{kind}</dd></div>
                <div><dt>"分组"</dt><dd>{group}</dd></div>
                <div><dt>"下次运行（UTC）"</dt><dd>{timer}</dd></div>
            </dl>
            {execution}
            {body}
        </section>
    }
}

fn remark_editor(
    task: &Task,
    path: String,
    index: usize,
    tasks: TaskList,
    editing: RwSignal<Option<TaskEdit>>,
    saving: RwSignal<bool>,
    notice: RwSignal<Option<&'static str>>,
) -> impl IntoView + use<> {
    let title = format!("编辑备注 · {}", task.name);
    let input = NodeRef::<leptos::html::Textarea>::new();
    let initial = task.remark.clone();
    let submit = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        if saving.get_untracked()
            || !editing.with_untracked(
                |edit| matches!(edit, Some(TaskEdit::Remark(current)) if *current == index),
            )
        {
            return;
        }
        let Some(field) = input.get_untracked() else {
            return;
        };
        let input = field.value();
        let remark = input.trim();
        if remark.chars().count() > REMARK_MAX_CHARS {
            notice.set(Some("备注最多 512 个字符。"));
            return;
        }
        saving.set(true);
        notice.set(None);
        let path = path.clone();
        let remark = remark.to_owned();
        spawn_local(async move {
            let message = match api::put::<TaskAck>(&path, &Remark { remark: &remark }).await {
                Ok(ack) if ack.ok => {
                    let _ = editing.try_set(None);
                    let _ = tasks.try_update(move |value| {
                        if let Some(Ok(rows)) = value
                            && let Some(task) = rows.get_mut(index)
                        {
                            task.remark = remark;
                        }
                    });
                    "备注已保存。"
                }
                Ok(_) => Error::BadResponse.notice(),
                Err(Error::Http(401)) => "会话已失效，请重新登录。",
                Err(Error::Http(403)) => "当前会话无权保存备注。",
                Err(Error::Http(404)) => "计划任务已不存在，请刷新列表。",
                Err(error) => error.notice(),
            };
            let _ = notice.try_set(Some(message));
            let _ = saving.try_set(false);
        });
    };
    view! {
        <section class="module-panel configuration-panel" aria-labelledby="cron-remark-heading">
            <h2 id="cron-remark-heading">{title}</h2>
            <form class="perf-card-body" on:submit=submit>
                <label for="cron-task-remark">"备注"</label>
                <textarea id="cron-task-remark" rows="3" prop:value=initial node_ref=input
                    disabled=move || saving.get()></textarea>
                <button type="submit" disabled=move || saving.get()>"保存备注"</button>
                <button type="button" class="quiet" disabled=move || saving.get()
                    on:click=move |_| {
                        if !saving.get_untracked() {
                            editing.set(None);
                            notice.set(None);
                        }
                    }>"取消"</button>
            </form>
        </section>
    }
}

#[component]
fn SchedulePreview() -> impl IntoView {
    let spec = NodeRef::<leptos::html::Input>::new();
    let time_zone = NodeRef::<leptos::html::Input>::new();
    let pending = RwSignal::new(false);
    let result = RwSignal::new(None::<Result<SchedulePreviewSnapshot, Error>>);
    let submit = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        if pending.get_untracked() {
            return;
        }
        let (Some(spec), Some(time_zone)) = (spec.get_untracked(), time_zone.get_untracked())
        else {
            return;
        };
        let spec = spec.value();
        let time_zone = time_zone.value();
        let Some(after) = web_sys::js_sys::Date::new_0().to_iso_string().as_string() else {
            result.set(Some(Err(Error::BadResponse)));
            return;
        };
        pending.set(true);
        result.set(None);
        spawn_local(async move {
            let selected_zone = time_zone.trim();
            let selected_zone = (!selected_zone.is_empty()).then_some(selected_zone);
            let outcome = fetch_preview(spec.trim(), after, selected_zone).await;
            let _ = result.try_set(Some(outcome));
            let _ = pending.try_set(false);
        });
    };
    view! {
        <section class="module-panel configuration-panel" aria-labelledby="cron-preview-heading">
            <h2 id="cron-preview-heading">"排程预览"</h2>
            <form class="perf-card-body" on:submit=submit>
                <label for="cron-preview-spec">"排程表达式"</label>
                <input id="cron-preview-spec" type="text" placeholder="@daily" maxlength="256"
                    node_ref=spec required disabled=move || pending.get()
                    on:input=move |_| result.set(None)/>
                <label for="cron-preview-time-zone">"IANA 时区（留空使用活动时区）"</label>
                <input id="cron-preview-time-zone" type="text" placeholder="Asia/Shanghai" maxlength="128"
                    node_ref=time_zone disabled=move || pending.get()
                    on:input=move |_| result.set(None)/>
                <button type="submit" disabled=move || pending.get()>"预览排程"</button>
            </form>
            <div class="perf-card-body" aria-live="polite">
                {move || if pending.get() {
                    view! { <p>"正在计算触发时间…"</p> }.into_any()
                } else {
                    result.with(|result| match result.as_ref() {
                        None => ().into_any(),
                        Some(Err(error)) => {
                            let message = match error {
                                Error::Http(400) => "请检查排程表达式和 IANA 时区。",
                                Error::Http(401) => "会话已失效，请重新登录。",
                                Error::Http(403) => "当前会话或管理入口无权预览排程。",
                                Error::Http(404) => "此实例未提供排程预览接口。",
                                Error::Http(503) => "调度时区尚未就绪，请稍后重试。",
                                _ => error.notice(),
                            };
                            view! { <p>{message}</p> }.into_any()
                        }
                        Some(Ok(snapshot)) => {
                            let outcome = &snapshot.schedule;
                            let description = outcome.description.clone();
                            let reference = snapshot.after.clone();
                            let reference_attr = reference.clone();
                            let zone = snapshot.time_zone.clone()
                                .unwrap_or_else(|| "活动调度时区".to_owned());
                            let times = outcome.next_runs.iter().cloned().enumerate().map(|(index, at)| {
                                let attribute = at.clone();
                                view! { <li>{(index == 0).then_some("下一次触发 · ")}<time datetime=attribute>{at}</time></li> }
                            }).collect_view();
                            view! {
                                <p>{description}</p>
                                <dl class="metrics">
                                    <div><dt>"计算所用时区"</dt><dd>{zone}</dd></div>
                                    <div><dt>"计算起点（UTC）"</dt>
                                        <dd><time datetime=reference_attr>{reference}</time></dd>
                                    </div>
                                </dl>
                                {if outcome.next_runs.is_empty() {
                                    view! { <p>"当前排程没有可计算的触发时间。"</p> }.into_any()
                                } else {
                                    view! {
                                        <h3>"预计触发时间（UTC）"</h3>
                                        <ol>{times}</ol>
                                    }.into_any()
                                }}
                            }.into_any()
                        }
                    })
                }}
            </div>
        </section>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loaded_task_metadata_distinguishes_armed_disabled_and_unknown_timers() {
        let mut task: Task = serde_json::from_str(
            r#"{"key":"fixture","name":"Job","remark":"","spec":"@daily",
                "group":"Operations","type":"http","enable":true,
                "nextRun":"2026-12-01T00:00:00Z","history":[],
                "command":"ignored","http":{"url":"ignored","headers":["ignored"]}}"#,
        )
        .unwrap();
        assert_eq!(task.kind.label(), "HTTP");
        assert_eq!(task.group_label(), "Operations");
        assert!(matches!(task.timer(), Timer::Armed(at) if at == "2026-12-01T00:00:00Z"));
        task.enable = false;
        assert!(matches!(task.timer(), Timer::Disabled));
        task.enable = true;
        task.next_run = serde_json::from_str("null").unwrap();
        assert!(matches!(task.timer(), Timer::Unarmed));
        task.next_run = serde_json::from_str("\"2026-12-01T00:00:00+00:00\"").unwrap();
        assert!(matches!(task.timer(), Timer::Armed(at) if at == "2026-12-01T00:00:00Z"));
        for invalid in [
            "\"2026-02-30T00:00:00Z\"",
            "\"2026-12-01T00:00:00+01:00\"",
            "1",
        ] {
            task.next_run = serde_json::from_str(invalid).unwrap();
            assert!(matches!(task.timer(), Timer::Unavailable));
        }
        task.group = "/private/fixture".into();
        assert_eq!(task.group_label(), "分组不可显示");
    }

    #[test]
    fn old_task_snapshot_without_kind_or_group_uses_safe_defaults() {
        let mut task: Task = serde_json::from_str(
            r#"{"key":"fixture","name":"Old Job","remark":"","spec":"@daily",
                "enable":false,"history":[]}"#,
        )
        .unwrap();
        assert_eq!(task.kind.label(), "未提供");
        assert_eq!(task.group_label(), "未分组");
        assert!(matches!(task.timer(), Timer::Disabled));
        task.enable = true;
        assert!(matches!(task.timer(), Timer::Unavailable));
    }

    #[test]
    fn orders_known_deadlines_by_utc_time_and_keeps_ties_in_saved_order() {
        let make = |name: &str, enable: bool, next: Option<&str>| {
            serde_json::from_value::<Task>(serde_json::json!({
                "key":name,"name":name,"remark":"","spec":"@daily",
                "enable":enable,"nextRun":next,"history":[]
            }))
            .unwrap()
        };
        let tasks = [
            make("unarmed", true, None),
            make("late", true, Some("2026-12-01T00:00:00.110Z")),
            make("disabled", false, Some("2025-12-01T00:00:00Z")),
            make("first tie", true, Some("2026-12-01T00:00:00.10Z")),
            make("invalid", true, Some("2026-02-30T00:00:00Z")),
            make("second tie", true, Some("2026-12-01T00:00:00.1+00:00")),
        ];
        let names = filter_sorted(
            &tasks,
            "",
            |task| [task.name.as_str()],
            |left, right| left.deadline_order().cmp(&right.deadline_order()),
        )
        .into_iter()
        .map(|task| task.name.as_str())
        .collect::<Vec<_>>();
        assert_eq!(
            names,
            [
                "first tie",
                "second tie",
                "late",
                "unarmed",
                "disabled",
                "invalid"
            ]
        );
    }

    #[test]
    fn remark_route_accepts_only_cron_item_keys() {
        assert_eq!(
            remark_path("daily_Backup-7").as_deref(),
            Some("api/cron/tasks/daily_Backup-7/remark"),
        );
        assert!(remark_path(&"A".repeat(64)).is_some());
        assert!(remark_path(&"A".repeat(65)).is_none());
        for key in [
            "",
            "batch-delete",
            ".",
            "../run",
            "x%2Fy",
            "a?b",
            "a#b",
            "任务",
        ] {
            assert!(remark_path(key).is_none());
        }
    }

    #[test]
    fn schedule_preview_uses_only_the_parse_request_fields() {
        let mut request = SchedulePreviewRequest {
            spec: "@daily",
            after: "2026-06-01T00:00:00.000Z",
            count: PREVIEW_MAX_OCCURRENCES,
            time_zone: None,
        };
        let mut expected = serde_json::json!({
            "spec": "@daily", "after": "2026-06-01T00:00:00.000Z", "count": 5,
        });
        assert_eq!(serde_json::to_value(&request).unwrap(), expected);
        request.time_zone = Some("Asia/Kathmandu");
        expected["timeZone"] = serde_json::json!("Asia/Kathmandu");
        assert_eq!(serde_json::to_value(&request).unwrap(), expected);
    }

    #[test]
    fn preview_requires_consistent_ordered_utc_occurrences_after_reference() {
        use serde_json::json;

        let request = SchedulePreviewRequest {
            spec: "@daily",
            after: "2026-06-01T00:00:00Z",
            count: 2,
            time_zone: Some("Asia/Kathmandu"),
        };
        let first = "2026-06-01T00:00:00.1Z";
        let second = "2026-06-01T00:00:00.110Z";
        let validate =
            |next_run, next_runs: serde_json::Value| {
                serde_json::from_value::<SchedulePreviewResult>(json!({
                "ok": true, "description": "fixture", "nextRun": next_run, "nextRuns": next_runs,
            })).unwrap().validate(&request)
            };
        assert!(validate(Some(first), json!([first, second])).is_ok());
        assert!(validate(None, json!([])).is_ok());
        assert!(validate(Some(second), json!([first, second])).is_err());
        assert!(validate(None, json!([first])).is_err());
        assert!(validate(Some(first), json!([first, "2026-06-01T00:00:00.10Z"])).is_err());
        assert!(validate(Some(request.after), json!([request.after])).is_err());
        assert!(validate(Some(second), json!([second, first])).is_err());
        assert!(validate(Some(first), json!([first, second, "2026-06-01T00:00:01Z"])).is_err());
        assert!(
            validate(
                Some("2026-06-01T00:00:01+00:00"),
                json!(["2026-06-01T00:00:01+00:00"])
            )
            .is_err()
        );
    }

    #[test]
    fn cron_run_logs_project_only_known_structured_events() {
        let mut event = serde_json::json!({
            "source":"fg_core::cron",
            "time":"2026-12-01T03:04:05.123Z",
            "level":"warn",
            "message":"fixture-private-command http://fixture.test/secret",
            "fields":{"kind":"http","source":"scheduled","status":"failed","token":"fixture-private-token"},
        });
        let payload = |value: &serde_json::Value| -> RunLogEntry {
            serde_json::from_value(value.clone()).unwrap()
        };
        assert_eq!(
            payload(&event).summary(),
            Some(("2026-12-01T03:04:05.123Z", ["HTTP", "定时", "失败"]))
        );
        event["fields"] =
            serde_json::json!({"kind":"command","source":"manual","status":"skipped"});
        assert_eq!(
            payload(&event).summary(),
            Some(("2026-12-01T03:04:05.123Z", ["命令", "手动", "已跳过"]))
        );
        event["fields"]["kind"] = "http".into();
        event["fields"]["status"] = "cancelled".into();
        assert_eq!(
            payload(&event).summary(),
            Some(("2026-12-01T03:04:05.123Z", ["HTTP", "手动", "已取消"]))
        );

        for (field, text) in [
            ("time", "fixture-private-command"),
            ("source", "fg_core::different-module"),
        ] {
            let mut invalid = event.clone();
            invalid[field] = text.into();
            assert!(payload(&invalid).summary().is_none());
        }
        event["fields"]["status"] = "fixture-private-output".into();
        assert!(payload(&event).summary().is_none());
        event.as_object_mut().unwrap().remove("fields");
        assert!(payload(&event).summary().is_none());
    }

    #[test]
    fn execution_history_displays_cancellation_and_accepts_legacy_records() {
        let mut record = serde_json::json!({
            "started": "2026-12-03T03:04:05Z",
            "durationMs": 10,
            "manual": true,
            "success": false,
            "skipped": false
        });
        let parse = |record| serde_json::from_value::<HistoryRecord>(record).unwrap();
        assert_eq!(parse(record.clone()).outcome(), "失败");
        record["cancelled"] = true.into();
        assert_eq!(parse(record).outcome(), "已取消");
    }
}
