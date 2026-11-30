use std::cmp::Ordering;

use leptos::prelude::*;
use serde::{Deserialize, Serialize};
use wasm_bindgen_futures::spawn_local;

use crate::{
    api::{self, Error},
    list::{DEFAULT_PAGE_SIZE, filter_sorted, paginate},
};

const TASKS_PATH: &str = "api/cron/tasks";
const REMARK_MAX_CHARS: usize = 512;
const PREVIEW_MAX_OCCURRENCES: u8 = 5;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Task {
    key: String,
    name: String,
    remark: String,
    spec: String,
    enable: bool,
    next_run: Option<String>,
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
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HistoryRecord {
    started: String,
    duration_ms: u64,
    success: bool,
    manual: bool,
    skipped: bool,
}

#[derive(Serialize)]
struct Remark<'a> {
    remark: &'a str,
}

#[derive(Deserialize)]
struct RemarkAck {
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
    next_runs: Vec<String>,
}

type TaskList = RwSignal<Option<Result<Vec<Task>, Error>>>;

fn remark_path(key: &str) -> Option<String> {
    (!key.is_empty()
        && key != "batch-delete"
        && key.len() <= 64
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')))
    .then(|| format!("{TASKS_PATH}/{key}/remark"))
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
    let requested = RwSignal::new(1_usize);
    let expanded = RwSignal::new(None::<usize>);
    let editing = RwSignal::new(None::<usize>);
    let saving = RwSignal::new(false);
    let notice = RwSignal::new(None::<&'static str>);
    let matching = Memo::new(move |_| {
        let query = query.get();
        tasks.with(|value| {
            let Some(Ok(rows)) = value else {
                return Vec::new();
            };
            let indexed = rows.iter().enumerate().collect::<Vec<_>>();
            filter_sorted(
                &indexed,
                &query,
                |(_, task)| [&task.name, &task.remark, &task.spec, task.enabled_label()],
                |_, _| Ordering::Equal,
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
                        }/>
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
                                        <th scope="col">"下次运行 (UTC)"</th><th scope="col">"详情"</th>
                                    </tr></thead>
                                    <tbody>{body}</tbody>
                                </table>
                            </div>
                            <div class="list-pagination" aria-label="计划任务分页">
                                <span role="status">{summary}</span>
                                <button type="button" class="quiet" disabled={current <= 1}
                                    on:click=move |_| {
                                        expanded.set(None);
                                        requested.set(current.saturating_sub(1));
                                    }>"上一页"</button>
                                <button type="button" class="quiet" disabled={current >= count}
                                    on:click=move |_| {
                                        expanded.set(None);
                                        requested.set(current.saturating_add(1));
                                    }>"下一页"</button>
                            </div>
                        }.into_any()
                    }
                }))}
            </section>
            {move || expanded.get().and_then(|index| tasks.with(|value| {
                let task = value.as_ref()?.as_ref().ok()?.get(index)?;
                Some(history_view(task))
            }))}
            {move || editing.get().and_then(|index| tasks.with_untracked(|value| {
                let task = value.as_ref()?.as_ref().ok()?.get(index)?;
                let path = remark_path(&task.key)?;
                Some(remark_editor(task, path, index, tasks, editing, saving, notice))
            }))}
            {administrator.then(|| view! { <SchedulePreview/> })}
        </section>
    }
}

fn task_row(
    task: &Task,
    index: usize,
    expanded: RwSignal<Option<usize>>,
    editing: RwSignal<Option<usize>>,
    saving: RwSignal<bool>,
    notice: RwSignal<Option<&'static str>>,
    administrator: bool,
) -> impl IntoView + use<> {
    let name = task.name.clone();
    let remark = task.remark.clone();
    let spec = task.spec.clone();
    let next_run = task.next_run.clone();
    let enabled_label = task.enabled_label();
    let status_class = if task.enable {
        "module-status enabled"
    } else {
        "module-status"
    };
    let history_label = format!("执行记录 · {name}");
    let edit = (administrator && remark_path(&task.key).is_some()).then(|| {
        let label = format!("编辑备注 · {name}");
        view! {
            <button type="button" class="quiet" aria-label=label disabled=move || saving.get()
                on:click=move |_| {
                    if !saving.get_untracked() {
                        notice.set(None);
                        editing.set(Some(index));
                    }
                }>"编辑备注"</button>
        }
    });
    view! {
        <tr>
            <th scope="row">{name}</th><td>{remark}</td><td>{spec}</td>
            <td><span class=status_class>{enabled_label}</span></td>
            <td>{next_run.unwrap_or_else(|| "未安排".into())}</td>
            <td>
                <button type="button" class="quiet" aria-label=history_label
                    aria-expanded=move || if expanded.get() == Some(index) { "true" } else { "false" }
                    on:click=move |_| {
                        expanded.update(|current| {
                            *current = (*current != Some(index)).then_some(index);
                        });
                    }>"执行记录"</button>
                {edit}
            </td>
        </tr>
    }
}

fn history_view(task: &Task) -> impl IntoView + use<> {
    let title = format!("执行记录 · {}", task.name);
    let body = if task.history.is_empty() {
        view! { <p class="list-empty">"暂无执行记录。"</p> }.into_any()
    } else {
        let rows = task.history.iter().rev().map(|entry| {
            let started = entry.started.clone();
            let elapsed = format!("{} ms", entry.duration_ms);
            let trigger = if entry.manual { "手动" } else { "定时" };
            let outcome = if entry.skipped {
                "已跳过"
            } else if entry.success {
                "成功"
            } else {
                "失败"
            };
            view! { <tr><td>{started}</td><td>{elapsed}</td><td>{trigger}</td><td>{outcome}</td></tr> }
        }).collect_view();
        view! {
            <div class="table-scroll">
                <table>
                    <thead><tr>
                        <th scope="col">"启动时间 (UTC)"</th><th scope="col">"耗时"</th>
                        <th scope="col">"触发方式"</th><th scope="col">"结果"</th>
                    </tr></thead>
                    <tbody>{rows}</tbody>
                </table>
            </div>
        }
        .into_any()
    };
    view! {
        <section class="module-panel configuration-panel" aria-labelledby="cron-history-heading">
            <h2 id="cron-history-heading">{title}</h2>
            {body}
        </section>
    }
}

fn remark_editor(
    task: &Task,
    path: String,
    index: usize,
    tasks: TaskList,
    editing: RwSignal<Option<usize>>,
    saving: RwSignal<bool>,
    notice: RwSignal<Option<&'static str>>,
) -> impl IntoView + use<> {
    let title = format!("编辑备注 · {}", task.name);
    let input = NodeRef::<leptos::html::Textarea>::new();
    let initial = task.remark.clone();
    let submit = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        if saving.get_untracked() || editing.get_untracked() != Some(index) {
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
            let message = match api::put::<RemarkAck>(&path, &Remark { remark: &remark }).await {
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
    let result = RwSignal::new(None::<Result<SchedulePreviewResult, Error>>);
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
            let time_zone = time_zone.trim();
            let request = SchedulePreviewRequest {
                spec: spec.trim(),
                after: &after,
                count: PREVIEW_MAX_OCCURRENCES,
                time_zone: (!time_zone.is_empty()).then_some(time_zone),
            };
            let outcome = api::post::<SchedulePreviewResult>("api/cron/parse", &request)
                .await
                .and_then(|outcome| {
                    if outcome.ok && outcome.next_runs.len() <= usize::from(request.count) {
                        Ok(outcome)
                    } else {
                        Err(Error::BadResponse)
                    }
                });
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
                        Some(Ok(outcome)) => {
                            let description = outcome.description.clone();
                            let times = outcome.next_runs.iter().cloned().map(|at| {
                                let attribute = at.clone();
                                view! { <li><time datetime=attribute>{at}</time></li> }
                            }).collect_view();
                            view! {
                                <p>{description}</p>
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
}
