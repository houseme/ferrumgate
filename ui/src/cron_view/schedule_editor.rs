use super::{
    Error, SPEC_MAX_BYTES, TASKS_PATH, Task, TaskAck, TaskEdit, TaskKind, TaskList, api,
    fetch_preview, task_by_key, task_path,
};
use leptos::prelude::*;
use serde::Serialize;
use wasm_bindgen_futures::spawn_local;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ScheduleChange<'a> {
    spec: &'a str,
    expected_spec: &'a str,
}

struct Review {
    spec: String,
    next_runs: Vec<String>,
}

fn schedule_path(task: &Task) -> Option<String> {
    if matches!(task.kind, TaskKind::Unknown)
        || task.spec.trim().is_empty()
        || task.spec.len() > SPEC_MAX_BYTES
    {
        return None;
    }
    task_path(&task.key, "schedule")
}

pub(super) fn button(
    task: &Task,
    editing: RwSignal<Option<TaskEdit>>,
    saving: RwSignal<bool>,
    notice: RwSignal<Option<&'static str>>,
) -> Option<AnyView> {
    schedule_path(task)?;
    let label = format!("编辑排程 · {}", task.name);
    let key = task.key.clone();
    Some(
        view! {
            <button type="button" class="quiet" aria-label=label disabled=move || saving.get()
                on:click=move |_| {
                    if !saving.get_untracked() {
                        notice.set(None);
                        editing.set(Some(TaskEdit::Schedule(key.clone())));
                    }
                }>"编辑排程"</button>
        }
        .into_any(),
    )
}

pub(super) fn editor(
    task: &Task,
    tasks: TaskList,
    editing: RwSignal<Option<TaskEdit>>,
    saving: RwSignal<bool>,
    notice: RwSignal<Option<&'static str>>,
) -> Option<AnyView> {
    let path = schedule_path(task)?;
    let title = format!("编辑排程 · {}", task.name);
    let target = StoredValue::new((task.key.clone(), task.spec.clone(), path));
    let expected = task.spec.clone();
    let draft = RwSignal::new(expected.clone());
    let review = RwSignal::new(None::<Review>);
    let preview = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        if saving.get_untracked() || review.with_untracked(Option::is_some) {
            return;
        }
        let spec = draft.with_untracked(|draft| draft.trim().to_owned());
        if spec.is_empty() || spec.len() > SPEC_MAX_BYTES {
            notice.set(Some("排程表达式须为 1 至 256 字节。"));
            return;
        }
        if target.with_value(|(_, expected, _)| &spec == expected) {
            notice.set(Some("排程表达式尚未修改。"));
            return;
        }
        let Some(after) = web_sys::js_sys::Date::new_0().to_iso_string().as_string() else {
            notice.set(Some(Error::BadResponse.notice()));
            return;
        };
        saving.set(true);
        notice.set(None);
        spawn_local(async move {
            match fetch_preview(&spec, after, None).await {
                Ok(result) => {
                    let _ = review.try_set(Some(Review {
                        spec,
                        next_runs: result.schedule.next_runs,
                    }));
                }
                Err(error) => {
                    let message = match error {
                        Error::Http(400) => "请检查排程表达式。",
                        Error::Http(401) => "会话已失效，请重新登录。",
                        Error::Http(403) => "当前会话无权预览排程。",
                        Error::Http(404) => "此实例未提供排程预览接口。",
                        Error::Http(503) => "调度时区尚未就绪，请稍后重试。",
                        _ => error.notice(),
                    };
                    let _ = notice.try_set(Some(message));
                }
            }
            let _ = saving.try_set(false);
        });
    };
    let confirm = move |_| {
        if saving.get_untracked() {
            return;
        }
        let Some(spec) =
            review.with_untracked(|review| review.as_ref().map(|item| item.spec.clone()))
        else {
            return;
        };
        let (key, expected_spec, path) = target.get_value();
        let observed = tasks.with_untracked(|list| {
            list.as_ref()
                .and_then(|result| result.as_ref().ok())
                .and_then(|rows| task_by_key(rows, &key))
                .is_some_and(|task| task.spec == expected_spec && schedule_path(task).is_some())
        });
        if !observed {
            editing.set(None);
            notice.set(Some("任务已变化，请从任务列表重新核对。"));
            return;
        }
        saving.set(true);
        notice.set(Some("正在保存排程并重新读取任务…"));
        spawn_local(async move {
            let outcome = api::put::<TaskAck>(
                &path,
                &ScheduleChange {
                    spec: &spec,
                    expected_spec: &expected_spec,
                },
            )
            .await;
            let readback = api::get(TASKS_PATH).await;
            let message = save_notice(outcome, &readback, &key, &spec);
            batch(|| {
                let _ = editing.try_set(None);
                let _ = tasks.try_set(Some(readback));
                let _ = notice.try_set(Some(message));
                let _ = saving.try_set(false);
            });
        });
    };
    Some(
        view! {
            <section class="module-panel configuration-panel" aria-labelledby="cron-schedule-heading">
                <h2 id="cron-schedule-heading">{title}</h2>
                <div class="perf-card-body">
                    <p>"当前排程 "<code>{expected}</code></p>
                    {move || review.with(|candidate| match candidate {
                        None => view! {
                            <form on:submit=preview>
                                <label for="cron-task-schedule">"新排程表达式"</label>
                                <input id="cron-task-schedule" type="text" maxlength=SPEC_MAX_BYTES
                                    prop:value=move || draft.get() required
                                    disabled=move || saving.get()
                                    on:input=move |event| draft.set(event_target_value(&event))/>
                                <button type="submit" disabled=move || saving.get()>"预览新排程"</button>
                            </form>
                        }.into_any(),
                        Some(reviewed) => {
                            let times = reviewed.next_runs.iter().map(|at| {
                                let value = at.clone();
                                let attribute = value.clone();
                                view! { <li><time datetime=attribute>{value}</time></li> }
                            }).collect_view();
                            view! {
                                <p>"新排程 "<code>{reviewed.spec.clone()}</code></p>
                                <p>"按活动调度时区计算，触发时间显示为 UTC。"</p>
                                {if reviewed.next_runs.is_empty() {
                                    view! { <p>"新排程没有可计算的触发时间。"</p> }.into_any()
                                } else {
                                    view! { <ol>{times}</ol> }.into_any()
                                }}
                                <button type="button" disabled=move || saving.get()
                                    on:click=confirm>"确认保存排程"</button>
                                <button type="button" class="quiet" disabled=move || saving.get()
                                    on:click=move |_| review.set(None)>"返回编辑"</button>
                            }.into_any()
                        }
                    })}
                    <button type="button" class="quiet" disabled=move || saving.get()
                        on:click=move |_| {
                            if !saving.get_untracked() {
                                editing.set(None);
                                notice.set(None);
                            }
                        }>"取消编辑排程"</button>
                </div>
            </section>
        }
        .into_any(),
    )
}

fn save_notice(
    outcome: Result<TaskAck, Error>,
    readback: &Result<Vec<Task>, Error>,
    key: &str,
    spec: &str,
) -> &'static str {
    match outcome {
        Ok(ack) if ack.ok => match readback {
            Ok(rows) if task_by_key(rows, key).is_some_and(|task| task.spec == spec) => {
                "排程已保存并核对。"
            }
            _ => "服务已确认保存，请刷新任务列表核对排程。",
        },
        Err(Error::Http(401)) => "会话已失效，请重新登录。",
        Err(Error::Http(403)) => "当前会话无权保存排程。",
        Err(Error::Http(404 | 405)) => "任务不存在，或此实例未提供排程编辑接口。",
        Err(Error::Http(409)) => "排程或配置已变化，请按刷新后的任务重新预览和确认。",
        Err(Error::Http(400 | 413 | 422)) => "服务拒绝了排程表达式，请重新核对。",
        _ => "无法确认保存结果，请核对刷新后的任务再编辑。",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn task(key: &str, spec: &str, kind: &str) -> Task {
        serde_json::from_value(json!({
            "key": key, "name": "Nightly", "remark": "", "spec": spec, "type": kind,
            "enable": true, "nextRun": "2026-12-03T01:00:00Z", "history": []
        }))
        .unwrap()
    }

    #[test]
    fn schedule_write_uses_only_the_observed_and_new_expressions() {
        let task = task("nightly", " @daily", "command");
        assert_eq!(
            serde_json::to_value(ScheduleChange {
                expected_spec: &task.spec,
                spec: "0 1 * * *",
            })
            .unwrap(),
            json!({"expectedSpec": " @daily", "spec": "0 1 * * *"})
        );
        assert_eq!(
            schedule_path(&task).as_deref(),
            Some("api/cron/tasks/nightly/schedule")
        );
        assert!(schedule_path(&self::task("../task", "@daily", "http")).is_none());
        assert!(schedule_path(&self::task("nightly", "@daily", "future-type")).is_none());
    }

    #[test]
    fn requires_one_matching_task_and_positive_acknowledgement() {
        let verified = "排程已保存并核对。";
        let rows = Ok(vec![task("nightly", "@daily", "http")]);
        assert_eq!(
            save_notice(Ok(TaskAck { ok: true }), &rows, "nightly", "@daily"),
            verified
        );
        assert_ne!(
            save_notice(Ok(TaskAck { ok: true }), &rows, "nightly", "@hourly"),
            verified
        );
        let duplicate = Ok(vec![
            task("nightly", "@daily", "http"),
            task("nightly", "@daily", "http"),
        ]);
        assert_ne!(
            save_notice(Ok(TaskAck { ok: true }), &duplicate, "nightly", "@daily"),
            verified
        );
        assert_ne!(
            save_notice(Ok(TaskAck { ok: false }), &rows, "nightly", "@daily"),
            verified
        );
        let stale = save_notice(Err(Error::Http(409)), &rows, "nightly", "@daily");
        assert!(stale.contains("重新预览和确认"));
    }
}
