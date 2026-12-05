use leptos::prelude::*;
use serde::{Deserialize, Serialize};
use wasm_bindgen_futures::spawn_local;

use super::{
    EXECUTION_TIMEOUT_MAX, Error, Task, TaskEdit, TaskKind, TaskList, api, task_by_key, task_path,
};

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct Timeout {
    timeout: u16,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TimeoutChange {
    timeout: u16,
    expected_timeout: u16,
}

fn timeout_path(task: &Task) -> Option<String> {
    let action = match task.kind {
        TaskKind::Command => "command-timeout",
        TaskKind::Http => "http-timeout",
        TaskKind::Unknown => return None,
    };
    task_path(&task.key, action)
}

fn parse_timeout(value: &str) -> Option<u16> {
    if value.len() > 3 || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value
        .parse::<u16>()
        .ok()
        .filter(|seconds| (1..=EXECUTION_TIMEOUT_MAX).contains(seconds))
}

async fn read_timeout(path: &str) -> Result<Timeout, Error> {
    let value: Timeout = api::get(path).await?;
    if !(1..=EXECUTION_TIMEOUT_MAX).contains(&value.timeout) {
        return Err(Error::BadResponse);
    }
    Ok(value)
}

pub(super) fn button(
    task: &Task,
    editing: RwSignal<Option<TaskEdit>>,
    saving: RwSignal<bool>,
    notice: RwSignal<Option<&'static str>>,
) -> Option<AnyView> {
    let path = timeout_path(task)?;
    let key = task.key.clone();
    let kind = task.kind;
    let label = format!("编辑{}超时 · {}", kind.label(), task.name);
    Some(
        view! {
            <button type="button" class="quiet" aria-label=label disabled=move || saving.get()
                on:click=move |_| {
                    if saving.get_untracked() {
                        return;
                    }
                    let (key, path) = (key.clone(), path.clone());
                    batch(|| {
                        saving.set(true);
                        editing.set(None);
                        notice.set(Some("正在读取执行超时…"));
                    });
                    spawn_local(async move {
                        let result = read_timeout(&path).await;
                        batch(|| {
                            match result {
                                Ok(value) => {
                                    let _ = notice.try_set(None);
                                    let _ = editing.try_set(Some(TaskEdit::Timeout {
                                        key,
                                        kind,
                                        observed: value.timeout,
                                    }));
                                }
                                Err(error) => {
                                    let _ = notice.try_set(Some(read_notice(&error)));
                                }
                            }
                            let _ = saving.try_set(false);
                        });
                    });
                }>"编辑执行超时"</button>
        }
        .into_any(),
    )
}

pub(super) fn editor(
    task: &Task,
    observed: u16,
    tasks: TaskList,
    editing: RwSignal<Option<TaskEdit>>,
    saving: RwSignal<bool>,
    notice: RwSignal<Option<&'static str>>,
) -> Option<AnyView> {
    let path = timeout_path(task)?;
    let target = StoredValue::new((task.key.clone(), path));
    let kind = task.kind;
    let title = format!("编辑{}超时 · {}", kind.label(), task.name);
    let draft = RwSignal::new(observed.to_string());
    let review = RwSignal::new(None::<u16>);
    let preview = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        if saving.get_untracked() || review.with_untracked(Option::is_some) {
            return;
        }
        let Some(timeout) = draft.with_untracked(|value| parse_timeout(value)) else {
            notice.set(Some("请输入 1 至 600 的整数秒数。"));
            return;
        };
        if timeout == observed {
            notice.set(Some("执行超时尚未修改。"));
            return;
        }
        notice.set(None);
        review.set(Some(timeout));
    };
    let confirm = move |_| {
        if saving.get_untracked() {
            return;
        }
        let Some(timeout) = review.get_untracked() else {
            return;
        };
        let (key, path) = target.get_value();
        saving.set(true);
        notice.set(Some("正在核对、保存并回读执行超时…"));
        spawn_local(async move {
            let latest = read_timeout(&path).await;
            let selected = editing.try_with_untracked(|edit| {
                matches!(edit, Some(TaskEdit::Timeout { key: current, kind: current_kind, observed: value })
                    if current == &key && *current_kind == kind && *value == observed)
            }) == Some(true);
            let same_kind = tasks.try_with_untracked(|list| {
                list.as_ref()
                    .and_then(|result| result.as_ref().ok())
                    .and_then(|rows| task_by_key(rows, &key))
                    .is_some_and(|task| task.kind == kind)
            }) == Some(true);
            if !selected || !same_kind {
                let _ = saving.try_set(false);
                return;
            }
            let (readback, message) = match latest {
                Ok(value) if value.timeout == observed => {
                    let outcome = api::put::<Timeout>(
                        &path,
                        &TimeoutChange {
                            timeout,
                            expected_timeout: value.timeout,
                        },
                    )
                    .await;
                    let readback = read_timeout(&path).await;
                    let message = save_notice(outcome, &readback, timeout);
                    (readback, message)
                }
                Ok(value) => (Ok(value), "执行超时已变化，请按最新值重新预览和确认。"),
                Err(error) => {
                    let message = read_notice(&error);
                    (Err(error), message)
                }
            };
            batch(|| {
                let _ = editing.try_set(readback.ok().map(|value| TaskEdit::Timeout {
                    key,
                    kind,
                    observed: value.timeout,
                }));
                let _ = notice.try_set(Some(message));
                let _ = saving.try_set(false);
            });
        });
    };
    Some(view! {
        <section class="module-panel configuration-panel" aria-labelledby="cron-execution-timeout-heading">
            <h2 id="cron-execution-timeout-heading">{title}</h2>
            <div class="perf-card-body">
                <p>"当前执行超时 "{observed}" 秒"</p>
                {move || match review.get() {
                    Some(timeout) => view! {
                        <p>"确认将执行超时从 "{observed}" 秒改为 "{timeout}" 秒。"</p>
                        <p>"下次执行使用新超时，已启动的执行沿用原超时。继续使用当前排程。"</p>
                        <button type="button" disabled=move || saving.get()
                            on:click=confirm>"确认保存执行超时"</button>
                        <button type="button" class="quiet" disabled=move || saving.get()
                            on:click=move |_| review.set(None)>"返回编辑"</button>
                    }.into_any(),
                    None => view! {
                        <form on:submit=preview>
                            <label for="cron-execution-timeout">"新执行超时（秒）"</label>
                            <input id="cron-execution-timeout" type="text" inputmode="numeric" maxlength="3"
                                required prop:value=move || draft.get() disabled=move || saving.get()
                                on:input=move |event| draft.set(event_target_value(&event))/>
                            <button type="submit" disabled=move || saving.get()>"预览执行超时"</button>
                        </form>
                    }.into_any(),
                }}
                <button type="button" class="quiet" disabled=move || saving.get()
                    on:click=move |_| {
                        if !saving.get_untracked() {
                            editing.set(None);
                            notice.set(None);
                        }
                    }>"关闭执行超时编辑"</button>
            </div>
        </section>
    }.into_any())
}

fn read_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "当前会话无权读取执行超时。",
        Error::Http(404 | 405) => "任务不存在，或此实例未提供执行超时接口。",
        Error::Http(409) => "任务已变化，请刷新任务列表后重新选择。",
        _ => error.notice(),
    }
}

fn save_notice(
    outcome: Result<Timeout, Error>,
    readback: &Result<Timeout, Error>,
    desired: u16,
) -> &'static str {
    match outcome {
        Ok(value) if value.timeout == desired => {
            if readback
                .as_ref()
                .is_ok_and(|value| value.timeout == desired)
            {
                "执行超时已保存并核对，下次执行生效。"
            } else {
                "服务已确认保存，请核对实际执行超时。"
            }
        }
        Err(Error::Http(401)) => "会话已失效，请重新登录。",
        Err(Error::Http(403)) => "当前会话无权保存执行超时。",
        Err(Error::Http(404 | 405)) => "任务不存在，或此实例未提供执行超时写入接口。",
        Err(Error::Http(409)) => "执行超时或配置已变化，请按最新值重新预览和确认。",
        Err(Error::Http(400 | 413 | 422)) => "服务拒绝了执行超时，请重新核对。",
        _ => "无法确认保存结果，请核对实际执行超时。",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn task(key: &str, kind: &str) -> Task {
        serde_json::from_value(json!({
            "key": key, "name": "Fixture", "remark": "", "spec": "@hourly",
            "type": kind, "enable": true, "history": []
        }))
        .unwrap()
    }

    #[test]
    fn timeout_edit_uses_the_route_for_the_observed_task_type() {
        assert_eq!(
            timeout_path(&task("nightly", "http")).as_deref(),
            Some("api/cron/tasks/nightly/http-timeout")
        );
        assert_eq!(
            timeout_path(&task("nightly", "command")).as_deref(),
            Some("api/cron/tasks/nightly/command-timeout")
        );
        for (key, kind) in [
            ("../nightly", "http"),
            ("../nightly", "command"),
            ("nightly", "unknown"),
        ] {
            assert!(timeout_path(&task(key, kind)).is_none());
        }
        assert_eq!(
            serde_json::to_value(TimeoutChange {
                timeout: 600,
                expected_timeout: 30
            })
            .unwrap(),
            json!({"timeout": 600, "expectedTimeout": 30})
        );
    }

    #[test]
    fn timeout_accepts_only_bounded_ascii_integer_seconds() {
        assert_eq!(parse_timeout("1"), Some(1));
        assert_eq!(parse_timeout("600"), Some(600));
        for invalid in ["", "0", "601", "1000", "1e2", "1.5", "+1", "-1", " 1", "１"] {
            assert_eq!(parse_timeout(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn timeout_confirmation_requires_matching_receipt_and_readback() {
        let desired = 90;
        let old = || Ok(Timeout { timeout: 30 });
        let saved = || Ok(Timeout { timeout: desired });
        assert!(save_notice(saved(), &saved(), desired).contains("已保存并核对"));
        assert!(!save_notice(saved(), &old(), desired).contains("已保存并核对"));
        assert!(!save_notice(old(), &saved(), desired).contains("已保存并核对"));
        assert!(save_notice(Err(Error::Http(409)), &old(), desired).contains("重新预览"));
        assert!(read_notice(&Error::Http(404)).contains("未提供"));
        assert!(save_notice(Err(Error::Http(405)), &old(), desired).contains("未提供"));
    }
}
