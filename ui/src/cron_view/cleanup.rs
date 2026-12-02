use std::time::Duration;

use leptos::prelude::*;
use serde::{Deserialize, Serialize};
use wasm_bindgen_futures::spawn_local;

use super::{Error, TASKS_PATH, Task, TaskEdit, TaskList, api, task_by_key, task_path};

const PREVIEW_TTL_MS: f64 = 30_000.0;
const EXPIRED: &str = "清理预检已过期，请重新预检。";
const CHANGED: &str = "任务或配置已变化，或任务正在执行。请按最新状态重新预检。";

#[derive(Clone)]
struct Selection {
    key: String,
    name: String,
    remark: String,
    spec: String,
    group: String,
    kind: &'static str,
}

impl Selection {
    fn from_task(task: &Task) -> Option<Self> {
        if task.enable || task_path(&task.key, "cleanup").is_none() {
            return None;
        }
        Some(Self {
            key: task.key.clone(),
            name: task.name.clone(),
            remark: task.remark.clone(),
            spec: task.spec.clone(),
            group: task.group.clone(),
            kind: task.kind.label(),
        })
    }

    fn matches(&self, tasks: &[Task]) -> bool {
        task_by_key(tasks, &self.key).is_some_and(|task| {
            !task.enable
                && task.name == self.name
                && task.remark == self.remark
                && task.spec == self.spec
                && task.group == self.group
                && task.kind.label() == self.kind
        })
    }

    fn is_current(&self, tasks: TaskList, editing: RwSignal<Option<TaskEdit>>) -> bool {
        editing.try_with_untracked(
            |edit| matches!(edit, Some(TaskEdit::Cleanup(key)) if key == &self.key),
        ) == Some(true)
            && tasks.try_with_untracked(|list| {
                list.as_ref()
                    .and_then(|result| result.as_ref().ok())
                    .is_some_and(|tasks| self.matches(tasks))
            }) == Some(true)
    }
}

#[derive(Clone, Deserialize, Serialize)]
struct Receipt {
    revision: String,
}

impl Receipt {
    fn is_valid(&self) -> bool {
        self.revision.len() == 32 && self.revision.bytes().all(|byte| byte.is_ascii_hexdigit())
    }
}

#[derive(Clone)]
struct Review {
    receipt: Receipt,
    expires_at: f64,
}

#[derive(Deserialize)]
struct Removed {
    removed: usize,
}

fn monotonic_now() -> Option<f64> {
    Some(web_sys::window()?.performance()?.now())
}

fn remaining(expires_at: f64, now: Option<f64>) -> Option<Duration> {
    let remaining = expires_at - now?;
    (remaining.is_finite() && remaining > 0.0 && remaining <= PREVIEW_TTL_MS)
        .then(|| Duration::from_millis(remaining.ceil() as u64))
}

pub(super) fn button(
    task: &Task,
    editing: RwSignal<Option<TaskEdit>>,
    saving: RwSignal<bool>,
    notice: RwSignal<Option<&'static str>>,
) -> Option<AnyView> {
    if task.enable || task_path(&task.key, "cleanup").is_none() {
        return None;
    }
    let key = task.key.clone();
    let label = format!("清理停用任务 · {}", task.name);
    Some(
        view! {
            <button type="button" class="quiet" aria-label=label disabled=move || saving.get()
                on:click=move |_| {
                    if !saving.get_untracked() {
                        notice.set(None);
                        editing.set(Some(TaskEdit::Cleanup(key.clone())));
                    }
                }>"清理停用任务"</button>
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
    let selection = StoredValue::new(Selection::from_task(task)?);
    let title = format!("清理停用任务 · {}", task.name);
    let confirmation = format!("确认从配置移除「{}」？", task.name);
    let review = RwSignal::new(None::<Review>);
    let timer = StoredValue::new(None::<TimeoutHandle>);
    let clear_timer = move || {
        if let Some(handle) = timer.try_update_value(Option::take).flatten() {
            handle.clear();
        }
    };
    on_cleanup(clear_timer);

    let expire = move || {
        if review.try_update(|value| value.take().is_some()) == Some(true) {
            let _ = notice.try_set(Some(EXPIRED));
        }
    };
    let preview = move |_| {
        if saving.get_untracked() || review.with_untracked(Option::is_some) {
            return;
        }
        let target = selection.get_value();
        if !target.is_current(tasks, editing) {
            editing.set(None);
            notice.set(Some(CHANGED));
            return;
        }
        let Some(now) = monotonic_now() else {
            notice.set(Some("此浏览器无法检查预检期限。"));
            return;
        };
        let Some(path) = task_path(&target.key, "cleanup/preview") else {
            return;
        };
        saving.set(true);
        notice.set(Some("正在预检任务清理…"));
        spawn_local(async move {
            let result = api::post_without_body::<Receipt>(&path).await;
            let _ = saving.try_set(false);
            if !target.is_current(tasks, editing) {
                return;
            }
            let receipt = match result {
                Ok(receipt) if receipt.is_valid() => receipt,
                Ok(_) => {
                    let _ = notice.try_set(Some(Error::BadResponse.notice()));
                    return;
                }
                Err(error) => {
                    let _ = notice.try_set(Some(error_notice(&error)));
                    return;
                }
            };
            let expires_at = now + PREVIEW_TTL_MS;
            let Some(delay) = remaining(expires_at, monotonic_now()) else {
                let _ = notice.try_set(Some(EXPIRED));
                return;
            };
            let Ok(handle) = set_timeout_with_handle(expire, delay) else {
                let _ = notice.try_set(Some("此浏览器无法检查预检期限。"));
                return;
            };
            if timer
                .try_update_value(|value| *value = Some(handle))
                .is_none()
            {
                handle.clear();
                return;
            }
            batch(|| {
                let _ = review.try_set(Some(Review {
                    receipt,
                    expires_at,
                }));
                let _ = notice.try_set(None);
            });
        });
    };
    let confirm = move |_| {
        if saving.get_untracked() {
            return;
        }
        let Some(offer) = review.get_untracked() else {
            return;
        };
        if remaining(offer.expires_at, monotonic_now()).is_none() {
            expire();
            return;
        }
        let target = selection.get_value();
        let Some(path) = task_path(&target.key, "cleanup") else {
            return;
        };
        saving.set(true);
        notice.set(Some("正在核对停用任务…"));
        spawn_local(async move {
            let latest = api::get::<Vec<Task>>(TASKS_PATH).await;
            if !target.is_current(tasks, editing) {
                let _ = saving.try_set(false);
                return;
            }
            if remaining(offer.expires_at, monotonic_now()).is_none() {
                expire();
                let _ = saving.try_set(false);
                return;
            }
            clear_timer();
            let _ = review.try_set(None);
            if !latest.as_ref().is_ok_and(|tasks| target.matches(tasks)) {
                let message = latest.as_ref().err().map_or(CHANGED, error_notice);
                batch(|| {
                    let _ = editing.try_set(None);
                    if latest.is_ok() {
                        let _ = tasks.try_set(Some(latest));
                    }
                    let _ = notice.try_set(Some(message));
                    let _ = saving.try_set(false);
                });
                return;
            }
            let outcome = api::post::<Removed>(&path, &offer.receipt).await;
            let readback = api::get::<Vec<Task>>(TASKS_PATH).await;
            let message = outcome_notice(outcome, &readback, &target.key);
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
            <section class="module-panel configuration-panel" aria-labelledby="cron-cleanup-heading">
                <h2 id="cron-cleanup-heading">{title}</h2>
                <div class="perf-card-body">
                    {move || if review.with(Option::is_some) {
                        view! {
                            <p>{confirmation.clone()}</p>
                            <p>"本次预检最多有效 30 秒。清理后可从配置历史回滚。"</p>
                            <button type="button" disabled=move || saving.get()
                                on:click=confirm>"确认清理任务"</button>
                        }.into_any()
                    } else {
                        view! {
                            <button type="button" disabled=move || saving.get()
                                on:click=preview>"预检清理"</button>
                        }.into_any()
                    }}
                    <button type="button" class="quiet" disabled=move || saving.get()
                        on:click=move |_| {
                            if !saving.get_untracked() {
                                editing.set(None);
                                notice.set(None);
                            }
                        }>"关闭任务清理"</button>
                </div>
            </section>
        }
        .into_any(),
    )
}

fn error_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "当前会话无权清理计划任务。",
        Error::Http(404 | 405) => "任务不存在，或此实例未提供条件清理。",
        Error::Http(409) => CHANGED,
        _ => error.notice(),
    }
}

fn outcome_notice(
    outcome: Result<Removed, Error>,
    readback: &Result<Vec<Task>, Error>,
    key: &str,
) -> &'static str {
    match outcome {
        Ok(Removed { removed: 1 })
            if readback
                .as_ref()
                .is_ok_and(|tasks| tasks.iter().all(|task| task.key != key)) =>
        {
            "任务已清理并回读确认。可从配置历史回滚。"
        }
        Err(error @ Error::Http(401 | 403 | 404 | 405 | 409)) => error_notice(&error),
        _ => "无法确认清理结果，请核对任务列表，必要时刷新。",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn task(key: &str, enable: bool) -> Task {
        serde_json::from_value(json!({
            "key": key, "name": "Fixture", "remark": "", "spec": "@daily",
            "type": "http", "enable": enable, "nextRun": null, "history": []
        }))
        .unwrap()
    }

    #[test]
    fn cleanup_selection_requires_a_unique_unchanged_disabled_task() {
        let observed = Selection::from_task(&task("fixture", false)).unwrap();
        assert!(Selection::from_task(&task("fixture", true)).is_none());
        assert!(Selection::from_task(&task("../fixture", false)).is_none());
        assert!(observed.matches(&[task("fixture", false)]));
        assert!(!observed.matches(&[task("fixture", true)]));
        assert!(!observed.matches(&[task("fixture", false), task("fixture", false)]));
        let mut changed = task("fixture", false);
        changed.name.push('!');
        assert!(!observed.matches(&[changed]));
    }

    #[test]
    fn preview_uses_its_original_time_budget_and_exact_receipt_shape() {
        let expires_at = 100.0 + PREVIEW_TTL_MS;
        assert_eq!(
            remaining(expires_at, Some(1100.0)),
            Some(Duration::from_secs(29))
        );
        assert_eq!(remaining(expires_at, Some(expires_at)), None);
        assert_eq!(remaining(expires_at, Some(99.0)), None);
        assert_eq!(remaining(expires_at, None), None);
        let receipt = Receipt {
            revision: "a1".repeat(16),
        };
        assert!(receipt.is_valid());
        assert_eq!(
            serde_json::to_value(&receipt).unwrap(),
            json!({"revision": "a1".repeat(16)})
        );
        assert!(
            !Receipt {
                revision: "z".repeat(32)
            }
            .is_valid()
        );
    }

    #[test]
    fn cleanup_success_requires_one_removal_and_absence_on_readback() {
        let removed = || Ok(Removed { removed: 1 });
        let absent = Ok(vec![task("another", false)]);
        let present = Ok(vec![task("fixture", false), task("fixture", true)]);
        assert!(outcome_notice(removed(), &absent, "fixture").contains("已清理并回读"));
        assert!(outcome_notice(removed(), &present, "fixture").contains("无法确认"));
        assert_eq!(
            outcome_notice(Err(Error::Http(409)), &absent, "fixture"),
            CHANGED
        );
    }
}
