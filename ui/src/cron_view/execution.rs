use leptos::prelude::*;
use serde::{Deserialize, Serialize};
use wasm_bindgen_futures::spawn_local;

use super::{EXECUTION_TIMEOUT_MAX, Error, Task, TaskKind, api, task_path, utc_timestamp_key};

const CHANGED: &str = "刚才查看的执行已结束或变更。请重新读取当前执行。";

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
struct Execution {
    id: String,
    started: String,
    timeout: u16,
    manual: bool,
}

impl Execution {
    fn validate(self) -> Result<Self, Error> {
        if self.id.len() != 32
            || !self
                .id
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            || utc_timestamp_key(&self.started).is_none()
            || !(1..=EXECUTION_TIMEOUT_MAX).contains(&self.timeout)
        {
            return Err(Error::BadResponse);
        }
        Ok(self)
    }

    fn validate_admission(self) -> Result<Self, Error> {
        if !self.manual {
            return Err(Error::BadResponse);
        }
        self.validate()
    }
}

#[derive(Deserialize)]
struct Snapshot {
    #[serde(deserialize_with = "Deserialize::deserialize")]
    execution: Option<Execution>,
}

impl Snapshot {
    fn validate(self) -> Result<Option<Execution>, Error> {
        self.execution.map(Execution::validate).transpose()
    }
}

#[derive(Serialize)]
struct Cancellation<'a> {
    id: &'a str,
}

#[derive(Deserialize)]
struct Receipt {
    cancelled: bool,
}

async fn read_execution(path: &str) -> Result<Option<Execution>, Error> {
    api::get::<Snapshot>(path).await?.validate()
}

enum State {
    Unread,
    Idle,
    ConfirmStart,
    Busy(&'static str),
    Active(Execution, Option<&'static str>),
    Message(&'static str),
}

impl State {
    fn can_start(&self) -> bool {
        matches!(self, Self::Unread | Self::Idle)
    }
}

fn still_selected(expanded: RwSignal<Option<String>>, state: RwSignal<State>, key: &str) -> bool {
    expanded.try_with_untracked(|selected| selected.as_deref() == Some(key)) == Some(true)
        && state.try_with_untracked(|_| ()).is_some()
}

pub(super) fn panel(
    task: &Task,
    administrator: bool,
    expanded: RwSignal<Option<String>>,
    saving: RwSignal<bool>,
) -> Option<AnyView> {
    let route = match task.kind {
        TaskKind::Http => "http-execution",
        TaskKind::Command => "command-execution",
        TaskKind::Unknown => return None,
    };
    let path = task_path(&task.key, route)?;
    let label = task.kind.label();
    let may_start = administrator && task.kind == TaskKind::Http;
    let selection = StoredValue::new((task.key.clone(), path));
    let state = RwSignal::new(State::Unread);
    let load = move |_| {
        if state.with_untracked(|value| matches!(value, State::Busy(_))) || saving.get_untracked() {
            return;
        }
        let path = selection.with_value(|(_, path)| path.clone());
        state.set(State::Busy("正在读取当前执行…"));
        spawn_local(async move {
            let next = match read_execution(&path).await {
                Ok(Some(run)) => State::Active(run, None),
                Ok(None) => State::Idle,
                Err(error) => State::Message(error_notice(&error)),
            };
            let _ = state.try_set(next);
        });
    };
    let review_start = move |_| {
        if may_start && !saving.get_untracked() && state.with_untracked(State::can_start) {
            state.set(State::ConfirmStart);
        }
    };
    let confirm_start = move |_| {
        if !may_start
            || saving.get_untracked()
            || !state.with_untracked(|value| matches!(value, State::ConfirmStart))
        {
            return;
        }
        let (key, path) = selection.get_value();
        batch(|| {
            state.set(State::Busy("正在提交 HTTP 执行…"));
            saving.set(true);
        });
        spawn_local(async move {
            if !still_selected(expanded, state, &key) {
                let _ = saving.try_set(false);
                return;
            }
            let admission = api::post_accepted_without_body::<Execution>(&format!("{path}/start"))
                .await
                .and_then(Execution::validate_admission);
            if !still_selected(expanded, state, &key) {
                let _ = saving.try_set(false);
                return;
            }
            let next = match admission {
                Ok(admitted) => admission_state(admitted, read_execution(&path).await),
                Err(error) => State::Message(start_error_notice(&error)),
            };
            batch(|| {
                if still_selected(expanded, state, &key) {
                    let _ = state.try_set(next);
                }
                let _ = saving.try_set(false);
            });
        });
    };
    let cancel = move |_| {
        if !administrator || saving.get_untracked() {
            return;
        }
        let Some(expected) = state.with_untracked(|value| match value {
            State::Active(run, _) => Some(run.clone()),
            _ => None,
        }) else {
            return;
        };
        let (key, path) = selection.get_value();
        batch(|| {
            state.set(State::Busy("正在核对准备取消的执行…"));
            saving.set(true);
        });
        spawn_local(async move {
            let current = read_execution(&path).await;
            if !still_selected(expanded, state, &key) {
                let _ = saving.try_set(false);
                return;
            }
            let notice = match current {
                Ok(Some(current)) if current == expected => {
                    let receipt = api::post::<Receipt>(
                        &format!("{path}/cancel"),
                        &Cancellation { id: &expected.id },
                    )
                    .await;
                    let readback = read_execution(&path).await;
                    outcome_notice(receipt, readback, &expected.id)
                }
                Ok(_) => CHANGED,
                Err(error) => error_notice(&error),
            };
            batch(|| {
                let _ = state.try_set(State::Message(notice));
                let _ = saving.try_set(false);
            });
        });
    };
    Some(
        view! {
            <div class="perf-card-body" aria-label=format!("当前 {label} 执行")>
                <button type="button" class="quiet"
                    disabled=move || saving.get() || state.with(|value| matches!(value, State::Busy(_)))
                    on:click=load>
                    {move || if state.with(|value| matches!(value, State::Unread)) {
                        format!("读取当前 {label} 执行")
                    } else {
                        format!("重新读取当前 {label} 执行")
                    }}
                </button>
                {may_start.then(|| view! {
                    <button type="button" class="quiet"
                        disabled=move || saving.get() || !state.with(State::can_start)
                        on:click=review_start>"启动后台 HTTP 执行"</button>
                })}
                {move || state.with(|value| match value {
                    State::Unread => ().into_any(),
                    State::Idle => view! { <p class="notice" role="status">"当前没有正在运行的执行。"</p> }.into_any(),
                    State::ConfirmStart => view! {
                        <p>"确认后立即启动此 HTTP 任务。执行结果可在执行记录中查看。"</p>
                        <button type="button" disabled=move || saving.get()
                            on:click=confirm_start>"确认启动 HTTP 执行"</button>
                        <button type="button" class="quiet" on:click=move |_| state.set(State::Unread)>
                            "取消启动"
                        </button>
                    }.into_any(),
                    State::Busy(message) | State::Message(message) =>
                        view! { <p class="notice" role="status">{*message}</p> }.into_any(),
                    State::Active(run, notice) => {
                        let started = run.started.clone();
                        let datetime = started.clone();
                        let timeout = format!("{} 秒", run.timeout);
                        let trigger = if run.manual { "手动" } else { "定时" };
                        let notice = *notice;
                        view! {
                            {notice.map(|message| view! { <p class="notice" role="status">{message}</p> })}
                            <dl class="metrics">
                                <div><dt>"本次执行的开始时间 (UTC)"</dt>
                                    <dd><time datetime=datetime>{started}</time></dd></div>
                                <div><dt>"超时"</dt><dd>{timeout}</dd></div>
                                <div><dt>"触发方式"</dt><dd>{trigger}</dd></div>
                            </dl>
                            {administrator.then(|| view! {
                                <button type="button" disabled=move || saving.get() on:click=cancel>
                                    {format!("确认取消本次 {label} 执行")}
                                </button>
                            })}
                        }.into_any()
                    }
                })}
            </div>
        }
        .into_any(),
    )
}

fn admission_state(admitted: Execution, readback: Result<Option<Execution>, Error>) -> State {
    match readback {
        Ok(Some(current)) if current == admitted => {
            State::Active(current, Some("服务已受理启动，当前正在执行。"))
        }
        Ok(Some(_)) => State::Message("服务已受理启动，当前执行已变化。请重新读取。"),
        Ok(None) => State::Message("服务已受理启动。请在执行记录中核对结果。"),
        Err(_) => State::Message("服务已受理启动。当前状态读取失败，请重新读取。"),
    }
}

fn start_error_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401 | 403 | 404 | 405) => error_notice(error),
        Error::Http(409) => "已有执行，或任务类型已变化。请重新读取当前执行。",
        Error::Http(503) => "服务暂时无法启动执行。请重新读取当前执行。",
        _ => "无法确认启动是否受理。请重新读取当前执行。",
    }
}

fn error_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "当前会话无权操作此次执行。",
        Error::Http(404 | 405) => "任务不存在，或此实例未提供该执行接口。",
        Error::Http(409) => CHANGED,
        Error::Http(501) => "当前实例不支持取消命令执行。",
        _ => error.notice(),
    }
}

fn outcome_notice(
    receipt: Result<Receipt, Error>,
    readback: Result<Option<Execution>, Error>,
    expected_id: &str,
) -> &'static str {
    match receipt {
        Ok(Receipt { cancelled: true }) => match readback {
            Ok(current) if current.as_ref().is_none_or(|run| run.id != expected_id) => {
                "已受理取消，回读确认原执行已停止。"
            }
            Ok(_) => "已受理取消，原执行仍在结束中。请重新读取当前执行。",
            Err(_) => "已受理取消。当前状态读取失败，请重新读取。",
        },
        Err(error @ Error::Http(401 | 403 | 404 | 405 | 409 | 501)) => error_notice(&error),
        _ => "无法确认取消结果。请重新读取当前执行。",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn sample() -> Value {
        json!({
            "id": "01ab".repeat(8),
            "started": "2026-12-03T03:04:05.123Z",
            "manual": true,
            "timeout": 30
        })
    }

    #[test]
    fn only_complete_live_execution_metadata_arms_cancellation() {
        let validate = |value| {
            serde_json::from_value::<Snapshot>(value)
                .unwrap()
                .validate()
        };
        assert_eq!(validate(json!({"execution": null})).unwrap(), None);
        assert!(serde_json::from_value::<Snapshot>(json!({})).is_err());
        let parsed = validate(json!({"execution": sample()})).unwrap().unwrap();
        assert!(parsed.manual);
        for (name, value) in [
            ("id", json!("A".repeat(32))),
            ("id", json!("01ab")),
            ("started", json!("now")),
            ("timeout", json!(0)),
            ("timeout", json!(601)),
        ] {
            let mut invalid = sample();
            invalid[name] = value;
            assert!(validate(json!({"execution": invalid})).is_err());
        }
        assert_eq!(
            serde_json::to_value(Cancellation { id: &parsed.id }).unwrap(),
            json!({"id": sample()["id"]})
        );
    }

    #[test]
    fn admission_requires_valid_manual_metadata_and_matching_readback() {
        let admitted = serde_json::from_value::<Execution>(sample())
            .unwrap()
            .validate_admission()
            .unwrap();
        let mut scheduled = admitted.clone();
        scheduled.manual = false;
        assert!(matches!(
            scheduled.validate_admission(),
            Err(Error::BadResponse)
        ));
        let mut malformed = admitted.clone();
        malformed.id.truncate(31);
        assert!(matches!(
            malformed.validate_admission(),
            Err(Error::BadResponse)
        ));

        assert!(matches!(
            admission_state(admitted.clone(), Ok(Some(admitted.clone()))),
            State::Active(current, Some(message)) if current == admitted && message.contains("正在执行")
        ));
        let mut other = admitted.clone();
        other.id = "ab".repeat(16);
        let mut changed = admitted.clone();
        changed.timeout += 1;
        for readback in [
            Ok(Some(other)),
            Ok(Some(changed)),
            Ok(None),
            Err(Error::Connection),
        ] {
            assert!(matches!(
                admission_state(admitted.clone(), readback),
                State::Message(message) if message.contains("已受理启动")
            ));
        }
    }

    #[test]
    fn start_conflict_or_uncertain_admission_requires_a_fresh_read() {
        assert!(State::Unread.can_start());
        assert!(State::Idle.can_start());
        assert!(!State::ConfirmStart.can_start());
        assert!(!State::Busy("正在提交 HTTP 执行…").can_start());
        for error in [
            Error::Http(409),
            Error::Http(503),
            Error::BadResponse,
            Error::Connection,
        ] {
            let notice = start_error_notice(&error);
            assert!(notice.contains("重新读取当前执行"));
            assert!(!State::Message(notice).can_start());
        }
    }

    #[test]
    fn cancellation_receipt_and_readback_distinguish_old_and_new_execution_ids() {
        let execution = serde_json::from_value::<Execution>(sample()).unwrap();
        let accepted = || Ok(Receipt { cancelled: true });
        let outcome = |receipt, readback| outcome_notice(receipt, readback, &execution.id);
        assert!(outcome(accepted(), Ok(None)).contains("已停止"));
        assert!(outcome(accepted(), Ok(Some(execution.clone()))).contains("仍在结束中"));
        let mut next = execution.clone();
        next.id = "ab".repeat(16);
        assert!(outcome(accepted(), Ok(Some(next))).contains("原执行已停止"));
        assert!(outcome(accepted(), Err(Error::Connection)).contains("读取失败"));
        assert_eq!(outcome(Err(Error::Http(409)), Ok(None)), CHANGED);
        assert!(outcome(Ok(Receipt { cancelled: false }), Ok(None)).contains("无法确认"));
    }
}
