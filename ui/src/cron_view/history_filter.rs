use leptos::prelude::*;
use serde::Deserialize;
use wasm_bindgen_futures::spawn_local;

use super::{Error, HistoryRecord, TASK_HISTORY_LIMIT, Task, api, read_notice, task_path};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Outcome {
    Cancelled,
    Skipped,
    Succeeded,
    Failed,
}

impl Outcome {
    const OPTIONS: [Self; 4] = [
        Self::Cancelled,
        Self::Skipped,
        Self::Succeeded,
        Self::Failed,
    ];

    const fn tag(self) -> &'static str {
        match self {
            Self::Cancelled => "cancelled",
            Self::Skipped => "skipped",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
        }
    }

    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::Cancelled => "已取消",
            Self::Skipped => "已跳过",
            Self::Succeeded => "成功",
            Self::Failed => "失败",
        }
    }
}

impl From<&HistoryRecord> for Outcome {
    fn from(record: &HistoryRecord) -> Self {
        match (record.cancelled, record.skipped, record.success) {
            (true, _, _) => Self::Cancelled,
            (false, true, _) => Self::Skipped,
            (false, false, true) => Self::Succeeded,
            (false, false, false) => Self::Failed,
        }
    }
}

#[derive(Deserialize)]
struct FilteredHistory {
    total: usize,
    history: Vec<HistoryRecord>,
}

impl FilteredHistory {
    fn validate(self, outcome: Outcome) -> Result<Self, Error> {
        if self.history.len() != self.total
            || self.total > TASK_HISTORY_LIMIT
            || self.history.iter().any(|row| {
                Outcome::from(row) != outcome || super::utc_timestamp_key(&row.started).is_none()
            })
        {
            return Err(Error::BadResponse);
        }
        Ok(self)
    }
}

pub(super) fn panel(task: &Task, expanded: RwSignal<Option<String>>) -> AnyView {
    let current = task
        .history
        .iter()
        .rev()
        .take(TASK_HISTORY_LIMIT)
        .cloned()
        .collect::<Vec<_>>();
    let Some(path) = task_path(&task.key, "history") else {
        return rows(&current, "暂无执行记录。");
    };
    let current = StoredValue::new(current);
    let target = StoredValue::new((task.key.clone(), path));
    let filter = RwSignal::new(None::<Outcome>);
    let page = RwSignal::new(None::<Result<FilteredHistory, Error>>);
    let denied = RwSignal::new(false);
    let sequence = RwSignal::new(0_u64);
    view! {
        <div class="list-toolbar">
            <label for="cron-history-outcome">"执行结果"</label>
            <select id="cron-history-outcome" disabled=move || denied.get()
                on:change=move |event| {
                    let value = event_target_value(&event);
                    let outcome = Outcome::OPTIONS.into_iter().find(|outcome| outcome.tag() == value);
                    let id = sequence.get_untracked().wrapping_add(1);
                    sequence.set(id);
                    batch(|| {
                        page.set(None);
                        filter.set(outcome);
                    });
                    let Some(outcome) = outcome else {
                        return;
                    };
                    let (key, path) = target.get_value();
                    spawn_local(async move {
                        let path = format!("{path}?limit={TASK_HISTORY_LIMIT}&outcome={}", outcome.tag());
                        let result = api::get::<FilteredHistory>(&path)
                            .await
                            .and_then(|rows| rows.validate(outcome));
                        if sequence.try_get_untracked() != Some(id)
                            || expanded.try_with_untracked(|selected| selected.as_ref() == Some(&key)) != Some(true)
                        {
                            return;
                        }
                        if matches!(result, Err(Error::Http(401 | 403))) {
                            let _ = denied.try_set(true);
                        }
                        let _ = page.try_set(Some(result));
                    });
                }>
                <option value="">"全部"</option>
                {Outcome::OPTIONS.into_iter().map(|outcome| {
                    view! { <option value=outcome.tag()>{outcome.label()}</option> }
                }).collect_view()}
            </select>
        </div>
        {move || match filter.get() {
            None => current.with_value(|current| rows(current, "暂无执行记录。")),
            Some(_) => page.with(|page| match page {
                None => view! { <p class="list-empty" role="status">"正在读取筛选结果…"</p> }.into_any(),
                Some(Err(error)) => view! { <p class="list-empty" role="status">{read_notice(error)}</p> }.into_any(),
                Some(Ok(result)) => rows(&result.history, "没有匹配的执行记录。"),
            }),
        }}
    }.into_any()
}

fn rows(history: &[HistoryRecord], empty: &'static str) -> AnyView {
    if history.is_empty() {
        return view! { <p class="list-empty" role="status">{empty}</p> }.into_any();
    }
    let rows = history.iter().map(|entry| {
        let started = entry.started.clone();
        let elapsed = format!("{} ms", entry.duration_ms);
        let trigger = if entry.manual { "手动" } else { "定时" };
        let outcome = entry.outcome();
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filtered_history_rejects_unfiltered_or_incomplete_replies() {
        let mut row = serde_json::json!({
            "started":"2026-12-03T00:00:00Z","durationMs":2,"success":false,
            "manual":false,"skipped":false,"cancelled":true
        });
        let parse = |total, row: &serde_json::Value| {
            serde_json::from_value::<FilteredHistory>(
                serde_json::json!({"total":total,"history":[row]}),
            )
            .unwrap()
        };
        assert!(parse(1, &row).validate(Outcome::Cancelled).is_ok());
        assert!(parse(1, &row).validate(Outcome::Failed).is_err());
        assert!(parse(2, &row).validate(Outcome::Cancelled).is_err());
        row["started"] = "invalid".into();
        assert!(parse(1, &row).validate(Outcome::Cancelled).is_err());
    }
}
