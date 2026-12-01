use std::net::IpAddr;

use leptos::{html, prelude::*};
use serde::{Deserialize, Serialize};
use wasm_bindgen_futures::spawn_local;
use web_sys::SubmitEvent;

use super::{TaskStatus, Tool, status};
use crate::api::{self, Error};

const MAX_RECORDS: usize = 16;

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "UPPERCASE")]
enum RecordKind {
    A,
    Aaaa,
}

impl RecordKind {
    fn label(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Aaaa => "AAAA",
        }
    }

    fn address(self, line: &str) -> Option<IpAddr> {
        // The production answer format is owner, TTL, record type, and data.
        // Re-render the typed address instead of any of the source text.
        let mut fields = line.split_ascii_whitespace();
        let _owner = fields.next()?;
        fields.next()?.parse::<u32>().ok()?;
        if fields.next()? != self.label() {
            return None;
        }
        let address = fields.next()?.parse::<IpAddr>().ok()?;
        if fields.next().is_some() {
            return None;
        }
        match (self, address) {
            (Self::A, IpAddr::V4(_)) | (Self::Aaaa, IpAddr::V6(_)) => Some(address),
            _ => None,
        }
    }
}

fn query_name(input: &str) -> Option<&str> {
    let name = input.trim_ascii();
    let bare = name.strip_suffix('.').unwrap_or(name);
    let (_, suffix) = bare.rsplit_once('.')?;
    if bare.len() > 253 || !suffix.bytes().any(|byte| byte.is_ascii_alphabetic()) {
        return None;
    }
    bare.split('.')
        .all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
        .then_some(name)
}

fn job_path(id: &str) -> Option<String> {
    (id.len() == 12
        && id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')))
    .then(|| format!("api/nettools/tasks/{id}"))
}

#[derive(Serialize)]
struct Query {
    tool: &'static str,
    name: String,
    record: RecordKind,
}

#[derive(Deserialize)]
struct StartedJob {
    id: String,
    kind: Tool,
}

#[derive(Deserialize)]
struct JobResponse {
    id: String,
    kind: Tool,
    status: TaskStatus,
    lines: Vec<String>,
}

struct JobSnapshot {
    status: TaskStatus,
    records: Vec<IpAddr>,
}

impl JobResponse {
    fn snapshot(self, id: &str, record: RecordKind) -> Result<JobSnapshot, Error> {
        if self.id != id || !matches!(self.kind, Tool::Dns) {
            return Err(Error::BadResponse);
        }
        let records = if matches!(self.status, TaskStatus::Done) {
            self.lines
                .iter()
                .filter_map(|line| record.address(line))
                .take(MAX_RECORDS)
                .collect()
        } else {
            Vec::new()
        };
        Ok(JobSnapshot {
            status: self.status,
            records,
        })
    }
}

struct Job {
    id: String,
    record: RecordKind,
    snapshot: Option<JobSnapshot>,
    delete_requested: bool,
}

impl Job {
    fn finished(&self) -> bool {
        matches!(
            self.snapshot.as_ref().map(|snapshot| &snapshot.status),
            Some(TaskStatus::Done | TaskStatus::Failed | TaskStatus::Cancelled)
        )
    }

    fn can_delete(&self) -> bool {
        !self.delete_requested || self.finished()
    }
}

#[derive(Deserialize)]
struct DeleteAck {
    ok: bool,
}

impl DeleteAck {
    fn accepted(self) -> Result<(), Error> {
        self.ok.then_some(()).ok_or(Error::BadResponse)
    }
}

async fn start_query(query: Query) -> Result<Job, Error> {
    let result = api::post::<StartedJob>("api/nettools/run", &query).await?;
    if job_path(&result.id).is_none() || !matches!(result.kind, Tool::Dns) {
        return Err(Error::BadResponse);
    }
    Ok(Job {
        id: result.id,
        record: query.record,
        snapshot: None,
        delete_requested: false,
    })
}

fn query_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(400) => "DNS 查询请求未通过校验。",
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "当前会话或运行策略未允许该 DNS 查询操作。",
        Error::Http(404) => "此实例未提供该查询或任务记录已清理。",
        _ => error.notice(),
    }
}

#[component]
pub(super) fn DnsQueryView() -> impl IntoView {
    let input = NodeRef::<html::Input>::new();
    let record = RwSignal::new(RecordKind::A);
    let job = RwSignal::new(None::<Job>);
    let notice = RwSignal::new(None::<&'static str>);
    let pending = RwSignal::new(false);
    let confirmation = RwSignal::new(None::<String>);
    let busy = move || pending.get() || confirmation.with(Option::is_some);
    let submit = move |event: SubmitEvent| {
        event.prevent_default();
        if pending.get_untracked() || confirmation.with_untracked(Option::is_some) {
            return;
        }
        let name = input
            .get_untracked()
            .and_then(|field| query_name(&field.value()).map(str::to_owned));
        let Some(name) = name else {
            notice.set(Some("请输入一个有效的 ASCII 域名。"));
            return;
        };
        let query = Query {
            tool: "dns",
            name,
            record: record.get_untracked(),
        };
        pending.set(true);
        notice.set(None);
        job.set(None);
        spawn_local(async move {
            match start_query(query).await {
                Ok(started) => {
                    let _ = job.try_set(Some(started));
                    let _ = notice.try_set(Some("查询已提交。"));
                }
                Err(error) => {
                    let _ = notice.try_set(Some(query_notice(&error)));
                }
            }
            let _ = pending.try_set(false);
        });
    };
    let read = move |_| {
        if pending.get_untracked() || confirmation.with_untracked(Option::is_some) {
            return;
        }
        let current = job.with_untracked(|value| {
            let current = value.as_ref()?;
            Some((current.id.clone(), current.record, job_path(&current.id)?))
        });
        let Some((id, record, path)) = current else {
            return;
        };
        pending.set(true);
        notice.set(None);
        spawn_local(async move {
            let response = api::get::<JobResponse>(&path)
                .await
                .and_then(|response| response.snapshot(&id, record));
            match response {
                Ok(snapshot) => {
                    let _ = job.try_update(|job| {
                        if let Some(job) = job {
                            job.snapshot = Some(snapshot);
                        }
                    });
                }
                Err(error) => {
                    if matches!(error, Error::Http(404)) {
                        let _ = job.try_set(None);
                    }
                    let _ = notice.try_set(Some(query_notice(&error)));
                }
            }
            let _ = pending.try_set(false);
        });
    };
    let prepare_delete = move |_| {
        if !pending.get_untracked() && !confirmation.with_untracked(Option::is_some) {
            let target = job.with_untracked(|job| {
                job.as_ref()
                    .filter(|job| job.can_delete())
                    .map(|job| job.id.clone())
            });
            confirmation.set(target);
        }
    };
    let confirm_delete = move |_| {
        if pending.get_untracked() {
            return;
        }
        let Some(id) = confirmation.get_untracked() else {
            return;
        };
        let request = job.with_untracked(|job| {
            let current = job
                .as_ref()
                .filter(|job| job.id == id && job.can_delete())?;
            Some((job_path(&id)?, current.finished()))
        });
        let Some((path, finished)) = request else {
            confirmation.set(None);
            return;
        };
        pending.set(true);
        confirmation.set(None);
        notice.set(None);
        spawn_local(async move {
            match api::delete::<DeleteAck>(&path)
                .await
                .and_then(DeleteAck::accepted)
            {
                Ok(()) if finished => {
                    let _ = job.try_set(None);
                    let _ = notice.try_set(Some("已移除当前查询记录。"));
                }
                Ok(()) => {
                    // The same acknowledgment may mean cancellation was
                    // requested or that a just-finished record was removed.
                    let _ = job.try_update(|job| {
                        if let Some(job) = job {
                            job.snapshot = None;
                            job.delete_requested = true;
                        }
                    });
                    let _ = notice.try_set(Some("处理请求已受理，请手动读取结果确认。"));
                }
                Err(error) => {
                    if matches!(error, Error::Http(404)) {
                        let _ = job.try_set(None);
                    }
                    let _ = notice.try_set(Some(query_notice(&error)));
                }
            }
            let _ = pending.try_set(false);
        });
    };

    view! {
        <section id="nettools-dns-query" class="configuration-panel"
            aria-labelledby="nettools-dns-heading" aria-busy=move || pending.get().to_string()>
            <form class="configuration-toolbar" on:submit=submit>
                <h3 id="nettools-dns-heading">"DNS 查询"</h3>
                <label for="nettools-dns-name">"域名"</label>
                <input id="nettools-dns-name" type="text" maxlength="254"
                    autocomplete="off" spellcheck="false" node_ref=input disabled=busy/>
                <label for="nettools-dns-record">"记录类型"</label>
                <select id="nettools-dns-record" disabled=busy
                    on:change=move |event| {
                        record.set(if event_target_value(&event) == "AAAA" { RecordKind::Aaaa } else { RecordKind::A });
                    }>
                    <option value="A">"A"</option>
                    <option value="AAAA">"AAAA"</option>
                </select>
                <button id="nettools-dns-run" type="submit" class="quiet"
                    disabled=busy>"执行一次 DNS 查询"</button>
                {move || job.with(Option::is_some).then(|| view! {
                    <button id="nettools-dns-read" type="button" class="quiet"
                        disabled=busy on:click=read>"读取查询结果"</button>
                })}
                {move || job.with(|job| {
                    job.as_ref().filter(|job| job.can_delete()).map(|job| {
                        let label = if job.finished() { "移除查询记录" } else { "取消或移除查询" };
                        view! {
                            <button id="nettools-dns-delete" type="button" class="quiet"
                                disabled=busy on:click=prepare_delete>{label}</button>
                        }
                    })
                })}
            </form>
            {move || confirmation.with(Option::is_some).then(|| view! {
                <div id="nettools-dns-delete-confirmation" class="configuration-panel">
                    <p class="help">"处理当前提交的 DNS 查询。正在运行时请求取消，已结束时移除历史记录。"</p>
                    <div class="configuration-toolbar">
                        <button id="nettools-dns-delete-confirm" type="button" class="quiet"
                            disabled=move || pending.get()
                            on:click=confirm_delete>"确认处理当前查询"</button>
                        <button id="nettools-dns-delete-dismiss" type="button" class="quiet"
                            on:click=move |_| confirmation.set(None)>"返回查询"</button>
                    </div>
                </div>
            })}
            <div id="nettools-dns-result" aria-live="polite">
                {move || {
                    if pending.get() {
                        return status("正在处理 DNS 请求…").into_any();
                    }
                    if let Some(message) = notice.get() {
                        return status(message).into_any();
                    }
                    job.with(|state| {
                        state.as_ref().and_then(|job| {
                            job.snapshot.as_ref().map(|snapshot| result_view(snapshot, job.record))
                        }).into_any()
                    })
                }}
            </div>
        </section>
    }
}

fn result_view(snapshot: &JobSnapshot, record: RecordKind) -> impl IntoView + use<> {
    let label = match snapshot.status {
        TaskStatus::Running => "运行中",
        TaskStatus::Done => "已完成",
        TaskStatus::Failed => "失败",
        TaskStatus::Cancelled => "已取消",
        TaskStatus::Unknown => "未知状态",
    };
    let record_kind = record.label();
    let records = snapshot
        .records
        .iter()
        .map(|address| view! { <li>{format!("{record_kind} {address}")}</li> })
        .collect_view();
    let done = matches!(snapshot.status, TaskStatus::Done);
    let empty = snapshot.records.is_empty();
    view! {
        <dl class="metrics system-details">
            <div><dt>"查询状态"</dt><dd>{label}</dd></div>
        </dl>
        {done.then(|| {
            if empty {
                status("无匹配记录。").into_any()
            } else {
                view! { <ul id="nettools-dns-records" aria-label="DNS 记录">{records}</ul> }.into_any()
            }
        })}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waits_for_an_observed_terminal_state_before_allowing_history_removal() {
        let mut job = Job {
            id: "012345abcdef".into(),
            record: RecordKind::A,
            snapshot: None,
            delete_requested: false,
        };
        assert!(job.can_delete());
        assert!(!job.finished());
        assert!(DeleteAck { ok: true }.accepted().is_ok());
        assert!(DeleteAck { ok: false }.accepted().is_err());
        job.delete_requested = true;
        assert!(!job.can_delete());
        job.snapshot = Some(JobSnapshot {
            status: TaskStatus::Running,
            records: Vec::new(),
        });
        assert!(!job.can_delete());
        job.snapshot = Some(JobSnapshot {
            status: TaskStatus::Cancelled,
            records: Vec::new(),
        });
        assert!(job.finished());
        assert!(job.can_delete());
    }

    #[test]
    fn accepts_one_ascii_dns_name_and_the_two_record_types() {
        for invalid in [
            "",
            "localhost",
            "127.0.0.1",
            "::1",
            "example.test,other.test",
            "example.test other.test",
            "example..test",
            "https://example.test",
            "-bad.example.test",
            "bad-.test",
            "名字.test",
            "a_b.test",
        ] {
            assert_eq!(query_name(invalid), None, "{invalid}");
        }
        assert!(query_name(&format!("{}.test", "a".repeat(64))).is_none());
        assert_eq!(query_name(" example.test. "), Some("example.test."));
        let body = serde_json::to_value(Query {
            tool: "dns",
            name: "example.test".into(),
            record: RecordKind::Aaaa,
        })
        .unwrap();
        assert_eq!(
            body,
            serde_json::json!({"tool":"dns","name":"example.test","record":"AAAA"})
        );
    }

    #[test]
    fn validates_the_job_path_and_projects_only_bounded_typed_records() {
        assert_eq!(
            job_path("012345abcdef").as_deref(),
            Some("api/nettools/tasks/012345abcdef")
        );
        for invalid in [
            "012345ABCDEF",
            "012345abcde",
            "012345abcde/",
            "../tasks/abc",
            "01234%2f6789",
        ] {
            assert_eq!(job_path(invalid), None, "{invalid}");
        }

        let records = [
            "DNS A 10.5 ms",
            "fixture.example.test. 60 TXT https://fixture-private.test",
            "fixture.example.test. 60 AAAA 2001:db8::36",
            "fixture.example.test. 60 A 2001:db8::36",
            "fixture.example.test. 60 A 192.0.2.36 ignored",
        ];
        let mut lines = records.map(str::to_owned).to_vec();
        lines.extend((0..25).map(|_| "fixture.example.test. 60 A 192.0.2.36".to_owned()));
        let payload = serde_json::json!({
            "id":"012345abcdef", "kind":"dns", "status":"done",
            "lines":lines, "error":"fixture-private-error",
        });
        let wrong: JobResponse = serde_json::from_value(payload.clone()).unwrap();
        assert!(wrong.snapshot("012345abcdee", RecordKind::A).is_err());
        let answer: JobResponse = serde_json::from_value(payload).unwrap();
        let report = answer.snapshot("012345abcdef", RecordKind::A).unwrap();
        assert_eq!(report.records.len(), MAX_RECORDS);
        assert!(
            report
                .records
                .iter()
                .all(|address| address.to_string() == "192.0.2.36")
        );
        assert_eq!(
            RecordKind::Aaaa.address("fixture.example.test. 60 AAAA 2001:db8::36"),
            Some("2001:db8::36".parse().unwrap())
        );
    }
}
