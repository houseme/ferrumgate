use std::net::IpAddr;

use leptos::{html, prelude::*};
use serde::{Deserialize, Serialize};
use wasm_bindgen_futures::spawn_local;
use web_sys::SubmitEvent;

use super::{TaskStatus, Tool, status};
use crate::api::{self, Error};

const MAX_RECORDS: usize = 16;
const MAX_TEXT_BYTES: usize = 1024;

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "UPPERCASE")]
enum RecordKind {
    A,
    Aaaa,
    Cname,
    Mx,
    Txt,
    Ns,
    Ptr,
}

impl RecordKind {
    const ALL: [Self; 7] = [
        Self::A,
        Self::Aaaa,
        Self::Cname,
        Self::Mx,
        Self::Txt,
        Self::Ns,
        Self::Ptr,
    ];

    fn label(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Aaaa => "AAAA",
            Self::Cname => "CNAME",
            Self::Mx => "MX",
            Self::Txt => "TXT",
            Self::Ns => "NS",
            Self::Ptr => "PTR",
        }
    }

    fn query_target(self, input: &str) -> Option<&str> {
        match self {
            Self::Ptr => {
                let input = input.trim_ascii();
                input.parse::<IpAddr>().ok().map(|_| input)
            }
            _ => query_name(input),
        }
    }

    fn value(self, line: &str) -> Option<String> {
        // The production answer format is owner, TTL, record type, and data.
        let mut fields = line.splitn(4, ' ');
        answer_name(fields.next()?)?;
        fields.next()?.parse::<u32>().ok()?;
        if fields.next()? != self.label() {
            return None;
        }
        let data = fields.next()?;
        match self {
            Self::A => data
                .parse::<std::net::Ipv4Addr>()
                .ok()
                .map(|ip| ip.to_string()),
            Self::Aaaa => data
                .parse::<std::net::Ipv6Addr>()
                .ok()
                .map(|ip| ip.to_string()),
            Self::Cname | Self::Ns | Self::Ptr => answer_name(data).map(str::to_owned),
            Self::Mx => {
                let (priority, target) = data.split_once(' ')?;
                Some(format!(
                    "{} {}",
                    priority.parse::<u16>().ok()?,
                    answer_name(target)?
                ))
            }
            Self::Txt => (data.len() <= MAX_TEXT_BYTES
                && !data.chars().any(|ch| {
                    ch.is_control()
                        || matches!(
                            ch,
                            '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                        )
                }))
            .then(|| data.to_owned()),
        }
    }
}

fn answer_name(input: &str) -> Option<&str> {
    let name = input.strip_suffix('.').unwrap_or(input);
    (input == "." || valid_dns_labels(name)).then_some(input)
}

fn query_name(input: &str) -> Option<&str> {
    let name = input.trim_ascii();
    let bare = name.strip_suffix('.').unwrap_or(name);
    let (_, suffix) = bare.rsplit_once('.')?;
    if name.len() > 253
        || suffix.contains('_')
        || !suffix.bytes().any(|byte| byte.is_ascii_alphabetic())
    {
        return None;
    }
    valid_dns_labels(bare).then_some(name)
}

fn valid_dns_labels(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().any(|byte| byte.is_ascii_alphanumeric())
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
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
    records: Vec<String>,
}

impl JobResponse {
    fn snapshot(self, id: &str, record: RecordKind) -> Result<JobSnapshot, Error> {
        if self.id != id || !matches!(self.kind, Tool::Dns) {
            return Err(Error::BadResponse);
        }
        let records = if matches!(self.status, TaskStatus::Done) {
            self.lines
                .iter()
                .filter_map(|line| record.value(line))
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
        let selected = record.get_untracked();
        let name = input
            .get_untracked()
            .and_then(|field| selected.query_target(&field.value()).map(str::to_owned));
        let Some(name) = name else {
            notice.set(Some(if matches!(selected, RecordKind::Ptr) {
                "请输入一个有效的 IPv4 或 IPv6 地址。"
            } else {
                "请输入一个有效的 ASCII 域名。"
            }));
            return;
        };
        let query = Query {
            tool: "dns",
            name,
            record: selected,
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
                <label for="nettools-dns-name">
                    {move || if matches!(record.get(), RecordKind::Ptr) { "IP 地址" } else { "域名" }}
                </label>
                <input id="nettools-dns-name" type="text" maxlength="254"
                    autocomplete="off" spellcheck="false" node_ref=input disabled=busy/>
                <label for="nettools-dns-record">"记录类型"</label>
                <select id="nettools-dns-record" disabled=busy
                    on:change=move |event| {
                        let label = event_target_value(&event);
                        if let Some(selected) = RecordKind::ALL.into_iter().find(|kind| kind.label() == label) {
                            record.set(selected);
                        }
                    }>
                    {RecordKind::ALL.into_iter().map(|kind| {
                        let label = kind.label();
                        view! { <option value=label>{label}</option> }
                    }).collect_view()}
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
        .map(|value| view! { <li>{format!("{record_kind} {value}")}</li> })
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
    fn accepts_an_ascii_domain_or_a_ptr_address_and_serializes_supported_types() {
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
            "_",
            "_dmarc",
            "example._test",
            "_.test",
            "-_foo.test",
            "_foo-.test",
            "*._foo.test",
            "_foo\\046bar.test",
        ] {
            assert_eq!(query_name(invalid), None, "{invalid}");
        }
        assert!(query_name(&format!("{}.test", "a".repeat(64))).is_none());
        assert_eq!(query_name(" example.test. "), Some("example.test."));
        assert_eq!(query_name("_dmarc.test"), Some("_dmarc.test"));
        assert_eq!(
            query_name(" selector._domainkey.test. "),
            Some("selector._domainkey.test.")
        );
        assert_eq!(query_name("_sip._tcp.test"), Some("_sip._tcp.test"));
        let full_name = format!(
            "_{}.{}.{}.{}",
            "a".repeat(62),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(full_name.len(), 253);
        assert_eq!(query_name(&full_name), Some(full_name.as_str()));
        assert!(query_name(&format!("{full_name}.")).is_none());
        assert_eq!(
            RecordKind::Ptr.query_target(" 2001:db8::36 "),
            Some("2001:db8::36")
        );
        assert_eq!(
            RecordKind::Ptr.query_target("192.0.2.36"),
            Some("192.0.2.36")
        );
        assert_eq!(RecordKind::Ptr.query_target("example.test"), None);
        assert_eq!(RecordKind::Ptr.query_target("_dmarc.test"), None);
        assert_eq!(RecordKind::Ptr.query_target("[::1]:53"), None);
        for (kind, expected) in RecordKind::ALL
            .into_iter()
            .zip(["A", "AAAA", "CNAME", "MX", "TXT", "NS", "PTR"])
        {
            assert_eq!(kind.label(), expected);
            assert_eq!(serde_json::to_value(kind).unwrap(), expected);
        }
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
        assert!(report.records.iter().all(|address| address == "192.0.2.36"));
        assert_eq!(
            RecordKind::Aaaa
                .value("fixture.example.test. 60 AAAA 2001:db8::36")
                .as_deref(),
            Some("2001:db8::36")
        );
    }

    #[test]
    fn projects_additional_answers_as_bounded_text() {
        for (kind, line, expected) in [
            (
                RecordKind::Cname,
                "selector._domainkey.test. 60 CNAME alias._domainkey.test.",
                "alias._domainkey.test.",
            ),
            (
                RecordKind::Mx,
                "example.test. 60 MX 10 mail.example.test.",
                "10 mail.example.test.",
            ),
            (RecordKind::Mx, "example.test. 60 MX 0 .", "0 ."),
            (
                RecordKind::Txt,
                "_dmarc.test. 60 TXT 资料 <b>fixture</b>",
                "资料 <b>fixture</b>",
            ),
            (
                RecordKind::Ns,
                "example.test. 60 NS ns.example.test.",
                "ns.example.test.",
            ),
            (
                RecordKind::Ptr,
                "36.2.0.192.in-addr.arpa. 60 PTR host.example.test.",
                "host.example.test.",
            ),
        ] {
            assert_eq!(kind.value(line).as_deref(), Some(expected));
        }
        assert!(
            RecordKind::Mx
                .value("example.test. 60 MX 65536 mx.example.test.")
                .is_none()
        );
        assert!(
            RecordKind::Cname
                .value("example.test. 60 CNAME https://example.test")
                .is_none()
        );
        assert!(
            RecordKind::Txt
                .value("example.test. 60 TXT fake\nrecord")
                .is_none()
        );
        assert!(
            RecordKind::Txt
                .value("example.test. 60 TXT a\u{202e}b")
                .is_none()
        );
        assert!(
            RecordKind::Txt
                .value(&format!(
                    "example.test. 60 TXT {}",
                    "a".repeat(MAX_TEXT_BYTES + 1)
                ))
                .is_none()
        );
    }
}
