use leptos::prelude::*;
use serde::Deserialize;
use serde_json::{Value, json};
use wasm_bindgen_futures::spawn_local;

use super::{TaskStatus, Tool, job_path, status};
use crate::api::{self, Error};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Family {
    Ipv4,
    Ipv6,
}

impl Family {
    fn address(self) -> &'static str {
        match self {
            Self::Ipv4 => "127.0.0.1",
            Self::Ipv6 => "::1",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Ipv4 => "IPv4（127.0.0.1）",
            Self::Ipv6 => "IPv6（::1）",
        }
    }

    fn button(self) -> &'static str {
        match self {
            Self::Ipv4 => "执行一次 IPv4 回环",
            Self::Ipv6 => "执行一次 IPv6 回环",
        }
    }

    fn request(self) -> Value {
        match self {
            // Earlier servers supported IPv4 only and required an empty object.
            Self::Ipv4 => json!({}),
            Self::Ipv6 => json!({"family":"ipv6"}),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Capabilities {
    timeout_seconds: u64,
    ipv4: bool,
    ipv6: bool,
}

impl Capabilities {
    pub(super) fn from_settings(timeout_seconds: u64, families: Option<&[String]>) -> Option<Self> {
        let ipv4 = families.is_none_or(|families| families.iter().any(|value| value == "ipv4"));
        let ipv6 = families.is_some_and(|families| families.iter().any(|value| value == "ipv6"));
        (timeout_seconds != 0 && (ipv4 || ipv6)).then_some(Self {
            timeout_seconds,
            ipv4,
            ipv6,
        })
    }

    fn allows(self, family: Family) -> bool {
        match family {
            Family::Ipv4 => self.ipv4,
            Family::Ipv6 => self.ipv6,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OutboundSettings {
    restrict_outbound: bool,
}

#[derive(Deserialize)]
struct JobResponse {
    id: String,
    kind: Tool,
    name: String,
    status: TaskStatus,
    lines: Vec<String>,
}

struct Job {
    id: String,
    family: Family,
    outcome: Outcome,
}

enum Outcome {
    Running,
    Done(f64),
    Failed,
    Cancelled,
    Unknown,
}

impl JobResponse {
    fn checked(self, family: Family, expected_id: Option<&str>) -> Result<Job, Error> {
        let address = family.address();
        if job_path(&self.id).is_none()
            || expected_id.is_some_and(|id| id != self.id)
            || !matches!(self.kind, Tool::Ping)
            || self.name.strip_prefix("ping ") != Some(address)
        {
            return Err(Error::BadResponse);
        }
        let outcome = match self.status {
            TaskStatus::Running => Outcome::Running,
            TaskStatus::Done => {
                let [line] = self.lines.as_slice() else {
                    return Err(Error::BadResponse);
                };
                let (reply, measurement) = line.split_once(' ').ok_or(Error::BadResponse)?;
                let elapsed = measurement
                    .strip_suffix(" ms")
                    .filter(|value| {
                        reply == address
                            && value.len() <= 16
                            && value
                                .bytes()
                                .all(|byte| byte.is_ascii_digit() || byte == b'.')
                    })
                    .and_then(|value| value.parse::<f64>().ok())
                    .filter(|value| value.is_finite() && *value >= 0.0)
                    .ok_or(Error::BadResponse)?;
                Outcome::Done(elapsed)
            }
            TaskStatus::Failed => Outcome::Failed,
            TaskStatus::Cancelled => Outcome::Cancelled,
            TaskStatus::Unknown => Outcome::Unknown,
        };
        Ok(Job {
            id: self.id,
            family,
            outcome,
        })
    }
}

fn error_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "当前会话或运行策略未允许此回环诊断。",
        Error::Http(404 | 405) => "此实例未提供该回环接口，或任务记录已清理。",
        _ => error.notice(),
    }
}

async fn start(family: Family, pending: RwSignal<bool>) -> Result<Job, &'static str> {
    let settings = api::get::<OutboundSettings>("api/system/settings")
        .await
        .map_err(|_| "无法读取当前出站设置，请重试。")?;
    if settings.restrict_outbound {
        return Err("当前限制出站，回环诊断未发起。");
    }
    if pending.try_get_untracked() != Some(true) {
        return Err("回环诊断请求已取消。");
    }
    api::post::<JobResponse>("api/nettools/ping-loopback", &family.request())
        .await
        .and_then(|response| response.checked(family, None))
        .map_err(|error| error_notice(&error))
}

#[component]
pub(super) fn LoopbackView(
    administrator: bool,
    supported: Capabilities,
    pending: RwSignal<bool>,
) -> impl IntoView {
    let job = RwSignal::new(None::<Job>);
    let notice = RwSignal::new(None::<&'static str>);
    let run = move |family| {
        if !administrator || pending.get_untracked() || !supported.allows(family) {
            return;
        }
        pending.set(true);
        notice.set(None);
        job.set(None);
        spawn_local(async move {
            match start(family, pending).await {
                Ok(started) => {
                    let _ = job.try_set(Some(started));
                }
                Err(message) => {
                    let _ = notice.try_set(Some(message));
                }
            }
            let _ = pending.try_set(false);
        });
    };
    let read = move |_| {
        if !administrator || pending.get_untracked() {
            return;
        }
        let target = job.with_untracked(|value| {
            let known = value.as_ref()?;
            Some((known.id.clone(), known.family, job_path(&known.id)?))
        });
        let Some((id, family, path)) = target else {
            return;
        };
        pending.set(true);
        notice.set(None);
        spawn_local(async move {
            match api::get::<JobResponse>(&path)
                .await
                .and_then(|response| response.checked(family, Some(&id)))
            {
                Ok(observed) => {
                    let _ = job.try_set(Some(observed));
                }
                Err(error) => {
                    if matches!(error, Error::Http(401 | 403 | 404)) {
                        let _ = job.try_set(None);
                    }
                    let _ = notice.try_set(Some(error_notice(&error)));
                }
            }
            let _ = pending.try_set(false);
        });
    };
    let family_list = [Family::Ipv4, Family::Ipv6]
        .into_iter()
        .filter(|&family| supported.allows(family))
        .map(Family::label)
        .collect::<Vec<_>>()
        .join("、");

    view! {
        <section class="configuration-panel" aria-labelledby="nettools-loopback-heading"
            aria-busy=move || pending.get().to_string()>
            <div class="configuration-toolbar">
                <h3 id="nettools-loopback-heading">"回环诊断"</h3>
                {administrator.then(|| view! {
                    {[Family::Ipv4, Family::Ipv6].into_iter().filter(|&family| supported.allows(family))
                        .map(|family| view! {
                            <button type="button" class="quiet" disabled=move || pending.get()
                                on:click=move |_| run(family)>{family.button()}</button>
                        }).collect_view()}
                    {move || job.with(Option::is_some).then(|| view! {
                        <button type="button" class="quiet" disabled=move || pending.get()
                            on:click=read>"读取回环结果"</button>
                    })}
                })}
            </div>
            <dl class="metrics system-details">
                <div><dt>"已配置回环"</dt><dd>{family_list}</dd></div>
                <div><dt>"回显超时"</dt><dd>{format!("{} 秒", supported.timeout_seconds)}</dd></div>
            </dl>
            <div aria-live="polite">
                {move || {
                    if pending.get() {
                        return status("正在处理回环请求…").into_any();
                    }
                    if let Some(message) = notice.get() {
                        return status(message).into_any();
                    }
                    job.with(|value| value.as_ref().map(result_view)).into_any()
                }}
            </div>
        </section>
    }
}

fn result_view(job: &Job) -> impl IntoView + use<> {
    let address = job.family.address();
    let detail = match job.outcome {
        Outcome::Running => "任务运行中，请手动读取结果。".to_owned(),
        Outcome::Done(elapsed) => format!("收到回显，用时 {elapsed:.3} 毫秒。"),
        Outcome::Failed => "回环未成功。可能未收到有效应答，或系统未提供非特权 ICMP。".to_owned(),
        Outcome::Cancelled => "任务已取消。".to_owned(),
        Outcome::Unknown => "服务返回了未知任务状态。".to_owned(),
    };
    view! { <p class="configuration-message">{format!("{address} · {detail}")}</p> }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_capability_sends_an_empty_ipv4_request_and_never_enables_ipv6() {
        let capabilities = Capabilities::from_settings(2, None).unwrap();
        assert!(capabilities.allows(Family::Ipv4));
        assert!(!capabilities.allows(Family::Ipv6));
        assert_eq!(Family::Ipv4.request(), json!({}));
        assert_eq!(Family::Ipv6.request(), json!({"family":"ipv6"}));
    }

    #[test]
    fn current_capability_enables_only_recognized_advertised_families() {
        let supported = |values: &[&str]| {
            Capabilities::from_settings(
                2,
                Some(
                    &values
                        .iter()
                        .map(|value| (*value).into())
                        .collect::<Vec<_>>(),
                ),
            )
        };
        assert!(supported(&[]).is_none());
        assert!(supported(&["ipv7"]).is_none());
        assert!(Capabilities::from_settings(0, None).is_none());
        let capabilities = supported(&["ipv6", "future"]).unwrap();
        assert!(capabilities.allows(Family::Ipv6));
        assert!(!capabilities.allows(Family::Ipv4));
    }

    #[test]
    fn result_must_match_the_selected_address_job_identity_and_kind() {
        let response = |id, kind, name, lines| {
            serde_json::from_value::<JobResponse>(json!({
                "id": id, "kind": kind, "name": name, "status": "done", "lines": lines
            }))
            .unwrap()
        };
        const ID: &str = "012345abcdef";
        let valid = vec!["::1 0.125 ms"];
        let job = response(ID, "ping", "ping ::1", valid.clone())
            .checked(Family::Ipv6, Some(ID))
            .unwrap();
        assert!(matches!(job.outcome, Outcome::Done(0.125)));
        for invalid in [
            response("../123456789", "ping", "ping ::1", valid.clone()),
            response("a12345abcdef", "ping", "ping ::1", valid.clone()),
            response(ID, "dns", "ping ::1", valid.clone()),
            response(ID, "ping", "ping 127.0.0.1", valid.clone()),
            response(ID, "ping", "ping ::1", vec!["127.0.0.1 1 ms"]),
            response(ID, "ping", "ping ::1", vec!["::1 NaN ms"]),
            response(ID, "ping", "ping ::1", vec!["::1 1e307 ms"]),
            response(ID, "ping", "ping ::1", vec!["::1 1 ms", "::1 2 ms"]),
        ] {
            assert!(invalid.checked(Family::Ipv6, Some(ID)).is_err());
        }
    }
}
