mod dns_query;
mod interfaces;
mod loopback;

use std::fmt;

use leptos::prelude::*;
use serde::{
    Deserialize, Deserializer,
    de::{self, SeqAccess, Visitor},
};

use crate::api::{self, Error};

// The service retains at most 200 finished jobs and allows 16 running jobs.
const MAX_LISTED_TASKS: usize = 200 + 16;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Capabilities {
    tools: Vec<Tool>,
    resolver_configured: bool,
    max_running: u32,
    max_tasks: u32,
    max_task_lines: u32,
    query_timeout_seconds: u64,
    loopback_ping_timeout_seconds: Option<u64>,
    loopback_ping_families: Option<Vec<String>>,
    #[serde(default)]
    local_interfaces: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Tool {
    Dns,
    Ping,
    #[serde(other)]
    Unknown,
}

impl Capabilities {
    fn protocol(&self) -> &'static str {
        match (
            self.tools.iter().any(|tool| matches!(tool, Tool::Dns)),
            self.loopback().is_some(),
        ) {
            (true, true) => "DNS（UDP）、回环 ICMP",
            (true, false) => "DNS（UDP）",
            (false, true) => "回环 ICMP",
            (false, false) => "未提供",
        }
    }

    fn loopback(&self) -> Option<loopback::Capabilities> {
        self.tools.iter().find(|tool| matches!(tool, Tool::Ping))?;
        loopback::Capabilities::from_settings(
            self.loopback_ping_timeout_seconds?,
            self.loopback_ping_families.as_deref(),
        )
    }
}

fn job_path(id: &str) -> Option<String> {
    (id.len() == 12
        && id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')))
    .then(|| format!("api/nettools/tasks/{id}"))
}

#[derive(Deserialize)]
struct TaskInventory {
    tasks: TaskSummary,
}

#[derive(Deserialize)]
struct Task {
    kind: Tool,
    status: TaskStatus,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum TaskStatus {
    Running,
    Done,
    Failed,
    Cancelled,
    #[serde(other)]
    Unknown,
}

#[derive(Default)]
struct TaskSummary {
    total: usize,
    dns: usize,
    ping: usize,
    running: usize,
    done: usize,
    failed: usize,
    cancelled: usize,
    unknown: usize,
}

impl<'de> Deserialize<'de> for TaskSummary {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SummaryVisitor;

        impl<'de> Visitor<'de> for SummaryVisitor {
            type Value = TaskSummary;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, "at most {MAX_LISTED_TASKS} diagnostic tasks")
            }

            fn visit_seq<S: SeqAccess<'de>>(self, mut tasks: S) -> Result<Self::Value, S::Error> {
                let mut counts = TaskSummary::default();
                while let Some(task) = tasks.next_element::<Task>()? {
                    if counts.total == MAX_LISTED_TASKS {
                        return Err(de::Error::invalid_length(counts.total + 1, &self));
                    }
                    counts.total += 1;
                    match task.kind {
                        Tool::Dns => counts.dns += 1,
                        Tool::Ping => counts.ping += 1,
                        Tool::Unknown => {}
                    }
                    match task.status {
                        TaskStatus::Running => counts.running += 1,
                        TaskStatus::Done => counts.done += 1,
                        TaskStatus::Failed => counts.failed += 1,
                        TaskStatus::Cancelled => counts.cancelled += 1,
                        TaskStatus::Unknown => counts.unknown += 1,
                    }
                }
                Ok(counts)
            }
        }

        deserializer.deserialize_seq(SummaryVisitor)
    }
}

fn notice(error: &Error, unavailable: &'static str) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "网络诊断已停用，或当前会话无读取权限。",
        Error::Http(404) => unavailable,
        _ => error.notice(),
    }
}

#[component]
pub fn NetToolsView(administrator: bool) -> impl IntoView {
    let capabilities =
        Action::new_local(|_: &()| api::get::<Capabilities>("api/nettools/settings"));
    let tasks = Action::new_local(|_: &()| api::get::<TaskInventory>("api/nettools/tasks"));
    let loopback_pending = RwSignal::new(false);
    view! {
        <section class="module-panel nettools-view" aria-labelledby="nettools-heading"
            aria-busy=move || capabilities.pending().get().to_string()>
            <div class="overview-heading">
                <h2 id="nettools-heading">"网络诊断能力"</h2>
                <button type="button" class="quiet"
                    disabled=move || capabilities.pending().get() || loopback_pending.get()
                    on:click=move |_| {
                        if !capabilities.pending().get_untracked() && !loopback_pending.get_untracked() {
                            capabilities.dispatch(());
                        }
                    }>
                    {move || if capabilities.value().with(Option::is_some) {
                        "刷新诊断能力"
                    } else {
                        "读取诊断能力"
                    }}
                </button>
            </div>
            <div aria-live="polite">
                {move || {
                    if capabilities.pending().get() {
                        return status("正在读取诊断能力…").into_any();
                    }
                    capabilities.value().with(|snapshot| match snapshot.as_ref() {
                        None => ().into_any(),
                        Some(Err(error)) => status(notice(error, "此实例未提供网络诊断能力接口。")).into_any(),
                        Some(Ok(capabilities)) => view! {
                            {details(capabilities)}
                            {capabilities.local_interfaces.then(|| view! { <interfaces::InterfacesView/> })}
                            {match capabilities.loopback() {
                                Some(supported) => view! {
                                    <loopback::LoopbackView administrator supported pending=loopback_pending/>
                                }.into_any(),
                                None => status("此实例未提供固定回环诊断。").into_any(),
                            }}
                        }.into_any(),
                    })
                }}
            </div>
            {administrator.then(|| view! { <dns_query::DnsQueryView/> })}
            <section id="nettools-tasks" class="configuration-panel" aria-labelledby="nettools-tasks-heading"
                aria-busy=move || tasks.pending().get().to_string()>
                <div class="configuration-toolbar">
                    <h3 id="nettools-tasks-heading">"网络诊断任务摘要"</h3>
                    <button id="nettools-tasks-read" type="button" class="quiet"
                        disabled=move || tasks.pending().get()
                        on:click=move |_| {
                            if !tasks.pending().get_untracked() {
                                tasks.dispatch(());
                            }
                        }>
                        {move || if tasks.value().with(Option::is_some) {
                            "刷新任务摘要"
                        } else {
                            "读取任务摘要"
                        }}
                    </button>
                </div>
                <div aria-live="polite">
                    {move || {
                        if tasks.pending().get() {
                            return status("正在读取网络诊断任务摘要…").into_any();
                        }
                        tasks.value().with(|snapshot| match snapshot.as_ref() {
                            None => ().into_any(),
                            Some(Err(error)) => status(notice(error, "此实例未提供网络诊断任务接口。")).into_any(),
                            Some(Ok(snapshot)) => task_details(&snapshot.tasks).into_any(),
                        })
                    }}
                </div>
            </section>
        </section>
    }
}

fn task_details(tasks: &TaskSummary) -> AnyView {
    if tasks.total == 0 {
        return status("暂无网络诊断任务。").into_any();
    }
    let other = tasks.total - tasks.dns - tasks.ping;
    view! {
        <dl class="metrics system-details">
            <div><dt>"任务记录"</dt><dd>{tasks.total}</dd></div>
            <div><dt>"DNS 任务"</dt><dd>{tasks.dns}</dd></div>
            { (tasks.ping > 0).then(|| view! { <div><dt>"回环任务"</dt><dd>{tasks.ping}</dd></div> }) }
            { (other > 0).then(|| view! { <div><dt>"其他类型"</dt><dd>{other}</dd></div> }) }
            <div><dt>"运行中"</dt><dd>{tasks.running}</dd></div>
            <div><dt>"已完成"</dt><dd>{tasks.done}</dd></div>
            <div><dt>"失败"</dt><dd>{tasks.failed}</dd></div>
            <div><dt>"已取消"</dt><dd>{tasks.cancelled}</dd></div>
            { (tasks.unknown > 0).then(|| view! {
                <div><dt>"其他状态"</dt><dd>{tasks.unknown}</dd></div>
            }) }
        </dl>
    }
    .into_any()
}

fn details(capabilities: &Capabilities) -> impl IntoView + use<> {
    let resolver = if capabilities.resolver_configured {
        "已配置"
    } else {
        "未配置"
    };
    view! {
        <dl class="metrics system-details">
            <div><dt>"诊断协议"</dt><dd>{capabilities.protocol()}</dd></div>
            <div><dt>"解析器配置"</dt><dd>{resolver}</dd></div>
            <div><dt>"并发任务上限"</dt><dd>{capabilities.max_running}</dd></div>
            <div><dt>"保留任务上限"</dt><dd>{capabilities.max_tasks}</dd></div>
            <div><dt>"每任务输出行上限"</dt><dd>{capabilities.max_task_lines}</dd></div>
            <div><dt>"DNS 查询超时"</dt><dd>{format!("{} 秒", capabilities.query_timeout_seconds)}</dd></div>
        </dl>
    }
}

fn status(message: &'static str) -> impl IntoView {
    view! { <p class="configuration-message">{message}</p> }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn projects_production_capability_names_and_known_protocol_only() {
        let mut capabilities: Capabilities = serde_json::from_str(
            r#"{
                "tools":["dns","fixture-unknown-tool"], "resolverConfigured":true,
                "maxRunning":3, "maxTasks":17, "maxTaskLines":99, "queryTimeoutSeconds":8,
                "dnsServer":"192.0.2.1:53"
            }"#,
        )
        .unwrap();
        assert_eq!(capabilities.protocol(), "DNS（UDP）");
        assert!(capabilities.resolver_configured);
        assert_eq!(capabilities.max_running, 3);
        assert_eq!(capabilities.max_tasks, 17);
        assert_eq!(capabilities.max_task_lines, 99);
        assert_eq!(capabilities.query_timeout_seconds, 8);
        capabilities.tools.remove(0);
        assert_eq!(capabilities.protocol(), "未提供");
    }

    #[test]
    fn tasks_decode_job_shape_into_fixed_counters() {
        let inventory: TaskInventory = serde_json::from_str(
            r#"{"tasks":[
                {"kind":"dns","status":"running","id":"fixture-private-id",
                 "name":"private.fixture.invalid","lines":[],"error":null,"ended":null},
                {"kind":"dns","status":"done","lines":["A 192.0.2.1"]},
                {"kind":"dns","status":"failed","error":"fixture-private-error"},
                {"kind":"dns","status":"cancelled"},
                {"kind":"ping","status":"done","lines":["::1 0.125 ms"]},
                {"kind":"fixture-unknown","status":"fixture-unknown"}
            ]}"#,
        )
        .unwrap();
        let tasks = inventory.tasks;
        assert_eq!(
            (tasks.total, tasks.dns, tasks.ping, tasks.unknown),
            (6, 4, 1, 1)
        );
        assert_eq!(
            (tasks.running, tasks.done, tasks.failed, tasks.cancelled),
            (1, 2, 1, 1)
        );
    }

    #[test]
    fn loopback_requires_both_the_advertised_tool_and_a_timeout() {
        let decode = |tools, timeout| {
            serde_json::from_value::<Capabilities>(serde_json::json!({
                "tools": tools,
                "resolverConfigured": false,
                "maxRunning": 16,
                "maxTasks": 200,
                "maxTaskLines": 100,
                "queryTimeoutSeconds": 6,
                "loopbackPingTimeoutSeconds": timeout,
                "loopbackPingFamilies": ["ipv4", "ipv6"]
            }))
            .unwrap()
        };
        assert_eq!(decode(vec!["ping"], Some(2)).protocol(), "回环 ICMP");
        assert!(decode(vec!["dns"], Some(2)).loopback().is_none());
        assert!(decode(vec!["ping"], None).loopback().is_none());
    }

    #[test]
    fn tasks_reject_records_above_the_combined_service_ceiling() {
        let inventory = |count| {
            let jobs = vec![r#"{"kind":"dns","status":"done"}"#; count].join(",");
            serde_json::from_str::<TaskInventory>(&format!(r#"{{"tasks":[{jobs}]}}"#))
        };
        assert_eq!(inventory(0).unwrap().tasks.total, 0);
        assert_eq!(
            inventory(MAX_LISTED_TASKS).unwrap().tasks.done,
            MAX_LISTED_TASKS
        );
        assert!(inventory(MAX_LISTED_TASKS + 1).is_err());
    }
}
