use leptos::prelude::*;
use serde::Deserialize;

use crate::api::{self, Error};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Capabilities {
    tools: Vec<Tool>,
    resolver_configured: bool,
    max_running: u32,
    max_tasks: u32,
    max_task_lines: u32,
    query_timeout_seconds: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Tool {
    Dns,
    #[serde(other)]
    Unknown,
}

impl Capabilities {
    fn protocol(&self) -> &'static str {
        if self.tools.iter().any(|tool| matches!(tool, Tool::Dns)) {
            "DNS（UDP）"
        } else {
            "未提供"
        }
    }
}

fn notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "网络诊断已停用，或当前会话无读取权限。",
        Error::Http(404) => "此实例未提供网络诊断能力接口。",
        _ => error.notice(),
    }
}

#[component]
pub fn NetToolsView() -> impl IntoView {
    let capabilities =
        Action::new_local(|_: &()| api::get::<Capabilities>("api/nettools/settings"));
    view! {
        <section class="module-panel nettools-view" aria-labelledby="nettools-heading"
            aria-busy=move || capabilities.pending().get().to_string()>
            <div class="overview-heading">
                <h2 id="nettools-heading">"网络诊断能力"</h2>
                <button type="button" class="quiet" disabled=move || capabilities.pending().get()
                    on:click=move |_| {
                        if !capabilities.pending().get_untracked() {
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
                        Some(Err(error)) => status(notice(error)).into_any(),
                        Some(Ok(capabilities)) => details(capabilities).into_any(),
                    })
                }}
            </div>
        </section>
    }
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
}
