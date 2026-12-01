use leptos::prelude::*;
use serde::Deserialize;

use crate::api::{self, Error};
use crate::changeset_view::ChangesetView;
use crate::confirm_view::ConfirmView;
use crate::diagnostics_view::DiagnosticsView;
use crate::log_sources_view::LogSourcesView;
use crate::onboarding_view::OnboardingView;
use crate::runtime_settings_view::RuntimeSettingsView;
use crate::security_view::SecurityView;
use crate::storage_view::StorageView;
use crate::update_state_view::UpdateStateView;

const LOG_LIMIT: usize = 50;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BuildInfo {
    version: String,
    rustc: String,
    os: String,
    arch: String,
    included_modules: Vec<String>,
    absent_modules: Vec<String>,
    locales: Vec<String>,
}

#[derive(Deserialize)]
struct LogEntry {
    time: String,
    level: LogLevel,
    #[serde(default)]
    source: String,
    message: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum LogLevel {
    Debug,
    Info,
    Warn,
    Error,
    #[serde(other)]
    Unknown,
}

impl LogLevel {
    fn label(&self) -> &'static str {
        match self {
            Self::Debug => "调试",
            Self::Info => "信息",
            Self::Warn => "警告",
            Self::Error => "错误",
            Self::Unknown => "未知",
        }
    }
}

fn read_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        _ => error.notice(),
    }
}

#[component]
pub fn SystemView(administrator: bool) -> impl IntoView {
    let info = LocalResource::new(|| api::get::<BuildInfo>("api/system/info"));
    let logs = Action::new_local(|_: &()| async {
        api::get::<Vec<LogEntry>>(&format!("api/logs?limit={LOG_LIMIT}")).await
    });
    logs.dispatch(());

    view! {
        <section class="system-page">
            <h1>"系统"</h1>
            {administrator.then(|| view! { <ConfirmView/> })}
            {administrator.then(|| view! { <ChangesetView/> })}
            {administrator.then(|| view! { <DiagnosticsView/> })}
            {administrator.then(|| view! { <StorageView/> })}
            {administrator.then(|| view! { <RuntimeSettingsView/> })}
            {administrator.then(|| view! { <OnboardingView/> })}
            <UpdateStateView/>
            <SecurityView/>
            <LogSourcesView/>
            <section class="module-panel">
                <h2>"构建信息"</h2>
                {move || {
                    info.map(|result| match result {
                        Ok(info) => build_details(info).into_any(),
                        Err(error) => view! {
                            <p class="help" role="status">{read_notice(error)}</p>
                        }.into_any(),
                    }).unwrap_or_else(|| view! {
                        <p class="help" role="status">"正在读取构建信息…"</p>
                    }.into_any())
                }}
            </section>
            <section class="module-panel" aria-busy=move || if logs.pending().get() { "true" } else { "false" }>
                <div class="overview-heading system-log-heading">
                    <h2>"最近日志"</h2>
                    <button type="button" class="quiet" disabled=move || logs.pending().get()
                        on:click=move |_| {
                            if !logs.pending().get_untracked() {
                                logs.dispatch(());
                            }
                        }>"刷新日志"</button>
                </div>
                {move || logs.value().with(|value| match value.as_ref() {
                    None => view! {
                        <p class="help" role="status">"正在读取日志…"</p>
                    }.into_any(),
                    Some(Err(error)) => view! {
                        <p class="help" role="status">{read_notice(error)}</p>
                    }.into_any(),
                    Some(Ok(entries)) if entries.is_empty() => view! {
                        <p class="help" role="status">"暂无日志。"</p>
                    }.into_any(),
                    Some(Ok(entries)) => log_table(entries).into_any(),
                })}
            </section>
        </section>
    }
}

fn build_details(info: &BuildInfo) -> impl IntoView + use<> {
    let platform = format!("{} / {}", info.os, info.arch);
    let locales = info.locales.join("、");
    let compiler = if info.rustc.is_empty() {
        "未记录".to_owned()
    } else {
        info.rustc.clone()
    };
    view! {
        <dl class="metrics system-details">
            <div><dt>"服务版本"</dt><dd>{info.version.clone()}</dd></div>
            <div><dt>"运行平台"</dt><dd>{platform}</dd></div>
            <div><dt>"编译器"</dt><dd>{compiler}</dd></div>
            <div><dt>"已编译模块"</dt><dd>{info.included_modules.len()}</dd></div>
            <div><dt>"未编译模块"</dt><dd>{info.absent_modules.len()}</dd></div>
            <div><dt>"内置语言"</dt><dd>{locales}</dd></div>
        </dl>
    }
}

fn log_table(entries: &[LogEntry]) -> impl IntoView + use<> {
    let rows = entries
        .iter()
        .rev()
        .take(LOG_LIMIT)
        .map(|entry| {
            view! {
                <tr>
                    <td>{entry.time.clone()}</td>
                    <td>{entry.level.label()}</td>
                    <td>{entry.source.clone()}</td>
                    <td>{entry.message.clone()}</td>
                </tr>
            }
        })
        .collect_view();
    view! {
        <div class="table-scroll">
            <table class="system-log-table" aria-label="最近系统日志">
                <thead><tr>
                    <th scope="col">"时间"</th><th scope="col">"级别"</th>
                    <th scope="col">"来源"</th><th scope="col">"消息"</th>
                </tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
    }
}
