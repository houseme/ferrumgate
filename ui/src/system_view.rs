use leptos::prelude::*;
use serde::Deserialize;

use crate::api::{self, Error};
use crate::changeset_view::ChangesetView;
use crate::confirm_view::ConfirmView;
use crate::diagnostics_view::DiagnosticsView;
use crate::listen_preview_view::ListenPreviewView;
use crate::log_sources_view::LogSourcesView;
use crate::onboarding_view::OnboardingView;
use crate::passkeys_view::PasskeysView;
use crate::public_address_view::PublicAddressView;
use crate::readonly_accounts_view::ReadonlyAccountsView;
use crate::runtime_settings_view::RuntimeSettingsView;
use crate::security_view::SecurityView;
use crate::storage_view::StorageView;
use crate::two_factor_view::TwoFactorView;
use crate::update_state_view::UpdateStateView;

const LOG_LIMIT: usize = 50;

#[derive(Deserialize)]
struct SelfCheckReport {
    results: Vec<SelfCheckResult>,
}

#[derive(Deserialize)]
struct SelfCheckResult {
    id: String,
    status: SelfCheckStatus,
    #[serde(default)]
    params: SelfCheckParams,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SelfCheckParams {
    reason: Option<String>,
    skew_seconds: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum SelfCheckStatus {
    Ok,
    Info,
    Warn,
    Fail,
    #[serde(other)]
    Unknown,
}

impl SelfCheckStatus {
    fn label(&self) -> &'static str {
        match self {
            Self::Ok => "通过",
            Self::Info => "提示",
            Self::Warn => "警告",
            Self::Fail => "失败",
            Self::Unknown => "未知状态",
        }
    }
}

impl SelfCheckResult {
    fn label(&self) -> &'static str {
        match self.id.as_str() {
            "net.direct" => "本机持有公网 IPv4 地址",
            "net.direct6" => "本机持有公网 IPv6 地址",
            "net.cgnat" => "发现运营商级 NAT 地址",
            "net.private" => "未发现公网 IPv4 地址",
            "net.no6" => "未发现公网 IPv6 地址",
            "net.reachable4" => "已取得公网 IPv4 地址",
            "net.interfaces.unavailable" => "无法读取本机网卡",
            "time.unavailable" => "系统时钟未采样",
            "time.clock" | "time.drift" => "系统时钟偏差",
            "port.80" => "本机 TCP 80 监听",
            "port.443" => "本机 TCP 443 监听",
            _ => "未识别的检查项",
        }
    }

    fn detail(&self) -> Option<String> {
        match self.id.as_str() {
            "time.clock" | "time.drift" => self
                .params
                .skew_seconds
                .as_deref()?
                .parse::<u64>()
                .ok()
                .map(|seconds| format!("偏差 {seconds} 秒")),
            "port.80" | "port.443" => match self.params.reason.as_deref()? {
                "inuse" => Some("端口已被占用".into()),
                "permission" => Some("监听权限不足".into()),
                "error" => Some("无法绑定监听端口".into()),
                _ => None,
            },
            _ => None,
        }
    }
}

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
pub fn SystemView(administrator: bool, on_factor_changed: Callback<bool>) -> impl IntoView {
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
            {administrator.then(|| view! { <ListenPreviewView/> })}
            {administrator.then(|| view! { <DiagnosticsView/> })}
            {administrator.then(|| view! { <SelfCheckView/> })}
            {administrator.then(|| view! { <StorageView/> })}
            {administrator.then(|| view! { <RuntimeSettingsView/> })}
            {administrator.then(|| view! { <OnboardingView/> })}
            <UpdateStateView/>
            <PublicAddressView/>
            <SecurityView/>
            {administrator.then(|| view! { <TwoFactorView on_factor_changed/> })}
            {administrator.then(|| view! { <ReadonlyAccountsView/> })}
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
            {administrator.then(|| view! { <PasskeysView/> })}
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

#[component]
fn SelfCheckView() -> impl IntoView {
    let check = Action::new_local(|_: &()| async {
        api::post::<SelfCheckReport>("api/system/selfcheck", &()).await
    });

    view! {
        <section class="module-panel" aria-labelledby="self-check-heading"
            aria-busy=move || check.pending().get().to_string()>
            <div class="overview-heading">
                <h2 id="self-check-heading">"本机自检"</h2>
                <button type="button" class="quiet" disabled=move || check.pending().get()
                    on:click=move |_| {
                        if !check.pending().get_untracked() {
                            check.dispatch(());
                        }
                    }>"运行自检"</button>
            </div>
            <div aria-live="polite">
                {move || {
                    if check.pending().get() {
                        return view! { <p class="help">"正在运行本机自检…"</p> }.into_any();
                    }
                    check.value().with(|value| match value.as_ref() {
                        None => ().into_any(),
                        Some(Err(error)) => {
                            let message = match error {
                                Error::Http(503) => "自检服务繁忙，请稍后重试。",
                                _ => read_notice(error),
                            };
                            view! { <p class="help">{message}</p> }.into_any()
                        }
                        Some(Ok(report)) if report.results.is_empty() => {
                            view! { <p class="help">"暂无自检结果。"</p> }.into_any()
                        }
                        Some(Ok(report)) => {
                            let rows = report.results.iter().map(|result| view! {
                                <tr>
                                    <th scope="row">{result.label()}</th>
                                    <td>{result.status.label()}</td>
                                    <td>{result.detail()}</td>
                                </tr>
                            }).collect_view();
                            view! {
                                <div class="table-scroll">
                                    <table class="system-log-table" aria-label="本机自检结果">
                                        <thead><tr>
                                            <th scope="col">"检查"</th><th scope="col">"状态"</th><th scope="col">"说明"</th>
                                        </tr></thead>
                                        <tbody>{rows}</tbody>
                                    </table>
                                </div>
                            }.into_any()
                        }
                    })
                }}
            </div>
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_check_projects_known_labels_and_fixed_details() {
        let report: SelfCheckReport = serde_json::from_str(
            r#"{"results":[
                {"id":"net.cgnat","status":"info","params":{"ip":"100.64.1.2","interface":"fixture-private"}},
                {"id":"time.unavailable","status":"info"},
                {"id":"time.drift","status":"fail","params":{"skewSeconds":"620"}},
                {"id":"port.443","status":"warn","params":{"reason":"permission"}},
                {"id":"port.80","status":"warn","params":{"reason":"fixture-private"}},
                {"id":"fixture-private","status":"unrecognized","params":{"reason":"fixture-private"}}
            ]}"#,
        )
        .unwrap();
        let cells: Vec<_> = report
            .results
            .iter()
            .map(|result| (result.label(), result.status.label(), result.detail()))
            .collect();
        assert_eq!(
            cells,
            [
                ("发现运营商级 NAT 地址", "提示", None),
                ("系统时钟未采样", "提示", None),
                ("系统时钟偏差", "失败", Some("偏差 620 秒".into())),
                ("本机 TCP 443 监听", "警告", Some("监听权限不足".into())),
                ("本机 TCP 80 监听", "警告", None),
                ("未识别的检查项", "未知状态", None),
            ]
        );
    }
}
