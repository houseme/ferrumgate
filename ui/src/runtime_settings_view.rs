use leptos::prelude::*;
use serde::Deserialize;

use crate::api::{self, Error};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RuntimeSettings {
    log_level: LogLevel,
    log_lines: i64,
    #[serde(rename = "logFileMB")]
    log_file_mb: i64,
    access_log_days: i64,
    #[serde(rename = "accessLogMB")]
    access_log_mb: i64,
    disable_log_persist: bool,
    confirm_timeout: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum LogLevel {
    #[serde(rename = "")]
    Default,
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
            Self::Default => "默认",
            Self::Debug => "调试",
            Self::Info => "信息",
            Self::Warn => "警告",
            Self::Error => "错误",
            Self::Unknown => "未知",
        }
    }
}

fn configured_limit(value: i64, unit: &str) -> String {
    if value <= 0 {
        "默认".to_owned()
    } else {
        format!("{value} {unit}")
    }
}

fn confirmation_label(timeout: i64) -> String {
    if timeout < 0 {
        "已停用".to_owned()
    } else {
        configured_limit(timeout, "秒")
    }
}

fn notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "查看运行参数需要管理员会话。",
        _ => error.notice(),
    }
}

#[component]
pub fn RuntimeSettingsView() -> impl IntoView {
    let settings = Action::new_local(|_: &()| api::get::<RuntimeSettings>("api/system/settings"));

    view! {
        <section class="module-panel runtime-settings" aria-labelledby="runtime-settings-heading"
            aria-busy=move || settings.pending().get().to_string()>
            <div class="overview-heading">
                <h2 id="runtime-settings-heading">"运行参数"</h2>
                <button type="button" class="quiet" disabled=move || settings.pending().get()
                    on:click=move |_| {
                        if !settings.pending().get_untracked() {
                            settings.dispatch(());
                        }
                    }>
                    {move || if settings.value().with(Option::is_some) {
                        "刷新运行参数"
                    } else {
                        "查看运行参数"
                    }}
                </button>
            </div>
            {move || {
                if settings.pending().get() {
                    return status("正在读取运行参数…").into_any();
                }
                settings.value().with(|result| match result.as_ref() {
                    None => ().into_any(),
                    Some(Err(error)) => status(notice(error)).into_any(),
                    Some(Ok(settings)) => details(settings).into_any(),
                })
            }}
        </section>
    }
}

fn details(settings: &RuntimeSettings) -> impl IntoView + use<> {
    let persist = if settings.disable_log_persist {
        "已停用"
    } else {
        "已启用"
    };
    view! {
        <dl class="metrics system-details">
            <div><dt>"日志级别"</dt><dd>{settings.log_level.label()}</dd></div>
            <div><dt>"内存日志条数"</dt><dd>{configured_limit(settings.log_lines, "行")}</dd></div>
            <div><dt>"单个日志文件上限"</dt><dd>{configured_limit(settings.log_file_mb, "MiB")}</dd></div>
            <div><dt>"访问日志保留期"</dt><dd>{configured_limit(settings.access_log_days, "天")}</dd></div>
            <div><dt>"访问日志容量上限"</dt><dd>{configured_limit(settings.access_log_mb, "MiB")}</dd></div>
            <div><dt>"日志持久化"</dt><dd>{persist}</dd></div>
            <div><dt>"保存确认超时"</dt><dd>{confirmation_label(settings.confirm_timeout)}</dd></div>
        </dl>
    }
}

fn status(message: &'static str) -> impl IntoView {
    view! { <p class="help" role="status">{message}</p> }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_flattened_settings_and_preserves_default_and_disabled_choices() {
        let parsed: RuntimeSettings = serde_json::from_str(
            r#"{"listen":"192.0.2.1:16680","logDir":"/fixture-log-dir",
                "thirdLogin":{"providers":[{"clientSecret":"[masked]"}]},
                "logLevel":"","logLines":-1,"logFileMB":3,
                "accessLogDays":9,"accessLogMB":20,"disableLogPersist":true,
                "confirmTimeout":-1}"#,
        )
        .unwrap();

        assert_eq!(parsed.log_level.label(), "默认");
        assert_eq!(configured_limit(parsed.log_lines, "行"), "默认");
        assert_eq!(configured_limit(parsed.log_file_mb, "MiB"), "3 MiB");
        assert_eq!(configured_limit(parsed.access_log_days, "天"), "9 天");
        assert_eq!(configured_limit(parsed.access_log_mb, "MiB"), "20 MiB");
        assert!(parsed.disable_log_persist);
        assert_eq!(confirmation_label(parsed.confirm_timeout), "已停用");
        assert_eq!(confirmation_label(0), "默认");
        assert_eq!(confirmation_label(91), "91 秒");
    }
}
