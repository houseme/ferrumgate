use std::{collections::BTreeMap, net::SocketAddr};

use leptos::prelude::*;
use serde::Deserialize;

use crate::api::{self, Error, Module, ModuleStatus};

const MAX_MODULES: usize = 64;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RuntimeSettings {
    #[serde(default)]
    listen: SavedValue<String>,
    #[serde(default)]
    https_listen: SavedValue<String>,
    #[serde(default)]
    lan_only: SavedValue<bool>,
    #[serde(default, rename = "forceHTTPS")]
    force_https: SavedValue<bool>,
    #[serde(default)]
    disabled_modules: SavedValue<Vec<String>>,
    log_level: LogLevel,
    log_lines: i64,
    #[serde(rename = "logFileMB")]
    log_file_mb: i64,
    access_log_days: i64,
    #[serde(rename = "accessLogMB")]
    access_log_mb: i64,
    disable_log_persist: bool,
    confirm_timeout: i64,
    #[serde(default)]
    language: String,
    #[serde(default)]
    ui_language: String,
    restart_required: Option<bool>,
    effects: Option<RuntimeEffects>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RuntimeEffects {
    #[serde(default)]
    listen: SavedValue<Effect>,
    #[serde(default)]
    https_listen: SavedValue<Effect>,
    #[serde(default)]
    lan_only: SavedValue<Effect>,
    #[serde(default, rename = "forceHTTPS")]
    force_https: SavedValue<Effect>,
    log_level: Option<Effect>,
    log_lines: Option<Effect>,
    #[serde(rename = "logFileMB")]
    log_file_mb: Option<Effect>,
    access_log_days: Option<Effect>,
    #[serde(rename = "accessLogMB")]
    access_log_mb: Option<Effect>,
    disable_log_persist: Option<Effect>,
    confirm_timeout: Option<Effect>,
    language: Option<Effect>,
    ui_language: Option<Effect>,
}

#[derive(Default, Deserialize)]
#[serde(untagged)]
enum SavedValue<T> {
    Value(T),
    Invalid(serde::de::IgnoredAny),
    #[default]
    #[serde(skip)]
    Missing,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase")]
enum Effect {
    Immediate,
    NeedsConfirm,
    NeedsRestart,
    BootOnly,
    #[serde(other)]
    Unknown,
}

fn effect_label(effect: Option<Effect>) -> &'static str {
    match effect {
        Some(Effect::Immediate) => "即时",
        Some(Effect::NeedsConfirm) => "需要确认",
        Some(Effect::NeedsRestart) => "需要重启",
        Some(Effect::BootOnly) => "仅启动时读取",
        Some(Effect::Unknown) => "未识别规则",
        None => "未提供规则",
    }
}

fn access_effect(value: &SavedValue<Effect>) -> Option<Effect> {
    match value {
        SavedValue::Value(effect) => Some(*effect),
        SavedValue::Invalid(_) => Some(Effect::Unknown),
        SavedValue::Missing => None,
    }
}

fn listener_label<'a>(value: &'a SavedValue<String>, empty: &'static str) -> &'a str {
    match value {
        SavedValue::Value(address) if address.is_empty() => empty,
        SavedValue::Value(address)
            if address.len() <= 64
                && (address.parse::<SocketAddr>().is_ok()
                    || address.strip_prefix(':').is_some_and(|port| {
                        port.bytes().all(|byte| byte.is_ascii_digit())
                            && port.parse::<u16>().is_ok()
                    })) =>
        {
            address
        }
        SavedValue::Missing => "未提供",
        _ => "无效配置",
    }
}

fn access_switch_label(value: &SavedValue<bool>) -> &'static str {
    match value {
        SavedValue::Value(true) => "已启用",
        SavedValue::Value(false) => "已停用",
        SavedValue::Missing => "未提供",
        SavedValue::Invalid(_) => "无效配置",
    }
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

fn language_label(value: &str) -> &str {
    match value {
        "zh-CN" | "zh-TW" | "en" | "ja" | "ko" | "es" | "fr" | "de" | "ru" | "pt-BR" => value,
        "" => "未设置",
        _ => "未识别",
    }
}

fn restart_label(required: Option<bool>) -> &'static str {
    match required {
        Some(true) => "有变更待重启",
        Some(false) => "无待重启变更",
        None => "未提供状态",
    }
}

fn notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "查看运行参数需要管理员会话。",
        _ => error.notice(),
    }
}

struct SettingsSnapshot {
    saved: RuntimeSettings,
    comparison: Option<Result<Vec<(String, ModuleStatus)>, Error>>,
}

fn module_differences(
    disabled: &[String],
    current: Vec<Module>,
) -> Result<Vec<(String, ModuleStatus)>, Error> {
    if current.is_empty() || current.len() > MAX_MODULES {
        return Err(Error::BadResponse);
    }
    let mut modules = BTreeMap::new();
    for Module { id, status, .. } in current {
        if id.len() > 32
            || !id.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
            || !id
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            || status == ModuleStatus::Unknown
            || modules.insert(id, status).is_some()
        {
            return Err(Error::BadResponse);
        }
    }
    if disabled.len() > MAX_MODULES || disabled.iter().any(|id| !modules.contains_key(id)) {
        return Err(Error::BadResponse);
    }
    Ok(modules
        .into_iter()
        .filter(|(id, current)| {
            matches!(
                (disabled.contains(id), current),
                (true, ModuleStatus::Enabled) | (false, ModuleStatus::Disabled)
            )
        })
        .collect())
}

#[component]
pub fn RuntimeSettingsView() -> impl IntoView {
    let settings = Action::new_local(|compare: &bool| {
        let compare = *compare;
        async move {
            let saved = api::get::<RuntimeSettings>("api/system/settings").await?;
            let comparison = if compare {
                Some(match &saved.disabled_modules {
                    SavedValue::Value(disabled) if disabled.len() <= MAX_MODULES => {
                        match api::status().await {
                            Ok(current) => module_differences(disabled, current.modules),
                            Err(error @ Error::Http(401 | 403)) => return Err(error),
                            Err(error) => Err(error),
                        }
                    }
                    _ => Err(Error::BadResponse),
                })
            } else {
                None
            };
            Ok::<_, Error>(SettingsSnapshot { saved, comparison })
        }
    });
    let request = move |compare| {
        if !settings.pending().get_untracked() {
            settings.dispatch(compare);
        }
    };

    view! {
        <section class="module-panel runtime-settings" aria-labelledby="runtime-settings-heading"
            aria-busy=move || settings.pending().get().to_string()>
            <div class="overview-heading">
                <h2 id="runtime-settings-heading">"已配置的运行参数"</h2>
                <div class="list-toolbar">
                    <button type="button" class="quiet" disabled=move || settings.pending().get()
                        on:click=move |_| request(false)>
                        {move || if settings.value().with(Option::is_some) {
                            "刷新运行参数"
                        } else {
                            "查看运行参数"
                        }}
                    </button>
                    <button id="runtime-settings-compare" type="button" class="quiet"
                        disabled=move || settings.pending().get() on:click=move |_| request(true)>
                        "对照当前模块状态"
                    </button>
                </div>
            </div>
            {move || {
                if settings.pending().get() {
                    return status("正在读取运行参数…").into_any();
                }
                settings.value().with(|result| match result.as_ref() {
                    None => ().into_any(),
                    Some(Err(error)) => status(notice(error)).into_any(),
                    Some(Ok(snapshot)) => view! {
                        {details(&snapshot.saved)}
                        {snapshot.comparison.as_ref().map(comparison_details)}
                    }.into_any(),
                })
            }}
        </section>
    }
}

fn comparison_details(
    result: &Result<Vec<(String, ModuleStatus)>, Error>,
) -> impl IntoView + use<> {
    let body = match result {
        Ok(rows) if rows.is_empty() => status("本次对照未发现已编译模块的差异。").into_any(),
        Ok(rows) => {
            let rows = rows.iter().map(|(id, current)| {
                let id = id.clone();
                let configured = if *current == ModuleStatus::Enabled { "已配置停用" } else { "未配置停用" };
                let current = current.label();
                view! { <tr><th scope="row">{id}</th><td>{configured}</td><td>{current}</td></tr> }
            }).collect_view();
            view! {
                <div class="table-scroll">
                    <table aria-label="已保存设置与当前模块状态的差异">
                        <thead><tr><th scope="col">"模块"</th><th scope="col">"已保存设置"</th>
                            <th scope="col">"当前进程状态"</th></tr></thead>
                        <tbody>{rows}</tbody>
                    </table>
                </div>
            }
            .into_any()
        }
        Err(_) => status("暂时无法对照模块状态，请重新读取。").into_any(),
    };
    view! {
        <section id="runtime-settings-module-comparison" aria-labelledby="runtime-settings-module-heading">
            <h3 id="runtime-settings-module-heading">"模块状态对照"</h3>
            {body}
        </section>
    }
}

fn details(settings: &RuntimeSettings) -> impl IntoView + use<> {
    let default_effects = RuntimeEffects::default();
    let effects = settings.effects.as_ref().unwrap_or(&default_effects);
    let persist = if settings.disable_log_persist {
        "已停用"
    } else {
        "已启用"
    };
    let rows = [
        ("管理 HTTP 监听", listener_label(&settings.listen, "默认（:16680）").to_owned(), access_effect(&effects.listen)),
        ("管理 HTTPS 监听", listener_label(&settings.https_listen, "未配置").to_owned(), access_effect(&effects.https_listen)),
        ("仅允许内网访问", access_switch_label(&settings.lan_only).to_owned(), access_effect(&effects.lan_only)),
        ("强制 HTTPS", access_switch_label(&settings.force_https).to_owned(), access_effect(&effects.force_https)),
        ("日志级别", settings.log_level.label().to_owned(), effects.log_level),
        ("内存日志条数", configured_limit(settings.log_lines, "行"), effects.log_lines),
        ("单个日志文件上限", configured_limit(settings.log_file_mb, "MiB"), effects.log_file_mb),
        ("访问日志保留期", configured_limit(settings.access_log_days, "天"), effects.access_log_days),
        ("访问日志容量上限", configured_limit(settings.access_log_mb, "MiB"), effects.access_log_mb),
        ("日志持久化", persist.to_owned(), effects.disable_log_persist),
        ("保存确认超时", confirmation_label(settings.confirm_timeout), effects.confirm_timeout),
        ("服务端语言配置", language_label(&settings.language).to_owned(), effects.language),
        ("界面语言偏好", language_label(&settings.ui_language).to_owned(), effects.ui_language),
    ]
    .into_iter()
    .map(|(parameter, configured, effect)| {
        view! {
            <tr><th scope="row">{parameter}</th><td>{configured}</td><td>{effect_label(effect)}</td></tr>
        }
    })
    .collect_view();
    let restart = restart_label(settings.restart_required);
    view! {
        <div class="table-scroll">
            <table aria-label="运行参数与生效规则">
                <thead><tr><th scope="col">"参数"</th><th scope="col">"已保存值"</th>
                    <th scope="col">"变更生效规则"</th></tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
        <dl class="system-details">
            <dt>"监听与模块设置"</dt><dd>{restart}</dd>
        </dl>
    }
}

fn status(message: &'static str) -> impl IntoView {
    view! { <p class="help" role="status">{message}</p> }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn module(id: &str, status: ModuleStatus) -> Module {
        Module {
            id: id.into(),
            group: "fixture".into(),
            status,
        }
    }

    #[test]
    fn compares_saved_module_intent_to_the_current_process_in_both_directions() {
        let current = vec![
            module("portforward", ModuleStatus::Disabled),
            module("ddns", ModuleStatus::Enabled),
            module("webservice", ModuleStatus::Absent),
            module("nettools", ModuleStatus::Enabled),
            module("cron", ModuleStatus::Disabled),
        ];
        let saved = ["ddns".into(), "webservice".into(), "cron".into()];
        let differences = module_differences(&saved, current).unwrap();
        assert!(
            differences
                == [
                    (String::from("ddns"), ModuleStatus::Enabled),
                    (String::from("portforward"), ModuleStatus::Disabled),
                ]
        );

        let differences = module_differences(&[], vec![module("ddns", ModuleStatus::Enabled)]);
        assert!(differences.unwrap().is_empty());
    }

    #[test]
    fn module_comparison_rejects_unreliable_snapshots() {
        let enabled = module("ddns", ModuleStatus::Enabled);
        let malformed = [
            Vec::new(),
            vec![enabled.clone(), enabled.clone()],
            vec![module("ddns", ModuleStatus::Unknown)],
            vec![module("/private/path", ModuleStatus::Enabled)],
            vec![enabled.clone(); MAX_MODULES + 1],
        ];
        for current in malformed {
            assert!(matches!(
                module_differences(&[], current),
                Err(Error::BadResponse)
            ));
        }
        assert!(matches!(
            module_differences(&["unreported".into()], vec![enabled]),
            Err(Error::BadResponse)
        ));
    }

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

        assert_eq!(
            listener_label(&parsed.listen, "默认（:16680）"),
            "192.0.2.1:16680"
        );
        assert_eq!(listener_label(&parsed.https_listen, "未配置"), "未提供");
        assert_eq!(access_switch_label(&parsed.lan_only), "未提供");
        assert_eq!(access_switch_label(&parsed.force_https), "未提供");
        assert!(matches!(parsed.disabled_modules, SavedValue::Missing));
        assert_eq!(parsed.log_level.label(), "默认");
        assert_eq!(configured_limit(parsed.log_lines, "行"), "默认");
        assert_eq!(configured_limit(parsed.log_file_mb, "MiB"), "3 MiB");
        assert_eq!(configured_limit(parsed.access_log_days, "天"), "9 天");
        assert_eq!(configured_limit(parsed.access_log_mb, "MiB"), "20 MiB");
        assert!(parsed.disable_log_persist);
        assert_eq!(confirmation_label(parsed.confirm_timeout), "已停用");
        assert_eq!(confirmation_label(0), "默认");
        assert_eq!(confirmation_label(91), "91 秒");
        assert_eq!(language_label(&parsed.language), "未设置");
        assert_eq!(language_label(&parsed.ui_language), "未设置");
        assert_eq!(restart_label(parsed.restart_required), "未提供状态");
        assert!(parsed.effects.is_none());
    }

    #[test]
    fn saved_management_parameters_distinguish_explicit_empty_missing_and_invalid_values() {
        let mut response = serde_json::json!({
            "listen":"","httpsListen":"","lanOnly":true,"forceHTTPS":false,"disabledModules":["ddns"],
            "logLevel":"info","logLines":0,"logFileMB":0,"accessLogDays":0,"accessLogMB":0,
            "disableLogPersist":false,"confirmTimeout":0,
            "effects":{"listen":"needsRestart","httpsListen":"needsRestart",
                "lanOnly":"needsConfirm","forceHTTPS":"needsConfirm"},
        });
        let parsed: RuntimeSettings = serde_json::from_value(response.clone()).unwrap();
        assert_eq!(
            listener_label(&parsed.listen, "默认（:16680）"),
            "默认（:16680）"
        );
        assert_eq!(listener_label(&parsed.https_listen, "未配置"), "未配置");
        assert_eq!(access_switch_label(&parsed.lan_only), "已启用");
        assert_eq!(access_switch_label(&parsed.force_https), "已停用");
        assert!(matches!(&parsed.disabled_modules, SavedValue::Value(ids) if ids == &["ddns"]));
        let effects = parsed.effects.unwrap();
        assert_eq!(effect_label(access_effect(&effects.listen)), "需要重启");
        assert_eq!(
            effect_label(access_effect(&effects.https_listen)),
            "需要重启"
        );
        assert_eq!(effect_label(access_effect(&effects.lan_only)), "需要确认");
        assert_eq!(
            effect_label(access_effect(&effects.force_https)),
            "需要确认"
        );

        response["listen"] = serde_json::json!({"unexpected":true});
        response["httpsListen"] = serde_json::Value::Null;
        response["lanOnly"] = serde_json::json!("true");
        response["forceHTTPS"] = serde_json::Value::Null;
        response["effects"]["forceHTTPS"] = serde_json::json!(false);
        response["effects"]
            .as_object_mut()
            .unwrap()
            .remove("lanOnly");
        let parsed: RuntimeSettings = serde_json::from_value(response).unwrap();
        assert_eq!(listener_label(&parsed.listen, "默认（:16680）"), "无效配置");
        assert_eq!(listener_label(&parsed.https_listen, "未配置"), "无效配置");
        assert_eq!(access_switch_label(&parsed.lan_only), "无效配置");
        assert_eq!(access_switch_label(&parsed.force_https), "无效配置");
        let effects = parsed.effects.unwrap();
        assert_eq!(
            effect_label(access_effect(&effects.force_https)),
            "未识别规则"
        );
        assert_eq!(effect_label(access_effect(&effects.lan_only)), "未提供规则");
    }

    #[test]
    fn listener_labels_expose_only_bounded_socket_address_syntax() {
        for value in [":0", ":16680", "192.0.2.1:443", "[2001:db8::1]:443"] {
            assert_eq!(listener_label(&SavedValue::Value(value.into()), ""), value);
        }
        for value in [
            "https://fixture.invalid:443",
            "fixture.invalid:443",
            "192.0.2.1",
            " 192.0.2.1:443",
            ":+443",
            ":65536",
            "[2001:db8::1]",
            "[2001:db8::1]:443/path",
            "192.0.2.1:443\n",
        ] {
            assert_eq!(
                listener_label(&SavedValue::Value(value.into()), ""),
                "无效配置"
            );
        }
        let excessive = format!(":{}", "0".repeat(65));
        assert_eq!(
            listener_label(&SavedValue::Value(excessive), ""),
            "无效配置"
        );
    }

    #[test]
    fn projects_configured_language_preferences_and_restart_status() {
        let mut response = serde_json::json!({
            "logLevel":"info", "logLines":0,"logFileMB":0,"accessLogDays":0,"accessLogMB":0,
            "disableLogPersist":false,"confirmTimeout":0, "language":"zh-TW", "uiLanguage":"en",
            "restartRequired":true,"effects":{"language":"immediate"},
        });
        let parsed: RuntimeSettings = serde_json::from_value(response.clone()).unwrap();
        assert_eq!(language_label(&parsed.language), "zh-TW");
        assert_eq!(language_label(&parsed.ui_language), "en");
        assert_eq!(restart_label(parsed.restart_required), "有变更待重启");
        assert_eq!(effect_label(parsed.effects.unwrap().language), "即时");

        response["restartRequired"] = serde_json::json!(false);
        response["language"] = serde_json::json!("/private/fixture");
        let parsed: RuntimeSettings = serde_json::from_value(response).unwrap();
        assert_eq!(language_label(&parsed.language), "未识别");
        assert_eq!(restart_label(parsed.restart_required), "无待重启变更");
    }

    #[test]
    fn reads_only_known_rule_fields_using_the_persisted_names() {
        let effects: RuntimeEffects = serde_json::from_str(
            r#"{"logLevel":"immediate","logFileMB":"needsRestart","accessLogMB":"bootOnly",
                "language":"needsConfirm","uiLanguage":"future-private-value",
                "confirmTimeout":null,"upstreamCaFile":"/private/fixture"}"#,
        )
        .unwrap();
        assert_eq!(effect_label(effects.log_level), "即时");
        assert_eq!(effect_label(effects.log_file_mb), "需要重启");
        assert_eq!(effect_label(effects.access_log_mb), "仅启动时读取");
        assert_eq!(effect_label(effects.language), "需要确认");
        assert_eq!(effect_label(effects.ui_language), "未识别规则");
        assert_eq!(effect_label(effects.confirm_timeout), "未提供规则");
        assert_eq!(effect_label(effects.log_lines), "未提供规则");
    }
}
