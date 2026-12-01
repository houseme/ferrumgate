use leptos::prelude::*;
use serde::Deserialize;

use crate::api::{self, Error};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CachedUpdate {
    current: String,
    latest: String,
    checked_at: Option<String>,
    failed_at: Option<String>,
    auto_check: Option<bool>,
    has_update: bool,
    comparable: bool,
    security: bool,
}

impl CachedUpdate {
    fn release_status(&self, latest: Option<&str>) -> &'static str {
        match (latest, self.comparable, self.has_update) {
            (Some(_), true, true) => "有可用更新",
            (Some(_), true, false) => "暂无更新",
            (Some(_), false, _) => "版本不可比较",
            (None, _, _) => "暂无发布信息",
        }
    }
}

fn check_status(checked: Option<&str>, failed: Option<&str>) -> &'static str {
    match (checked, failed) {
        (Some(_), Some(_)) => "检查失败，仍显示上次成功的结果",
        (None, Some(_)) => "发布检查失败",
        (Some(_), None) => "检查成功",
        (None, None) => "尚未检查",
    }
}

fn version_label(value: &str) -> Option<&str> {
    (!value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'+')))
    .then_some(value)
}

fn time_label(value: &str) -> Option<&str> {
    ((20..=35).contains(&value.len())
        && value.as_bytes()[10] == b'T'
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || b"-T:.+Z".contains(&byte)))
    .then_some(value)
}

#[component]
pub fn UpdateStateView() -> impl IntoView {
    let load = Action::new_local(|_: &()| api::get::<CachedUpdate>("api/system/update/state"));

    view! {
        <section id="update-state-panel" class="module-panel configuration-panel"
            aria-labelledby="update-state-heading" aria-busy=move || load.pending().get().to_string()>
            <div class="overview-heading">
                <h2 id="update-state-heading">"发布缓存"</h2>
                <button type="button" class="quiet" disabled=move || load.pending().get()
                    on:click=move |_| {
                        if !load.pending().get_untracked() {
                            load.dispatch(());
                        }
                    }>{move || if load.value().with(Option::is_some) {
                        "重新读取发布缓存"
                    } else {
                        "查看发布缓存"
                    }}</button>
            </div>
            {move || {
                if load.pending().get() {
                    return view! {
                        <p class="list-empty" role="status">"正在读取发布缓存…"</p>
                    }.into_any();
                }
                load.value().with(|value| match value.as_ref() {
                    None => ().into_any(),
                    Some(Ok(state)) => update_details(state).into_any(),
                    Some(Err(error)) => {
                        let notice = match error {
                            Error::Http(401) => "会话已失效，请重新登录。",
                            Error::Http(403) => "当前会话无权读取发布缓存。",
                            Error::Http(404) => "此实例未提供发布缓存接口。",
                            _ => error.notice(),
                        };
                        view! { <p class="list-empty" role="status">{notice}</p> }.into_any()
                    }
                })
            }}
        </section>
    }
}

fn update_details(state: &CachedUpdate) -> impl IntoView + use<> {
    let current = version_label(&state.current).unwrap_or("未知").to_owned();
    let latest = version_label(&state.latest);
    let status = state.release_status(latest);
    let latest = latest.map(str::to_owned);
    let checked = state.checked_at.as_deref().and_then(time_label);
    let failed = state.failed_at.as_deref().and_then(time_label);
    let check = check_status(checked, failed);
    let checked = checked.map(str::to_owned);
    let failed = failed.map(str::to_owned);
    let auto_check = match state.auto_check {
        Some(true) => "已启用",
        Some(false) => "已停用",
        None => "未报告",
    };
    let security = state.security;

    view! {
        <dl class="metrics system-details">
            <div><dt>"当前版本"</dt><dd>{current}</dd></div>
            <div><dt>"最近检查结果"</dt><dd>{check}</dd></div>
            <div><dt>"自动检查策略"</dt><dd>{auto_check}</dd></div>
            <div><dt>"缓存版本比对"</dt><dd>{status}</dd></div>
            {latest.map(|latest| view! { <div><dt>"缓存发布版本"</dt><dd>{latest}</dd></div> })}
            {checked.map(|checked| {
                let time = checked.clone();
                view! { <div><dt>"上次成功检查"</dt><dd><time datetime=time>{checked}</time></dd></div> }
            })}
            {failed.map(|failed| {
                let time = failed.clone();
                view! { <div><dt>"检查失败记录"</dt><dd><time datetime=time>{failed}</time></dd></div> }
            })}
            {security.then(|| view! { <div><dt>"安全公告"</dt><dd>"有适用记录"</dd></div> })}
        </dl>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separates_retained_versions_from_the_latest_check_result() {
        let mut state = serde_json::from_value::<CachedUpdate>(serde_json::json!({
            "current": "0.1.0", "latest": "", "hasUpdate": false,
            "comparable": false, "security": false,
        }))
        .unwrap();
        assert_eq!(state.release_status(None), "暂无发布信息");
        assert_eq!(check_status(None, None), "尚未检查");
        assert!(state.auto_check.is_none());
        state.failed_at = Some("2026-11-25T04:05:06Z".into());
        assert_eq!(
            check_status(None, state.failed_at.as_deref()),
            "发布检查失败"
        );
        state.checked_at = Some("2026-11-25T01:02:03Z".into());
        state.latest = "v0.1.0".into();
        state.comparable = true;
        assert_eq!(
            state.release_status(version_label(&state.latest)),
            "暂无更新"
        );
        state.latest = "v9.8.7".into();
        state.has_update = true;
        assert_eq!(
            state.release_status(version_label(&state.latest)),
            "有可用更新"
        );
        assert_eq!(
            check_status(state.checked_at.as_deref(), state.failed_at.as_deref()),
            "检查失败，仍显示上次成功的结果"
        );
        assert_eq!(check_status(state.checked_at.as_deref(), None), "检查成功");
    }

    #[test]
    fn display_labels_are_bounded_and_cannot_include_release_urls() {
        assert_eq!(version_label("v0.2.0-rc.1+meta"), Some("v0.2.0-rc.1+meta"));
        assert!(version_label("").is_none());
        assert!(version_label(&"a".repeat(129)).is_none());
        assert!(version_label("https://example.invalid/release").is_none());
        assert!(time_label("2026-11-25T01:02:03.123456789+05:45").is_some());
        assert!(time_label("2026-11-25T01:02:03Z/#private").is_none());
    }
}
