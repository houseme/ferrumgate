//! 访问控制（WP-26）：订阅 IP 列表、GeoIP 数据库与分享链接的管理
//! 界面。数据来自 `/api/webservice/iplists*`、`/api/webservice/geoip*`
//! 与 `/api/webservice/share-links*`；动作后重新读取整页。
use leptos::prelude::*;
use serde::{Deserialize, Serialize};
use wasm_bindgen_futures::spawn_local;

use crate::api::{self, Error};

const LISTS_PATH: &str = "api/webservice/iplists";
const SHARES_PATH: &str = "api/webservice/share-links";
const GEOIP_PATH: &str = "api/webservice/geoip";

/// 单段安全路径键（web_view 的同一约定）。
fn safe_segment(key: &str) -> Option<&str> {
    (!key.is_empty()
        && key.len() <= 64
        && key != "."
        && key != ".."
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')))
    .then_some(key)
}

fn list_path(key: &str) -> Option<String> {
    Some(format!("{LISTS_PATH}/{}", safe_segment(key)?))
}

fn list_enable_path(key: &str) -> Option<String> {
    Some(format!("{}/enable", list_path(key)?))
}

fn list_refresh_path(key: &str) -> Option<String> {
    Some(format!("{}/refresh", list_path(key)?))
}

fn share_path(key: &str) -> Option<String> {
    Some(format!("{SHARES_PATH}/{}", safe_segment(key)?))
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
struct IpList {
    key: String,
    name: String,
    enable: bool,
    url: String,
    refresh_hours: u32,
    remark: String,
}

impl Default for IpList {
    fn default() -> Self {
        Self {
            key: String::new(),
            name: String::new(),
            enable: false,
            url: String::new(),
            refresh_hours: 24,
            remark: String::new(),
        }
    }
}

#[derive(Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct ShareLink {
    key: String,
    name: String,
    token: String,
    max_uses: u32,
    path_prefix: String,
}

impl ShareLink {
    fn uses_text(&self) -> String {
        if self.max_uses == 0 {
            "不限".to_owned()
        } else {
            self.max_uses.to_string()
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GeoIpStatus {
    present: bool,
    bytes: Option<u64>,
    #[serde(default)]
    modified_at: Option<u64>,
}

impl GeoIpStatus {
    fn summary(&self) -> String {
        if !self.present {
            return "未导入数据库".to_owned();
        }
        let mut parts = vec![format!("已导入（{} KiB）", self.bytes.unwrap_or(0) / 1024)];
        if let Some(modified) = self.modified_at {
            parts.push(format!("更新于 {modified}"));
        }
        parts.join(" · ")
    }
}

/// 一次改动的反馈（成功或失败文本）。`RwSignal` 是 Copy 的，克隆
/// 语义即复制句柄。
#[derive(Clone, Copy)]
struct Feedback(RwSignal<Option<&'static str>>);


impl Feedback {
    fn new() -> Self {
        Self(RwSignal::new(None))
    }

    fn set(&self, text: &'static str) {
        self.0.set(Some(text));
    }
}

/// 视图组件沿用各视图的大驼峰命名约定。
#[allow(non_snake_case)]
pub fn AccessView() -> impl IntoView + use<> {
    let reload = RwSignal::new(0u32);
    let lists_feedback = Feedback::new();
    let geoip_feedback = Feedback::new();
    let shares_feedback = Feedback::new();

    view! {
        <section class="overview configuration-view access-view" aria-busy=move || {
            lists_feedback.0.get().is_none()
        }.to_string()>
            <div class="overview-heading">
                <h1>"访问控制"</h1>
            </div>
            {lists_section(reload, lists_feedback)}
            {geoip_section(reload, geoip_feedback)}
            {shares_section(reload, shares_feedback)}
        </section>
    }
}

fn lists_section(reload: RwSignal<u32>, feedback: Feedback) -> impl IntoView + use<> {
    let lists = Action::new_local(move |_: &()| async move {
        api::get::<Vec<IpList>>(LISTS_PATH).await
    });
    Effect::new(move |_| {
        reload.track();
        if !lists.pending().get_untracked() {
            lists.dispatch(());
        }
    });

    // 新建表单的受控输入。
    let (new_key, set_new_key) = signal(String::new());
    let (new_name, set_new_name) = signal(String::new());
    let (new_url, set_new_url) = signal(String::new());
    let (new_hours, set_new_hours) = signal(String::from("24"));

    let create = Action::new_local(move |_: &()| {
        let payload = IpList {
            key: new_key.get_untracked(),
            name: new_name.get_untracked(),
            enable: true,
            url: new_url.get_untracked(),
            refresh_hours: new_hours.get_untracked().parse().unwrap_or(24),
            remark: String::new(),
        };
        let key = payload.key.clone();
        async move {
            if safe_segment(&key).is_none() {
                feedback.set("键只能包含字母、数字、-、_ 和点");
                return;
            }
            if payload.url.is_empty() {
                feedback.set("订阅地址不能为空");
                return;
            }
            let result = api::post::<serde_json::Value>(
                &format!("{LISTS_PATH}"), &payload,
            ).await;
            match result {
                Ok(_) => {
                    feedback.set("订阅列表已创建");
                    set_new_key.set(String::new());
                    set_new_name.set(String::new());
                    set_new_url.set(String::new());
                    reload.set(reload.get_untracked().wrapping_add(1));
                }
                Err(error) => feedback.set(notice(&error)),
            }
        }
    });

    view! {
        <section class="module-panel configuration-panel">
            <h2>"订阅 IP 列表"</h2>
            <p class="help">"黑白名单引用的订阅列表；刷新立即下载并生效，失败保留上一次列表。"</p>
            {move || {
                if lists.pending().get() {
                    return message("正在读取订阅列表…").into_any();
                }
                lists.value().with(|result| match result.as_ref() {
                    None => ().into_any(),
                    Some(Err(error)) => message(notice(error)).into_any(),
                    Some(Ok(entries)) if entries.is_empty() => {
                        message("尚无订阅列表。").into_any()
                    }
                    Some(Ok(entries)) => {
                        let rows = entries.iter().map(|entry| {
                            list_row(
                                reload,
                                feedback,
                                entry.key.clone(),
                                entry.enable,
                                entry.name.clone(),
                                entry.url.clone(),
                            )
                        }).collect_view();
                        view! {
                            <table>
                                <thead>
                                    <tr><th scope="col">"键"</th><th scope="col">"名称"</th>
                                    <th scope="col">"地址"</th><th scope="col">"动作"</th></tr>
                                </thead>
                                <tbody>{rows}</tbody>
                            </table>
                        }.into_any()
                    }
                })
            }}
            {move || feedback.0.get().map(|text| message(text).into_any())}
            <form class="inline-form" on:submit=move |event| {
                event.prevent_default();
                create.dispatch(());
            }>
                <label>"键"
                    <input name="key" required maxlength="64"
                        value=move || new_key.get()
                        on:input=move |event| set_new_key.set(event_target_value(&event))/>
                </label>
                <label>"名称"
                    <input name="name" maxlength="64"
                        value=move || new_name.get()
                        on:input=move |event| set_new_name.set(event_target_value(&event))/>
                </label>
                <label>"订阅地址"
                    <input name="url" type="url" required
                        placeholder="https://feeds.example.com/list"
                        value=move || new_url.get()
                        on:input=move |event| set_new_url.set(event_target_value(&event))/>
                </label>
                <label>"刷新间隔（小时）"
                    <input name="refreshHours" type="number" min="1" max="720"
                        value=move || new_hours.get()
                        on:input=move |event| set_new_hours.set(event_target_value(&event))/>
                </label>
                <button type="submit" disabled=move || create.pending().get()>"创建订阅列表"</button>
            </form>
        </section>
    }
}

fn list_row(
    reload: RwSignal<u32>,
    feedback: Feedback,
    key: String,
    enable: bool,
    name: String,
    url: String,
) -> impl IntoView + use<> {
    let feedback_toggle = feedback.clone();
    let feedback_refresh = feedback.clone();
    let feedback_remove = feedback.clone();
    let reload_toggle = reload;
    let reload_refresh = reload;
    let reload_remove = reload;
    let key_toggle = key.to_owned();
    let key_refresh = key.to_owned();
    let key_remove = key.to_owned();
    view! {
        <tr>
            <th scope="row">{key}</th>
            <td>{name}</td>
            <td>{url}</td>
            <td>
                <button type="button" class="quiet"
                    disabled=move || !enable
                    on:click=move |_| {
                        let Some(path) = list_enable_path(&key_toggle) else { return };
                        let reload = reload_toggle;
                        let feedback = feedback_toggle.clone();
                        spawn_local(async move {
                            let payload = serde_json::json!({ "enable": true });
                            match api::put::<serde_json::Value>(&path, &payload).await {
                                Ok(_) => {
                                    feedback.set("已启用");
                                    reload.set(reload.get_untracked().wrapping_add(1));
                                }
                                Err(error) => feedback.set(notice(&error)),
                            }
                        });
                    }>
                    "启用"
                </button>
                <button type="button" class="quiet"
                    disabled=move || !enable
                    on:click=move |_| {
                        let Some(path) = list_refresh_path(&key_refresh) else { return };
                        let reload = reload_refresh;
                        let feedback = feedback_refresh.clone();
                        spawn_local(async move {
                            match api::post::<serde_json::Value>(
                                &path,
                                &serde_json::json!({}),
                            ).await {
                                Ok(_) => {
                                    feedback.set("刷新完成");
                                    reload.set(reload.get_untracked().wrapping_add(1));
                                }
                                Err(error) => feedback.set(notice(&error)),
                            }
                        });
                    }>
                    "刷新"
                </button>
                <button type="button" class="quiet"
                    on:click=move |_| {
                        let Some(path) = list_path(&key_remove) else { return };
                        let reload = reload_remove;
                        let feedback = feedback_remove.clone();
                        spawn_local(async move {
                            match api::delete::<serde_json::Value>(&path).await {
                                Ok(_) => {
                                    feedback.set("已删除");
                                    reload.set(reload.get_untracked().wrapping_add(1));
                                }
                                Err(error) => feedback.set(notice(&error)),
                            }
                        });
                    }>
                    "删除"
                </button>
            </td>
        </tr>
    }
}

fn geoip_section(reload: RwSignal<u32>, feedback: Feedback) -> impl IntoView + use<> {
    let status = Action::new_local(move |_: &()| async move {
        api::get::<GeoIpStatus>(GEOIP_PATH).await
    });
    Effect::new(move |_| {
        reload.track();
        if !status.pending().get_untracked() {
            status.dispatch(());
        }
    });
    let (download_url, set_download_url) = signal(String::new());
    let download = Action::new_local(move |_: &()| {
        let url = download_url.get_untracked();
        async move {
            if !url.starts_with("https://") {
                feedback.set("下载地址必须是 https URL");
                return;
            }
            let payload = serde_json::json!({ "url": url });
            match api::post::<serde_json::Value>(
                &format!("{GEOIP_PATH}/download"), &payload,
            ).await {
                Ok(_) => {
                    feedback.set("数据库已导入");
                    set_download_url.set(String::new());
                    reload.set(reload.get_untracked().wrapping_add(1));
                }
                Err(error) => feedback.set(notice(&error)),
            }
        }
    });
    let feedback_remove = feedback.clone();
    let reload_remove = reload;
    view! {
        <section class="module-panel configuration-panel">
            <h2>"GeoIP 数据库"</h2>
            <p class="help">"国家过滤的本地数据库；按 URL 下载导入，导入失败保留旧库。"</p>
            {move || {
                if status.pending().get() {
                    return message("正在读取 GeoIP 状态…").into_any();
                }
                status.value().with(|result| match result.as_ref() {
                    None => ().into_any(),
                    Some(Err(error)) => message(notice(error)).into_any(),
                    Some(Ok(state)) => message_text(&state.summary()).into_any(),
                })
            }}
            {move || feedback.0.get().map(|text| message(text).into_any())}
            <form class="inline-form" on:submit=move |event| {
                event.prevent_default();
                download.dispatch(());
            }>
                <label>"下载地址"
                    <input name="url" type="url" required
                        placeholder="https://example.com/GeoLite2-Country.mmdb"
                        value=move || download_url.get()
                        on:input=move |event| set_download_url.set(event_target_value(&event))/>
                </label>
                <button type="submit" disabled=move || download.pending().get()>
                    "下载导入"
                </button>
            </form>
            <button type="button" class="quiet"
                on:click=move |_| {
                    let reload = reload_remove;
                    let feedback = feedback_remove.clone();
                    spawn_local(async move {
                        match api::delete::<serde_json::Value>(GEOIP_PATH).await {
                            Ok(_) => {
                                feedback.set("数据库已删除");
                                reload.set(reload.get_untracked().wrapping_add(1));
                            }
                            Err(error) => feedback.set(notice(&error)),
                        }
                    });
                }>
                "删除数据库"
            </button>
        </section>
    }
}

fn shares_section(reload: RwSignal<u32>, feedback: Feedback) -> impl IntoView + use<> {
    let shares = Action::new_local(move |_: &()| async move {
        api::get::<Vec<ShareLink>>(SHARES_PATH).await
    });
    Effect::new(move |_| {
        reload.track();
        if !shares.pending().get_untracked() {
            shares.dispatch(());
        }
    });
    let (new_name, set_new_name) = signal(String::new());
    let (new_prefix, set_new_prefix) = signal(String::new());
    let (new_uses, set_new_uses) = signal(String::from("0"));
    let create = Action::new_local(move |_: &()| {
        let payload = serde_json::json!({
            "name": new_name.get_untracked(),
            "pathPrefix": new_prefix.get_untracked(),
            "maxUses": new_uses.get_untracked().parse::<u32>().unwrap_or(0),
        });
        async move {
            match api::post::<serde_json::Value>(SHARES_PATH, &payload).await {
                Ok(_) => {
                    feedback.set("分享链接已创建");
                    set_new_name.set(String::new());
                    set_new_prefix.set(String::new());
                    reload.set(reload.get_untracked().wrapping_add(1));
                }
                Err(error) => feedback.set(notice(&error)),
            }
        }
    });
    view! {
        <section class="module-panel configuration-panel">
            <h2>"分享链接"</h2>
            <p class="help">"临时免登录链接（站点首个启用站点）；访问者打开 域名+前缀?_gs=令牌 即可免登录进入前缀范围。"</p>
            {move || {
                if shares.pending().get() {
                    return message("正在读取分享链接…").into_any();
                }
                shares.value().with(|result| match result.as_ref() {
                    None => ().into_any(),
                    Some(Err(error)) => message(notice(error)).into_any(),
                    Some(Ok(entries)) if entries.is_empty() => {
                        message("尚无分享链接。").into_any()
                    }
                    Some(Ok(entries)) => {
                        let rows = entries.iter().map(|entry| {
                            share_row(
                                reload,
                                feedback,
                                entry.key.clone(),
                                entry.name.clone(),
                                entry.uses_text(),
                                entry.path_prefix.clone(),
                                entry.token.clone(),
                            )
                        }).collect_view();
                        view! {
                            <table>
                                <thead>
                                    <tr><th scope="col">"键"</th><th scope="col">"名称"</th>
                                    <th scope="col">"次数上限"</th><th scope="col">"路径前缀"</th>
                                    <th scope="col">"动作"</th></tr>
                                </thead>
                                <tbody>{rows}</tbody>
                            </table>
                        }.into_any()
                    }
                })
            }}
            {move || feedback.0.get().map(|text| message(text).into_any())}
            <form class="inline-form" on:submit=move |event| {
                event.prevent_default();
                create.dispatch(());
            }>
                <label>"名称"
                    <input name="name" maxlength="64"
                        value=move || new_name.get()
                        on:input=move |event| set_new_name.set(event_target_value(&event))/>
                </label>
                <label>"路径前缀"
                    <input name="pathPrefix" placeholder="/docs"
                        value=move || new_prefix.get()
                        on:input=move |event| set_new_prefix.set(event_target_value(&event))/>
                </label>
                <label>"次数上限（0 = 不限）"
                    <input name="maxUses" type="number" min="0"
                        value=move || new_uses.get()
                        on:input=move |event| set_new_uses.set(event_target_value(&event))/>
                </label>
                <button type="submit" disabled=move || create.pending().get()>"创建分享链接"</button>
            </form>
        </section>
    }
}

fn share_row(
    reload: RwSignal<u32>,
    feedback: Feedback,
    key: String,
    name: String,
    uses: String,
    prefix: String,
    token: String,
) -> impl IntoView + use<> {
    let feedback_remove = feedback.clone();
    let reload_remove = reload;
    let key_remove = key.to_owned();
    let share_url = (!token.is_empty())
        .then(|| format!("https://<站点域名>{}?_gs={token}", prefix));
    view! {
        <tr>
            <th scope="row">{key}</th>
            <td>{name}</td>
            <td>{uses}</td>
            <td>{prefix}</td>
            <td>
                {share_url.map(|url| view! {
                    <code class="help">{url}</code>
                })}
                <button type="button" class="quiet"
                    on:click=move |_| {
                        let Some(path) = share_path(&key_remove) else { return };
                        let reload = reload_remove;
                        let feedback = feedback_remove.clone();
                        spawn_local(async move {
                            match api::delete::<serde_json::Value>(&path).await {
                                Ok(_) => {
                                    feedback.set("已删除");
                                    reload.set(reload.get_untracked().wrapping_add(1));
                                }
                                Err(error) => feedback.set(notice(&error)),
                            }
                        });
                    }>
                    "删除"
                </button>
            </td>
        </tr>
    }
}

fn message(text: &'static str) -> impl IntoView {
    view! { <p class="help">{text}</p> }
}

fn message_text(text: &str) -> impl IntoView {
    let owned = text.to_owned();
    view! { <p class="help">{owned}</p> }
}

fn notice(error: &Error) -> &'static str {
    match error {
        Error::Connection => "无法连接管理服务",
        Error::TotpRequired => "需要两步验证",
        Error::Http(status) if *status == 404 => "条目不存在（配置可能已变更）",
        Error::Http(status) if *status == 403 => "权限不足",
        Error::Http(status) if *status == 409 => "键已存在",
        Error::Http(status) if *status == 413 => "文件超出大小上限",
        Error::Http(_) => "管理服务返回错误",
        Error::BadResponse => "管理服务响应无法解析",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_paths_accept_only_safe_keys() {
        assert_eq!(list_path("feeds"), Some("api/webservice/iplists/feeds".into()));
        assert_eq!(
            list_refresh_path("feeds"),
            Some("api/webservice/iplists/feeds/refresh".into())
        );
        assert_eq!(
            list_enable_path("feeds"),
            Some("api/webservice/iplists/feeds/enable".into())
        );
        for invalid in ["", "x/y", "..", ".", "x?y", "x#y", "键", "a b"] {
            assert_eq!(list_path(invalid), None, "{invalid} must be rejected");
        }
        assert_eq!(list_path(&"x".repeat(65)), None);
    }

    #[test]
    fn share_paths_accept_only_safe_keys() {
        assert_eq!(
            share_path("link-1"),
            Some("api/webservice/share-links/link-1".into())
        );
        assert_eq!(share_path("x/y"), None);
    }

    #[test]
    fn share_links_render_uses_and_defaults() {
        let link: ShareLink =
            serde_json::from_str(r#"{"key":"l","name":"docs","maxUses":3,"pathPrefix":"/docs"}"#)
                .expect("parse");
        assert_eq!(link.uses_text(), "3");
        let unlimited: ShareLink =
            serde_json::from_str(r#"{"key":"l","name":"docs","maxUses":0}"#).expect("parse");
        assert_eq!(unlimited.uses_text(), "不限");
    }

    #[test]
    fn geoip_status_summarizes_presence() {
        let absent: GeoIpStatus = serde_json::from_str(r#"{"present":false}"#).expect("parse");
        assert_eq!(absent.summary(), "未导入数据库");
        let present: GeoIpStatus =
            serde_json::from_str(r#"{"present":true,"bytes":2048}"#).expect("parse");
        assert!(present.summary().contains("2 KiB"), "{}", present.summary());
    }

    #[test]
    fn ip_lists_parse_the_api_shape() {
        let parsed: Vec<IpList> = serde_json::from_str(
            r#"[{"key":"feeds","name":"block","enable":true,"url":"https://f","refreshHours":24,"remark":""}]"#,
        )
        .expect("parse");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].key, "feeds");
        assert!(parsed[0].enable);
    }
}
