use leptos::prelude::*;
use serde::Deserialize;

use crate::api::{self, Error};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StorageUsage {
    total_bytes: u64,
    categories: Vec<CategoryUsage>,
    filesystem: Option<FilesystemUsage>,
    log_dir: Option<LogUsage>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FilesystemUsage {
    total_bytes: u64,
    available_bytes: u64,
}

#[derive(Deserialize)]
struct LogUsage {
    bytes: u64,
}

#[derive(Deserialize)]
struct CategoryUsage {
    key: Category,
    bytes: u64,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Category {
    History,
    Logs,
    Visitors,
    Guard,
    Notify,
    Bin,
    Compose,
    Iplists,
    Geoip,
    Filebrowser,
    Backup,
    Certs,
    Other,
    #[serde(other)]
    Unknown,
}

const CATEGORIES: [(Category, &str); 13] = [
    (Category::History, "配置历史"),
    (Category::Logs, "运行日志"),
    (Category::Visitors, "访客审计"),
    (Category::Guard, "防护数据"),
    (Category::Notify, "通知数据"),
    (Category::Bin, "托管程序"),
    (Category::Compose, "Compose 项目"),
    (Category::Iplists, "IP 列表"),
    (Category::Geoip, "GeoIP 数据"),
    (Category::Filebrowser, "文件管理数据"),
    (Category::Backup, "配置备份"),
    (Category::Certs, "证书"),
    (Category::Other, "其他"),
];

impl StorageUsage {
    fn visible_categories(&self) -> impl Iterator<Item = (&'static str, u64)> + '_ {
        CATEGORIES.into_iter().filter_map(|(key, label)| {
            let usage = self.categories.iter().find(|usage| usage.key == key)?;
            Some((label, usage.bytes))
        })
    }
}

#[component]
pub fn StorageView() -> impl IntoView {
    let scan = Action::new_local(|_: &()| api::get::<StorageUsage>("api/system/storage"));
    let requested = RwSignal::new(false);

    view! {
        <section class="module-panel configuration-panel" aria-labelledby="storage-usage-heading"
            aria-busy=move || scan.pending().get().to_string()>
            <div class="overview-heading">
                <h2 id="storage-usage-heading">"存储占用"</h2>
                <button class="quiet" type="button" disabled=move || scan.pending().get()
                    on:click=move |_| {
                        if !scan.pending().get_untracked() {
                            requested.set(true);
                            scan.dispatch(());
                        }
                    }>{move || if requested.get() { "刷新存储占用" } else { "查看存储占用" }}</button>
            </div>
            {move || {
                if !requested.get() {
                    return ().into_any();
                }
                if scan.pending().get() {
                    return view! {
                        <p class="list-empty" role="status">"正在统计存储占用…"</p>
                    }.into_any();
                }
                scan.value().with(|result| match result.as_ref() {
                    None => ().into_any(),
                    Some(Err(error)) => view! {
                        <p class="list-empty" role="status">{scan_notice(error)}</p>
                    }.into_any(),
                    Some(Ok(usage)) => storage_details(usage).into_any(),
                })
            }}
        </section>
    }
}

fn storage_details(usage: &StorageUsage) -> impl IntoView + use<> {
    let mut categories = usage.visible_categories().peekable();
    let has_categories = categories.peek().is_some();
    let rows = categories
        .map(|(label, bytes)| {
            view! { <tr><th scope="row">{label}</th><td>{bytes_label(bytes)}</td></tr> }
        })
        .collect_view();
    let filesystem = usage
        .filesystem
        .as_ref()
        .map(|filesystem| (filesystem.total_bytes, filesystem.available_bytes));
    let log_dir = usage.log_dir.as_ref().map(|usage| usage.bytes);
    view! {
        <dl class="metrics system-details">
            <div><dt>"配置目录大小"</dt><dd>{bytes_label(usage.total_bytes)}</dd></div>
            {filesystem.map(|(total, available)| view! {
                <div><dt>"文件系统总容量"</dt><dd>{bytes_label(total)}</dd></div>
                <div><dt>"文件系统可用空间"</dt><dd>{bytes_label(available)}</dd></div>
            })}
            {log_dir.map(|bytes| view! {
                <div><dt>"外部日志占用"</dt><dd>{bytes_label(bytes)}</dd></div>
            })}
        </dl>
        {filesystem.is_none().then(|| view! { <p class="help">"文件系统容量暂不可用。"</p> })}
        {if has_categories {
            view! {
                <div class="table-scroll">
                    <table aria-label="配置目录分类占用">
                        <thead><tr><th scope="col">"类别"</th><th scope="col">"大小"</th></tr></thead>
                        <tbody>{rows}</tbody>
                    </table>
                </div>
            }.into_any()
        } else {
            view! { <p class="list-empty" role="status">"暂无分类占用数据。"</p> }.into_any()
        }}
    }
}

fn bytes_label(bytes: u64) -> String {
    format!("{bytes} 字节")
}

fn scan_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(503) => "存储统计忙碌或超过扫描上限。",
        _ => error.notice(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_keeps_only_fixed_categories_and_separates_external_logs() {
        let usage: StorageUsage = serde_json::from_str(
            r#"{"totalBytes":65,"categories":[
                    {"key":"history","bytes":20},
                    {"key":"/private/credential-path","bytes":999},
                    {"key":"history","bytes":888},
                    {"key":"other","bytes":45}],
                "filesystem":{"totalBytes":1000,"availableBytes":654},
                "logDir":{"key":"logs","bytes":0,"path":"/private/logs"}}"#,
        )
        .unwrap();

        assert_eq!(usage.total_bytes, 65);
        assert_eq!(
            usage.visible_categories().collect::<Vec<_>>(),
            [("配置历史", 20), ("其他", 45)]
        );
        assert_eq!(usage.log_dir.unwrap().bytes, 0);
        assert_eq!(usage.filesystem.unwrap().available_bytes, 654);

        let empty: StorageUsage =
            serde_json::from_str(r#"{"totalBytes":0,"categories":[]}"#).unwrap();
        assert!(empty.visible_categories().next().is_none());
        assert!(empty.log_dir.is_none());
        assert!(empty.filesystem.is_none());
    }
}
