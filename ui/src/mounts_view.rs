use std::cmp::Ordering;

use leptos::prelude::*;
use serde::Deserialize;

use crate::{
    api::{self, Error},
    list::{DEFAULT_PAGE_SIZE, filter_sorted, paginate},
};

const MOUNTS_PATH: &str = "api/storage/mounts";

#[derive(Deserialize)]
struct MountList {
    mounts: Vec<Mount>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Mount {
    name: String,
    enable: bool,
    kind: Driver,
    read_only: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Driver {
    Local,
    Webdav,
    Smb,
    #[serde(other)]
    Unknown,
}

impl Driver {
    fn label(&self) -> &'static str {
        match self {
            Self::Local => "本地",
            Self::Webdav => "WebDAV",
            Self::Smb => "SMB",
            Self::Unknown => "未知",
        }
    }
}

impl Mount {
    fn labels(&self) -> [&'static str; 3] {
        [
            self.kind.label(),
            if self.enable {
                "已启用"
            } else {
                "已停用"
            },
            if self.read_only { "只读" } else { "读写" },
        ]
    }

    fn fields(&self) -> [&str; 4] {
        let [driver, enabled, policy] = self.labels();
        [&self.name, driver, enabled, policy]
    }
}

fn notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "存储挂载模块已停用，或当前会话无读取权限。",
        Error::Http(404) => "此实例未提供存储挂载接口。",
        _ => error.notice(),
    }
}

#[component]
pub fn MountsView() -> impl IntoView {
    let mounts = Action::new_local(|_: &()| async { api::get::<MountList>(MOUNTS_PATH).await });
    let query = RwSignal::new(String::new());
    let page = RwSignal::new(1_usize);
    mounts.dispatch(());

    view! {
        <section class="overview configuration-view" aria-labelledby="mounts-heading">
            <div class="overview-heading">
                <h1 id="mounts-heading">"存储挂载"</h1>
                <button type="button" class="quiet" disabled=move || mounts.pending().get()
                    on:click=move |_| {
                        if !mounts.pending().get_untracked() {
                            mounts.dispatch(());
                        }
                    }>"刷新挂载"</button>
            </div>
            <section class="module-panel configuration-panel" aria-label="挂载列表"
                aria-busy=move || if mounts.pending().get() { "true" } else { "false" }>
                <div class="list-toolbar">
                    <label for="mounts-filter">"筛选挂载"</label>
                    <input id="mounts-filter" type="search" maxlength="128"
                        on:input=move |event| {
                            query.set(event_target_value(&event));
                            page.set(1);
                        }/>
                </div>
                {move || {
                    if mounts.pending().get() {
                        return view! { <p class="list-empty" role="status">"正在读取挂载…"</p> }.into_any();
                    }
                    mounts.value().with(|value| match value.as_ref() {
                        None => view! { <p class="list-empty" role="status">"正在读取挂载…"</p> }.into_any(),
                        Some(Err(error)) => view! {
                            <p class="list-empty" role="status">{notice(error)}</p>
                        }.into_any(),
                        Some(Ok(list)) if list.mounts.is_empty() => view! {
                            <p class="list-empty" role="status">"暂无存储挂载。"</p>
                        }.into_any(),
                        Some(Ok(list)) => query.with(|query| mount_table(&list.mounts, query, page)),
                    })
                }}
            </section>
        </section>
    }
}

fn mount_table(mounts: &[Mount], query: &str, page: RwSignal<usize>) -> AnyView {
    let matched = filter_sorted(mounts, query, Mount::fields, |_, _| Ordering::Equal);
    if matched.is_empty() {
        return view! { <p class="list-empty" role="status">"没有匹配的挂载。"</p> }.into_any();
    }
    let window = paginate(&matched, page.get(), DEFAULT_PAGE_SIZE);
    let current = window.number;
    let count = window.count;
    let summary = format!("第 {current} / {count} 页，共 {} 项", matched.len());
    let rows = window
        .rows
        .iter()
        .map(|mount| {
            let [driver, enabled, policy] = mount.labels();
            let name = mount.name.clone();
            view! {
                <tr>
                    <th scope="row">{name}</th>
                    <td>{driver}</td><td>{enabled}</td><td>{policy}</td>
                </tr>
            }
        })
        .collect_view();

    view! {
        <div class="table-scroll">
            <table aria-label="存储挂载清单">
                <thead><tr>
                    <th scope="col">"名称"</th><th scope="col">"挂载类型"</th>
                    <th scope="col">"配置状态"</th><th scope="col">"挂载策略"</th>
                </tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
        <div class="list-pagination" aria-label="存储挂载分页">
            <span role="status">{summary}</span>
            <button type="button" class="quiet" disabled={current <= 1}
                on:click=move |_| page.set(current.saturating_sub(1))>"上一页"</button>
            <button type="button" class="quiet" disabled={current >= count}
                on:click=move |_| page.set(current.saturating_add(1))>"下一页"</button>
        </div>
    }
    .into_any()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_inventory_searches_only_the_displayed_configuration() {
        let list: MountList = serde_json::from_str(
            r#"{"mounts":[
                {"name":"档案","enable":true,"kind":"local","readOnly":true,
                    "path":"/private/source","remark":"private note"},
                {"name":"Remote","enable":false,"kind":"webdav","readOnly":false,
                    "username":"private account","password":"********"},
                {"name":"Future","enable":true,"kind":"unexpected label","readOnly":true}
            ]}"#,
        )
        .unwrap();
        assert_eq!(list.mounts[0].fields(), ["档案", "本地", "已启用", "只读"]);
        assert_eq!(
            list.mounts[1].fields(),
            ["Remote", "WebDAV", "已停用", "读写"]
        );
        assert_eq!(list.mounts[2].fields()[1], "未知");

        let matches =
            |query| filter_sorted(&list.mounts, query, Mount::fields, |_, _| Ordering::Equal);
        assert_eq!(matches("dav").len(), 1);
        assert!(matches("private").is_empty());
        assert!(matches("unexpected").is_empty());
    }
}
