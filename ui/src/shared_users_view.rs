use leptos::prelude::*;
use serde::Deserialize;

use crate::{
    api::{self, Error},
    list,
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Summary {
    configuration_valid: bool,
    users: Vec<User>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct User {
    name: Option<String>,
    service_count: usize,
}

#[component]
pub fn SharedUsersView() -> impl IntoView {
    let load = Action::new_local(|_: &()| api::get::<Summary>("api/fileusers/summary"));
    let page = RwSignal::new(1_usize);

    view! {
        <section id="shared-users-panel" class="module-panel configuration-panel"
            aria-labelledby="shared-users-heading" aria-busy=move || load.pending().get().to_string()>
            <div class="overview-heading">
                <h2 id="shared-users-heading">"共享文件账号"</h2>
                <button type="button" class="quiet" disabled=move || load.pending().get()
                    on:click=move |_| {
                        if !load.pending().get_untracked() {
                            page.set(1);
                            load.dispatch(());
                        }
                    }>{move || if load.value().with(Option::is_some) {
                        "刷新共享账号"
                    } else {
                        "读取共享账号"
                    }}</button>
            </div>
            {move || {
                if load.pending().get() {
                    return status("正在读取共享账号…").into_any();
                }
                load.value().with(|result| match result.as_ref() {
                    None => ().into_any(),
                    Some(Ok(summary)) if !summary.configuration_valid => {
                        status("共享账号配置无效。").into_any()
                    }
                    Some(Ok(summary)) if summary.users.is_empty() => {
                        status("暂无共享文件账号。").into_any()
                    }
                    Some(Ok(summary)) => account_table(&summary.users, page).into_any(),
                    Some(Err(error)) => {
                        let message = match error {
                            Error::Http(401) => "会话已失效，请重新登录。",
                            Error::Http(403) => "共享账号管理未启用，或当前会话无读取权限。",
                            Error::Http(404) => "此实例未提供共享账号摘要。",
                            _ => error.notice(),
                        };
                        status(message).into_any()
                    }
                })
            }}
        </section>
    }
}

fn status(message: &'static str) -> impl IntoView {
    view! { <p class="list-empty" role="status">{message}</p> }
}

fn account_table(users: &[User], page: RwSignal<usize>) -> impl IntoView + use<> {
    let selected = list::paginate(users, page.get(), list::DEFAULT_PAGE_SIZE);
    let current = selected.number;
    let pages = selected.count;
    let summary = format!("第 {current} / {pages} 页，共 {} 项", users.len());
    let rows = selected
        .rows
        .iter()
        .map(|user| {
            let name = user
                .name
                .as_deref()
                .unwrap_or("账号名称不可显示")
                .to_owned();
            let count = user.service_count;
            view! {
                <tr><th scope="row">{name}</th><td>{count}</td></tr>
            }
        })
        .collect_view();
    view! {
        <div class="table-scroll">
            <table aria-label="共享文件账号">
                <thead><tr><th scope="col">"账号名称"</th><th scope="col">"适用服务数"</th></tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
        <nav aria-label="共享账号分页" class="list-pagination">
            <span role="status">{summary}</span>
            <button type="button" class="quiet" disabled={current <= 1}
                on:click=move |_| page.set(current.saturating_sub(1))>"上一页"</button>
            <button type="button" class="quiet" disabled={current >= pages}
                on:click=move |_| page.set(current.saturating_add(1))>"下一页"</button>
        </nav>
    }
}
