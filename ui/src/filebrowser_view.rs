use leptos::prelude::*;
use serde::{Deserialize, Deserializer, de::IgnoredAny};

use crate::{
    api::{self, Error},
    list::{DEFAULT_PAGE_SIZE, paginate},
};

const INSTANCES_PATH: &str = "api/filebrowser/instances";
const MAX_NAME_CHARS: usize = 128;

#[derive(Deserialize)]
struct InstanceList {
    instances: Vec<Instance>,
}

#[derive(Deserialize)]
struct Instance {
    name: String,
    enable: bool,
    running: bool,
    #[serde(default, deserialize_with = "failure_present")]
    failed: bool,
}

fn failure_present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    // The status reason may include local execution paths.
    Ok(Option::<IgnoredAny>::deserialize(deserializer)?.is_some())
}

impl Instance {
    fn runtime_label(&self) -> &'static str {
        match (self.running, self.failed) {
            (true, _) => "运行中",
            (false, true) => "运行异常",
            (false, false) => "未运行",
        }
    }
}

fn notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "File Browser 已停用，或当前会话无读取权限。",
        Error::Http(404) => "此实例未提供 File Browser 接口。",
        _ => error.notice(),
    }
}

#[component]
pub fn FileBrowserView() -> impl IntoView {
    let instances =
        Action::new_local(|_: &()| async { api::get::<InstanceList>(INSTANCES_PATH).await });
    let page = RwSignal::new(1_usize);
    instances.dispatch(());

    view! {
        <section class="overview configuration-view" aria-labelledby="filebrowser-heading">
            <div class="overview-heading">
                <h1 id="filebrowser-heading">"File Browser"</h1>
                <button type="button" class="quiet" disabled=move || instances.pending().get()
                    on:click=move |_| {
                        if !instances.pending().get_untracked() {
                            instances.dispatch(());
                        }
                    }>"刷新实例"</button>
            </div>
            <section class="module-panel configuration-panel" aria-label="实例列表"
                aria-busy=move || if instances.pending().get() { "true" } else { "false" }>
                {move || {
                    if instances.pending().get() {
                        return view! { <p class="list-empty" role="status">"正在读取实例…"</p> }.into_any();
                    }
                    instances.value().with(|value| match value.as_ref() {
                        None => view! { <p class="list-empty" role="status">"正在读取实例…"</p> }.into_any(),
                        Some(Err(error)) => view! {
                            <p class="list-empty" role="status">{notice(error)}</p>
                        }.into_any(),
                        Some(Ok(list)) if list.instances.is_empty() => view! {
                            <p class="list-empty" role="status">"暂无 File Browser 实例。"</p>
                        }.into_any(),
                        Some(Ok(list)) => instance_table(&list.instances, page).into_any(),
                    })
                }}
            </section>
        </section>
    }
}

fn instance_table(instances: &[Instance], page: RwSignal<usize>) -> impl IntoView + use<> {
    let window = paginate(instances, page.get(), DEFAULT_PAGE_SIZE);
    let current = window.number;
    let count = window.count;
    let summary = format!("第 {current} / {count} 页，共 {} 项", instances.len());
    let rows = window
        .rows
        .iter()
        .map(|instance| {
            let name: String = instance
                .name
                .trim()
                .chars()
                .filter(|character| !character.is_control())
                .take(MAX_NAME_CHARS)
                .collect();
            let name = if name.is_empty() {
                "未命名实例".into()
            } else {
                name
            };
            let configured = if instance.enable {
                "已启用"
            } else {
                "已停用"
            };
            let status = instance.runtime_label();
            view! {
                <tr>
                    <th scope="row">{name}</th>
                    <td>{configured}</td><td>{status}</td>
                </tr>
            }
        })
        .collect_view();

    view! {
        <div class="table-scroll">
            <table aria-label="File Browser 实例">
                <thead><tr>
                    <th scope="col">"名称"</th>
                    <th scope="col">"配置状态"</th><th scope="col">"运行状态"</th>
                </tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
        <div class="list-pagination" aria-label="File Browser 实例分页">
            <span role="status">{summary}</span>
            <button type="button" class="quiet" disabled={current <= 1}
                on:click=move |_| page.set(current.saturating_sub(1))>"上一页"</button>
            <button type="button" class="quiet" disabled={current >= count}
                on:click=move |_| page.set(current.saturating_add(1))>"下一页"</button>
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instance_list_keeps_configuration_state_and_projects_runtime_failure() {
        let list: InstanceList = serde_json::from_str(
            r#"{"instances":[
                {"name":"Active","enable":true,"running":true,"failed":null,"pid":1234,
                    "accessUrls":["https://example.invalid"],"adminPassword":"********"},
                {"name":"Stopped","enable":false,"running":false,"failed":null},
                {"name":"Failed","enable":true,"running":false,"failed":"cannot open /private/program",
                    "sources":[{"path":"/private/share"}]}
            ]}"#,
        )
        .unwrap();
        let [active, stopped, failed] = list.instances.as_slice() else {
            panic!("expected three instances");
        };
        assert_eq!(active.name, "Active");
        assert!(!stopped.enable && failed.enable);
        assert_eq!(active.runtime_label(), "运行中");
        assert_eq!(stopped.runtime_label(), "未运行");
        assert_eq!(failed.runtime_label(), "运行异常");
    }
}
