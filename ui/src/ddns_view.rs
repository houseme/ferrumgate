use leptos::prelude::*;
use serde::{Deserialize, de::DeserializeOwned};
use wasm_bindgen_futures::spawn_local;

use crate::{
    api::{self, Error},
    list::{DEFAULT_PAGE_SIZE, filter_sorted, paginate},
};

const TASKS_PATH: &str = "api/ddns/tasks";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Task {
    key: String,
    name: String,
    enable: bool,
    group: String,
    provider: String,
    record_count: usize,
}

impl Task {
    fn label(&self) -> &str {
        if self.name.is_empty() {
            &self.key
        } else {
            &self.name
        }
    }
}

#[derive(Deserialize)]
struct Record {
    key: String,
    enable: bool,
    zone: String,
    sub: String,
    typ: String,
    ttl: u32,
    group: String,
}

enum Load<T> {
    Pending,
    Ready(Vec<T>),
    Failed(&'static str),
}

#[derive(Clone, PartialEq)]
struct SelectedTask {
    key: String,
    name: String,
    path: String,
}

fn records_path(key: &str) -> Option<String> {
    (!key.is_empty()
        && key.len() <= 64
        && key != "batch-delete"
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')))
    .then(|| format!("{TASKS_PATH}/{key}/records"))
}

fn load_rows<T: DeserializeOwned + Send + Sync + 'static>(
    rows: RwSignal<Load<T>>,
    busy: RwSignal<bool>,
    path: String,
) {
    if busy.get_untracked() {
        return;
    }
    batch(|| {
        busy.set(true);
        rows.set(Load::Pending);
    });
    spawn_local(async move {
        let result = match api::get(&path).await {
            Ok(items) => Load::Ready(items),
            Err(Error::Http(401)) => Load::Failed("会话已失效。请刷新页面后重新登录。"),
            Err(Error::Http(404)) => Load::Failed("当前 DDNS 数据不可用。"),
            Err(error) => Load::Failed(error.notice()),
        };
        batch(|| {
            let _ = rows.try_set(result);
            let _ = busy.try_set(false);
        });
    });
}

#[component]
pub fn DdnsView() -> impl IntoView {
    let tasks = RwSignal::new(Load::<Task>::Pending);
    let records = RwSignal::new(Load::<Record>::Pending);
    let busy = RwSignal::new(false);
    let selected = RwSignal::new(None::<SelectedTask>);
    let task_query = RwSignal::new(String::new());
    let record_query = RwSignal::new(String::new());
    let task_page = RwSignal::new(1_usize);
    let record_page = RwSignal::new(1_usize);

    Effect::new(move |_| {
        let previous = selected.get_untracked();
        let requested = task_page.get_untracked();
        let updated = tasks.with(|result| {
            let Load::Ready(rows) = result else {
                return None;
            };
            let next = previous.as_ref().and_then(|previous| {
                rows.iter()
                    .find(|task| task.key == previous.key)
                    .map(|task| SelectedTask {
                        key: task.key.clone(),
                        name: task.label().to_owned(),
                        path: previous.path.clone(),
                    })
            });
            let page = if requested > 1 {
                task_query.with_untracked(|query| {
                    paginate(&filter_tasks(rows, query), requested, DEFAULT_PAGE_SIZE).number
                })
            } else {
                1
            };
            Some((next, page))
        });
        let Some((next, page)) = updated else { return };
        batch(|| {
            if page != requested {
                task_page.set(page);
            }
            if next != previous {
                if next.is_none() {
                    records.set(Load::Pending);
                    record_query.set(String::new());
                    record_page.set(1);
                }
                selected.set(next);
            }
        });
    });
    Effect::new(move |_| {
        let requested = record_page.get_untracked();
        let page = records.with(|result| match result {
            Load::Ready(rows) if requested > 1 => record_query.with_untracked(|query| {
                paginate(&filter_records(rows, query), requested, DEFAULT_PAGE_SIZE).number
            }),
            _ => requested,
        });
        if page != requested {
            record_page.set(page);
        }
    });
    load_rows(tasks, busy, TASKS_PATH.to_owned());

    view! {
        <section class="overview configuration-view">
            <div class="overview-heading">
                <h1>"动态域名"</h1>
                <button class="quiet" type="button" disabled=move || busy.get()
                    on:click=move |_| load_rows(tasks, busy, TASKS_PATH.to_owned())
                >"刷新任务"</button>
            </div>
            <section class="module-panel configuration-panel">
                <h2>"DDNS 任务"</h2>
                <div class="configuration-toolbar">
                    {filter_input("ddns-task-filter", "筛选任务", task_query, task_page)}
                </div>
                {move || tasks.with(|result| {
                    let rows = match result {
                        Load::Pending => return status("正在读取 DDNS 任务…"),
                        Load::Failed(reason) => return status(reason),
                        Load::Ready(rows) if rows.is_empty() => return status("暂无 DDNS 任务。"),
                        Load::Ready(rows) => rows,
                    };
                    let filtered = filter_tasks(rows, &task_query.get());
                    let page = paginate(&filtered, task_page.get(), DEFAULT_PAGE_SIZE);
                    if page.rows.is_empty() {
                        return status("没有匹配的 DDNS 任务。");
                    }
                    let rendered = page.rows.iter().map(|task| {
                        let key = task.key.clone();
                        let name = task.label().to_owned();
                        let selection = records_path(&key).map(|path| SelectedTask {
                            key: key.clone(), name: name.clone(), path,
                        });
                        let unavailable = selection.is_none();
                        view! {
                            <tr>
                                <th scope="row">
                                    <button type="button" class="quiet"
                                        disabled=move || unavailable || busy.get()
                                        aria-pressed=move || selected.with(|item| {
                                            item.as_ref().is_some_and(|item| item.key == key)
                                        }).to_string()
                                        on:click=move |_| {
                                            if !busy.get_untracked() && let Some(item) = &selection {
                                                batch(|| {
                                                    if !selected.with_untracked(|current| {
                                                        current.as_ref().is_some_and(|current| current.key == item.key)
                                                    }) {
                                                        record_query.set(String::new());
                                                        record_page.set(1);
                                                        selected.set(Some(item.clone()));
                                                    }
                                                    load_rows(records, busy, item.path.clone());
                                                });
                                            }
                                        }>{name}</button>
                                    {unavailable.then(|| view! { <div class="help">"记录无法读取"</div> })}
                                </th>
                                <td>{task.provider.clone()}</td>
                                <td>{task.group.clone()}</td>
                                <td>{task.record_count}</td>
                                <td>{enabled_badge(task.enable)}</td>
                            </tr>
                        }
                    }).collect_view();
                    view! {
                        <div class="configuration-table">
                            <table>
                                <thead><tr><th scope="col">"名称"</th><th scope="col">"DNS 提供商"</th>
                                    <th scope="col">"分组"</th><th scope="col">"记录数"</th><th scope="col">"状态"</th></tr></thead>
                                <tbody>{rendered}</tbody>
                            </table>
                        </div>
                        {page_controls("任务分页", page.number, page.count, task_page)}
                    }.into_any()
                })}
            </section>
            <section class="module-panel configuration-panel">
                <h2>"DNS 记录"</h2>
                {move || selected.with(|selection| {
                    let Some(item) = selection else {
                        return status("请选择任务查看 DNS 记录。");
                    };
                    let path = item.path.clone();
                    view! {
                        <div class="configuration-toolbar">
                            <p>{item.name.clone()}</p>
                            <button type="button" class="quiet" disabled=move || busy.get()
                                on:click=move |_| load_rows(records, busy, path.clone())>"刷新记录"</button>
                            {filter_input("ddns-record-filter", "筛选记录", record_query, record_page)}
                        </div>
                        {move || records.with(|result| records_table(result, &record_query.get(), record_page))}
                    }.into_any()
                })}
            </section>
        </section>
    }
}

fn filter_tasks<'a>(rows: &'a [Task], query: &str) -> Vec<&'a Task> {
    filter_sorted(
        rows,
        query,
        |task| [task.label(), &task.key, &task.provider, &task.group],
        |left, right| {
            left.label()
                .cmp(right.label())
                .then(left.key.cmp(&right.key))
        },
    )
}

fn filter_records<'a>(rows: &'a [Record], query: &str) -> Vec<&'a Record> {
    filter_sorted(
        rows,
        query,
        |record| {
            [
                &record.zone,
                &record.sub,
                &record.typ,
                &record.group,
                &record.key,
            ]
        },
        |left, right| {
            left.zone
                .cmp(&right.zone)
                .then(left.sub.cmp(&right.sub))
                .then(left.key.cmp(&right.key))
        },
    )
}

fn records_table(result: &Load<Record>, query: &str, requested: RwSignal<usize>) -> AnyView {
    let rows = match result {
        Load::Pending => return status("正在读取 DNS 记录…"),
        Load::Failed(reason) => return status(reason),
        Load::Ready(rows) if rows.is_empty() => return status("当前任务暂无 DNS 记录。"),
        Load::Ready(rows) => rows,
    };
    let filtered = filter_records(rows, query);
    let page = paginate(&filtered, requested.get(), DEFAULT_PAGE_SIZE);
    if page.rows.is_empty() {
        return status("没有匹配的 DNS 记录。");
    }
    let rendered = page.rows.iter().map(|record| {
        view! {
            <tr>
                <th scope="row">{record.zone.clone()}</th>
                <td>{if record.sub.is_empty() { "@".to_owned() } else { record.sub.clone() }}</td>
                <td>{record.typ.clone()}</td>
                <td>{record.ttl}</td>
                <td>{record.group.clone()}</td>
                <td>{enabled_badge(record.enable)}</td>
            </tr>
        }
    }).collect_view();
    view! {
        <div class="configuration-table">
            <table>
                <thead><tr><th scope="col">"区域"</th><th scope="col">"主机记录"</th>
                    <th scope="col">"类型"</th><th scope="col">"TTL（秒）"</th>
                    <th scope="col">"分组"</th><th scope="col">"状态"</th></tr></thead>
                <tbody>{rendered}</tbody>
            </table>
        </div>
        {page_controls("记录分页", page.number, page.count, requested)}
    }
    .into_any()
}

fn filter_input(
    id: &'static str,
    label: &'static str,
    query: RwSignal<String>,
    page: RwSignal<usize>,
) -> impl IntoView {
    view! {
        <label for=id>{label}</label>
        <input id=id type="search" maxlength="128" prop:value=move || query.get()
            on:input=move |event| batch(|| {
                query.set(event_target_value(&event));
                page.set(1);
            })/>
    }
}

fn enabled_badge(enabled: bool) -> impl IntoView {
    view! {
        <span class:enabled=enabled class="module-status">
            {if enabled { "已启用" } else { "已停用" }}
        </span>
    }
}

fn status(message: &'static str) -> AnyView {
    view! { <p class="configuration-message" role="status">{message}</p> }.into_any()
}

fn page_controls(
    label: &'static str,
    current: usize,
    count: usize,
    page: RwSignal<usize>,
) -> AnyView {
    if count <= 1 {
        return ().into_any();
    }
    view! {
        <nav aria-label=label class="list-pagination">
            <button type="button" class="quiet" disabled={current <= 1}
                on:click=move |_| page.set(current - 1)>"上一页"</button>
            <span role="status">{format!("第 {current}/{count} 页")}</span>
            <button type="button" class="quiet" disabled={current >= count}
                on:click=move |_| page.set(current + 1)>"下一页"</button>
        </nav>
    }
    .into_any()
}

#[cfg(test)]
mod tests {
    use super::records_path;

    #[test]
    fn record_requests_require_a_valid_task_key() {
        assert_eq!(
            records_path("wan_1-edge").as_deref(),
            Some("api/ddns/tasks/wan_1-edge/records")
        );
        assert!(records_path(&"a".repeat(64)).is_some());
        for key in [
            "",
            "batch-delete",
            "../edge",
            "a%2fb",
            "a?x=1",
            "a#b",
            "a.b",
            "a b",
            "域名",
        ] {
            assert!(
                records_path(key).is_none(),
                "unexpected accepted key {key:?}"
            );
        }
        assert!(records_path(&"a".repeat(65)).is_none());
    }
}
