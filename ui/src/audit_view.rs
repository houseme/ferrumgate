use std::cmp::Ordering;

use leptos::prelude::*;
use serde::{Deserialize, Deserializer};

use crate::{
    api::{self, Error},
    list,
};

const AUDIT_LIMIT: usize = 50;
const AUDIT_PAGE_SIZE: usize = 15;

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Category {
    Login,
    Change,
    Access,
    #[serde(other)]
    Unknown,
}

impl Category {
    fn label(self) -> &'static str {
        match self {
            Self::Login => "登录",
            Self::Change => "修改",
            Self::Access => "访问",
            Self::Unknown => "未知",
        }
    }
}

#[derive(Deserialize)]
struct Entry {
    time: String,
    actor: String,
    ip: String,
    category: Category,
    #[serde(default)]
    method: String,
    #[serde(default, deserialize_with = "decode_path")]
    path: String,
    #[serde(default)]
    status: u16,
}

#[derive(Deserialize)]
struct AuditPage {
    entries: Vec<Entry>,
    total: usize,
}

fn decode_path<'de, D: Deserializer<'de>>(decoder: D) -> Result<String, D::Error> {
    Ok(display_path(&String::deserialize(decoder)?))
}

fn display_path(path: &str) -> String {
    let path = path.split(['?', '#']).next().unwrap_or_default();
    if !path.starts_with("/api/") || path.chars().any(char::is_control) {
        return String::new();
    }
    match path.char_indices().nth(256) {
        Some((end, _)) => format!("{}…", &path[..end]),
        None => path.to_owned(),
    }
}

fn notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "操作审计需要管理员会话。",
        _ => error.notice(),
    }
}

#[component]
pub fn AuditView() -> impl IntoView {
    let records = Action::new_local(|_: &()| async {
        api::get::<AuditPage>(&format!("api/audit?limit={AUDIT_LIMIT}"))
            .await
            .map(|mut page| {
                page.entries.truncate(AUDIT_LIMIT);
                page
            })
    });
    let query = RwSignal::new(String::new());
    let category = RwSignal::new(None);
    let page = RwSignal::new(1_usize);
    records.dispatch(());

    view! {
        <section class="overview" aria-labelledby="audit-heading">
            <div class="overview-heading">
                <h1 id="audit-heading">"操作审计"</h1>
                <button type="button" class="quiet" disabled=move || records.pending().get()
                    on:click=move |_| {
                        if !records.pending().get_untracked() {
                            page.set(1);
                            records.dispatch(());
                        }
                    }>"刷新审计"</button>
            </div>
            <section class="module-panel configuration-panel"
                aria-busy=move || if records.pending().get() { "true" } else { "false" }>
                <div class="list-toolbar">
                    <label for="audit-filter">"筛选审计记录"</label>
                    <input id="audit-filter" type="search" maxlength="128"
                        on:input=move |event| {
                            query.set(event_target_value(&event));
                            page.set(1);
                        }/>
                    <label for="audit-category">"类别"</label>
                    <select id="audit-category" on:change=move |event| {
                        category.set(match event_target_value(&event).as_str() {
                            "login" => Some(Category::Login),
                            "change" => Some(Category::Change),
                            "access" => Some(Category::Access),
                            _ => None,
                        });
                        page.set(1);
                    }>
                        <option value="">"全部"</option>
                        <option value="login">"登录"</option>
                        <option value="change">"修改"</option>
                        <option value="access">"访问"</option>
                    </select>
                </div>
                {move || records.value().with(|result| match result {
                    None => view! { <p class="list-empty" role="status">"正在读取审计记录…"</p> }.into_any(),
                    Some(Err(error)) => view! { <p class="list-empty" role="status">{notice(error)}</p> }.into_any(),
                    Some(Ok(result)) => audit_table(result, &query.get(), category.get(), page).into_any(),
                })}
            </section>
        </section>
    }
}

fn audit_table(
    result: &AuditPage,
    query: &str,
    category: Option<Category>,
    page: RwSignal<usize>,
) -> impl IntoView + use<> {
    // The service returns the most recent records first.
    let matching = list::filter_sorted(
        &result.entries,
        query,
        |entry| {
            [
                entry.actor.as_str(),
                entry.ip.as_str(),
                entry.path.as_str(),
                entry.category.label(),
            ]
        },
        |_, _| Ordering::Equal,
    );
    let matching = matching
        .into_iter()
        .filter(|entry| category.is_none_or(|filter| filter == entry.category))
        .collect::<Vec<_>>();
    let summary = format!(
        "最近 {} 条记录，共 {} 条",
        result.entries.len(),
        result.total
    );
    let window = list::paginate(&matching, page.get(), AUDIT_PAGE_SIZE);
    let current = window.number;
    let pages = window.count;
    let pagination = format!("第 {current} / {pages} 页，共 {} 项", matching.len());
    let rows = window
        .rows
        .iter()
        .map(|entry| {
            let status = (entry.status != 0).then(|| entry.status.to_string());
            view! {
                <tr>
                    <td>{entry.time.clone()}</td>
                    <td>{entry.actor.clone()}</td>
                    <td>{entry.category.label()}</td>
                    <td>{entry.ip.clone()}</td>
                    <td>{entry.method.clone()}" "{entry.path.clone()}</td>
                    <td>{status.unwrap_or_else(|| "—".to_owned())}</td>
                </tr>
            }
        })
        .collect_view();

    view! {
        <p class="list-empty">{summary}</p>
        {if matching.is_empty() {
            view! { <p class="list-empty" role="status">"没有匹配的审计记录。"</p> }.into_any()
        } else {
            view! {
                <div class="table-scroll">
                    <table class="system-log-table" aria-label="操作审计记录">
                        <thead><tr>
                            <th scope="col">"时间"</th><th scope="col">"操作者"</th>
                            <th scope="col">"类别"</th><th scope="col">"来源"</th>
                            <th scope="col">"操作"</th><th scope="col">"状态"</th>
                        </tr></thead>
                        <tbody>{rows}</tbody>
                    </table>
                </div>
                <div class="list-pagination">
                    <span role="status">{pagination}</span>
                    <button type="button" class="quiet" disabled={current <= 1}
                        on:click=move |_| page.set(current.saturating_sub(1))>"上一页"</button>
                    <button type="button" class="quiet" disabled={current >= pages}
                        on:click=move |_| page.set(current.saturating_add(1))>"下一页"</button>
                </div>
            }.into_any()
        }}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_projection_keeps_only_the_api_path() {
        let page: AuditPage = serde_json::from_str(
            r#"{"total":1,"entries":[{"time":"2026-12-01T00:00:00Z","actor":"admin","ip":"127.0.0.1","category":"access","path":"/api/audit?q=fixture#anchor","detail":"fixture"}]}"#,
        )
        .unwrap();
        assert_eq!(page.total, 1);
        assert_eq!(page.entries[0].path, "/api/audit");
        assert!(display_path("https://fixture.invalid/api/audit").is_empty());
        assert!(display_path("/api/\naudit").is_empty());
        let path = display_path(&format!("/api/{}", "页".repeat(300)));
        assert_eq!(path.chars().count(), 257);
        assert!(path.ends_with('…'));
    }
}
