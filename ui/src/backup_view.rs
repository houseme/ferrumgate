use leptos::prelude::*;
use serde::Deserialize;

use crate::{
    api::{self, Error},
    list::{DEFAULT_PAGE_SIZE, paginate},
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BackupStatus {
    enabled: bool,
    running: bool,
    next_run_at: Option<String>,
    last_run: Option<BackupRun>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BackupRun {
    ok: bool,
    finished_at: String,
}

#[derive(Deserialize)]
struct BackupList {
    backups: Vec<BackupEntry>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BackupEntry {
    name: String,
    size: u64,
    created_at: String,
    encrypted: bool,
}

fn safe_archive_name(name: &str) -> bool {
    name.len() <= 128
        && !name.starts_with('.')
        && !name.contains(['/', '\\'])
        && !name.contains("..")
        && !name.chars().any(char::is_control)
        && (name.ends_with(".zip") || name.ends_with(".zip.enc"))
}

fn read_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "备份模块未启用，或当前会话无读取权限。",
        Error::Http(404) => "此实例未提供备份接口。",
        _ => error.notice(),
    }
}

#[component]
pub fn BackupView() -> impl IntoView {
    let status =
        Action::new_local(|_: &()| async { api::get::<BackupStatus>("api/backup/status").await });
    let archives = Action::new_local(|_: &()| async {
        let mut list = api::get::<BackupList>("api/backup/list").await?;
        list.backups.retain(|entry| safe_archive_name(&entry.name));
        Ok::<_, Error>(list)
    });
    let page = RwSignal::new(1_usize);
    status.dispatch(());
    archives.dispatch(());

    view! {
        <section class="overview" aria-labelledby="backup-heading">
            <div class="overview-heading">
                <h1 id="backup-heading">"备份"</h1>
                <button type="button" class="quiet"
                    disabled=move || status.pending().get() || archives.pending().get()
                    on:click=move |_| {
                        if !status.pending().get_untracked() && !archives.pending().get_untracked() {
                            page.set(1);
                            status.dispatch(());
                            archives.dispatch(());
                        }
                    }
                >"刷新备份"</button>
            </div>
            {move || status.value().with(|value| match value.as_ref() {
                None => view! { <p class="help" role="status">"正在读取备份状态…"</p> }.into_any(),
                Some(Err(error)) => view! {
                    <p class="help" role="status">{read_notice(error)}</p>
                }.into_any(),
                Some(Ok(status)) => status_details(status).into_any(),
            })}

            <section class="module-panel configuration-panel" aria-labelledby="backup-archive-heading"
                aria-busy=move || if archives.pending().get() { "true" } else { "false" }>
                <h2 id="backup-archive-heading">"本地归档"</h2>
                {move || archives.value().with(|value| match value.as_ref() {
                    None => view! { <p class="list-empty" role="status">"正在读取归档…"</p> }.into_any(),
                    Some(Err(error)) => view! {
                        <p class="list-empty" role="status">{read_notice(error)}</p>
                    }.into_any(),
                    Some(Ok(list)) if list.backups.is_empty() => view! {
                        <p class="list-empty" role="status">"暂无本地归档。"</p>
                    }.into_any(),
                    Some(Ok(list)) => archive_table(&list.backups, page).into_any(),
                })}
            </section>
        </section>
    }
}

fn status_details(status: &BackupStatus) -> impl IntoView + use<> {
    let schedule = if status.enabled {
        "已启用"
    } else {
        "已停用"
    };
    let running = if status.running {
        "备份进行中"
    } else {
        "空闲"
    };
    let next = status
        .next_run_at
        .clone()
        .unwrap_or_else(|| "未安排".into());
    let last = status.last_run.as_ref().map_or_else(
        || "暂无记录".into(),
        |last| {
            let outcome = if last.ok { "成功" } else { "失败" };
            format!("{outcome} · {}", last.finished_at)
        },
    );
    view! {
        <dl class="metrics">
            <div><dt>"计划备份"</dt><dd>{schedule}</dd></div>
            <div><dt>"运行状态"</dt><dd>{running}</dd></div>
            <div><dt>"下次运行"</dt><dd>{next}</dd></div>
            <div><dt>"最近一次"</dt><dd>{last}</dd></div>
        </dl>
    }
}

fn archive_table(entries: &[BackupEntry], page: RwSignal<usize>) -> impl IntoView + use<> {
    let window = paginate(entries, page.get(), DEFAULT_PAGE_SIZE);
    let current = window.number;
    let count = window.count;
    let page_status = format!("第 {current} / {count} 页，共 {} 项", entries.len());
    let rows = window
        .rows
        .iter()
        .map(|entry| {
            view! {
                <tr>
                    <th scope="row">{entry.name.clone()}</th>
                    <td>{entry.created_at.clone()}</td>
                    <td>{entry.size}</td>
                    <td>{if entry.encrypted { "已加密" } else { "未加密" }}</td>
                </tr>
            }
        })
        .collect_view();
    view! {
        <div class="configuration-table">
            <table aria-label="本地备份归档">
                <thead><tr>
                    <th scope="col">"归档名称"</th><th scope="col">"创建时间"</th>
                    <th scope="col">"大小（字节）"</th><th scope="col">"加密状态"</th>
                </tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
        <div class="list-pagination">
            <span role="status">{page_status}</span>
            <button class="quiet" type="button" disabled=current == 1
                on:click=move |_| page.set(current.saturating_sub(1))>"上一页"</button>
            <button class="quiet" type="button" disabled={current >= count}
                on:click=move |_| page.set(current.saturating_add(1))>"下一页"</button>
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archives_accept_safe_names_without_using_private_metadata() {
        let mut list: BackupList = serde_json::from_str(
            r#"{"backups":[
                {"name":"归档.zip.enc","size":32,"createdAt":"2026-12-01T00:00:00Z","encrypted":true,"sha256":"discarded","target":"local"},
                {"name":"/private/archive.zip","size":32,"createdAt":"2026-12-01T00:00:00Z","encrypted":false},
                {"name":"sub\\archive.zip","size":32,"createdAt":"2026-12-01T00:00:00Z","encrypted":false}
            ]}"#,
        )
        .unwrap();
        list.backups.retain(|entry| safe_archive_name(&entry.name));
        assert_eq!(list.backups.len(), 1);
        assert_eq!(list.backups[0].name, "归档.zip.enc");
        assert!(list.backups[0].encrypted);
        assert!(!safe_archive_name("x\ny.zip"));
    }
}
