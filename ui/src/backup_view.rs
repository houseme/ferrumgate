use leptos::prelude::*;
use serde::Deserialize;
use wasm_bindgen_futures::spawn_local;

use crate::{
    api::{self, Error},
    list::{DEFAULT_PAGE_SIZE, paginate},
};

const MAX_PREFLIGHT_ENTRIES: usize = 256;
const PREFLIGHT_NAMES_PER_GROUP: usize = 12;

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

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RestorePreflight {
    entry_count: usize,
    has_account: bool,
    changes: RestoreChanges,
}

#[derive(Deserialize)]
struct RestoreChanges {
    added: Vec<String>,
    replaced: Vec<String>,
    unchanged: Vec<String>,
    preserved: Vec<String>,
}

impl RestoreChanges {
    fn groups(&self) -> [(&'static str, &[String]); 4] {
        [
            ("新增", &self.added),
            ("替换", &self.replaced),
            ("相同", &self.unchanged),
            ("保留账户", &self.preserved),
        ]
    }
}

impl RestorePreflight {
    fn validate(self) -> Result<Self, Error> {
        let groups = self.changes.groups();
        if self.entry_count == 0
            || self.entry_count > MAX_PREFLIGHT_ENTRIES
            || groups
                .iter()
                .map(|(_, entries)| entries.len())
                .sum::<usize>()
                != self.entry_count
            || !groups
                .iter()
                .flat_map(|(_, entries)| *entries)
                .all(|name| safe_configuration_name(name))
        {
            return Err(Error::BadResponse);
        }
        Ok(self)
    }
}

struct ArchivePreflight {
    name: String,
    result: Option<Result<RestorePreflight, Error>>,
}

fn safe_archive_name(name: &str) -> bool {
    name.len() <= 128
        && !name.starts_with('.')
        && !name.contains(['/', '\\'])
        && !name.contains("..")
        && !name.chars().any(char::is_control)
        && (name.ends_with(".zip") || name.ends_with(".zip.enc"))
}

fn preflight_path(entry: &BackupEntry) -> Option<String> {
    if entry.encrypted {
        return None;
    }
    let timestamp = entry
        .name
        .strip_prefix("ferrumgate-backup-")?
        .strip_suffix(".zip")?;
    (timestamp.len() == 15
        && timestamp.bytes().enumerate().all(|(index, byte)| {
            if index == 8 {
                byte == b'-'
            } else {
                byte.is_ascii_digit()
            }
        }))
    .then(|| format!("api/backup/local/{}/preflight", entry.name))
}

fn safe_configuration_name(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".json") else {
        return false;
    };
    let is_alnum = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    let mut bytes = stem.bytes();
    stem.len() <= 64
        && bytes.next().is_some_and(is_alnum)
        && bytes.all(|byte| is_alnum(byte) || matches!(byte, b'_' | b'-'))
}

fn read_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "备份模块未启用，或当前会话无读取权限。",
        Error::Http(404) => "此实例未提供备份接口。",
        _ => error.notice(),
    }
}

fn preflight_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(400) => "归档未通过预检。",
        Error::Http(403) => "当前会话无预检权限，或无法读取此归档。",
        Error::Http(404) => "归档不存在，或此实例未提供归档预检。",
        Error::Http(409) => "备份服务繁忙，请稍后重试。",
        Error::Http(413) => "归档超过预检大小限制。",
        Error::Http(422) => "此归档需要解密。",
        _ => read_notice(error),
    }
}

fn load_preflight(
    selection: RwSignal<Option<ArchivePreflight>>,
    running: RwSignal<bool>,
    name: String,
    path: String,
) {
    running.set(true);
    selection.set(Some(ArchivePreflight { name, result: None }));
    spawn_local(async move {
        let result = api::get::<RestorePreflight>(&path)
            .await
            .and_then(RestorePreflight::validate);
        let _ = selection.try_update(|selection| {
            if let Some(selection) = selection {
                selection.result = Some(result);
            }
        });
        let _ = running.try_set(false);
    });
}

#[component]
pub fn BackupView(administrator: bool) -> impl IntoView {
    let status =
        Action::new_local(|_: &()| async { api::get::<BackupStatus>("api/backup/status").await });
    let archives = Action::new_local(|_: &()| async {
        let mut list = api::get::<BackupList>("api/backup/list").await?;
        list.backups.retain(|entry| safe_archive_name(&entry.name));
        Ok::<_, Error>(list)
    });
    let page = RwSignal::new(1_usize);
    let selection = RwSignal::new(None);
    let preflight_running = RwSignal::new(false);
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
                            selection.set(None);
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
                    Some(Ok(list)) => archive_table(
                        &list.backups, page, administrator, selection, preflight_running, archives.pending(),
                    ).into_any(),
                })}
            </section>
            {move || selection.with(|selection| selection.as_ref().map(preflight_panel))}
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

fn archive_table(
    entries: &[BackupEntry],
    page: RwSignal<usize>,
    administrator: bool,
    selection: RwSignal<Option<ArchivePreflight>>,
    preflight_running: RwSignal<bool>,
    archives_pending: Memo<bool>,
) -> impl IntoView + use<> {
    let window = paginate(entries, page.get(), DEFAULT_PAGE_SIZE);
    let current = window.number;
    let count = window.count;
    let page_status = format!("第 {current} / {count} 页，共 {} 项", entries.len());
    let rows = window
        .rows
        .iter()
        .map(|entry| {
            let action = administrator.then(|| {
                preflight_path(entry).map(|path| {
                    let name = entry.name.clone();
                    let label = format!("预检归档 · {name}");
                    view! {
                        <button class="quiet" type="button" aria-label=label
                            disabled=move || preflight_running.get() || archives_pending.get()
                            on:click=move |_| {
                                if !preflight_running.get_untracked() && !archives_pending.get_untracked() {
                                    load_preflight(selection, preflight_running, name.clone(), path.clone());
                                }
                            }>"预检归档"</button>
                    }
                })
            });
            view! {
                <tr>
                    <th scope="row">{entry.name.clone()}</th>
                    <td>{entry.created_at.clone()}</td>
                    <td>{entry.size}</td>
                    <td>{if entry.encrypted { "已加密" } else { "未加密" }}</td>
                    {action.map(|button| view! { <td>{button}</td> })}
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
                    {administrator.then(|| view! { <th scope="col">"恢复预检"</th> })}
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

fn preflight_panel(selection: &ArchivePreflight) -> impl IntoView + use<> {
    let name = selection.name.clone();
    let pending = selection.result.is_none();
    let result = match &selection.result {
        None => view! { <p class="help" role="status">"正在比较归档与当前配置…"</p> }.into_any(),
        Some(Err(error)) => view! {
            <p class="help" role="status">{preflight_notice(error)}</p>
        }
        .into_any(),
        Some(Ok(preview)) => {
            let entry_count = preview.entry_count;
            let has_account = if preview.has_account { "有" } else { "无" };
            let groups = preview
                .changes
                .groups()
                .into_iter()
                .map(|(label, entries)| {
                    let count = entries.len();
                    let names = entries[..count.min(PREFLIGHT_NAMES_PER_GROUP)].join("、");
                    let more = count.saturating_sub(PREFLIGHT_NAMES_PER_GROUP);
                    view! {
                        <div>
                            <dt>{label}</dt>
                            <dd>{count}" 项"</dd>
                            {(!names.is_empty()).then(|| view! {
                                <dd>{names}{(more > 0).then(|| format!("，另有 {more} 项"))}</dd>
                            })}
                        </div>
                    }
                })
                .collect_view();
            view! {
                <dl class="metrics">
                    <div><dt>"归档配置条目"</dt><dd>{entry_count}</dd></div>
                    <div><dt>"归档含账户配置"</dt><dd>{has_account}</dd></div>
                    {groups}
                </dl>
            }
            .into_any()
        }
    };
    view! {
        <section class="module-panel configuration-panel" aria-labelledby="backup-preflight-heading"
            aria-busy=if pending { "true" } else { "false" } aria-live="polite">
            <h2 id="backup-preflight-heading">"恢复预检 · "{name}</h2>
            {result}
        </section>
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

    #[test]
    fn preflight_only_targets_listed_plain_archives_with_canonical_names() {
        let mut entry = BackupEntry {
            name: "ferrumgate-backup-20261201-000000.zip".into(),
            size: 32,
            created_at: "2026-12-01T00:00:00Z".into(),
            encrypted: false,
        };
        assert_eq!(
            preflight_path(&entry).as_deref(),
            Some("api/backup/local/ferrumgate-backup-20261201-000000.zip/preflight")
        );
        entry.encrypted = true;
        assert!(preflight_path(&entry).is_none());
        entry.encrypted = false;
        for name in [
            "ferrumgate-backup-20261201-000000.zip.enc",
            "ferrumgate-backup-20261201-000000.zip?extra.zip",
            "ferrumgate-backup-20261201-00%2F0.zip",
            "ferrumgate-backup-20261201/000000.zip",
            "归档.zip",
        ] {
            entry.name = name.into();
            assert!(preflight_path(&entry).is_none(), "{name}");
        }
    }

    #[test]
    fn preflight_requires_bounded_classification_with_safe_configuration_names() {
        let response = r#"{"entryCount":4,"hasAccount":true,"changes":{
            "added":["new.json"],"replaced":["changed.json"],"unchanged":["same.json"],
            "preserved":["account.json"]},"extra":"ignored"}"#;
        let parse = |body: &str| serde_json::from_str::<RestorePreflight>(body).unwrap();
        let preview = parse(response).validate().unwrap();
        assert!(preview.has_account);
        assert_eq!(preview.changes.replaced, ["changed.json"]);

        for body in [
            response.replace("new.json", "../new.json"),
            response.replace("new.json", &format!("{}.json", "a".repeat(65))),
            response.replace("\"entryCount\":4", "\"entryCount\":257"),
            response.replace("\"entryCount\":4", "\"entryCount\":3"),
        ] {
            assert!(matches!(parse(&body).validate(), Err(Error::BadResponse)));
        }
    }
}
