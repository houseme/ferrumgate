use std::{collections::HashSet, sync::Arc};

use leptos::prelude::*;
use serde::Deserialize;

use crate::{
    api::{self, Error, Module, ModuleStatus},
    format_uptime,
};

const PREVIEW_PATH: &str = "api/system/diagnostics?preview=1";
const DOWNLOAD_PATH: &str = "api/system/diagnostics?preview=0";
const PREVIEW_FILES: [&str; 3] = ["README.txt", "summary.json", "modules.json"];
const MAX_CONTENT_BYTES: usize = 16 * 1024;
const MAX_MODULES: usize = 64;
const MODULE_FILTERS: [(&str, ModuleStatus); 3] = [
    ("enabled", ModuleStatus::Enabled),
    ("disabled", ModuleStatus::Disabled),
    ("absent", ModuleStatus::Absent),
];

#[derive(Deserialize)]
struct DiagnosticsPreview {
    files: Vec<DiagnosticFile>,
}

#[derive(Deserialize)]
struct DiagnosticFile {
    name: String,
    size: usize,
    content: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DiagnosticSummary {
    #[serde(default, deserialize_with = "api::read_utc_timestamp")]
    started_at: Option<String>,
    uptime_seconds: u64,
    proc_rss_bytes: u64,
    proc_threads: Option<u64>,
    proc_open_fds: Option<u64>,
    module_counts: ModuleCounts,
    config_filesystem: Option<FilesystemUsage>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FilesystemUsage {
    total_bytes: u64,
    available_bytes: u64,
}

#[derive(Default, Deserialize, PartialEq, Eq)]
struct ModuleCounts {
    enabled: usize,
    disabled: usize,
    absent: usize,
}

struct PreviewSnapshot {
    file_sizes: [usize; PREVIEW_FILES.len()],
    total_file_bytes: usize,
    summary: DiagnosticSummary,
    modules: Option<Arc<Vec<Module>>>,
}

impl DiagnosticsPreview {
    fn snapshot(self) -> Result<PreviewSnapshot, Error> {
        if self.files.len() != PREVIEW_FILES.len() {
            return Err(Error::BadResponse);
        }

        let mut sizes = [None; PREVIEW_FILES.len()];
        let mut total = 0;
        let mut summary = None;
        let mut modules: Option<Vec<Module>> = None;
        for file in self.files {
            let index = PREVIEW_FILES
                .iter()
                .position(|&name| name == file.name)
                .ok_or(Error::BadResponse)?;
            if sizes[index].is_some()
                || file.size != file.content.len()
                || file.size > MAX_CONTENT_BYTES - total
            {
                return Err(Error::BadResponse);
            }
            sizes[index] = Some(file.size);
            total += file.size;
            match file.name.as_str() {
                "summary.json" => {
                    summary =
                        Some(serde_json::from_str(&file.content).map_err(|_| Error::BadResponse)?);
                }
                "modules.json" => modules = serde_json::from_str(&file.content).ok(),
                _ => {}
            }
        }

        let summary: DiagnosticSummary = summary.ok_or(Error::BadResponse)?;
        Ok(PreviewSnapshot {
            file_sizes: sizes.map(Option::unwrap_or_default),
            total_file_bytes: total,
            modules: modules
                .filter(|modules| valid_modules(modules, &summary.module_counts))
                .map(Arc::new),
            summary,
        })
    }
}

fn valid_modules(modules: &[Module], summary: &ModuleCounts) -> bool {
    if modules.len() > MAX_MODULES {
        return false;
    }
    let mut ids = HashSet::with_capacity(modules.len());
    let mut counts = ModuleCounts::default();
    for module in modules {
        if ![module.id.as_str(), module.group.as_str()]
            .into_iter()
            .all(|value| {
                value.len() <= 32
                    && value.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
                    && value.bytes().all(|byte| {
                        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
                    })
            })
            || !ids.insert(module.id.as_str())
        {
            return false;
        }
        match module.status {
            ModuleStatus::Enabled => counts.enabled += 1,
            ModuleStatus::Disabled => counts.disabled += 1,
            ModuleStatus::Absent => counts.absent += 1,
            ModuleStatus::Unknown => return false,
        }
    }
    &counts == summary
}

fn notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "当前会话无诊断预览权限。",
        Error::Http(404) => "此实例未提供诊断预览。",
        Error::Http(503) => "诊断服务繁忙，请稍后重试。",
        _ => error.notice(),
    }
}

#[component]
pub fn DiagnosticsView() -> impl IntoView {
    let preview = Action::new_local(|_: &()| async {
        api::get::<DiagnosticsPreview>(PREVIEW_PATH)
            .await?
            .snapshot()
    });

    view! {
        <section class="module-panel" aria-labelledby="system-diagnostics-heading"
            aria-busy=move || if preview.pending().get() { "true" } else { "false" }>
            <div class="overview-heading">
                <h2 id="system-diagnostics-heading">"系统诊断"</h2>
                <button type="button" class="quiet" disabled=move || preview.pending().get()
                    on:click=move |_| {
                        if !preview.pending().get_untracked() {
                            preview.dispatch(());
                        }
                    }>"预览诊断"</button>
            </div>
            <div aria-live="polite">
                {move || {
                    if preview.pending().get() {
                        return view! { <p class="help">"正在读取诊断摘要…"</p> }.into_any();
                    }
                    preview.value().with(|value| value.as_ref().map(|result| match result {
                        Ok(snapshot) => preview_details(snapshot).into_any(),
                        Err(error) => view! { <p class="help">{notice(error)}</p> }.into_any(),
                    })).into_any()
                }}
            </div>
        </section>
    }
}

fn preview_details(snapshot: &PreviewSnapshot) -> impl IntoView + use<> {
    let summary = &snapshot.summary;
    let started_at = summary.started_at.clone().map_or_else(
        || "未记录".into_any(),
        |timestamp| {
            let text = timestamp[..19].replace('T', " ");
            view! { <time datetime=timestamp>{text}</time> }.into_any()
        },
    );
    let uptime = format_uptime(summary.uptime_seconds);
    let rss = match summary.proc_rss_bytes {
        0 => "未采集".to_owned(),
        bytes => format!("{bytes} 字节"),
    };
    let counts = &summary.module_counts;
    let (enabled, disabled, absent) = (counts.enabled, counts.disabled, counts.absent);
    let threads = summary.proc_threads;
    let open_fds = summary.proc_open_fds;
    let filesystem = summary
        .config_filesystem
        .as_ref()
        .map(|usage| (usage.total_bytes, usage.available_bytes));
    let files = PREVIEW_FILES
        .into_iter()
        .zip(snapshot.file_sizes)
        .map(|(name, size)| view! { <li><code>{name}</code>" · "{size}" 字节"</li> })
        .collect_view();
    let total_file_bytes = snapshot.total_file_bytes;

    view! {
        <dl class="metrics system-details">
            <div><dt>"进程启动时间（UTC）"</dt><dd id="system-diagnostics-started-at">{started_at}</dd></div>
            <div><dt>"运行时间"</dt><dd>{uptime}</dd></div>
            <div><dt>"进程常驻内存"</dt><dd>{rss}</dd></div>
            <div><dt>"启用模块"</dt><dd>{enabled}</dd></div>
            <div><dt>"停用模块"</dt><dd>{disabled}</dd></div>
            <div><dt>"未编译模块"</dt><dd>{absent}</dd></div>
            {threads.map(|count| view! { <div><dt>"进程线程"</dt><dd>{count}</dd></div> })}
            {open_fds.map(|count| view! { <div><dt>"打开的文件描述符"</dt><dd>{count}</dd></div> })}
            {filesystem.map(|(total, available)| view! {
                <div><dt>"配置分区总容量"</dt><dd>{total}" 字节"</dd></div>
                <div><dt>"配置分区可用空间"</dt><dd>{available}" 字节"</dd></div>
            })}
        </dl>
        <div class="overview-heading">
            <h3 id="system-diagnostics-files-heading">"预览文件"</h3>
            <a href=DOWNLOAD_PATH download="ferrumgate-diagnostics.zip">"下载诊断 ZIP"</a>
        </div>
        <p class="help">"预览文件总大小 "{total_file_bytes}" 字节"</p>
        <ul aria-labelledby="system-diagnostics-files-heading">{files}</ul>
        <details class="system-details">
            <summary>"本次诊断的模块状态"</summary>
            {module_details(snapshot.modules.clone())}
        </details>
    }
}

fn module_filter(value: &str) -> Option<ModuleStatus> {
    MODULE_FILTERS
        .iter()
        .find_map(|&(key, status)| (key == value).then_some(status))
}

fn matching_modules(
    modules: &[Module],
    status: Option<ModuleStatus>,
) -> impl Iterator<Item = &Module> {
    modules
        .iter()
        .filter(move |module| status.is_none_or(|status| module.status == status))
}

fn module_details(modules: Option<Arc<Vec<Module>>>) -> AnyView {
    match modules {
        None => view! { <p class="help">"本次诊断的模块明细无法校验。"</p> }.into_any(),
        Some(modules) if modules.is_empty() => {
            view! { <p class="help">"本次诊断没有模块条目。"</p> }.into_any()
        }
        Some(modules) => {
            let filter = RwSignal::new(None::<ModuleStatus>);
            let options = MODULE_FILTERS
                .into_iter()
                .map(|(value, status)| view! { <option value=value>{status.label()}</option> })
                .collect_view();
            view! {
                <div class="list-toolbar">
                    <label for="system-diagnostics-module-filter">"筛选模块状态"</label>
                    <select id="system-diagnostics-module-filter"
                        on:change=move |event| {
                            let select = event_target::<web_sys::HtmlSelectElement>(&event);
                            filter.set(module_filter(&select.value()));
                        }>
                        <option value="">"全部状态"</option>
                        {options}
                    </select>
                </div>
                {move || module_table(&modules, filter.get())}
            }
            .into_any()
        }
    }
}

fn module_table(modules: &[Module], filter: Option<ModuleStatus>) -> AnyView {
    let rows = matching_modules(modules, filter)
        .map(|module| {
            view! {
                <tr>
                    <th scope="row"><code>{module.id.clone()}</code></th>
                    <td>{module.group.clone()}</td>
                    <td><span class=module.status.class()>{module.status.label()}</span></td>
                </tr>
            }
        })
        .collect_view();
    if rows.is_empty() {
        return view! { <p class="help" role="status">"当前筛选下没有模块。"</p> }.into_any();
    }
    let count = rows.len();
    let total = modules.len();
    view! {
        <p class="help" role="status">{format!("显示 {count} / {total} 项。")}</p>
        <div class="table-scroll">
            <table aria-label="诊断包模块状态">
                <thead><tr><th scope="col">"模块"</th><th scope="col">"分组"</th><th scope="col">"状态"</th></tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
    }.into_any()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostic_preview_projects_only_bounded_known_files_and_numeric_facts() {
        let summary = r#"{"startedAt":"2026-12-01T00:00:00.123456Z","uptimeSeconds":300,"procRssBytes":4096,
            "configFilesystem":{"totalBytes":1048576,"availableBytes":0,"path":"/private/fixture"},
            "moduleCounts":{"enabled":2,"disabled":1,"absent":24},"unrecognized":"discarded"}"#;
        let fixture = |summary: &str| DiagnosticsPreview {
            files: [
                ("modules.json", "[]"),
                ("README.txt", "说明"),
                ("summary.json", summary),
            ]
            .into_iter()
            .map(|(name, content)| DiagnosticFile {
                name: name.into(),
                size: content.len(),
                content: content.into(),
            })
            .collect(),
        };

        let snapshot = fixture(summary).snapshot().unwrap();
        assert_eq!(snapshot.file_sizes, [6, summary.len(), 2]);
        assert_eq!(snapshot.total_file_bytes, 6 + summary.len() + 2);
        assert_eq!(
            snapshot.summary.started_at.as_deref(),
            Some("2026-12-01T00:00:00.123456Z")
        );
        assert_eq!(snapshot.summary.uptime_seconds, 300);
        assert_eq!(snapshot.summary.module_counts.disabled, 1);
        assert!(snapshot.modules.is_none());
        assert!(snapshot.summary.proc_open_fds.is_none());
        let filesystem = snapshot.summary.config_filesystem.unwrap();
        assert_eq!(filesystem.total_bytes, 1048576);
        assert_eq!(filesystem.available_bytes, 0);

        let mut legacy: serde_json::Value = serde_json::from_str(summary).unwrap();
        let fields = legacy.as_object_mut().unwrap();
        fields.remove("configFilesystem");
        fields.remove("startedAt");
        let snapshot = fixture(&legacy.to_string()).snapshot().unwrap();
        assert!(snapshot.summary.config_filesystem.is_none());
        assert!(snapshot.summary.started_at.is_none());

        legacy["startedAt"] = serde_json::json!("2026-02-29T00:00:00Z");
        let snapshot = fixture(&legacy.to_string()).snapshot().unwrap();
        assert!(snapshot.summary.started_at.is_none());

        let mut duplicate = fixture(summary);
        duplicate.files[1].name = "modules.json".into();
        assert!(matches!(duplicate.snapshot(), Err(Error::BadResponse)));
        let mut wrong_size = fixture(summary);
        wrong_size.files[1].size = 2;
        assert!(matches!(wrong_size.snapshot(), Err(Error::BadResponse)));

        let sized = |total| {
            let mut preview = fixture(summary);
            let readme_size = total - preview.files[0].size - preview.files[2].size;
            preview.files[1].content = "x".repeat(readme_size);
            preview.files[1].size = readme_size;
            preview
        };
        let limit = sized(MAX_CONTENT_BYTES).snapshot().unwrap();
        assert_eq!(limit.total_file_bytes, MAX_CONTENT_BYTES);
        assert!(matches!(
            sized(MAX_CONTENT_BYTES + 1).snapshot(),
            Err(Error::BadResponse)
        ));
    }

    #[test]
    fn diagnostic_modules_require_valid_ids_groups_and_matching_status_totals() {
        let summary = r#"{"uptimeSeconds":300,"procRssBytes":4096,
            "moduleCounts":{"enabled":1,"disabled":1,"absent":0}}"#;
        let manifest = r#"[
            {"id":"notify","group":"system","status":"enabled","path":"/private/fixture"},
            {"id":"frpc","group":"tunnel","status":"disabled"}
        ]"#;
        let fixture = |summary: &str, modules: &str| DiagnosticsPreview {
            files: [
                ("README.txt", "说明"),
                ("summary.json", summary),
                ("modules.json", modules),
            ]
            .into_iter()
            .map(|(name, content)| DiagnosticFile {
                name: name.into(),
                size: content.len(),
                content: content.into(),
            })
            .collect(),
        };
        let snapshot = fixture(summary, manifest).snapshot().unwrap();
        let modules = snapshot.modules.unwrap();
        assert_eq!(modules.len(), 2);
        assert_eq!(modules[0].id, "notify");
        assert_eq!(modules[1].group, "tunnel");
        assert!(modules[1].status == ModuleStatus::Disabled);

        for bad in [
            manifest.replace("frpc", "notify"),
            manifest.replace("frpc", "../private"),
            manifest.replace("tunnel", "https://private.invalid"),
            manifest.replace("disabled", "absent"),
            manifest.replace("disabled", "custom"),
        ] {
            let snapshot = fixture(summary, &bad).snapshot().unwrap();
            assert!(snapshot.modules.is_none());
            assert_eq!(snapshot.summary.uptime_seconds, 300);
        }
        for count in [MAX_MODULES, MAX_MODULES + 1] {
            let modules = serde_json::Value::Array(
                (0..count)
                    .map(|index| {
                        serde_json::json!({
                            "id": format!("module-{index}"), "group": "system", "status": "enabled"
                        })
                    })
                    .collect(),
            );
            let summary = serde_json::json!({
                "uptimeSeconds": 300,
                "procRssBytes": 4096,
                "moduleCounts": {"enabled": count, "disabled": 0, "absent": 0},
            });
            let snapshot = fixture(&summary.to_string(), &modules.to_string())
                .snapshot()
                .unwrap();
            assert_eq!(snapshot.modules.is_some(), count == MAX_MODULES);
        }
    }

    #[test]
    fn diagnostic_module_filter_uses_known_states_and_preserves_snapshot_order() {
        let modules: Vec<Module> = serde_json::from_str(
            r#"[
                {"id":"webservice","group":"gateway","status":"enabled"},
                {"id":"frp","group":"tunnel","status":"disabled"},
                {"id":"logs","group":"system","status":"enabled"}
            ]"#,
        )
        .unwrap();
        let ids = |filter: &str| {
            matching_modules(&modules, module_filter(filter))
                .map(|module| module.id.as_str())
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(""), ["webservice", "frp", "logs"]);
        assert_eq!(ids("enabled"), ["webservice", "logs"]);
        assert_eq!(ids("disabled"), ["frp"]);
        assert!(ids("absent").is_empty());
        assert!(module_filter("unknown").is_none());
    }
}
