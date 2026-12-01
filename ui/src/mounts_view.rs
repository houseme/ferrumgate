use std::cmp::Ordering;

use leptos::prelude::*;
use serde::Deserialize;
use wasm_bindgen_futures::spawn_local;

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
    #[serde(default)]
    key: String,
    name: String,
    enable: bool,
    kind: Driver,
    read_only: bool,
}

#[derive(Deserialize)]
struct SavedLocalMountResponse {
    mount: SavedLocalMount,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SavedLocalMount {
    key: String,
    name: String,
    group: String,
    remark: String,
    enable: bool,
    read_only: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ComparisonResponse {
    active_local: bool,
    pending_changes: Option<MountChanges>,
}

impl ComparisonResponse {
    fn changes(self) -> Result<Option<MountChanges>, Error> {
        (self.active_local == self.pending_changes.is_some())
            .then_some(self.pending_changes)
            .ok_or(Error::BadResponse)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MountChanges {
    name: bool,
    group: bool,
    remark: bool,
    enable: bool,
    read_only: bool,
    path: bool,
}

impl MountChanges {
    fn fields(&self) -> [(&'static str, bool); 6] {
        [
            ("名称", self.name),
            ("分组", self.group),
            ("备注", self.remark),
            ("启停", self.enable),
            ("挂载策略", self.read_only),
            ("配置路径", self.path),
        ]
    }
}

enum ComparisonLoad {
    Idle,
    Loading,
    Complete(Result<Option<MountChanges>, Error>),
}

struct Selection {
    name: String,
    outcome: Option<Result<SavedLocalMount, Error>>,
}

fn saved_pending(selection: &Option<Selection>) -> bool {
    selection
        .as_ref()
        .is_some_and(|item| item.outcome.is_none())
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
            enabled_label(self.enable),
            policy_label(self.read_only),
        ]
    }

    fn fields(&self) -> [&str; 4] {
        let [driver, enabled, policy] = self.labels();
        [&self.name, driver, enabled, policy]
    }

    fn saved_path(&self) -> Option<String> {
        if matches!(self.kind, Driver::Local) {
            saved_local_mount_path(&self.key)
        } else {
            None
        }
    }
}

fn saved_local_mount_path(key: &str) -> Option<String> {
    (!key.is_empty()
        && key.len() <= 64
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')))
    .then(|| format!("{MOUNTS_PATH}/{key}/saved"))
}

impl SavedLocalMountResponse {
    fn for_key(self, key: &str) -> Result<SavedLocalMount, Error> {
        (self.mount.key == key)
            .then_some(self.mount)
            .ok_or(Error::BadResponse)
    }
}

fn enabled_label(enabled: bool) -> &'static str {
    if enabled { "已启用" } else { "已停用" }
}

fn policy_label(read_only: bool) -> &'static str {
    if read_only { "只读" } else { "读写" }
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
    let selected = RwSignal::new(None::<Selection>);
    let comparison = RwSignal::new(ComparisonLoad::Idle);
    let pending = Memo::new(move |_| {
        mounts.pending().get()
            || selected.with(saved_pending)
            || comparison.with(|state| matches!(state, ComparisonLoad::Loading))
    });
    let query = RwSignal::new(String::new());
    let page = RwSignal::new(1_usize);
    mounts.dispatch(());

    view! {
        <section class="overview configuration-view" aria-labelledby="mounts-heading">
            <div class="overview-heading">
                <h1 id="mounts-heading">"存储挂载"</h1>
                <button type="button" class="quiet"
                    disabled=move || pending.get()
                    on:click=move |_| {
                        if !pending.get_untracked() {
                            selected.set(None);
                            comparison.set(ComparisonLoad::Idle);
                            mounts.dispatch(());
                        }
                    }>"刷新挂载"</button>
            </div>
            <section class="module-panel configuration-panel" aria-label="当前挂载设置"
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
                        Some(Ok(list)) => query.with(|query| {
                            mount_table(&list.mounts, query, page, selected, comparison, pending)
                        }),
                    })
                }}
            </section>
            {move || selected.with(|item| {
                item.as_ref().map(|item| saved_view(item, selected, comparison, pending))
            })}
        </section>
    }
}

fn mount_table(
    mounts: &[Mount],
    query: &str,
    page: RwSignal<usize>,
    selected: RwSignal<Option<Selection>>,
    comparison: RwSignal<ComparisonLoad>,
    pending: Memo<bool>,
) -> AnyView {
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
            let saved = mount.saved_path().map(|path| {
                let key = mount.key.clone();
                let selected_name = name.clone();
                let action_label = format!("读取已保存设置 · {name}");
                view! {
                    <button type="button" class="quiet" aria-label=action_label
                        disabled=move || pending.get()
                        on:click=move |_| {
                            if pending.get_untracked() {
                                return;
                            }
                            comparison.set(ComparisonLoad::Idle);
                            selected.set(Some(Selection { name: selected_name.clone(), outcome: None }));
                            let path = path.clone();
                            let key = key.clone();
                            spawn_local(async move {
                                let outcome = api::get::<SavedLocalMountResponse>(&path).await
                                    .and_then(|response| response.for_key(&key));
                                let _ = selected.try_update(|item| {
                                    if let Some(item) = item {
                                        item.outcome = Some(outcome);
                                    }
                                });
                            });
                        }>"读取已保存设置"</button>
                }
            });
            view! {
                <tr>
                    <th scope="row">{name}</th>
                    <td>{driver}</td><td>{enabled}</td><td>{policy}</td>
                    <td>{saved}</td>
                </tr>
            }
        })
        .collect_view();

    view! {
        <div class="table-scroll">
            <table aria-label="当前挂载设置">
                <thead><tr>
                    <th scope="col">"名称"</th><th scope="col">"挂载类型"</th>
                    <th scope="col">"当前启停"</th><th scope="col">"当前策略"</th>
                    <th scope="col">"已保存设置"</th>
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

fn saved_view(
    selection: &Selection,
    selected: RwSignal<Option<Selection>>,
    comparison: RwSignal<ComparisonLoad>,
    pending: Memo<bool>,
) -> impl IntoView + use<> {
    let title = format!("已保存设置 · {}", selection.name);
    let details = match selection.outcome.as_ref() {
        None => view! {
            <p class="list-empty" role="status">"正在读取已保存设置…"</p>
        }
        .into_any(),
        Some(Err(error)) => {
            let message = match error {
                Error::Http(404) => "找不到该挂载的已保存设置。",
                Error::Http(501) => "此挂载的已保存设置不可用。",
                _ => notice(error),
            };
            view! { <p class="list-empty" role="status">{message}</p> }.into_any()
        }
        Some(Ok(mount)) => {
            let key = mount.key.clone();
            let name = mount.name.clone();
            let group = mount.group.clone();
            let remark = mount.remark.clone();
            let enabled = enabled_label(mount.enable);
            let policy = policy_label(mount.read_only);
            view! {
                <p class="configuration-message">"显示下次启动将加载的设置。"</p>
                <dl class="perf-card-body perf-readings">
                    <div><dt>"名称"</dt><dd>{name}</dd></div>
                    <div><dt>"分组"</dt><dd>{if group.is_empty() { "未分组".into() } else { group }}</dd></div>
                    <div><dt>"备注"</dt><dd>{if remark.is_empty() { "—".into() } else { remark }}</dd></div>
                    <div><dt>"启停"</dt><dd>{enabled}</dd></div>
                    <div><dt>"挂载策略"</dt><dd>{policy}</dd></div>
                </dl>
                <button type="button" class="quiet" disabled=move || pending.get()
                    on:click=move |_| {
                        if pending.get_untracked() || !selected.with_untracked(|selection| {
                            matches!(selection.as_ref().and_then(|item| item.outcome.as_ref()),
                                Some(Ok(mount)) if mount.key == key)
                        }) {
                            return;
                        }
                        let Some(path) = saved_local_mount_path(&key) else {
                            return;
                        };
                        comparison.set(ComparisonLoad::Loading);
                        spawn_local(async move {
                            let outcome = api::get::<ComparisonResponse>(&format!("{path}/compare")).await
                                .and_then(ComparisonResponse::changes);
                            let _ = comparison.try_set(ComparisonLoad::Complete(outcome));
                        });
                    }>"对比当前设置"</button>
                {move || comparison.with(comparison_view)}
            }.into_any()
        }
    };
    view! {
        <section class="module-panel configuration-panel" aria-labelledby="saved-mount-heading"
            aria-live="polite">
            <h2 id="saved-mount-heading">{title}</h2>
            {details}
        </section>
    }
}

fn comparison_view(state: &ComparisonLoad) -> AnyView {
    match state {
        ComparisonLoad::Idle => ().into_any(),
        ComparisonLoad::Loading => view! {
            <p class="list-empty" role="status">"正在对比挂载设置…"</p>
        }
        .into_any(),
        ComparisonLoad::Complete(Err(error)) => {
            let message = match error {
                Error::Http(404 | 501) => "无法获取此挂载的配置差异。",
                _ => notice(error),
            };
            view! { <p class="list-empty" role="status">{message}</p> }.into_any()
        }
        ComparisonLoad::Complete(Ok(None)) => view! {
            <p class="configuration-message" role="status">"当前运行中没有同标识的本地挂载。"</p>
        }
        .into_any(),
        ComparisonLoad::Complete(Ok(Some(changes))) => {
            let fields = changes.fields().into_iter().map(|(field, changed)| view! {
                <div><dt>{field}</dt><dd>{if changed { "已变化" } else { "未变化" }}</dd></div>
            }).collect_view();
            view! {
                <h3 id="saved-mount-comparison-heading">"与当前设置的差异"</h3>
                <dl aria-labelledby="saved-mount-comparison-heading" class="perf-card-body perf-readings">
                    {fields}
                </dl>
            }.into_any()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_inventory_searches_only_the_displayed_configuration() {
        let list: MountList = serde_json::from_str(
            r#"{"mounts":[
                {"key":"Private-Key","name":"档案","enable":true,"kind":"local","readOnly":true,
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

    #[test]
    fn saved_mount_requests_use_only_exact_local_keys() {
        let mut mount = Mount {
            key: "Local-12_A".into(),
            name: "Archive".into(),
            enable: true,
            kind: Driver::Local,
            read_only: true,
        };
        assert_eq!(
            mount.saved_path().as_deref(),
            Some("api/storage/mounts/Local-12_A/saved")
        );
        for kind in [Driver::Webdav, Driver::Smb, Driver::Unknown] {
            mount.kind = kind;
            assert!(mount.saved_path().is_none());
        }
        mount.kind = Driver::Local;
        for key in [
            "",
            "..",
            "../other",
            "a%2fb",
            "a?b",
            "a#b",
            " a",
            "本地",
            &"a".repeat(65),
        ] {
            mount.key = key.into();
            assert!(mount.saved_path().is_none(), "{key:?}");
        }
        mount.key = "a".repeat(64);
        assert!(mount.saved_path().is_some());
    }

    #[test]
    fn saved_mount_summary_requires_the_selected_key() {
        let response = || {
            serde_json::from_str::<SavedLocalMountResponse>(
            r#"{"mount":{"key":"Local","name":"Saved archive","group":"Archives","remark":"Notes",
                "enable":false,"readOnly":true,"path":"/private/source","password":"not used"}}"#,
        ).unwrap()
        };
        assert!(matches!(
            response().for_key("local"),
            Err(Error::BadResponse)
        ));
        let saved = response().for_key("Local").unwrap();
        assert_eq!(saved.name, "Saved archive");
        assert_eq!(saved.group, "Archives");
        assert_eq!(saved.remark, "Notes");
        assert!(!saved.enable);
        assert!(saved.read_only);
    }

    #[test]
    fn saved_mount_comparison_exposes_only_boolean_field_changes() {
        let response: ComparisonResponse = serde_json::from_str(
            r#"{"activeLocal":true,"pendingChanges":{"name":true,"group":false,"remark":true,
                "enable":false,"readOnly":true,"path":true,"previousPath":"/private/old",
                "currentPath":"/private/new","password":"fixture"}}"#,
        )
        .unwrap();
        assert_eq!(
            response.changes().unwrap().unwrap().fields(),
            [
                ("名称", true),
                ("分组", false),
                ("备注", true),
                ("启停", false),
                ("挂载策略", true),
                ("配置路径", true),
            ]
        );
        assert!(
            serde_json::from_str::<ComparisonResponse>(
                r#"{"activeLocal":true,"pendingChanges":{"name":false,"group":false,"remark":false,
                "enable":false,"readOnly":false,"path":"/private/new"}}"#,
            )
            .is_err()
        );
    }

    #[test]
    fn saved_mount_comparison_distinguishes_a_missing_active_baseline() {
        let without_active = serde_json::from_str::<ComparisonResponse>(
            r#"{"activeLocal":false,"pendingChanges":null}"#,
        )
        .unwrap();
        assert!(without_active.changes().unwrap().is_none());
        let invalid = serde_json::from_str::<ComparisonResponse>(
            r#"{"activeLocal":true,"pendingChanges":null}"#,
        )
        .unwrap();
        assert!(matches!(invalid.changes(), Err(Error::BadResponse)));
    }
}
