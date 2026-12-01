use std::cmp::Ordering;

use leptos::prelude::*;
use serde::Deserialize;
use wasm_bindgen_futures::spawn_local;

use crate::{
    api::{self, Error},
    list::{DEFAULT_PAGE_SIZE, filter_sorted, paginate},
};

const MOUNTS_PATH: &str = "api/storage/mounts";
const SAVED_MOUNTS_PATH: &str = "api/storage/mounts/saved";

#[derive(Deserialize)]
struct MountList {
    mounts: Vec<Mount>,
}

#[derive(Deserialize)]
struct SavedMountList {
    mounts: Vec<SavedMountRow>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SavedMountRow {
    key: String,
    name: String,
    group: String,
    enable: bool,
    read_only: bool,
    active_local: bool,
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

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MountRootResponse {
    entry: MountRootEntry,
    read_only: bool,
}

impl MountRootResponse {
    fn directory_policy(self) -> Result<bool, Error> {
        self.entry
            .is_dir
            .then_some(self.read_only)
            .ok_or(Error::BadResponse)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MountRootEntry {
    is_dir: bool,
}

struct RootCheck {
    name: String,
    outcome: Option<Result<bool, Error>>,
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

    fn root_stat_path(&self) -> Option<String> {
        (self.enable && matches!(self.kind, Driver::Local) && valid_mount_key(&self.key))
            .then(|| format!("api/storage/files/{}/stat", self.key))
    }
}

fn valid_mount_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 64
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn saved_local_mount_path(key: &str) -> Option<String> {
    valid_mount_key(key).then(|| format!("{MOUNTS_PATH}/{key}/saved"))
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
pub fn MountsView(administrator: bool) -> impl IntoView {
    let mounts = Action::new_local(|_: &()| async { api::get::<MountList>(MOUNTS_PATH).await });
    let saved_mounts =
        Action::new_local(|_: &()| async { api::get::<SavedMountList>(SAVED_MOUNTS_PATH).await });
    let selected = RwSignal::new(None::<Selection>);
    let comparison = RwSignal::new(ComparisonLoad::Idle);
    let root_check = administrator.then(|| RwSignal::new(None::<RootCheck>));
    let pending = Memo::new(move |_| {
        mounts.pending().get()
            || saved_mounts.pending().get()
            || selected.with(saved_pending)
            || comparison.with(|state| matches!(state, ComparisonLoad::Loading))
            || root_check.is_some_and(|check| {
                check.with(|check| check.as_ref().is_some_and(|item| item.outcome.is_none()))
            })
    });
    let query = RwSignal::new(String::new());
    let page = RwSignal::new(1_usize);
    let saved_page = RwSignal::new(1_usize);
    let only_unloaded = RwSignal::new(false);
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
                            if let Some(check) = root_check {
                                check.set(None);
                            }
                            mounts.dispatch(());
                        }
                    }>"刷新挂载"</button>
            </div>
            <section class="module-panel configuration-panel" aria-label="当前挂载设置"
                aria-busy=move || if mounts.pending().get() { "true" } else { "false" }>
                <h2>"当前挂载"</h2>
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
                            mount_table(&list.mounts, query, page, selected, comparison, pending, root_check)
                        }),
                    })
                }}
            </section>
            {move || root_check.and_then(|check| check.with(|item| item.as_ref().map(root_check_view)))}
            <section class="module-panel configuration-panel" aria-labelledby="saved-mounts-heading"
                aria-busy=move || if saved_mounts.pending().get() { "true" } else { "false" }>
                <div class="overview-heading">
                    <h2 id="saved-mounts-heading">"已保存的本地挂载"</h2>
                    <button type="button" class="quiet" disabled=move || pending.get()
                        on:click=move |_| {
                            if !pending.get_untracked() {
                                selected.set(None);
                                comparison.set(ComparisonLoad::Idle);
                                saved_page.set(1);
                                saved_mounts.dispatch(());
                            }
                        }>"读取已保存清单"</button>
                </div>
                <Show when=move || !saved_mounts.pending().get() && saved_mounts.value().with(|value| {
                    matches!(value.as_ref(), Some(Ok(list)) if !list.mounts.is_empty())
                })>
                    <div class="list-toolbar">
                        <label>
                            <input type="checkbox" prop:checked=move || only_unloaded.get()
                                on:change=move |_| {
                                    only_unloaded.update(|value| *value = !*value);
                                    saved_page.set(1);
                                }/>
                            "仅显示未加载的挂载"
                        </label>
                    </div>
                </Show>
                {move || {
                    if saved_mounts.pending().get() {
                        return view! { <p class="list-empty" role="status">"正在读取已保存的本地挂载…"</p> }.into_any();
                    }
                    saved_mounts.value().with(|value| match value.as_ref() {
                        None => ().into_any(),
                        Some(Err(error)) => view! {
                            <p class="list-empty" role="status">{notice(error)}</p>
                        }.into_any(),
                        Some(Ok(list)) if list.mounts.is_empty() => view! {
                            <p class="list-empty" role="status">"暂无已保存的本地挂载。"</p>
                        }.into_any(),
                        Some(Ok(list)) => saved_mount_table(&list.mounts, only_unloaded.get(),
                            saved_page, selected, comparison, pending),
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
    root_check: Option<RwSignal<Option<RootCheck>>>,
) -> AnyView {
    let matched = filter_sorted(mounts, query, Mount::fields, |_, _| Ordering::Equal);
    if matched.is_empty() {
        return view! { <p class="list-empty" role="status">"没有匹配的挂载。"</p> }.into_any();
    }
    let window = paginate(&matched, page.get(), DEFAULT_PAGE_SIZE);
    let current = window.number;
    let count = window.count;
    let rows = window
        .rows
        .iter()
        .map(|mount| {
            let [driver, enabled, policy] = mount.labels();
            let name = mount.name.clone();
            let saved = mount.saved_path().map(|path| {
                saved_mount_button(path, &mount.key, &name, selected, comparison, pending)
            });
            let root = root_check.map(|check| {
                let button = mount
                    .root_stat_path()
                    .map(|path| root_check_button(path, &name, check, pending));
                view! { <td>{button}</td> }
            });
            view! {
                <tr>
                    <th scope="row">{name}</th>
                    <td>{driver}</td><td>{enabled}</td><td>{policy}</td>
                    <td>{saved}</td>
                    {root}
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
                    {root_check.is_some().then(|| view! { <th scope="col">"根目录元数据"</th> })}
                </tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
        {mount_pagination("当前挂载分页", current, count, matched.len(), page)}
    }
    .into_any()
}

fn saved_mount_rows(mounts: &[SavedMountRow], only_unloaded: bool) -> Vec<&SavedMountRow> {
    mounts
        .iter()
        .filter(|mount| !only_unloaded || !mount.active_local)
        .collect()
}

fn saved_mount_table(
    mounts: &[SavedMountRow],
    only_unloaded: bool,
    page: RwSignal<usize>,
    selected: RwSignal<Option<Selection>>,
    comparison: RwSignal<ComparisonLoad>,
    pending: Memo<bool>,
) -> AnyView {
    let entries = saved_mount_rows(mounts, only_unloaded);
    if entries.is_empty() {
        return view! { <p class="list-empty" role="status">"没有尚未加载的本地挂载。"</p> }
            .into_any();
    }
    let window = paginate(&entries, page.get(), DEFAULT_PAGE_SIZE);
    let rows = window
        .rows
        .iter()
        .map(|mount| {
            let name = mount.name.clone();
            let group = if mount.group.is_empty() {
                "未分组"
            } else {
                &mount.group
            }
            .to_owned();
            let loaded = if mount.active_local {
                "已加载"
            } else {
                "未加载"
            };
            let enabled = enabled_label(mount.enable);
            let policy = policy_label(mount.read_only);
            let saved = saved_local_mount_path(&mount.key).map(|path| {
                saved_mount_button(path, &mount.key, &name, selected, comparison, pending)
            });
            view! {
                <tr>
                    <th scope="row">{name}</th><td>{group}</td><td>{loaded}</td>
                    <td>{enabled}</td><td>{policy}</td><td>{saved}</td>
                </tr>
            }
        })
        .collect_view();
    view! {
        <div class="table-scroll">
            <table aria-label="已保存的本地挂载">
                <thead><tr>
                    <th scope="col">"名称"</th><th scope="col">"分组"</th>
                    <th scope="col">"当前加载"</th><th scope="col">"保存的启停"</th>
                    <th scope="col">"保存的策略"</th><th scope="col">"详情"</th>
                </tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
        {mount_pagination("已保存挂载分页", window.number, window.count, entries.len(), page)}
    }
    .into_any()
}

fn mount_pagination(
    label: &'static str,
    current: usize,
    count: usize,
    total: usize,
    page: RwSignal<usize>,
) -> impl IntoView {
    view! {
        <nav class="list-pagination" aria-label=label>
            <span role="status">{format!("第 {current} / {count} 页，共 {total} 项")}</span>
            <button type="button" class="quiet" disabled={current <= 1}
                on:click=move |_| page.set(current.saturating_sub(1))>"上一页"</button>
            <button type="button" class="quiet" disabled={current >= count}
                on:click=move |_| page.set(current.saturating_add(1))>"下一页"</button>
        </nav>
    }
}

fn root_check_button(
    path: String,
    name: &str,
    check: RwSignal<Option<RootCheck>>,
    pending: Memo<bool>,
) -> impl IntoView + use<> {
    let label = format!("检查根目录 · {name}");
    let name = name.to_owned();
    view! {
        <button type="button" class="quiet" aria-label=label disabled=move || pending.get()
            on:click=move |_| {
                if pending.get_untracked() {
                    return;
                }
                check.set(Some(RootCheck { name: name.clone(), outcome: None }));
                let path = path.clone();
                spawn_local(async move {
                    let outcome = api::get::<MountRootResponse>(&path).await
                        .and_then(MountRootResponse::directory_policy);
                    let _ = check.try_update(|item| {
                        if let Some(item) = item {
                            item.outcome = Some(outcome);
                        }
                    });
                });
            }>"检查根目录"</button>
    }
}

fn root_check_view(check: &RootCheck) -> impl IntoView + use<> {
    let title = format!("根目录检查 · {}", check.name);
    let details = match check.outcome.as_ref() {
        None => view! {
            <p class="configuration-message" role="status">"正在读取根目录元数据…"</p>
        }
        .into_any(),
        Some(Err(error)) => {
            let message = match error {
                Error::Http(403) => "无权读取此挂载的根目录元数据。",
                Error::Http(404 | 501) => "此挂载的根目录元数据不可用。",
                _ => notice(error),
            };
            view! { <p class="configuration-message" role="status">{message}</p> }.into_any()
        }
        Some(Ok(read_only)) => view! {
            <p class="configuration-message" role="status">"根目录元数据可读取。"</p>
            <dl class="perf-card-body perf-readings">
                <div><dt>"配置的挂载策略"</dt><dd>{policy_label(*read_only)}</dd></div>
            </dl>
        }
        .into_any(),
    };
    view! {
        <section class="module-panel configuration-panel" aria-labelledby="mount-root-check-heading"
            aria-live="polite">
            <h2 id="mount-root-check-heading">{title}</h2>
            {details}
        </section>
    }
}

fn saved_mount_button(
    path: String,
    key: &str,
    name: &str,
    selected: RwSignal<Option<Selection>>,
    comparison: RwSignal<ComparisonLoad>,
    pending: Memo<bool>,
) -> impl IntoView + use<> {
    let key = key.to_owned();
    let action_label = format!("读取已保存设置 · {name}");
    let name = name.to_owned();
    view! {
        <button type="button" class="quiet" aria-label=action_label
            disabled=move || pending.get()
            on:click=move |_| {
                if pending.get_untracked() {
                    return;
                }
                comparison.set(ComparisonLoad::Idle);
                selected.set(Some(Selection { name: name.clone(), outcome: None }));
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
        assert_eq!(
            mount.root_stat_path().as_deref(),
            Some("api/storage/files/Local-12_A/stat")
        );
        mount.enable = false;
        assert!(mount.root_stat_path().is_none());
        assert!(mount.saved_path().is_some());
        mount.enable = true;
        for kind in [Driver::Webdav, Driver::Smb, Driver::Unknown] {
            mount.kind = kind;
            assert!(mount.saved_path().is_none());
            assert!(mount.root_stat_path().is_none());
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
            assert!(mount.root_stat_path().is_none(), "{key:?}");
        }
        mount.key = "a".repeat(64);
        assert!(mount.saved_path().is_some());
    }

    #[test]
    fn mount_root_check_only_interprets_directory_and_mount_policy_flags() {
        let response: MountRootResponse = serde_json::from_str(
            r#"{"entry":{"isDir":true,"path":"/private/path","name":"private"},"readOnly":true}"#,
        )
        .unwrap();
        assert!(response.directory_policy().unwrap());
        let response: MountRootResponse =
            serde_json::from_str(r#"{"entry":{"isDir":true},"readOnly":false}"#).unwrap();
        assert!(!response.directory_policy().unwrap());
        let response: MountRootResponse =
            serde_json::from_str(r#"{"entry":{"isDir":false},"readOnly":false}"#).unwrap();
        assert!(matches!(
            response.directory_policy(),
            Err(Error::BadResponse)
        ));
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
    fn saved_mount_list_filters_by_loaded_status_and_keeps_saved_order() {
        let list: SavedMountList = serde_json::from_str(r#"{"mounts":[
            {"key":"Loaded","name":"Disabled","group":"","enable":false,"readOnly":true,"activeLocal":true},
            {"key":"Draft","name":"With note","group":"Archives","enable":true,"readOnly":false,"activeLocal":false,
                "path":"/private/source","password":"fixture"},
            {"key":"other","name":"Draft","group":"","enable":false,"readOnly":false,"activeLocal":false}
        ]}"#).unwrap();
        let all = saved_mount_rows(&list.mounts, false);
        assert_eq!(
            all.iter()
                .map(|mount| mount.key.as_str())
                .collect::<Vec<_>>(),
            ["Loaded", "Draft", "other"]
        );
        let drafts = saved_mount_rows(&list.mounts, true);
        assert_eq!(
            drafts
                .iter()
                .map(|mount| mount.key.as_str())
                .collect::<Vec<_>>(),
            ["Draft", "other"]
        );
        assert_eq!(
            saved_local_mount_path(&drafts[0].key).as_deref(),
            Some("api/storage/mounts/Draft/saved")
        );
        assert!(drafts[0].enable);
        assert!(!drafts[1].enable);
    }

    #[test]
    fn saved_mount_list_applies_the_existing_page_limit() {
        let mounts = (0..=DEFAULT_PAGE_SIZE)
            .map(|index| SavedMountRow {
                key: format!("draft-{index}"),
                name: String::new(),
                group: String::new(),
                enable: false,
                read_only: true,
                active_local: false,
            })
            .collect::<Vec<_>>();
        let drafts = saved_mount_rows(&mounts, true);
        assert_eq!(
            paginate(&drafts, 1, DEFAULT_PAGE_SIZE).rows.len(),
            DEFAULT_PAGE_SIZE
        );
        assert_eq!(
            paginate(&drafts, 2, DEFAULT_PAGE_SIZE).rows[0].key,
            format!("draft-{DEFAULT_PAGE_SIZE}")
        );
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
