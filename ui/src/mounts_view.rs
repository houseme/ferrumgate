use std::{cmp::Ordering, sync::Arc};

use leptos::prelude::*;
use serde::{Deserialize, Serialize};
use wasm_bindgen_futures::spawn_local;

mod digest;
mod transfer;
mod upload;
mod webdav;

use crate::{
    api::{self, Error},
    list::{DEFAULT_PAGE_SIZE, filter_sorted, paginate},
};

const MOUNTS_PATH: &str = "api/storage/mounts";
const SAVED_MOUNTS_PATH: &str = "api/storage/mounts/saved";
const MAX_ROOT_ENTRIES: usize = 10_000;
const MAX_ENTRY_PATH_BYTES: usize = 4096;
const MAX_SEARCH_CHARS: usize = 128;
const MAX_BASENAME_BYTES: usize = 255;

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
    #[serde(default)]
    group: String,
    enable: bool,
    kind: Driver,
    read_only: bool,
    skip_verify: Option<bool>,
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

#[derive(Deserialize)]
struct MountRootList {
    entries: Vec<MountRootListEntry>,
    path: Option<String>,
    #[serde(rename = "readOnly")]
    read_only: Option<bool>,
    #[serde(rename = "renameAvailable", default)]
    rename_available: bool,
    #[serde(rename = "copyAvailable", default)]
    copy_available: bool,
    #[serde(rename = "uploadMaxBytes")]
    upload_max_bytes: Option<u64>,
}

impl MountRootList {
    fn into_entries(self) -> Result<Vec<MountRootListEntry>, Error> {
        (self.entries.len() <= MAX_ROOT_ENTRIES)
            .then_some(self.entries)
            .ok_or(Error::BadResponse)
    }

    fn for_directory(self, directory: &str) -> Result<EntryResult, Error> {
        if self.path.as_deref() != Some(directory) {
            return Err(Error::BadResponse);
        }
        let writable = self.read_only == Some(false);
        let rename_available = writable && self.rename_available;
        Ok(EntryResult::Entries {
            entries: self.into_entries()?,
            writable,
            rename_available,
        })
    }

    fn for_root(self, mount_writable: bool) -> Result<RootResult, Error> {
        let writable =
            mount_writable && self.path.as_deref() == Some("") && self.read_only == Some(false);
        let rename_available = writable && self.rename_available;
        let copy_available = writable && self.copy_available;
        let upload_max_bytes = self.upload_max_bytes.filter(|&bytes| writable && bytes > 0);
        Ok(RootResult::Entries {
            entries: self.into_entries()?,
            writable,
            rename_available,
            copy_available,
            upload_max_bytes,
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MountRootListEntry {
    name: String,
    is_dir: bool,
    #[serde(default)]
    path: String,
}

impl MountRootListEntry {
    fn display_name(&self) -> &str {
        if safe_entry_name(&self.name) {
            &self.name
        } else {
            "名称不可显示"
        }
    }

    fn read_target(&self, parent: Option<&str>) -> Option<&str> {
        if self.path.len() > MAX_ENTRY_PATH_BYTES || !valid_entry_segment(&self.name) {
            return None;
        }
        let leaf = match parent {
            Some(parent) if valid_entry_segment(parent) => {
                self.path.strip_prefix(parent)?.strip_prefix('/')?
            }
            Some(_) => return None,
            None => &self.path,
        };
        (leaf == self.name).then_some(&self.path)
    }
}

fn safe_entry_name(name: &str) -> bool {
    !name.trim().is_empty() && !matches!(name, "." | "..") && !name.chars().any(|character| {
        character.is_control()
            || matches!(character, '/' | '\\' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    })
}

fn valid_entry_segment(name: &str) -> bool {
    // Check what the URL normalizer and lossy directory listing could otherwise reinterpret.
    safe_entry_name(name)
        && !name.contains(['%', '\u{fffd}'])
        && !matches!(name.as_bytes(), [drive, b':', ..] if drive.is_ascii_alphabetic())
}

#[derive(Deserialize)]
struct EntryStatResponse {
    entry: EntryStat,
    #[serde(rename = "readOnly")]
    read_only: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EntryStat {
    name: String,
    path: String,
    is_dir: bool,
    size: u64,
    modified: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FileMetadata {
    size: u64,
    writable_modified: Option<String>,
}

impl EntryStatResponse {
    fn for_target(self, name: &str, target: &str, is_dir: bool) -> Result<EntryResult, Error> {
        if self.entry.name != name || self.entry.path != target || self.entry.is_dir != is_dir {
            return Err(Error::BadResponse);
        }
        Ok(if is_dir {
            EntryResult::Directory
        } else {
            EntryResult::File(FileMetadata {
                size: self.entry.size,
                writable_modified: self.entry.modified.filter(|modified| {
                    self.read_only == Some(false)
                        && (20..=35).contains(&modified.len())
                        && modified.is_ascii()
                }),
            })
        })
    }
}

enum EntryResult {
    Directory,
    File(FileMetadata),
    Entries {
        entries: Vec<MountRootListEntry>,
        writable: bool,
        rename_available: bool,
    },
}

struct EntryRead {
    key: String,
    index: usize,
    name: String,
    parent: Option<String>,
    operation: RootOperation,
    outcome: Option<Result<EntryResult, Error>>,
    retained_entries: Option<Vec<MountRootListEntry>>,
}

#[derive(Clone, Copy)]
enum RootOperation {
    Stat,
    List,
}

impl RootOperation {
    fn endpoint(self) -> &'static str {
        match self {
            Self::Stat => "stat",
            Self::List => "list",
        }
    }

    async fn load(self, path: &str, mount_writable: bool) -> Result<RootResult, Error> {
        match self {
            Self::Stat => api::get::<MountRootResponse>(path)
                .await
                .and_then(MountRootResponse::directory_policy)
                .map(RootResult::Metadata),
            Self::List => api::get::<MountRootList>(path)
                .await
                .and_then(|response| response.for_root(mount_writable)),
        }
    }

    fn entry_target<'a>(
        self,
        entry: &'a MountRootListEntry,
        parent: Option<&str>,
    ) -> Option<&'a str> {
        if matches!(self, Self::List) && (parent.is_some() || !entry.is_dir) {
            return None;
        }
        entry.read_target(parent)
    }

    async fn load_entry(
        self,
        path: &str,
        name: &str,
        target: &str,
        is_dir: bool,
    ) -> Result<EntryResult, Error> {
        match self {
            Self::Stat => api::get::<EntryStatResponse>(path)
                .await
                .and_then(|response| response.for_target(name, target, is_dir)),
            Self::List => api::get::<MountRootList>(path)
                .await
                .and_then(|response| response.for_directory(target)),
        }
    }
}

enum RootResult {
    Metadata(bool),
    Entries {
        entries: Vec<MountRootListEntry>,
        writable: bool,
        rename_available: bool,
        copy_available: bool,
        upload_max_bytes: Option<u64>,
    },
}

struct RootRead {
    key: String,
    name: String,
    operation: RootOperation,
    outcome: Option<Result<RootResult, Error>>,
    retained_entries: Option<Vec<MountRootListEntry>>,
}

impl RootRead {
    fn start(previous: Option<Self>, key: &str, name: &str, operation: RootOperation) -> Self {
        let retained_entries = previous
            .filter(|read| {
                read.key == key
                    && matches!(
                        (read.operation, operation),
                        (RootOperation::List, RootOperation::List)
                    )
            })
            .and_then(|read| match read.outcome {
                Some(Ok(RootResult::Entries { entries, .. })) => Some(entries),
                _ => read.retained_entries,
            });
        Self {
            key: key.to_owned(),
            name: name.to_owned(),
            operation,
            outcome: None,
            retained_entries,
        }
    }

    fn finish(&mut self, outcome: Result<RootResult, Error>) {
        if !matches!(&outcome, Err(error) if temporary_directory_error(error)) {
            self.retained_entries = None;
        }
        self.outcome = Some(outcome);
    }

    fn entries(&self) -> Option<&[MountRootListEntry]> {
        self.current_entries().or(self.retained_entries.as_deref())
    }

    fn current_entries(&self) -> Option<&[MountRootListEntry]> {
        match self.outcome.as_ref() {
            Some(Ok(RootResult::Entries { entries, .. })) => Some(entries),
            _ => None,
        }
    }

    fn writable(&self, key: &str) -> bool {
        self.key == key
            && matches!(
                self.outcome.as_ref(),
                Some(Ok(RootResult::Entries { writable: true, .. }))
            )
    }

    fn can_rename(&self, key: &str) -> bool {
        self.key == key
            && matches!(
                self.outcome.as_ref(),
                Some(Ok(RootResult::Entries {
                    writable: true,
                    rename_available: true,
                    ..
                }))
            )
    }

    fn can_copy(&self, key: &str, size: u64) -> bool {
        self.key == key
            && matches!(
                self.outcome.as_ref(),
                Some(Ok(RootResult::Entries {
                    writable: true,
                    copy_available: true,
                    upload_max_bytes: Some(limit),
                    ..
                })) if *limit > 0 && size <= *limit
            )
    }

    fn upload_limit(&self, key: &str) -> Option<u64> {
        if self.key != key {
            return None;
        }
        match self.outcome.as_ref()? {
            Ok(RootResult::Entries {
                writable: true,
                upload_max_bytes,
                ..
            }) => *upload_max_bytes,
            _ => None,
        }
    }
}

enum DirectoryCreation {
    Editing(Option<&'static str>),
    Review(String),
    Pending,
    Complete,
    NeedsRefresh(&'static str),
}

#[derive(Serialize)]
struct CreateDirectory<'a> {
    path: &'a str,
}

#[derive(Deserialize)]
struct CreatedDirectory {
    ok: bool,
    path: String,
}

impl CreatedDirectory {
    fn confirm(self, name: &str) -> Result<(), Error> {
        if self.ok && self.path == name {
            Ok(())
        } else {
            Err(Error::BadResponse)
        }
    }
}

fn temporary_directory_error(error: &Error) -> bool {
    matches!(
        error,
        Error::Connection | Error::Http(408 | 429 | 500 | 502 | 503 | 504)
    )
}

impl EntryRead {
    fn start(
        previous: Option<Self>,
        key: &str,
        index: usize,
        name: &str,
        parent: Option<&str>,
        operation: RootOperation,
    ) -> Self {
        let retained_entries = previous
            .filter(|read| {
                matches!(
                    (read.operation, operation),
                    (RootOperation::List, RootOperation::List)
                ) && parent.is_none()
                    && read.parent.is_none()
                    && read.key == key
                    && read.index == index
                    && read.name == name
            })
            .and_then(|read| match read.outcome {
                Some(Ok(EntryResult::Entries { entries, .. })) => Some(entries),
                _ => read.retained_entries,
            });
        Self {
            key: key.to_owned(),
            index,
            name: name.to_owned(),
            parent: parent.map(str::to_owned),
            operation,
            outcome: None,
            retained_entries,
        }
    }

    fn finish(&mut self, outcome: Result<EntryResult, Error>) {
        if !matches!(&outcome, Err(error) if temporary_directory_error(error)) {
            self.retained_entries = None;
        }
        self.outcome = Some(outcome);
    }

    fn entries(&self) -> Option<&[MountRootListEntry]> {
        self.current_entries().or(self.retained_entries.as_deref())
    }

    fn current_entries(&self) -> Option<&[MountRootListEntry]> {
        match self.outcome.as_ref()? {
            Ok(EntryResult::Entries { entries, .. }) => Some(entries),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
struct DirectoryPage {
    query: RwSignal<String>,
    is_dir_filter: RwSignal<Option<bool>>,
    order: RwSignal<DirectoryOrder>,
    page: RwSignal<usize>,
    indices: Memo<Arc<Vec<usize>>>,
}

#[derive(Clone, Copy)]
enum DirectoryOrder {
    Source,
    NameAscending,
    NameDescending,
}

impl DirectoryPage {
    fn new<S: Send + Sync + 'static>(
        loaded: RwSignal<Option<S>>,
        entries: fn(&S) -> Option<&[MountRootListEntry]>,
    ) -> Self {
        let query = RwSignal::new(String::new());
        let is_dir_filter = RwSignal::new(None);
        let order = RwSignal::new(DirectoryOrder::Source);
        let ordered = Memo::new(move |_| {
            loaded.with(|snapshot| {
                Arc::new(ordered_directory_indices(
                    snapshot.as_ref().and_then(entries).unwrap_or_default(),
                    order.get(),
                ))
            })
        });
        Self {
            query,
            is_dir_filter,
            order,
            page: RwSignal::new(1_usize),
            indices: Memo::new(move |_| {
                query.with(|query| {
                    let ordered = ordered.get();
                    let is_dir = is_dir_filter.get();
                    if query.trim().is_empty() && is_dir.is_none() {
                        return ordered;
                    }
                    loaded.with(|snapshot| {
                        Arc::new(matching_directory_indices(
                            snapshot.as_ref().and_then(entries).unwrap_or_default(),
                            &ordered,
                            query,
                            is_dir,
                        ))
                    })
                })
            }),
        }
    }

    fn reset(self) {
        self.query.set(String::new());
        self.is_dir_filter.set(None);
        self.order.set(DirectoryOrder::Source);
        self.page.set(1);
    }

    fn with_visible_rows<T>(self, read: impl FnOnce(&[usize]) -> T) -> T {
        self.indices.with(|indices| {
            read(paginate(indices.as_slice(), self.page.get(), DEFAULT_PAGE_SIZE).rows)
        })
    }

    fn clamp_page(self) {
        let Some(requested) = self.page.try_get_untracked().filter(|&page| page > 1) else {
            return;
        };
        if let Some(page) = self.indices.try_with_untracked(|indices| {
            paginate(indices.as_slice(), requested, DEFAULT_PAGE_SIZE).number
        }) && page != requested
        {
            let _ = self.page.try_set(page);
        }
    }
}

#[derive(Clone, Copy)]
struct RootPanel {
    read: RwSignal<Option<RootRead>>,
    directory: DirectoryPage,
    entry: RwSignal<Option<EntryRead>>,
    child: RwSignal<Option<EntryRead>>,
    child_entry: RwSignal<Option<EntryRead>>,
    child_directory: DirectoryPage,
    creation: RwSignal<DirectoryCreation>,
    transfer: RwSignal<transfer::State>,
    upload: RwSignal<upload::State>,
    refresh_required: Memo<bool>,
}

impl RootPanel {
    fn new() -> Self {
        let read = RwSignal::new(None::<RootRead>);
        let child = RwSignal::new(None::<EntryRead>);
        let creation = RwSignal::new(DirectoryCreation::Editing(None));
        let transfer = RwSignal::new(transfer::State::Editing(None));
        let upload = RwSignal::new(upload::State::Idle);
        Self {
            read,
            directory: DirectoryPage::new(read, RootRead::entries),
            entry: RwSignal::new(None::<EntryRead>),
            child,
            child_entry: RwSignal::new(None::<EntryRead>),
            child_directory: DirectoryPage::new(child, EntryRead::entries),
            creation,
            transfer,
            upload,
            refresh_required: Memo::new(move |_| {
                transfer.with(transfer::State::needs_refresh)
                    || upload.with(upload::State::needs_refresh)
                    || creation.with(|state| matches!(state, DirectoryCreation::NeedsRefresh(_)))
            }),
        }
    }
}

#[derive(Clone, Copy)]
struct DirectoryView<'a> {
    key: &'a str,
    parent: Option<&'a str>,
    root: RootPanel,
    pending: Memo<bool>,
    actions: bool,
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

    fn fields(&self) -> [&str; 5] {
        let [driver, enabled, policy] = self.labels();
        [
            &self.name,
            group_label(&self.group),
            driver,
            enabled,
            policy,
        ]
    }

    fn saved_path(&self) -> Option<String> {
        if matches!(self.kind, Driver::Local) {
            saved_local_mount_path(&self.key)
        } else {
            None
        }
    }

    fn root_path(&self, operation: RootOperation) -> Option<String> {
        if self.enable && matches!(self.kind, Driver::Local) {
            local_file_path(&self.key, operation)
        } else {
            None
        }
    }
}

fn local_file_path(key: &str, operation: RootOperation) -> Option<String> {
    valid_mount_key(key).then(|| format!("api/storage/files/{key}/{}", operation.endpoint()))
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

fn group_label(group: &str) -> &str {
    match group.trim() {
        "" => "未分组",
        group => group,
    }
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
    let panels = administrator.then(|| (RootPanel::new(), webdav::Panel::new()));
    let root_panel = panels.map(|(root, _)| root);
    let webdav_panel = panels.map(|(_, webdav)| webdav);
    let pending = Memo::new(move |_| {
        mounts.pending().get()
            || saved_mounts.pending().get()
            || selected.with(saved_pending)
            || comparison.with(|state| matches!(state, ComparisonLoad::Loading))
            || webdav_panel.is_some_and(webdav::Panel::pending)
            || root_panel.is_some_and(|root| {
                root.read
                    .with(|read| read.as_ref().is_some_and(|item| item.outcome.is_none()))
                    || root
                        .creation
                        .with(|state| matches!(state, DirectoryCreation::Pending))
                    || root.transfer.with(transfer::State::pending)
                    || root.upload.with(upload::State::pending)
                    || root
                        .entry
                        .with(|read| read.as_ref().is_some_and(|item| item.outcome.is_none()))
                    || root
                        .child
                        .with(|read| read.as_ref().is_some_and(|item| item.outcome.is_none()))
                    || root
                        .child_entry
                        .with(|read| read.as_ref().is_some_and(|item| item.outcome.is_none()))
            })
    });
    let query = RwSignal::new(String::new());
    let page = RwSignal::new(1_usize);
    let saved_page = RwSignal::new(1_usize);
    let saved_query = RwSignal::new(String::new());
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
                            if let Some(webdav) = webdav_panel {
                                webdav.clear();
                            }
                            if let Some(root) = root_panel {
                                root.read.set(None);
                                root.entry.set(None);
                                root.child.set(None);
                                root.child_entry.set(None);
                                root.creation.set(DirectoryCreation::Editing(None));
                                root.transfer.set(transfer::State::Editing(None));
                                root.upload.set(upload::State::Idle);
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
                            mount_table(&list.mounts, query, page, selected, comparison, pending, panels)
                        }),
                    })
                }}
            </section>
            {move || root_panel.and_then(|root| {
                root.read.with(|item| item.as_ref().map(|item| root_read_view(item, root, pending)))
            })}
            {move || webdav_panel.map(|webdav| webdav.view(pending))}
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
                        <label for="saved-mounts-filter">"筛选名称或分组"</label>
                        <input id="saved-mounts-filter" type="search" maxlength=MAX_SEARCH_CHARS
                            prop:value=move || saved_query.get()
                            on:input=move |event| {
                                let value = event_target_value(&event).chars().take(MAX_SEARCH_CHARS).collect();
                                saved_page.set(1);
                                saved_query.set(value);
                            }/>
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
                        Some(Ok(list)) => saved_query.with(|query| {
                            saved_mount_table(&list.mounts, query, only_unloaded.get(),
                                saved_page, selected, comparison, pending)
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
    panels: Option<(RootPanel, webdav::Panel)>,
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
            let group = group_label(&mount.group).to_owned();
            let saved = mount.saved_path().map(|path| {
                saved_mount_button(path, &mount.key, &name, selected, comparison, pending)
            });
            let root = panels.map(|(root, webdav)| {
                let button = |operation| {
                    mount.root_path(operation).map(|path| {
                        root_read_button(
                            path,
                            &mount.key,
                            &name,
                            operation,
                            !mount.read_only,
                            root,
                            pending,
                        )
                    })
                };
                view! { <td>{button(RootOperation::Stat)}{button(RootOperation::List)}{webdav.button(mount, pending)}</td> }
            });
            view! {
                <tr>
                    <th scope="row">{name}</th>
                    <td>{group}</td>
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
                    <th scope="col">"名称"</th><th scope="col">"分组"</th><th scope="col">"挂载类型"</th>
                    <th scope="col">"当前启停"</th><th scope="col">"当前策略"</th>
                    <th scope="col">"已保存设置"</th>
                    {panels.is_some().then(|| view! { <th scope="col">"根目录"</th> })}
                </tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
        {mount_pagination("当前挂载分页", current, count, matched.len(), page)}
    }
    .into_any()
}

fn saved_mount_rows<'a>(
    mounts: &'a [SavedMountRow],
    query: &str,
    only_unloaded: bool,
) -> Vec<&'a SavedMountRow> {
    let mut matched = filter_sorted(
        mounts,
        query,
        |mount| [mount.name.as_str(), group_label(&mount.group)],
        |_, _| Ordering::Equal,
    );
    if only_unloaded {
        matched.retain(|mount| !mount.active_local);
    }
    matched
}

fn saved_mount_table(
    mounts: &[SavedMountRow],
    query: &str,
    only_unloaded: bool,
    page: RwSignal<usize>,
    selected: RwSignal<Option<Selection>>,
    comparison: RwSignal<ComparisonLoad>,
    pending: Memo<bool>,
) -> AnyView {
    let entries = saved_mount_rows(mounts, query, only_unloaded);
    if entries.is_empty() {
        let notice = if only_unloaded && query.trim().is_empty() {
            "没有尚未加载的本地挂载。"
        } else {
            "没有匹配的已保存挂载。"
        };
        return view! { <p class="list-empty" role="status">{notice}</p> }.into_any();
    }
    let window = paginate(&entries, page.get(), DEFAULT_PAGE_SIZE);
    let rows = window
        .rows
        .iter()
        .map(|mount| {
            let name = mount.name.clone();
            let group = group_label(&mount.group).to_owned();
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

fn root_read_button(
    path: String,
    key: &str,
    name: &str,
    operation: RootOperation,
    mount_writable: bool,
    root: RootPanel,
    pending: Memo<bool>,
) -> impl IntoView + use<> {
    let text = match operation {
        RootOperation::Stat => "检查根目录",
        RootOperation::List => "读取根目录清单",
    };
    let label = format!("{text} · {name}");
    let key = key.to_owned();
    let name = name.to_owned();
    view! {
        <button type="button" class="quiet" aria-label=label disabled=move || pending.get()
            on:click=move |_| {
                if pending.get_untracked() {
                    return;
                }
                root.creation.set(DirectoryCreation::Editing(None));
                root.transfer.set(transfer::State::Editing(None));
                root.upload.set(upload::State::Idle);
                if begin_root_read(root, &key, &name, operation) {
                    let path = path.clone();
                    spawn_local(load_root(root, path, operation, mount_writable));
                }
            }>{text}</button>
    }
}

fn begin_root_read(root: RootPanel, key: &str, name: &str, operation: RootOperation) -> bool {
    batch(|| {
        let Some(retains) = root.read.try_update(|slot| {
            let next = RootRead::start(slot.take(), key, name, operation);
            let retains = next.retained_entries.is_some();
            *slot = Some(next);
            retains
        }) else {
            return false;
        };
        if !retains {
            root.directory.reset();
        }
        root.entry.set(None);
        root.child.set(None);
        root.child_entry.set(None);
        true
    })
}

async fn load_root(root: RootPanel, path: String, operation: RootOperation, mount_writable: bool) {
    let outcome = operation.load(&path, mount_writable).await;
    let refreshed_directory = matches!(&outcome, Ok(RootResult::Entries { .. }));
    batch(|| {
        let updated = root
            .read
            .try_update(|item| item.as_mut().map(|item| item.finish(outcome)).is_some());
        if updated == Some(true) && refreshed_directory {
            root.directory.clamp_page();
        }
    });
}

fn root_read_view(read: &RootRead, root: RootPanel, pending: Memo<bool>) -> impl IntoView + use<> {
    let (title, loading, forbidden, unavailable) = match read.operation {
        RootOperation::Stat => (
            "根目录检查",
            "正在读取根目录元数据…",
            "无权读取此挂载的根目录元数据。",
            "此挂载的根目录元数据不可用。",
        ),
        RootOperation::List => (
            "根目录清单",
            "正在读取根目录清单…",
            "无权读取此挂载的根目录清单。",
            "此挂载的根目录清单不可用。",
        ),
    };
    let title = format!("{title} · {}", read.name);
    let details = match read.outcome.as_ref() {
        None => view! {
            <p class="configuration-message" role="status">{loading}</p>
        }
        .into_any(),
        Some(Err(error)) => {
            let message = match error {
                Error::Http(403) => forbidden,
                Error::Http(404 | 501) => unavailable,
                _ => notice(error),
            };
            view! { <p class="configuration-message" role="status">{message}</p> }.into_any()
        }
        Some(Ok(RootResult::Metadata(read_only))) => view! {
            <p class="configuration-message" role="status">"根目录元数据可读取。"</p>
            <dl class="perf-card-body perf-readings">
                <div><dt>"配置的挂载策略"</dt><dd>{policy_label(*read_only)}</dd></div>
            </dl>
        }
        .into_any(),
        Some(Ok(RootResult::Entries { .. })) => ().into_any(),
    };
    let directory = read.entries().map(|entries| {
        directory_list_view(
            entries,
            DirectoryView {
                key: &read.key,
                parent: None,
                root,
                pending,
                actions: read.current_entries().is_some() && !root.refresh_required.get(),
            },
        )
    });
    let create_directory = (valid_mount_key(&read.key)
        && read.writable(&read.key)
        && root.child.with(Option::is_none)
        && !root.refresh_required.get())
    .then(|| create_directory_view(read.key.clone(), read.name.clone(), None, root, pending));
    let upload_file = upload::view(read, root, pending);
    view! {
        <section class="module-panel configuration-panel" aria-labelledby="mount-root-check-heading"
            aria-live="polite">
            <h2 id="mount-root-check-heading">{title}</h2>
            {details}
            {read.retained_entries.is_some().then(|| view! {
                <p class="configuration-message" role="status">"显示上次读取的清单，条目操作暂不可用。"</p>
            })}
            {directory}
            {create_directory}
            {upload_file}
            {move || root.transfer.with(|state| state.notice().map(|message| view! {
                <p class="configuration-message" role="status">{message}</p>
            }))}
            {move || root.upload.with(|state| state.notice().map(|message| view! {
                <p class="configuration-message" role="status">{message}</p>
            }))}
            {move || root.creation.with(|state| match state {
                DirectoryCreation::Complete => Some("目录已创建。"),
                DirectoryCreation::NeedsRefresh(message) => Some(*message),
                _ => None,
            }.map(|message| view! { <p class="configuration-message" role="status">{message}</p> }))}
            {move || root.entry.with(|entry| entry.as_ref().map(|read| entry_read_view(read, root, pending)))}
            {move || root.child.with(|entry| entry.as_ref().map(|read| entry_read_view(read, root, pending)))}
            {move || root.child_entry.with(|entry| entry.as_ref().map(|read| entry_read_view(read, root, pending)))}
        </section>
    }
}

fn writable_directory_entries<'a>(
    read: &'a RootRead,
    key: &str,
    child: Option<&'a EntryRead>,
) -> Option<&'a [MountRootListEntry]> {
    if !valid_mount_key(key) || !read.writable(key) {
        return None;
    }
    let Some(child) = child else {
        return read.current_entries();
    };
    if child.key != key
        || child.parent.is_some()
        || !current_entry(read, key, child.index, &child.name, true)
    {
        return None;
    }
    match child.outcome.as_ref()? {
        Ok(EntryResult::Entries {
            entries,
            writable: true,
            ..
        }) => Some(entries),
        _ => None,
    }
}

fn directory_creation_path(
    read: &RootRead,
    key: &str,
    child: Option<&EntryRead>,
    name: &str,
) -> Result<String, &'static str> {
    let entries =
        writable_directory_entries(read, key, child).ok_or("请重新读取可写目录的清单。")?;
    if name.len() > MAX_BASENAME_BYTES || !valid_entry_segment(name) {
        return Err("请输入合法的单个目录名称，最多 255 字节。");
    }
    if entries.iter().any(|entry| entry.name == name) {
        return Err("同名条目已存在。");
    }
    let path = child.map_or_else(|| name.to_owned(), |child| format!("{}/{name}", child.name));
    if path.len() > MAX_ENTRY_PATH_BYTES {
        return Err("目录路径超过 4096 字节。");
    }
    Ok(path)
}

fn current_directory_creation_path(
    root: RootPanel,
    key: &str,
    parent: Option<&str>,
    name: &str,
) -> Result<String, &'static str> {
    root.read.with_untracked(|read| {
        let read = read.as_ref().ok_or("请重新读取可写目录的清单。")?;
        root.child.with_untracked(|child| {
            let child = child.as_ref();
            if child.map(|listing| listing.name.as_str()) != parent {
                return Err("目录选择已变化，请重新核对。");
            }
            directory_creation_path(read, key, child, name)
        })
    })
}

fn directory_creation_error(error: Error) -> DirectoryCreation {
    match error {
        Error::Http(400) => DirectoryCreation::Editing(Some("目录名称无效。")),
        Error::Http(409) => DirectoryCreation::Editing(Some("同名条目已存在。")),
        Error::Http(429 | 503) => DirectoryCreation::Editing(Some("服务繁忙，请稍后重试。")),
        Error::Http(401) => DirectoryCreation::NeedsRefresh("会话已失效，请重新登录。"),
        Error::Http(403 | 404 | 501) => {
            DirectoryCreation::NeedsRefresh("当前无法创建目录。请重新读取根目录清单。")
        }
        _ => DirectoryCreation::NeedsRefresh("无法确认目录是否已创建。请重新读取根目录清单。"),
    }
}

fn confirm_directory_creation(
    key: &str,
    mount_name: &str,
    parent: Option<&str>,
    target: String,
    root: RootPanel,
    pending: Memo<bool>,
) {
    if pending.get_untracked()
        || root.refresh_required.get_untracked()
        || !root.creation.with_untracked(
            |state| matches!(state, DirectoryCreation::Review(proposal) if proposal == &target),
        )
    {
        return;
    }
    let name = target.rsplit('/').next().unwrap_or_default();
    match current_directory_creation_path(root, key, parent, name) {
        Ok(path) if path == target => {}
        outcome => {
            let message = outcome.err().unwrap_or("目录选择已变化，请重新核对。");
            root.creation.set(DirectoryCreation::Editing(Some(message)));
            return;
        }
    }
    let Some(list_path) = local_file_path(key, RootOperation::List) else {
        return;
    };
    let path = format!("api/storage/files/{key}/mkdir");
    let key = key.to_owned();
    let mount_name = mount_name.to_owned();
    let parent = parent.map(str::to_owned);
    root.creation.set(DirectoryCreation::Pending);
    root.transfer.set(transfer::State::Editing(None));
    spawn_local(async move {
        let result = api::post::<CreatedDirectory>(&path, &CreateDirectory { path: &target })
            .await
            .and_then(|response| response.confirm(&target));
        let state = match result {
            Ok(()) if let Some(parent) = parent.as_deref() => {
                if refresh_child_listing(root, &list_path, parent, |entries| {
                    entries.iter().any(|entry| {
                        entry.is_dir && entry.read_target(Some(parent)) == Some(&target)
                    })
                })
                .await
                {
                    DirectoryCreation::Complete
                } else {
                    DirectoryCreation::NeedsRefresh("服务已确认创建，请重新读取清单以核对新目录。")
                }
            }
            Ok(()) => {
                if begin_root_read(root, &key, &mount_name, RootOperation::List) {
                    load_root(root, list_path, RootOperation::List, true).await;
                }
                DirectoryCreation::Complete
            }
            Err(Error::Http(409)) if parent.is_some() => {
                DirectoryCreation::NeedsRefresh("同名条目已存在，请重新读取目录清单。")
            }
            Err(error) => directory_creation_error(error),
        };
        let _ = root.creation.try_set(state);
    });
}

async fn refresh_child_listing(
    root: RootPanel,
    list_path: &str,
    parent: &str,
    confirm: impl FnOnce(&[MountRootListEntry]) -> bool,
) -> bool {
    let started = root.child.try_update(|slot| {
        let Some(current) = slot.as_mut().filter(|current| current.name == parent) else {
            return false;
        };
        current.outcome = None;
        current.retained_entries = None;
        true
    }) == Some(true);
    if !started {
        return false;
    }
    let _ = root.child_entry.try_set(None);
    let encoded = String::from(web_sys::js_sys::encode_uri_component(parent));
    let uri = format!("{list_path}?path={encoded}");
    let outcome = RootOperation::List
        .load_entry(&uri, parent, parent, true)
        .await;
    let confirmed =
        matches!(&outcome, Ok(EntryResult::Entries { entries, .. }) if confirm(entries));
    batch(|| {
        let updated = root.child.try_update(|slot| {
            slot.as_mut()
                .filter(|read| read.name == parent)
                .is_some_and(|read| {
                    read.finish(outcome);
                    true
                })
        }) == Some(true);
        if updated {
            root.child_directory.clamp_page();
        }
        updated && confirmed
    })
}

fn create_directory_view(
    key: String,
    mount_name: String,
    parent: Option<String>,
    root: RootPanel,
    pending: Memo<bool>,
) -> impl IntoView {
    let input = NodeRef::<leptos::html::Input>::new();
    let prepare_key = key.clone();
    let prepare_parent = parent.clone();
    let prepare = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        if pending.get_untracked()
            || root.refresh_required.get_untracked()
            || !root.creation.with_untracked(|state| {
                matches!(
                    state,
                    DirectoryCreation::Editing(_) | DirectoryCreation::Complete
                )
            })
        {
            return;
        }
        let Some(input) = input.get_untracked() else {
            return;
        };
        let name = input.value();
        let validation =
            current_directory_creation_path(root, &prepare_key, prepare_parent.as_deref(), &name);
        root.creation.set(match validation {
            Ok(path) => DirectoryCreation::Review(path),
            Err(message) => DirectoryCreation::Editing(Some(message)),
        });
    };
    view! {
        <section class="configuration-panel" aria-labelledby="mount-mkdir-heading">
            <h3 id="mount-mkdir-heading">{if parent.is_some() { "在当前子目录新建目录" } else { "新建根目录项" }}</h3>
            <form class="perf-card-body" on:submit=prepare>
                <label for="mount-mkdir-name">"目录名称"</label>
                <input id="mount-mkdir-name" type="text" maxlength=MAX_BASENAME_BYTES
                    node_ref=input required readonly=move || pending.get() || root.creation.with(|state| {
                        !matches!(state, DirectoryCreation::Editing(_) | DirectoryCreation::Complete)
                    })/>
                {move || root.creation.with(|state| match state {
                    DirectoryCreation::Review(path) => {
                        let target = path.clone();
                        let label = format!("在当前挂载中新建目录「{path}」？");
                        let key = key.clone();
                        let mount_name = mount_name.clone();
                        let parent = parent.clone();
                        view! {
                            <p class="configuration-message" role="status">{label}</p>
                            <button type="button" class="quiet" disabled=move || pending.get()
                                on:click=move |_| root.creation.set(DirectoryCreation::Editing(None))>"取消"</button>
                            <button type="button" disabled=move || pending.get()
                                on:click=move |_| confirm_directory_creation(&key, &mount_name, parent.as_deref(), target.clone(), root, pending)>"确认新建目录"</button>
                        }.into_any()
                    }
                    DirectoryCreation::Pending => view! {
                        <p class="configuration-message" role="status">"正在创建目录…"</p>
                    }.into_any(),
                    DirectoryCreation::NeedsRefresh(_) => ().into_any(),
                    DirectoryCreation::Editing(_) | DirectoryCreation::Complete => {
                        let message = if let DirectoryCreation::Editing(message) = state { *message } else { None };
                        view! {
                            {message.map(|message| view! { <p class="configuration-message" role="status">{message}</p> })}
                            <button type="submit" disabled=move || pending.get()>"预览新建目录"</button>
                        }.into_any()
                    }
                })}
            </form>
        </section>
    }
}

fn ordered_directory_indices(entries: &[MountRootListEntry], order: DirectoryOrder) -> Vec<usize> {
    let descending = match order {
        DirectoryOrder::Source => return (0..entries.len()).collect(),
        DirectoryOrder::NameAscending => false,
        DirectoryOrder::NameDescending => true,
    };
    let mut names = entries
        .iter()
        .enumerate()
        .map(|(index, entry)| {
            (
                safe_entry_name(&entry.name).then(|| entry.name.to_lowercase()),
                index,
            )
        })
        .collect::<Vec<_>>();
    names.sort_unstable_by(|(left, left_index), (right, right_index)| {
        let by_name = match (left, right) {
            (Some(left), Some(right)) if descending => right.cmp(left),
            (Some(left), Some(right)) => left.cmp(right),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        };
        by_name.then_with(|| left_index.cmp(right_index))
    });
    names.into_iter().map(|(_, index)| index).collect()
}

fn matching_directory_indices(
    entries: &[MountRootListEntry],
    ordered: &[usize],
    query: &str,
    is_dir: Option<bool>,
) -> Vec<usize> {
    let query = query.trim().to_lowercase();
    let ascii = query.is_ascii();
    ordered
        .iter()
        .filter_map(|&index| {
            let entry = entries.get(index)?;
            if is_dir.is_some_and(|expected| entry.is_dir != expected) {
                return None;
            }
            if query.is_empty() {
                return Some(index);
            }
            if !safe_entry_name(&entry.name) {
                return None;
            }
            let matches = if ascii && entry.name.is_ascii() {
                entry
                    .name
                    .as_bytes()
                    .windows(query.len())
                    .any(|window| window.eq_ignore_ascii_case(query.as_bytes()))
            } else {
                entry.name.to_lowercase().contains(&query)
            };
            matches.then_some(index)
        })
        .collect()
}

fn directory_list_view(entries: &[MountRootListEntry], source: DirectoryView<'_>) -> AnyView {
    let (
        label,
        pagination_label,
        empty,
        input_id,
        filter_label,
        type_id,
        type_label,
        order_id,
        order_label,
        directory,
    ) = if source.parent.is_none() {
        (
            "根目录条目",
            "根目录清单分页",
            "根目录没有可显示的条目。",
            "mount-root-entry-filter",
            "筛选根目录名称",
            "mount-root-entry-type",
            "根目录条目类型",
            "mount-root-entry-order",
            "根目录名称排序",
            source.root.directory,
        )
    } else {
        (
            "子目录条目",
            "子目录清单分页",
            "子目录没有可显示的条目。",
            "mount-child-entry-filter",
            "筛选子目录名称",
            "mount-child-entry-type",
            "子目录条目类型",
            "mount-child-entry-order",
            "子目录名称排序",
            source.root.child_directory,
        )
    };
    if entries.is_empty() {
        return view! { <p class="list-empty" role="status">{empty}</p> }.into_any();
    }
    let key = source.key.to_owned();
    let parent = source.parent.map(str::to_owned);
    let DirectoryView {
        root,
        pending,
        actions,
        ..
    } = source;
    view! {
        <div class="list-toolbar">
            <label for=input_id>{filter_label}</label>
            <input id=input_id type="search" maxlength=MAX_SEARCH_CHARS
                prop:value=move || directory.query.get()
                on:input=move |event| {
                    let value = event_target_value(&event).chars().take(MAX_SEARCH_CHARS).collect();
                    directory.page.set(1);
                    directory.query.set(value);
                }/>
            <label for=type_id>{type_label}</label>
            <select id=type_id
                prop:value=move || match directory.is_dir_filter.get() {
                    Some(true) => "directory",
                    Some(false) => "non-directory",
                    None => "all",
                }
                on:change=move |event| {
                    let is_dir = match event_target_value(&event).as_str() {
                        "directory" => Some(true),
                        "non-directory" => Some(false),
                        _ => None,
                    };
                    directory.page.set(1);
                    directory.is_dir_filter.set(is_dir);
                }>
                <option value="all">"全部"</option>
                <option value="directory">"目录"</option>
                <option value="non-directory">"非目录"</option>
            </select>
            <label for=order_id>{order_label}</label>
            <select id=order_id
                prop:value=move || match directory.order.get() {
                    DirectoryOrder::Source => "source",
                    DirectoryOrder::NameAscending => "ascending",
                    DirectoryOrder::NameDescending => "descending",
                }
                on:change=move |event| {
                    let order = match event_target_value(&event).as_str() {
                        "ascending" => DirectoryOrder::NameAscending,
                        "descending" => DirectoryOrder::NameDescending,
                        _ => DirectoryOrder::Source,
                    };
                    directory.page.set(1);
                    directory.order.set(order);
                }>
                <option value="source">"原始顺序"</option>
                <option value="ascending">"名称升序"</option>
                <option value="descending">"名称降序"</option>
            </select>
        </div>
        {move || {
            let render = |entries: &[MountRootListEntry]| directory.indices.with(|indices| {
                directory_table(entries, indices.as_slice(), directory.page, label, pagination_label,
                    DirectoryView { key: &key, parent: parent.as_deref(), root, pending, actions })
            });
            if parent.is_some() {
                root.child.with(|loaded| loaded.as_ref()
                    .filter(|loaded| loaded.key == key && parent.as_deref() == Some(loaded.name.as_str()))
                    .and_then(EntryRead::entries).map(render))
            } else {
                root.read.with(|loaded| loaded.as_ref().filter(|loaded| loaded.key == key)
                    .and_then(RootRead::entries).map(render))
            }
        }}
    }.into_any()
}

fn directory_table(
    entries: &[MountRootListEntry],
    indices: &[usize],
    page: RwSignal<usize>,
    label: &'static str,
    pagination_label: &'static str,
    source: DirectoryView<'_>,
) -> AnyView {
    if indices.is_empty() {
        return view! { <p class="list-empty" role="status">"没有匹配的目录条目。"</p> }.into_any();
    }
    let window = paginate(indices, page.get(), DEFAULT_PAGE_SIZE);
    let rows = window
        .rows
        .iter()
        .filter_map(|&index| {
            let entry = entries.get(index)?;
            let name = entry.display_name().to_owned();
            let entry_type = if entry.is_dir { "目录" } else { "非目录" };
            let operations = source.actions.then(|| {
                let metadata = entry_read_button(source, index, entry, RootOperation::Stat);
                let directory = entry_read_button(source, index, entry, RootOperation::List);
                view! { <td>{metadata}{directory}</td> }
            });
            Some(view! {
                <tr><th scope="row">{name}</th><td>{entry_type}</td>{operations}</tr>
            })
        })
        .collect_view();
    view! {
        <div class="table-scroll">
            <table aria-label=label>
                <thead><tr>
                    <th scope="col">"名称"</th><th scope="col">"类型"</th>
                    {source.actions.then(|| view! { <th scope="col">"条目操作"</th> })}
                </tr></thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
        {mount_pagination(pagination_label, window.number, window.count, indices.len(), page)}
    }
    .into_any()
}

fn current_entry(read: &RootRead, key: &str, index: usize, target: &str, is_dir: bool) -> bool {
    read.key == key
        && read
            .current_entries()
            .and_then(|entries| entries.get(index))
            .is_some_and(|entry| entry.read_target(None) == Some(target) && entry.is_dir == is_dir)
}

fn current_child_entry(
    root: &RootRead,
    listing: &EntryRead,
    key: &str,
    parent: &str,
    index: usize,
    target: &str,
    is_dir: bool,
) -> bool {
    listing.parent.is_none()
        && listing.key == key
        && listing.name == parent
        && current_entry(root, key, listing.index, parent, true)
        && listing
            .current_entries()
            .and_then(|entries| entries.get(index))
            .is_some_and(|entry| {
                entry.read_target(Some(parent)) == Some(target) && entry.is_dir == is_dir
            })
}

fn entry_read_button(
    source: DirectoryView<'_>,
    index: usize,
    entry: &MountRootListEntry,
    operation: RootOperation,
) -> Option<impl IntoView + use<>> {
    let target = operation.entry_target(entry, source.parent)?.to_owned();
    let is_dir = entry.is_dir;
    let base = local_file_path(source.key, operation)?;
    let key = source.key.to_owned();
    let parent = source.parent.map(str::to_owned);
    let name = entry.name.clone();
    let DirectoryView { root, pending, .. } = source;
    let directory = if parent.is_some() {
        root.child_directory
    } else {
        root.directory
    };
    let (text, label) = match operation {
        RootOperation::Stat => ("查看元数据", format!("查看条目元数据 · {name}")),
        RootOperation::List => ("读取子目录", format!("读取子目录 · {name}")),
    };
    Some(view! {
        <button type="button" class="quiet" aria-label=label disabled=move || pending.get()
            on:click=move |_| {
                if pending.get_untracked()
                    || root.refresh_required.get_untracked()
                    || !directory.with_visible_rows(|rows| rows.contains(&index))
                    || !root.read.with_untracked(|read| {
                    read.as_ref().is_some_and(|read| match parent.as_deref() {
                        None => current_entry(read, &key, index, &target, is_dir),
                        Some(parent) => root.child.with_untracked(|child| child.as_ref().is_some_and(|child| {
                                current_child_entry(read, child, &key, parent, index, &target, is_dir)
                            })),
                    })
                }) {
                    return;
                }
                let encoded = String::from(web_sys::js_sys::encode_uri_component(&target));
                let path = format!("{base}?path={encoded}");
                let target = target.clone();
                let name = name.clone();
                let selected = match (operation, parent.is_some()) {
                    (RootOperation::Stat, false) => root.entry,
                    (RootOperation::Stat, true) => root.child_entry,
                    (RootOperation::List, _) => root.child,
                };
                batch(|| {
                    root.transfer.set(transfer::State::Editing(None));
                    if matches!(operation, RootOperation::Stat) {
                        if parent.is_some() {
                            root.entry.set(None);
                        } else {
                            root.child_entry.set(None);
                        }
                    }
                    let retains_directory = selected.try_update(|slot| {
                        let next = EntryRead::start(slot.take(), &key, index, &name, parent.as_deref(), operation);
                        let retains = next.retained_entries.is_some();
                        *slot = Some(next);
                        retains
                    }) == Some(true);
                    if matches!(operation, RootOperation::List) {
                        root.creation.set(DirectoryCreation::Editing(None));
                        if !retains_directory {
                            root.child_directory.reset();
                        }
                        root.child_entry.set(None);
                    }
                });
                spawn_local(async move {
                    let outcome = operation.load_entry(&path, &name, &target, is_dir).await;
                    let refreshed_directory = matches!(&outcome, Ok(EntryResult::Entries { .. }));
                    batch(|| {
                        let updated = selected.try_update(|read| {
                            read.as_mut().map(|read| read.finish(outcome)).is_some()
                        });
                        if updated == Some(true) && refreshed_directory {
                            root.child_directory.clamp_page();
                        }
                    });
                });
            }>{text}</button>
    })
}

fn visible_download_target<'a>(
    read: &EntryRead,
    current: &'a RootRead,
    root_rows: &[usize],
    child: Option<(&'a EntryRead, &[usize])>,
) -> Option<&'a str> {
    if read.key != current.key || !matches!(read.outcome.as_ref(), Some(Ok(EntryResult::File(_)))) {
        return None;
    }
    let Some(parent) = read.parent.as_deref() else {
        let entry = current.current_entries()?.get(read.index)?;
        return if root_rows.contains(&read.index) && !entry.is_dir && entry.name == read.name {
            entry.read_target(None)
        } else {
            None
        };
    };
    let (listing, child_rows) = child?;
    if !child_rows.contains(&read.index) || !root_rows.contains(&listing.index) {
        return None;
    }
    let entry = listing.current_entries()?.get(read.index)?;
    let path = entry.read_target(Some(parent))?;
    (entry.name == read.name
        && current_child_entry(current, listing, &read.key, parent, read.index, path, false))
    .then_some(path)
}

fn current_download_target(read: &EntryRead, root: RootPanel) -> Option<String> {
    root.directory.with_visible_rows(|root_rows| {
        root.read.with(|current| {
            let current = current.as_ref()?;
            if read.parent.is_some() {
                root.child_directory.with_visible_rows(|child_rows| {
                    root.child.with(|child| {
                        visible_download_target(
                            read,
                            current,
                            root_rows,
                            child.as_ref().map(|child| (child, child_rows)),
                        )
                        .map(str::to_owned)
                    })
                })
            } else {
                visible_download_target(read, current, root_rows, None).map(str::to_owned)
            }
        })
    })
}

fn entry_download_href(key: &str, target: &str) -> Option<String> {
    if !valid_mount_key(key) {
        return None;
    }
    let encoded = String::from(web_sys::js_sys::encode_uri_component(target));
    let path = format!("api/storage/files/{key}/download?path={encoded}");
    management_download_href(&path)
}

fn management_download_href(path: &str) -> Option<String> {
    let window = web_sys::window()?;
    let base = window.document()?.base_uri().ok()??;
    let url = web_sys::Url::new_with_base(path, &base).ok()?;
    (matches!(url.protocol().as_str(), "http:" | "https:")
        && url.origin() == window.location().origin().ok()?
        && url.username().is_empty()
        && url.password().is_empty())
    .then(|| url.href())
}

fn entry_download_link(
    read: &EntryRead,
    root: RootPanel,
    pending: Memo<bool>,
) -> Option<impl IntoView + use<>> {
    let target = current_download_target(read, root)?;
    let href = entry_download_href(&read.key, &target)?;
    let key = read.key.clone();
    let index = read.index;
    let name = read.name.clone();
    let parent = read.parent.clone();
    let selected = if parent.is_some() {
        root.child_entry
    } else {
        root.entry
    };
    let label = format!("下载文件 · {name}");
    let ready = Memo::new(move |_| {
        !pending.get()
            && !root.refresh_required.get()
            && selected.with(|selection| {
                selection.as_ref().is_some_and(|entry| {
                    entry.key == key
                        && entry.index == index
                        && entry.name == name
                        && entry.parent == parent
                        && current_download_target(entry, root).as_deref() == Some(target.as_str())
                })
            })
    });
    Some(view! {
        <Show when=move || ready.get()>
            <a href=href.clone() target="_blank" rel="noopener noreferrer" aria-label=label.clone()
                on:click=move |event| {
                    if !ready.get_untracked() {
                        event.prevent_default();
                    }
                }>"下载文件"</a>
        </Show>
    })
}

fn entry_read_view(
    read: &EntryRead,
    root: RootPanel,
    pending: Memo<bool>,
) -> impl IntoView + use<> {
    let transfer_form = transfer::view(read, root, pending);
    let (heading, title, loading, forbidden) = match (read.operation, read.parent.is_some()) {
        (RootOperation::Stat, false) => (
            "mount-root-entry-heading",
            "条目元数据",
            "正在读取条目元数据…",
            "无权读取此条目的元数据。",
        ),
        (RootOperation::Stat, true) => (
            "mount-child-entry-heading",
            "子项元数据",
            "正在读取子项元数据…",
            "无权读取此子项的元数据。",
        ),
        (RootOperation::List, _) => (
            "mount-child-directory-heading",
            "子目录清单",
            "正在读取子目录…",
            "无权读取此子目录。",
        ),
    };
    let title = format!("{title} · {}", read.name);
    let details = match read.outcome.as_ref() {
        None => view! { <p class="configuration-message" role="status">{loading}</p> }.into_any(),
        Some(Err(error)) => {
            let message = match error {
                Error::Http(403) => forbidden,
                Error::Http(404 | 501) => "此条目不存在或无法检查。",
                _ => notice(error),
            };
            view! { <p class="configuration-message" role="status">{message}</p> }.into_any()
        }
        Some(Ok(EntryResult::Directory)) => view! {
            <dl class="perf-card-body perf-readings"><div><dt>"类型"</dt><dd>"目录"</dd></div></dl>
        }
        .into_any(),
        Some(Ok(EntryResult::File(file))) => view! {
            <dl class="perf-card-body perf-readings">
                <div><dt>"类型"</dt><dd>"普通文件"</dd></div>
                <div><dt>"逻辑大小"</dt><dd>{format!("{} 字节", file.size)}</dd></div>
            </dl>
            {entry_download_link(read, root, pending)}
            {digest::view(read, file, root, pending)}
        }
        .into_any(),
        Some(Ok(EntryResult::Entries { .. })) => ().into_any(),
    };
    let create_directory = (!root.refresh_required.get())
        .then(|| {
            root.read.with(|loaded| {
                let loaded = loaded.as_ref()?;
                writable_directory_entries(loaded, &read.key, Some(read))?;
                Some(create_directory_view(
                    read.key.clone(),
                    loaded.name.clone(),
                    Some(read.name.clone()),
                    root,
                    pending,
                ))
            })
        })
        .flatten();
    let directory = read.entries().map(|entries| {
        directory_list_view(
            entries,
            DirectoryView {
                key: &read.key,
                parent: Some(&read.name),
                root,
                pending,
                actions: read.current_entries().is_some(),
            },
        )
    });
    view! {
        <section aria-labelledby=heading>
            <h3 id=heading>{title}</h3>
            {details}
            {transfer_form}
            {read.retained_entries.is_some().then(|| view! {
                <p class="configuration-message" role="status">"显示上次读取的清单，条目操作暂不可用。"</p>
            })}
            {directory}
            {create_directory}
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
            let group = group_label(&mount.group).to_owned();
            let remark = mount.remark.clone();
            let enabled = enabled_label(mount.enable);
            let policy = policy_label(mount.read_only);
            view! {
                <p class="configuration-message">"显示下次启动将加载的设置。"</p>
                <dl class="perf-card-body perf-readings">
                    <div><dt>"名称"</dt><dd>{name}</dd></div>
                    <div><dt>"分组"</dt><dd>{group}</dd></div>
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

    fn file_metadata(size: u64) -> FileMetadata {
        FileMetadata {
            size,
            writable_modified: None,
        }
    }

    #[test]
    fn directory_creation_requires_a_current_writable_root_from_both_views() {
        let mut read = RootRead::start(None, "local", "Mount", RootOperation::List);
        for (json, mount_writable, writable) in [
            (r#"{"path":"","readOnly":false,"entries":[]}"#, true, true),
            (r#"{"path":"","readOnly":false,"entries":[]}"#, false, false),
            (r#"{"path":"","readOnly":true,"entries":[]}"#, true, false),
            (r#"{"path":"","entries":[]}"#, true, false),
            (r#"{"readOnly":false,"entries":[]}"#, true, false),
            (
                r#"{"path":"nested","readOnly":false,"entries":[]}"#,
                true,
                false,
            ),
        ] {
            let response = serde_json::from_str::<MountRootList>(json).unwrap();
            read.finish(response.for_root(mount_writable));
            assert_eq!(
                directory_creation_path(&read, "local", None, "新目录").is_ok(),
                writable
            );
            assert!(directory_creation_path(&read, "other", None, "新目录").is_err());
        }
        read.finish(Ok(RootResult::Entries {
            entries: Vec::new(),
            writable: true,
            rename_available: false,
            copy_available: false,
            upload_max_bytes: None,
        }));
        let mut refreshed = RootRead::start(Some(read), "local", "Mount", RootOperation::List);
        refreshed.finish(Err(Error::Connection));
        assert!(refreshed.entries().is_some());
        assert!(directory_creation_path(&refreshed, "local", None, "new").is_err());
    }

    #[test]
    fn directory_creation_rejects_non_basenames_conflicts_and_ambiguous_responses() {
        let mut read = RootRead::start(None, "local", "Mount", RootOperation::List);
        read.finish(Ok(RootResult::Entries {
            entries: vec![MountRootListEntry {
                name: "existing".into(),
                path: "existing".into(),
                is_dir: false,
            }],
            writable: true,
            rename_available: false,
            copy_available: false,
            upload_max_bytes: None,
        }));
        assert!(directory_creation_path(&read, "local", None, "新的 + 目录").is_ok());
        for name in [
            "",
            ".",
            "..",
            "/absolute",
            "parent/child",
            "a\\b",
            "a%2fb",
            "C:drive",
            "existing",
            "bad\nname",
            &"界".repeat(86),
        ] {
            assert!(
                directory_creation_path(&read, "local", None, name).is_err(),
                "{name:?}"
            );
        }
        for (ok, path, expected) in [
            (true, "新建", true),
            (false, "新建", false),
            (true, "other", false),
        ] {
            assert_eq!(
                CreatedDirectory {
                    ok,
                    path: path.into()
                }
                .confirm("新建")
                .is_ok(),
                expected
            );
        }
        assert!(matches!(
            directory_creation_error(Error::Http(409)),
            DirectoryCreation::Editing(Some(_))
        ));
        for error in [
            Error::Connection,
            Error::BadResponse,
            Error::Http(403),
            Error::Http(502),
        ] {
            assert!(matches!(
                directory_creation_error(error),
                DirectoryCreation::NeedsRefresh(_)
            ));
        }
    }

    fn listed_entries(entries: Vec<MountRootListEntry>) -> RootResult {
        RootResult::Entries {
            entries,
            writable: false,
            rename_available: false,
            copy_available: false,
            upload_max_bytes: None,
        }
    }

    fn root_list(key: &str, names: impl IntoIterator<Item = String>) -> RootRead {
        let entries = names
            .into_iter()
            .map(|name| MountRootListEntry {
                path: name.clone(),
                name,
                is_dir: false,
            })
            .collect();
        let mut read = RootRead::start(None, key, "Mount", RootOperation::List);
        read.finish(Ok(listed_entries(entries)));
        read
    }

    #[test]
    fn root_listing_retains_browsable_rows_but_rejects_actions_until_refreshed() {
        let previous = root_list("local", ["old.txt".into()]);
        let stat = EntryRead {
            key: "local".into(),
            index: 0,
            name: "old.txt".into(),
            parent: None,
            operation: RootOperation::Stat,
            outcome: Some(Ok(EntryResult::File(file_metadata(10)))),
            retained_entries: None,
        };
        let mut read = RootRead::start(Some(previous), "local", "Mount", RootOperation::List);
        assert_eq!(read.entries().unwrap()[0].name, "old.txt");
        assert!(read.current_entries().is_none());
        assert!(!current_entry(&read, "local", 0, "old.txt", false));
        assert!(visible_download_target(&stat, &read, &[0], None).is_none());
        read.finish(Err(Error::Http(503)));
        assert_eq!(read.entries().unwrap()[0].name, "old.txt");
        assert!(visible_download_target(&stat, &read, &[0], None).is_none());

        let mut retried = RootRead::start(Some(read), "local", "Mount", RootOperation::List);
        assert_eq!(retried.entries().unwrap()[0].name, "old.txt");
        retried.finish(root_list("local", ["new.txt".into()]).outcome.unwrap());
        assert!(retried.retained_entries.is_none());
        assert!(current_entry(&retried, "local", 0, "new.txt", false));
        assert!(visible_download_target(&stat, &retried, &[0], None).is_none());
    }

    #[test]
    fn root_listing_drops_previous_rows_on_access_loss_unusable_responses_and_target_changes() {
        for error in [
            Error::Http(401),
            Error::Http(403),
            Error::Http(404),
            Error::Http(501),
            Error::BadResponse,
        ] {
            let previous = root_list("local", ["old.txt".into()]);
            let mut read = RootRead::start(Some(previous), "local", "Mount", RootOperation::List);
            read.finish(Err(error));
            assert!(read.entries().is_none());
        }
        for (key, operation) in [
            ("different", RootOperation::List),
            ("local", RootOperation::Stat),
        ] {
            let previous = root_list("local", ["old.txt".into()]);
            assert!(
                RootRead::start(Some(previous), key, "Mount", operation)
                    .entries()
                    .is_none()
            );
        }
    }

    #[test]
    fn root_listing_refresh_clamps_a_shorter_filtered_page_without_resetting_filters() {
        Owner::new().with(|| {
            let root = RootPanel::new();
            root.read.set(Some(root_list(
                "local",
                (0..=DEFAULT_PAGE_SIZE).map(|index| format!("report-{index}")),
            )));
            root.directory.query.set("report".into());
            root.directory.is_dir_filter.set(Some(false));
            root.directory.order.set(DirectoryOrder::NameDescending);
            root.directory.page.set(2);
            assert_eq!(root.directory.with_visible_rows(|rows| rows.len()), 1);
            batch(|| {
                root.read.set(Some(root_list(
                    "local",
                    ["report-1".into(), "other".into()],
                )));
                root.directory.clamp_page();
            });
            assert_eq!(root.directory.page.get_untracked(), 1);
            assert_eq!(root.directory.query.get_untracked(), "report");
            assert_eq!(root.directory.is_dir_filter.get_untracked(), Some(false));
            assert!(matches!(
                root.directory.order.get_untracked(),
                DirectoryOrder::NameDescending
            ));
            assert_eq!(root.directory.with_visible_rows(|rows| rows.to_vec()), [0]);
        });
    }

    fn child_list(parent: &str, names: impl IntoIterator<Item = String>) -> EntryRead {
        let entries = names
            .into_iter()
            .map(|name| MountRootListEntry {
                path: format!("{parent}/{name}"),
                name,
                is_dir: false,
            })
            .collect();
        let mut read = EntryRead::start(None, "local", 0, parent, None, RootOperation::List);
        read.finish(Ok(EntryResult::Entries {
            entries,
            writable: true,
            rename_available: false,
        }));
        read
    }

    #[test]
    fn mkdir_targets_the_fresh_writable_direct_child_only() {
        let mut root = RootRead::start(None, "local", "Mount", RootOperation::List);
        let mut entries = listed_entries(vec![MountRootListEntry {
            name: "档案 + ?".into(),
            path: "档案 + ?".into(),
            is_dir: true,
        }]);
        let RootResult::Entries { writable, .. } = &mut entries else {
            unreachable!()
        };
        *writable = true;
        root.finish(Ok(entries));
        let parent = "档案 + ?";
        let mut child = child_list(parent, ["existing".into()]);
        let path = |child: &EntryRead, name: &str| {
            directory_creation_path(&root, "local", Some(child), name)
        };
        assert_eq!(path(&child, "项目"), Ok("档案 + ?/项目".into()));
        assert!(path(&child, "next/项目").is_err());
        assert!(path(&child, "existing").is_err());
        child.index = 1;
        assert!(path(&child, "项目").is_err());
        child.index = 0;
        let Some(Ok(EntryResult::Entries { writable, .. })) = child.outcome.as_mut() else {
            unreachable!()
        };
        *writable = false;
        assert!(path(&child, "项目").is_err());
        let child = EntryRead::start(Some(child), "local", 0, parent, None, RootOperation::List);
        assert!(child.entries().is_some());
        assert!(path(&child, "项目").is_err());
    }

    #[test]
    fn child_reread_preserves_display_only_until_a_successful_replacement() {
        let mut root = RootRead::start(None, "local", "Mount", RootOperation::List);
        root.finish(Ok(listed_entries(vec![MountRootListEntry {
            name: "folder".into(),
            path: "folder".into(),
            is_dir: true,
        }])));
        let previous = child_list("folder", ["old.txt".into()]);
        let mut stat = EntryRead::start(
            None,
            "local",
            0,
            "old.txt",
            Some("folder"),
            RootOperation::Stat,
        );
        stat.finish(Ok(EntryResult::File(file_metadata(10))));
        assert!(visible_download_target(&stat, &root, &[0], Some((&previous, &[0]))).is_some());

        let mut read = EntryRead::start(
            Some(previous),
            "local",
            0,
            "folder",
            None,
            RootOperation::List,
        );
        assert_eq!(read.entries().unwrap()[0].name, "old.txt");
        assert!(read.current_entries().is_none());
        assert!(!current_child_entry(
            &root,
            &read,
            "local",
            "folder",
            0,
            "folder/old.txt",
            false
        ));
        assert!(visible_download_target(&stat, &root, &[0], Some((&read, &[0]))).is_none());
        read.finish(Err(Error::Http(503)));
        assert_eq!(read.entries().unwrap()[0].name, "old.txt");
        assert!(visible_download_target(&stat, &root, &[0], Some((&read, &[0]))).is_none());

        let mut retry =
            EntryRead::start(Some(read), "local", 0, "folder", None, RootOperation::List);
        retry.finish(child_list("folder", ["new.txt".into()]).outcome.unwrap());
        assert!(retry.retained_entries.is_none());
        assert!(current_child_entry(
            &root,
            &retry,
            "local",
            "folder",
            0,
            "folder/new.txt",
            false
        ));
        assert!(visible_download_target(&stat, &root, &[0], Some((&retry, &[0]))).is_none());
    }

    #[test]
    fn child_reread_drops_snapshots_for_authority_errors_and_other_parent_rows() {
        for error in [
            Error::Http(401),
            Error::Http(403),
            Error::Http(404),
            Error::Http(501),
            Error::BadResponse,
        ] {
            let previous = child_list("folder", ["old.txt".into()]);
            let mut read = EntryRead::start(
                Some(previous),
                "local",
                0,
                "folder",
                None,
                RootOperation::List,
            );
            read.finish(Err(error));
            assert!(read.entries().is_none());
        }
        for (key, index, parent) in [
            ("other", 0, "folder"),
            ("local", 1, "folder"),
            ("local", 0, "other"),
        ] {
            let previous = child_list("folder", ["old.txt".into()]);
            assert!(
                EntryRead::start(
                    Some(previous),
                    key,
                    index,
                    parent,
                    None,
                    RootOperation::List
                )
                .entries()
                .is_none()
            );
        }
    }

    fn matching_source_indices(
        entries: &[MountRootListEntry],
        query: &str,
        is_dir: Option<bool>,
    ) -> Vec<usize> {
        matching_directory_indices(
            entries,
            &ordered_directory_indices(entries, DirectoryOrder::Source),
            query,
            is_dir,
        )
    }

    #[test]
    fn mount_inventory_searches_only_the_displayed_configuration() {
        let list: MountList = serde_json::from_str(
            r#"{"mounts":[
                {"key":"Private-Key","name":"档案","group":"  Cold backup  ","enable":true,"kind":"local","readOnly":true,
                    "path":"/private/source","remark":"private note"},
                {"name":"Remote","enable":false,"kind":"webdav","readOnly":false,
                    "username":"private account","password":"********"},
                {"name":"Future","group":"   ","enable":true,"kind":"unexpected label","readOnly":true}
            ]}"#,
        )
        .unwrap();
        assert_eq!(
            list.mounts[0].fields(),
            ["档案", "Cold backup", "本地", "已启用", "只读"]
        );
        assert_eq!(
            list.mounts[1].fields(),
            ["Remote", "未分组", "WebDAV", "已停用", "读写"]
        );
        assert_eq!(list.mounts[2].fields()[2], "未知");

        let matches =
            |query| filter_sorted(&list.mounts, query, Mount::fields, |_, _| Ordering::Equal);
        assert_eq!(matches("dav").len(), 1);
        assert_eq!(
            matches("cold BACKUP")
                .iter()
                .map(|mount| mount.name.as_str())
                .collect::<Vec<_>>(),
            ["档案"]
        );
        assert_eq!(
            matches("未分组")
                .iter()
                .map(|mount| mount.name.as_str())
                .collect::<Vec<_>>(),
            ["Remote", "Future"]
        );
        assert!(matches("private").is_empty());
        assert!(matches("unexpected").is_empty());
    }

    #[test]
    fn saved_mount_requests_use_only_exact_local_keys() {
        let mut mount = Mount {
            key: "Local-12_A".into(),
            name: "Archive".into(),
            group: String::new(),
            enable: true,
            kind: Driver::Local,
            read_only: true,
            skip_verify: Some(false),
        };
        assert_eq!(
            mount.saved_path().as_deref(),
            Some("api/storage/mounts/Local-12_A/saved")
        );
        assert_eq!(
            mount.root_path(RootOperation::Stat).as_deref(),
            Some("api/storage/files/Local-12_A/stat")
        );
        assert_eq!(
            mount.root_path(RootOperation::List).as_deref(),
            Some("api/storage/files/Local-12_A/list")
        );
        mount.enable = false;
        assert!(mount.root_path(RootOperation::List).is_none());
        assert!(mount.saved_path().is_some());
        mount.enable = true;
        for kind in [Driver::Webdav, Driver::Smb, Driver::Unknown] {
            mount.kind = kind;
            assert!(mount.saved_path().is_none());
            assert!(mount.root_path(RootOperation::List).is_none());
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
            assert!(mount.root_path(RootOperation::List).is_none(), "{key:?}");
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
    fn mount_root_listing_projects_only_safe_names_and_directory_flags() {
        let response: MountRootList = serde_json::from_str(
            r#"{"path":"/host/private","entries":[
                {"name":"reports","isDir":true,"path":"/host/private/reports","modified":"private","mime":"private"},
                {"name":"报告.txt","isDir":false,"size":7},
                {"name":"/host/private/file","isDir":false},
                {"name":"C:\\private\\file","isDir":false},
                {"name":"escape\u001bname","isDir":false},
                {"name":"opposite\u202ename","isDir":false}
            ]}"#,
        ).unwrap();
        let entries = response.into_entries().unwrap();
        assert_eq!(
            entries
                .iter()
                .map(MountRootListEntry::display_name)
                .collect::<Vec<_>>(),
            [
                "reports",
                "报告.txt",
                "名称不可显示",
                "名称不可显示",
                "名称不可显示",
                "名称不可显示",
            ]
        );
        assert!(entries[0].is_dir);
        assert!(!entries[1].is_dir);
    }

    #[test]
    fn mount_root_listing_limits_result_and_page_size() {
        let list = |count| MountRootList {
            path: None,
            read_only: None,
            rename_available: false,
            copy_available: false,
            upload_max_bytes: None,
            entries: (0..count)
                .map(|index| MountRootListEntry {
                    name: format!("entry-{index}"),
                    is_dir: false,
                    path: String::new(),
                })
                .collect(),
        };
        let entries = list(MAX_ROOT_ENTRIES).into_entries().unwrap();
        assert_eq!(
            paginate(&entries, 1, DEFAULT_PAGE_SIZE).rows.len(),
            DEFAULT_PAGE_SIZE
        );
        assert_eq!(
            paginate(&entries, 2, DEFAULT_PAGE_SIZE).rows[0].name,
            format!("entry-{DEFAULT_PAGE_SIZE}")
        );
        assert!(matches!(
            list(MAX_ROOT_ENTRIES + 1).into_entries(),
            Err(Error::BadResponse)
        ));
    }

    #[test]
    fn root_entry_stat_requires_an_exact_unambiguous_single_segment() {
        let name = "报告 +?= #.txt";
        let entry = MountRootListEntry {
            name: name.into(),
            is_dir: false,
            path: name.into(),
        };
        assert_eq!(entry.read_target(None), Some(name));
        let root = RootRead {
            key: "Local_A".into(),
            name: "Mount".into(),
            operation: RootOperation::List,
            outcome: Some(Ok(listed_entries(vec![entry]))),
            retained_entries: None,
        };
        assert!(current_entry(&root, "Local_A", 0, name, false));
        assert!(!current_entry(&root, "local_a", 0, name, false));
        assert!(!current_entry(&root, "Local_A", 1, name, false));
        assert!(!current_entry(&root, "Local_A", 0, name, true));
        assert!(!current_entry(&root, "Local_A", 0, "different.txt", false));

        for (name, path) in [
            ("", ""),
            ("safe", ""),
            ("safe", "elsewhere"),
            ("safe", "/safe"),
            (".", "."),
            ("..", ".."),
            ("../hidden", "../hidden"),
            ("nested/a", "nested/a"),
            ("C:drive", "C:drive"),
            ("literal%20", "literal%20"),
            ("lossy\u{fffd}", "lossy\u{fffd}"),
            ("line\nfeed", "line\nfeed"),
        ] {
            let entry = MountRootListEntry {
                name: name.into(),
                path: path.into(),
                is_dir: false,
            };
            assert!(entry.read_target(None).is_none(), "{name:?} {path:?}");
        }
    }

    #[test]
    fn root_entry_stat_returns_only_metadata_for_the_exact_listed_entry() {
        let response = || {
            serde_json::from_str::<EntryStatResponse>(
                r#"{"entry":{"name":"report.txt","path":"report.txt","isDir":false,"size":12,
                "modified":"ignored","mime":"ignored"}}"#,
            )
            .unwrap()
        };
        assert!(matches!(
            response().for_target("report.txt", "report.txt", false),
            Ok(EntryResult::File(FileMetadata { size: 12, .. }))
        ));
        assert!(matches!(
            response().for_target("Report.txt", "report.txt", false),
            Err(Error::BadResponse)
        ));
        assert!(matches!(
            response().for_target("report.txt", "report.txt", true),
            Err(Error::BadResponse)
        ));
        let different: EntryStatResponse = serde_json::from_str(
            r#"{"entry":{"name":"report.txt","path":"/host/report.txt","isDir":false,"size":12}}"#,
        )
        .unwrap();
        assert!(matches!(
            different.for_target("report.txt", "report.txt", false),
            Err(Error::BadResponse)
        ));
    }

    #[test]
    fn downloads_require_verified_regular_files_on_the_current_root_page() {
        let entries = (0..=DEFAULT_PAGE_SIZE)
            .map(|index| {
                let name = if index == DEFAULT_PAGE_SIZE {
                    "报告 +?= #.txt".to_owned()
                } else {
                    format!("entry-{index}")
                };
                MountRootListEntry {
                    path: name.clone(),
                    name,
                    is_dir: false,
                }
            })
            .collect::<Vec<_>>();
        let mut selected = EntryRead {
            key: "Local_1".into(),
            index: DEFAULT_PAGE_SIZE,
            name: entries[DEFAULT_PAGE_SIZE].name.clone(),
            parent: None,
            operation: RootOperation::Stat,
            outcome: Some(Ok(EntryResult::File(file_metadata(7)))),
            retained_entries: None,
        };
        let current = RootRead {
            key: selected.key.clone(),
            name: "Mount".into(),
            operation: RootOperation::List,
            outcome: Some(Ok(listed_entries(entries))),
            retained_entries: None,
        };
        let first = (0..DEFAULT_PAGE_SIZE).collect::<Vec<_>>();
        let second = [DEFAULT_PAGE_SIZE];
        assert_eq!(
            visible_download_target(&selected, &current, &second, None),
            Some("报告 +?= #.txt")
        );
        assert!(visible_download_target(&selected, &current, &first, None).is_none());
        let reordered =
            ordered_directory_indices(current.entries().unwrap(), DirectoryOrder::NameDescending);
        let first_reordered = paginate(&reordered, 1, DEFAULT_PAGE_SIZE);
        assert_eq!(first_reordered.rows[0], DEFAULT_PAGE_SIZE);
        assert!(visible_download_target(&selected, &current, first_reordered.rows, None).is_some());
        let second_reordered = paginate(&reordered, 2, DEFAULT_PAGE_SIZE);
        assert!(
            visible_download_target(&selected, &current, second_reordered.rows, None).is_none()
        );
        let filtered = matching_source_indices(current.entries().unwrap(), "报告", Some(false));
        assert_eq!(paginate(&filtered, 1, DEFAULT_PAGE_SIZE).rows, &second);
        assert!(visible_download_target(&selected, &current, &filtered, None).is_some());
        let directories = matching_source_indices(current.entries().unwrap(), "报告", Some(true));
        assert!(visible_download_target(&selected, &current, &directories, None).is_none());
        selected.key = "other-mount".into();
        assert!(visible_download_target(&selected, &current, &second, None).is_none());
        selected.key = "Local_1".into();
        selected.name = "another-file.txt".into();
        assert!(visible_download_target(&selected, &current, &second, None).is_none());
        selected.name = "报告 +?= #.txt".into();
        selected.outcome = Some(Ok(EntryResult::Directory));
        assert!(visible_download_target(&selected, &current, &second, None).is_none());
        selected.outcome = None;
        assert!(visible_download_target(&selected, &current, &second, None).is_none());
    }

    #[test]
    fn child_downloads_require_a_verified_file_and_both_current_pages() {
        let parent = "档案 + ?";
        let name = "报告.txt";
        let path = format!("{parent}/{name}");
        let page_entries = |name: &str, path: &str, is_dir| {
            (0..=DEFAULT_PAGE_SIZE)
                .map(|index| {
                    if index == DEFAULT_PAGE_SIZE {
                        MountRootListEntry {
                            name: name.into(),
                            path: path.into(),
                            is_dir,
                        }
                    } else {
                        let name = format!("row-{index}");
                        MountRootListEntry {
                            path: name.clone(),
                            name,
                            is_dir: false,
                        }
                    }
                })
                .collect::<Vec<_>>()
        };
        let mut root = RootRead {
            key: "local".into(),
            name: "Mount".into(),
            operation: RootOperation::List,
            outcome: Some(Ok(listed_entries(page_entries(parent, parent, true)))),
            retained_entries: None,
        };
        let listing = EntryRead {
            key: "local".into(),
            index: DEFAULT_PAGE_SIZE,
            parent: None,
            name: parent.into(),
            operation: RootOperation::List,
            outcome: Some(Ok(EntryResult::Entries {
                entries: page_entries(name, &path, false),
                writable: true,
                rename_available: false,
            })),
            retained_entries: None,
        };
        let mut verified = EntryRead {
            key: "local".into(),
            index: DEFAULT_PAGE_SIZE,
            name: name.into(),
            parent: Some(parent.into()),
            operation: RootOperation::Stat,
            outcome: Some(Ok(EntryResult::File(file_metadata(5)))),
            retained_entries: None,
        };
        let root_rows = matching_source_indices(root.entries().unwrap(), "档案", Some(true));
        let child_rows = matching_source_indices(listing.entries().unwrap(), "报告", Some(false));
        assert_eq!(
            visible_download_target(&verified, &root, &root_rows, Some((&listing, &child_rows))),
            Some(path.as_str())
        );
        assert!(
            visible_download_target(&verified, &root, &[0], Some((&listing, &child_rows)))
                .is_none()
        );
        assert!(
            visible_download_target(&verified, &root, &root_rows, Some((&listing, &[0]))).is_none()
        );
        assert!(visible_download_target(&verified, &root, &root_rows, None).is_none());
        verified.parent = Some("other".into());
        assert!(
            visible_download_target(&verified, &root, &root_rows, Some((&listing, &child_rows)))
                .is_none()
        );
        verified.parent = Some(parent.into());
        verified.outcome = Some(Ok(EntryResult::Directory));
        assert!(
            visible_download_target(&verified, &root, &root_rows, Some((&listing, &child_rows)))
                .is_none()
        );
        verified.outcome = Some(Ok(EntryResult::File(file_metadata(5))));
        root.outcome = Some(Ok(listed_entries(page_entries(
            "elsewhere",
            "elsewhere",
            true,
        ))));
        assert!(
            visible_download_target(&verified, &root, &root_rows, Some((&listing, &child_rows)))
                .is_none()
        );
    }

    #[test]
    fn directory_name_filter_uses_only_displayable_basenames_in_original_order() {
        let entries = [
            ("Alpha report.txt", "private/secret"),
            ("ÉTAGE", "ÉTAGE"),
            ("/private/alpha", "/private/alpha"),
            ("ALPHA archive", "ALPHA archive"),
        ]
        .map(|(name, path)| MountRootListEntry {
            name: name.into(),
            path: path.into(),
            is_dir: false,
        });
        assert_eq!(matching_source_indices(&entries, "  aLpHa  ", None), [0, 3]);
        assert_eq!(matching_source_indices(&entries, "étage", None), [1]);
        assert_eq!(
            matching_source_indices(&entries, " \t ", None),
            [0, 1, 2, 3]
        );
        for query in ["private", "secret", "名称不可显示"] {
            assert!(
                matching_source_indices(&entries, query, None).is_empty(),
                "{query}"
            );
        }
    }

    #[test]
    fn directory_type_filter_combines_basename_matches_in_original_order() {
        let entries = [
            ("Archive folder", true),
            ("report.txt", false),
            ("Archive.bin", false),
            ("ARCHIVE-2025", true),
        ]
        .map(|(name, is_dir)| MountRootListEntry {
            name: name.into(),
            path: name.into(),
            is_dir,
        });
        assert_eq!(
            matching_source_indices(&entries, "archive", None),
            [0, 2, 3]
        );
        assert_eq!(
            matching_source_indices(&entries, "ARCHIVE", Some(true)),
            [0, 3]
        );
        assert_eq!(
            matching_source_indices(&entries, "archive", Some(false)),
            [2]
        );
        assert_eq!(
            matching_source_indices(&entries, " \t ", Some(false)),
            [1, 2]
        );
        assert!(matching_source_indices(&entries, "report", Some(true)).is_empty());
    }

    #[test]
    fn directory_name_order_preserves_source_indices_and_redactions() {
        let entries = [
            ("Zulu", false),
            ("/private/hidden-b", true),
            ("alpha", false),
            ("ALPHA", true),
            ("ZULU", false),
            ("/private/hidden-a", false),
            ("ÉTAGE", true),
        ]
        .map(|(name, is_dir)| MountRootListEntry {
            name: name.into(),
            path: name.into(),
            is_dir,
        });
        assert_eq!(
            ordered_directory_indices(&entries, DirectoryOrder::Source),
            [0, 1, 2, 3, 4, 5, 6]
        );
        assert_eq!(
            ordered_directory_indices(&entries, DirectoryOrder::NameAscending),
            [2, 3, 0, 4, 6, 1, 5]
        );
        let descending = ordered_directory_indices(&entries, DirectoryOrder::NameDescending);
        assert_eq!(descending, [6, 0, 4, 2, 3, 1, 5]);
        assert_eq!(
            matching_directory_indices(&entries, &descending, "a", None),
            [6, 2, 3]
        );
        assert_eq!(
            matching_directory_indices(&entries, &descending, "a", Some(true)),
            [6, 3]
        );
        assert!(matching_directory_indices(&entries, &descending, "hidden", None).is_empty());
    }

    #[test]
    fn child_directory_requires_a_listed_directory_and_matching_response() {
        let mut listed = MountRootListEntry {
            name: "档案 + ?".into(),
            path: "档案 + ?".into(),
            is_dir: true,
        };
        assert_eq!(
            RootOperation::List.entry_target(&listed, None),
            Some("档案 + ?")
        );
        listed.is_dir = false;
        assert!(RootOperation::List.entry_target(&listed, None).is_none());
        listed.is_dir = true;
        listed.path = "nested/档案 + ?".into();
        assert!(RootOperation::List.entry_target(&listed, None).is_none());

        let response = || {
            serde_json::from_str::<MountRootList>(
                r#"{"path":"档案 + ?","entries":[
            {"name":"项目","isDir":true,"path":"档案 + ?/项目"}
        ]}"#,
            )
            .unwrap()
        };
        let EntryResult::Entries {
            entries, writable, ..
        } = response().for_directory("档案 + ?").unwrap()
        else {
            panic!("expected directory entries");
        };
        assert!(!writable);
        assert_eq!(entries[0].display_name(), "项目");
        assert!(entries[0].is_dir);
        assert!(matches!(
            response().for_directory("different"),
            Err(Error::BadResponse)
        ));
        assert!(matches!(
            MountRootList {
                path: None,
                read_only: None,
                rename_available: false,
                copy_available: false,
                upload_max_bytes: None,
                entries: Vec::new()
            }
            .for_directory("档案 + ?"),
            Err(Error::BadResponse)
        ));
    }

    #[test]
    fn child_stat_requires_the_exact_parent_and_leaf_in_current_listings() {
        let parent = "档案 + ?";
        let leaf = "报告.txt";
        let path = format!("{parent}/{leaf}");
        let mut entry = MountRootListEntry {
            name: leaf.into(),
            path: path.clone(),
            is_dir: false,
        };
        assert_eq!(
            RootOperation::Stat.entry_target(&entry, Some(parent)),
            Some(path.as_str())
        );
        assert!(
            RootOperation::List
                .entry_target(&entry, Some(parent))
                .is_none()
        );
        for wrong in [
            "/档案 + ?/报告.txt",
            "档案 + ?//报告.txt",
            "档案 + ?/./报告.txt",
            "档案 + ?/nested/报告.txt",
            "档案 + ?/elsewhere",
        ] {
            entry.path = wrong.into();
            assert!(entry.read_target(Some(parent)).is_none(), "{wrong}");
        }
        entry.path = path.clone();
        for wrong in [
            "..",
            ".",
            "nested/档案 + ?",
            "C:archive",
            "percent%20",
            "档案",
        ] {
            assert!(entry.read_target(Some(wrong)).is_none(), "{wrong}");
        }
        let oversized_name = "a".repeat(MAX_ENTRY_PATH_BYTES);
        let oversized = MountRootListEntry {
            path: format!("{parent}/{oversized_name}"),
            name: oversized_name,
            is_dir: false,
        };
        assert!(oversized.read_target(Some(parent)).is_none());
        let root = RootRead {
            key: "local".into(),
            name: "Mount".into(),
            operation: RootOperation::List,
            outcome: Some(Ok(listed_entries(vec![MountRootListEntry {
                name: parent.into(),
                path: parent.into(),
                is_dir: true,
            }]))),
            retained_entries: None,
        };
        let mut listing = EntryRead {
            key: "local".into(),
            index: 0,
            name: parent.into(),
            parent: None,
            operation: RootOperation::List,
            outcome: Some(Ok(EntryResult::Entries {
                entries: vec![entry],
                writable: true,
                rename_available: false,
            })),
            retained_entries: None,
        };
        assert!(current_child_entry(
            &root, &listing, "local", parent, 0, &path, false
        ));
        assert!(!current_child_entry(
            &root, &listing, "other", parent, 0, &path, false
        ));
        assert!(!current_child_entry(
            &root, &listing, "local", parent, 1, &path, false
        ));
        assert!(!current_child_entry(
            &root, &listing, "local", parent, 0, &path, true
        ));
        listing.index = 1;
        assert!(!current_child_entry(
            &root, &listing, "local", parent, 0, &path, false
        ));
    }

    #[test]
    fn child_stat_validates_the_leaf_and_full_relative_path_independently() {
        let response = || {
            serde_json::from_str::<EntryStatResponse>(
                r#"{"entry":{
            "name":"report.txt","path":"parent/report.txt","isDir":false,"size":17
        }}"#,
            )
            .unwrap()
        };
        assert!(matches!(
            response().for_target("report.txt", "parent/report.txt", false),
            Ok(EntryResult::File(FileMetadata { size: 17, .. }))
        ));
        assert!(matches!(
            response().for_target("report.txt", "other/report.txt", false),
            Err(Error::BadResponse)
        ));
        assert!(matches!(
            response().for_target("Report.txt", "parent/report.txt", false),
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
            {"key":"Loaded","name":"Disabled","group":"ARCHIVES","enable":false,"readOnly":true,"activeLocal":true},
            {"key":"Draft","name":"With note","group":"Archives","enable":true,"readOnly":false,"activeLocal":false,
                "path":"/private/source","password":"fixture","remark":"private note"},
            {"key":"other","name":"Draft","group":"   ","enable":false,"readOnly":false,"activeLocal":false}
        ]}"#).unwrap();
        let all = saved_mount_rows(&list.mounts, "", false);
        assert_eq!(
            all.iter()
                .map(|mount| mount.key.as_str())
                .collect::<Vec<_>>(),
            ["Loaded", "Draft", "other"]
        );
        let drafts = saved_mount_rows(&list.mounts, "", true);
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
        let keys = |query, only_unloaded| {
            saved_mount_rows(&list.mounts, query, only_unloaded)
                .into_iter()
                .map(|mount| mount.key.as_str())
                .collect::<Vec<_>>()
        };
        assert_eq!(keys(" archIVES ", false), ["Loaded", "Draft"]);
        assert_eq!(keys("archives", true), ["Draft"]);
        assert_eq!(keys("with NOTE", true), ["Draft"]);
        assert_eq!(keys("未分组", false), ["other"]);
        for query in ["private", "fixture", "private note", "other"] {
            assert!(keys(query, false).is_empty(), "{query}");
        }
    }

    #[test]
    fn saved_mount_list_applies_the_existing_page_limit() {
        let mounts = (0..=DEFAULT_PAGE_SIZE)
            .map(|index| SavedMountRow {
                key: format!("draft-{index}"),
                name: format!("Archive {index}"),
                group: String::new(),
                enable: false,
                read_only: true,
                active_local: false,
            })
            .collect::<Vec<_>>();
        let drafts = saved_mount_rows(&mounts, "archive", true);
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
