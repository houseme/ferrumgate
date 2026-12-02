use leptos::prelude::*;
use serde::{Deserialize, Serialize};
use wasm_bindgen_futures::spawn_local;

use super::{
    DirectoryCreation, EntryRead, EntryResult, FileMetadata, MAX_BASENAME_BYTES,
    MountRootListEntry, RootOperation, RootPanel, RootRead, api, api::Error, begin_root_read,
    current_child_entry, current_entry, load_root, local_file_path, refresh_child_listing,
    valid_entry_segment, valid_mount_key,
};

pub(super) enum State {
    Editing(Option<&'static str>),
    Review(Proposal),
    Pending(Operation),
    Complete(Operation),
    Refreshed(&'static str),
    NeedsRefresh(&'static str),
}

impl State {
    pub(super) fn pending(&self) -> bool {
        matches!(self, Self::Pending(_))
    }

    pub(super) fn needs_refresh(&self) -> bool {
        matches!(self, Self::NeedsRefresh(_))
    }

    pub(super) fn notice(&self) -> Option<&'static str> {
        match self {
            Self::Pending(Operation::Rename) => Some("正在改名…"),
            Self::Pending(Operation::Copy) => Some("正在复制…"),
            Self::Complete(Operation::Rename) => Some("条目已改名。"),
            Self::Complete(Operation::Copy) => Some("文件已复制。"),
            Self::NeedsRefresh(message) | Self::Refreshed(message) => Some(message),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Operation {
    Rename,
    Copy,
}

impl Operation {
    fn suffix(self) -> &'static str {
        match self {
            Self::Rename => "rename",
            Self::Copy => "copy",
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
struct Source {
    key: String,
    index: usize,
    name: String,
    parent: Option<String>,
    kind: SourceKind,
}

#[derive(Clone, PartialEq, Eq)]
enum SourceKind {
    Directory,
    File(FileMetadata),
}

impl Source {
    fn for_entry(read: &EntryRead) -> Option<Self> {
        if !valid_mount_key(&read.key)
            || !valid_entry_segment(&read.name)
            || read
                .parent
                .as_deref()
                .is_some_and(|parent| !valid_entry_segment(parent))
        {
            return None;
        }
        Some(Self {
            key: read.key.clone(),
            index: read.index,
            name: read.name.clone(),
            parent: read.parent.clone(),
            kind: verified_kind(read)?,
        })
    }

    fn matches(&self, read: &EntryRead) -> bool {
        read.key == self.key
            && read.index == self.index
            && read.name == self.name
            && read.parent == self.parent
            && verified_kind(read).as_ref() == Some(&self.kind)
    }

    fn in_current_rows(&self, root: &RootRead, rows: &[usize], operation: Operation) -> bool {
        let permitted = match (operation, &self.kind) {
            (Operation::Rename, _) => root.can_rename(&self.key),
            (Operation::Copy, SourceKind::File(file)) => root.can_copy(&self.key, file.size),
            (Operation::Copy, SourceKind::Directory) => false,
        };
        permitted
            && rows.contains(&self.index)
            && current_entry(
                root,
                &self.key,
                self.index,
                &self.name,
                matches!(self.kind, SourceKind::Directory),
            )
    }

    fn in_child_rows(
        &self,
        root: &RootRead,
        root_rows: &[usize],
        listing: &EntryRead,
        child_rows: &[usize],
        operation: Operation,
    ) -> bool {
        let Some(parent) = self.parent.as_deref() else {
            return false;
        };
        operation == Operation::Rename
            && matches!(self.kind, SourceKind::File(_))
            && root.writable(&self.key)
            && root_rows.contains(&listing.index)
            && child_rows.contains(&self.index)
            && matches!(
                listing.outcome,
                Some(Ok(EntryResult::Entries {
                    writable: true,
                    rename_available: true,
                    ..
                }))
            )
            && current_child_entry(
                root,
                listing,
                &self.key,
                parent,
                self.index,
                &self.path(&self.name),
                false,
            )
    }

    fn path(&self, name: &str) -> String {
        self.parent
            .as_ref()
            .map_or_else(|| name.to_owned(), |parent| format!("{parent}/{name}"))
    }

    fn with_current_directory<T>(
        &self,
        root: RootPanel,
        operation: Operation,
        inspect: impl FnOnce(&RootRead, &[MountRootListEntry]) -> T,
    ) -> Option<T> {
        root.directory.with_visible_rows(|root_rows| {
            root.read.with(|read| {
                let read = read.as_ref()?;
                if self.parent.is_some() {
                    root.child_directory.with_visible_rows(|child_rows| {
                        root.child.with(|listing| {
                            let listing = listing.as_ref()?;
                            self.in_child_rows(read, root_rows, listing, child_rows, operation)
                                .then_some(())?;
                            Some(inspect(read, listing.current_entries()?))
                        })
                    })
                } else {
                    self.in_current_rows(read, root_rows, operation)
                        .then_some(())?;
                    Some(inspect(read, read.current_entries()?))
                }
            })
        })
    }

    async fn recheck_file(&self) -> bool {
        let Some(base) = local_file_path(&self.key, RootOperation::Stat) else {
            return false;
        };
        let target = self.path(&self.name);
        let encoded = String::from(web_sys::js_sys::encode_uri_component(&target));
        let path = format!("{base}?path={encoded}");
        let result = RootOperation::Stat
            .load_entry(&path, &self.name, &target, false)
            .await;
        self.matches_file(result)
    }

    fn matches_file(&self, result: Result<EntryResult, Error>) -> bool {
        match (&self.kind, result) {
            (SourceKind::File(previous), Ok(EntryResult::File(current))) => *previous == current,
            _ => false,
        }
    }
}

fn verified_kind(read: &EntryRead) -> Option<SourceKind> {
    if !matches!(read.operation, RootOperation::Stat) {
        return None;
    }
    match read.outcome.as_ref()? {
        Ok(EntryResult::Directory) if read.parent.is_none() => Some(SourceKind::Directory),
        Ok(EntryResult::File(file)) if file.writable_modified.is_some() => {
            Some(SourceKind::File(file.clone()))
        }
        _ => None,
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Proposal {
    source: Source,
    to: String,
    operation: Operation,
}

impl Proposal {
    fn check_target(&self, entries: &[MountRootListEntry]) -> Result<(), &'static str> {
        if self.to.len() > MAX_BASENAME_BYTES || !valid_entry_segment(&self.to) {
            return Err("请输入合法的单个条目名称，最多 255 字节。");
        }
        if self.to == self.source.name {
            return Err("新名称与原名称相同。");
        }
        if self.source.path(&self.to).len() > super::MAX_ENTRY_PATH_BYTES {
            return Err("目标路径超过 4096 字节。");
        }
        if entries.iter().any(|entry| entry.name == self.to) {
            return Err("同名条目已存在。");
        }
        Ok(())
    }

    fn validate(&self, root: RootPanel) -> Result<String, &'static str> {
        let selected = if self.source.parent.is_some() {
            root.child_entry
        } else {
            root.entry
        };
        if root.refresh_required.get_untracked()
            || !selected.with_untracked(|entry| {
                entry
                    .as_ref()
                    .is_some_and(|entry| self.source.matches(entry))
            })
        {
            return Err("请重新读取并核对所选目录条目。");
        }
        self.source
            .with_current_directory(root, self.operation, |read, entries| {
                self.check_target(entries)?;
                Ok(read.name.clone())
            })
            .ok_or("请重新读取并核对所选目录条目。")?
    }
}

#[derive(Serialize)]
struct TransferRequest<'a> {
    from: &'a str,
    to: &'a str,
}

#[derive(Deserialize)]
struct TransferResponse {
    ok: Option<bool>,
    size: Option<u64>,
    from: String,
    to: String,
}

impl TransferResponse {
    fn confirm(self, proposal: &Proposal) -> Result<(), Error> {
        let verified = match (proposal.operation, &proposal.source.kind) {
            (Operation::Rename, _) => self.ok == Some(true),
            (Operation::Copy, SourceKind::File(file)) => self.size == Some(file.size),
            (Operation::Copy, SourceKind::Directory) => false,
        };
        if verified
            && self.from == proposal.source.path(&proposal.source.name)
            && self.to == proposal.source.path(&proposal.to)
        {
            Ok(())
        } else {
            Err(Error::BadResponse)
        }
    }
}

fn failure(error: Error, operation: Operation) -> State {
    match error {
        Error::Http(400) => State::Editing(Some("条目名称无效。")),
        Error::Http(409) => State::NeedsRefresh(match operation {
            Operation::Rename => "同名条目已存在。请重新读取根目录清单。",
            Operation::Copy => "源文件已变化或同名条目已存在。请重新读取根目录清单。",
        }),
        Error::Http(413) if operation == Operation::Copy => {
            State::NeedsRefresh("文件超出复制大小上限。请重新读取根目录清单。")
        }
        Error::Http(429 | 503) => State::Editing(Some("服务繁忙，请稍后重试。")),
        Error::Http(401) => State::NeedsRefresh("会话已失效，请重新登录。"),
        Error::Http(403 | 404 | 501) => State::NeedsRefresh(match operation {
            Operation::Rename => "无法改名。请重新读取根目录清单。",
            Operation::Copy => "无法复制文件。请重新读取根目录清单。",
        }),
        _ => State::NeedsRefresh(match operation {
            Operation::Rename => "无法确认改名结果。请重新读取根目录清单。",
            Operation::Copy => "无法确认复制结果。请重新读取根目录清单。",
        }),
    }
}

fn confirm(proposal: Proposal, root: RootPanel, pending: Memo<bool>) {
    if pending.get_untracked()
        || !root
            .transfer
            .with_untracked(|state| matches!(state, State::Review(current) if current == &proposal))
    {
        return;
    }
    let mount_name = match proposal.validate(root) {
        Ok(name) => name,
        Err(message) => {
            root.transfer.set(State::Editing(Some(message)));
            return;
        }
    };
    let key = &proposal.source.key;
    let Some(list_path) = local_file_path(key, RootOperation::List) else {
        return;
    };
    let operation = proposal.operation;
    let path = format!("api/storage/files/{key}/{}", operation.suffix());
    batch(|| {
        root.creation.set(DirectoryCreation::Editing(None));
        root.transfer.set(State::Pending(operation));
    });
    spawn_local(async move {
        if matches!(proposal.source.kind, SourceKind::File(_)) {
            let verified = proposal.source.recheck_file().await;
            if root.transfer.try_with_untracked(
                |state| matches!(state, State::Pending(current) if *current == operation),
            ) != Some(true)
            {
                return;
            }
            if !verified || proposal.validate(root).is_err() {
                if let Some(parent) = proposal.source.parent.as_deref()
                    && refresh_child_listing(root, &list_path, parent, |_| true).await
                {
                    let _ = root.transfer.try_set(State::Refreshed(
                        "源文件已变化或无法核对，已重新读取子目录。",
                    ));
                    return;
                }
                batch(|| {
                    root.entry.set(None);
                    root.child.set(None);
                    root.child_entry.set(None);
                    root.transfer.set(State::NeedsRefresh(
                        "源文件已变化或无法核对。请重新读取根目录清单。",
                    ));
                });
                return;
            }
        }
        let from = proposal.source.path(&proposal.source.name);
        let to = proposal.source.path(&proposal.to);
        let result = api::post::<TransferResponse>(
            &path,
            &TransferRequest {
                from: &from,
                to: &to,
            },
        )
        .await
        .and_then(|response| response.confirm(&proposal));
        let state = match result {
            Ok(()) if let Some(parent) = proposal.source.parent.as_deref() => {
                if refresh_child_listing(root, &list_path, parent, |entries| {
                    entries.iter().any(|entry| {
                        !entry.is_dir && entry.read_target(Some(parent)) == Some(to.as_str())
                    }) && !entries
                        .iter()
                        .any(|entry| entry.read_target(Some(parent)) == Some(from.as_str()))
                })
                .await
                {
                    State::Complete(operation)
                } else {
                    State::NeedsRefresh("服务已确认改名，请重新读取根目录清单以核对。")
                }
            }
            Ok(()) => {
                if begin_root_read(root, &proposal.source.key, &mount_name, RootOperation::List) {
                    load_root(root, list_path, RootOperation::List, true).await;
                }
                State::Complete(operation)
            }
            Err(error) => {
                let conflict = matches!(error, Error::Http(409));
                let state = failure(error, operation);
                if let Some(parent) = proposal.source.parent.as_deref()
                    && state.needs_refresh()
                    && refresh_child_listing(root, &list_path, parent, |_| true).await
                {
                    let message = if conflict {
                        "同名条目已存在，已重新读取子目录。"
                    } else {
                        "改名结果需要核对，请查看已重新读取的子目录。"
                    };
                    State::Refreshed(message)
                } else {
                    state
                }
            }
        };
        batch(|| {
            if state.needs_refresh() {
                let _ = root.entry.try_set(None);
                let _ = root.child.try_set(None);
                let _ = root.child_entry.try_set(None);
            }
            let _ = root.transfer.try_set(state);
        });
    });
}

pub(super) fn view(
    read: &EntryRead,
    root: RootPanel,
    pending: Memo<bool>,
) -> Option<impl IntoView + use<>> {
    let source = Source::for_entry(read)?;
    let available = |operation| {
        source
            .with_current_directory(root, operation, |_, _| ())
            .is_some()
    };
    let can_rename = available(Operation::Rename);
    let can_copy = available(Operation::Copy);
    if root.refresh_required.get() || !(can_rename || can_copy) {
        return None;
    }
    let input = NodeRef::<leptos::html::Input>::new();
    let prepare = move |operation| {
        if pending.get_untracked()
            || !root
                .transfer
                .with_untracked(|state| matches!(state, State::Editing(_)))
        {
            return;
        }
        let Some(input) = input.get_untracked() else {
            return;
        };
        let proposal = Proposal {
            source: source.clone(),
            to: input.value(),
            operation,
        };
        root.transfer.set(match proposal.validate(root) {
            Ok(_) => State::Review(proposal),
            Err(message) => State::Editing(Some(message)),
        });
    };
    let prepare_copy = prepare.clone();
    let heading = match (can_rename, can_copy) {
        (true, true) => "改名或复制",
        (true, false) => "改名",
        _ => "复制文件",
    };
    Some(view! {
        <section class="configuration-panel" aria-labelledby="mount-rename-heading">
            <h4 id="mount-rename-heading">{heading}</h4>
            <form class="perf-card-body" on:submit=move |event: leptos::ev::SubmitEvent| {
                event.prevent_default();
                prepare(if can_rename { Operation::Rename } else { Operation::Copy });
            }>
                <label for="mount-rename-name">"新名称"</label>
                <input id="mount-rename-name" type="text" maxlength=MAX_BASENAME_BYTES
                    node_ref=input required readonly=move || pending.get()
                        || !root.transfer.with(|state| matches!(state, State::Editing(_)))/>
                {move || root.transfer.with(|state| match state {
                    State::Review(proposal) => {
                        let proposal = proposal.clone();
                        let (verb, button) = match proposal.operation {
                            Operation::Rename => ("改名为", "确认改名"),
                            Operation::Copy => ("复制为", "确认复制"),
                        };
                        let prompt = format!("将「{}」{verb}「{}」？",
                            proposal.source.path(&proposal.source.name), proposal.source.path(&proposal.to));
                        view! {
                            <p class="configuration-message" role="status">{prompt}</p>
                            <button type="button" class="quiet" disabled=move || pending.get()
                                on:click=move |_| root.transfer.set(State::Editing(None))>"取消"</button>
                            <button type="button" disabled=move || pending.get()
                                on:click=move |_| confirm(proposal.clone(), root, pending)>{button}</button>
                        }.into_any()
                    }
                    State::Editing(message) => {
                        let prepare_copy = prepare_copy.clone();
                        view! {
                            {message.map(|message| view! { <p class="configuration-message" role="status">{message}</p> })}
                            {can_rename.then(|| view! {
                                <button type="submit" disabled=move || pending.get()>"预览改名"</button>
                            })}
                            {can_copy.then(|| view! {
                                <button type=if can_rename { "button" } else { "submit" }
                                    disabled=move || pending.get()
                                    on:click=move |_| {
                                        if can_rename {
                                            prepare_copy(Operation::Copy);
                                        }
                                    }>"预览复制"</button>
                            })}
                        }.into_any()
                    },
                    _ => ().into_any(),
                })}
            </form>
        </section>
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mounts_view::{EntryStatResponse, MountRootList};

    fn listed(writable: bool, payload: &str) -> RootRead {
        let mut root = RootRead::start(None, "local", "Mount", RootOperation::List);
        root.finish(
            serde_json::from_str::<MountRootList>(payload)
                .unwrap()
                .for_root(writable),
        );
        root
    }

    fn stat() -> EntryRead {
        let mut read = EntryRead::start(None, "local", 0, "报告.txt", None, RootOperation::Stat);
        read.finish(file_stat(false, 5, SOME_MODIFIED));
        read
    }

    const SOME_MODIFIED: &str = "2026-12-01T10:09:08.123456789Z";

    fn file_stat(read_only: bool, size: u64, modified: &str) -> Result<EntryResult, Error> {
        serde_json::from_value::<EntryStatResponse>(serde_json::json!({
            "readOnly": read_only,
            "entry": {
                "name": "报告.txt", "path": "报告.txt", "isDir": false,
                "size": size, "modified": modified,
            }
        }))
        .unwrap()
        .for_target("报告.txt", "报告.txt", false)
    }

    const READY: &str = r#"{"path":"","readOnly":false,"renameAvailable":true,"entries":[
        {"name":"报告.txt","path":"报告.txt","isDir":false},
        {"name":"已有","path":"已有","isDir":true}
    ]}"#;

    #[test]
    fn rename_requires_current_visible_root_entry_stat_and_advertised_writable_capability() {
        let mut entry = stat();
        let source = Source::for_entry(&entry).unwrap();
        assert!(source.in_current_rows(&listed(true, READY), &[0], Operation::Rename));
        assert!(!source.in_current_rows(&listed(true, READY), &[1], Operation::Rename));
        assert!(!source.in_current_rows(&listed(false, READY), &[0], Operation::Rename));
        for json in [
            READY.replace("\"renameAvailable\":true,", ""),
            READY.replace("\"renameAvailable\":true", "\"renameAvailable\":false"),
            READY.replace("\"readOnly\":false", "\"readOnly\":true"),
            READY.replace("\"path\":\"\"", "\"path\":\"nested\""),
        ] {
            assert!(!source.in_current_rows(&listed(true, &json), &[0], Operation::Rename));
        }
        let mut stale = RootRead::start(
            Some(listed(true, READY)),
            "local",
            "Mount",
            RootOperation::List,
        );
        stale.finish(Err(Error::Connection));
        assert!(stale.entries().is_some());
        assert!(!source.in_current_rows(&stale, &[0], Operation::Rename));
        entry.parent = Some("nested".into());
        assert!(Source::for_entry(&entry).is_some());
        assert!(!source.matches(&entry));
        entry.parent = None;
        entry.finish(Err(Error::Http(404)));
        assert!(Source::for_entry(&entry).is_none());
    }

    #[test]
    fn rename_checks_basename_conflicts_and_exact_acknowledgement() {
        let root = listed(true, READY);
        let mut proposal = Proposal {
            source: Source::for_entry(&stat()).unwrap(),
            to: "项目 +?.txt".into(),
            operation: Operation::Rename,
        };
        let entries = root.current_entries().unwrap();
        assert!(proposal.check_target(entries).is_ok());
        for (ok, from, to, accepted) in [
            (true, "报告.txt", "项目 +?.txt", true),
            (false, "报告.txt", "项目 +?.txt", false),
            (true, "wrong.txt", "项目 +?.txt", false),
            (true, "报告.txt", "wrong.txt", false),
        ] {
            assert_eq!(
                TransferResponse {
                    ok: Some(ok),
                    size: None,
                    from: from.into(),
                    to: to.into()
                }
                .confirm(&proposal)
                .is_ok(),
                accepted
            );
        }
        for to in [
            "报告.txt",
            "已有",
            "",
            ".",
            "..",
            "/absolute",
            "nested/name",
            "bad%20",
            "x\\y",
            &"界".repeat(86),
        ] {
            proposal.to = to.into();
            assert!(proposal.check_target(entries).is_err(), "{to:?}");
        }
        for error in [
            Error::Http(409),
            Error::Http(504),
            Error::Connection,
            Error::BadResponse,
        ] {
            assert!(failure(error, Operation::Rename).needs_refresh());
        }
    }

    #[test]
    fn child_rename_requires_both_visible_rows_and_explicit_child_capability() {
        let root = listed(true, READY);
        let mut selected = stat();
        selected.parent = Some("已有".into());
        let source = Source::for_entry(&selected).unwrap();
        let json = r#"{"path":"已有","readOnly":false,"renameAvailable":true,"entries":[
            {"name":"报告.txt","path":"已有/报告.txt","isDir":false},
            {"name":"sibling.txt","path":"已有/sibling.txt","isDir":false}
        ]}"#;
        let mut listing = EntryRead::start(None, "local", 1, "已有", None, RootOperation::List);
        let read_list = |payload: &str| {
            serde_json::from_str::<MountRootList>(payload)
                .unwrap()
                .for_directory("已有")
        };
        listing.finish(read_list(json));
        assert!(source.in_child_rows(&root, &[1], &listing, &[0], Operation::Rename));
        assert!(!source.in_child_rows(&root, &[0], &listing, &[0], Operation::Rename));
        assert!(!source.in_child_rows(&root, &[1], &listing, &[1], Operation::Rename));
        assert!(!source.in_child_rows(&root, &[1], &listing, &[0], Operation::Copy));
        let mut proposal = Proposal {
            source,
            to: "sibling.txt".into(),
            operation: Operation::Rename,
        };
        assert!(
            proposal
                .check_target(listing.current_entries().unwrap())
                .is_err()
        );
        proposal.to = "other/renamed.txt".into();
        assert!(
            proposal
                .check_target(listing.current_entries().unwrap())
                .is_err()
        );
        proposal.to = "renamed.txt".into();
        assert!(
            proposal
                .check_target(listing.current_entries().unwrap())
                .is_ok()
        );
        let receipt = |from: &str, to: &str| TransferResponse {
            ok: Some(true),
            size: None,
            from: from.into(),
            to: to.into(),
        };
        assert!(
            receipt("已有/报告.txt", "已有/renamed.txt")
                .confirm(&proposal)
                .is_ok()
        );
        assert!(
            receipt("已有/报告.txt", "renamed.txt")
                .confirm(&proposal)
                .is_err()
        );
        assert!(
            receipt("报告.txt", "已有/renamed.txt")
                .confirm(&proposal)
                .is_err()
        );
        for incompatible in [
            json.replace("\"renameAvailable\":true,", ""),
            json.replace("\"readOnly\":false", "\"readOnly\":true"),
            json.replace("已有/报告.txt", "other/报告.txt"),
        ] {
            listing.finish(read_list(&incompatible));
            assert!(
                !proposal
                    .source
                    .in_child_rows(&root, &[1], &listing, &[0], Operation::Rename)
            );
        }
        selected.finish(Ok(EntryResult::Directory));
        assert!(Source::for_entry(&selected).is_none());
    }

    #[test]
    fn file_rename_rechecks_the_observed_size_mtime_and_write_policy() {
        let mut entry = stat();
        let source = Source::for_entry(&entry).unwrap();
        assert!(source.matches_file(file_stat(false, 5, SOME_MODIFIED)));
        for changed in [
            file_stat(false, 6, SOME_MODIFIED),
            file_stat(false, 5, "2026-12-01T10:09:08.123456788Z"),
            file_stat(true, 5, SOME_MODIFIED),
            file_stat(false, 5, ""),
            Ok(EntryResult::Directory),
            Err(Error::Http(404)),
        ] {
            assert!(!source.matches_file(changed));
        }
        entry.finish(file_stat(true, 5, SOME_MODIFIED));
        assert!(Source::for_entry(&entry).is_none());
        entry.finish(Ok(EntryResult::Directory));
        assert!(matches!(
            Source::for_entry(&entry).unwrap().kind,
            SourceKind::Directory
        ));
    }

    #[test]
    fn copy_requires_advertised_capacity_and_a_verified_visible_root_file() {
        let payload = READY.replace(
            "\"renameAvailable\":true",
            "\"copyAvailable\":true,\"uploadMaxBytes\":5",
        );
        let root = listed(true, &payload);
        let source = Source::for_entry(&stat()).unwrap();
        assert!(source.in_current_rows(&root, &[0], Operation::Copy));
        assert!(!source.in_current_rows(&root, &[0], Operation::Rename));
        assert!(!source.in_current_rows(&root, &[1], Operation::Copy));
        assert!(!source.in_current_rows(&listed(true, READY), &[0], Operation::Copy));
        assert!(!source.in_current_rows(&listed(false, &payload), &[0], Operation::Copy));
        assert!(!source.in_current_rows(
            &listed(
                true,
                &payload.replace("\"uploadMaxBytes\":5", "\"uploadMaxBytes\":4")
            ),
            &[0],
            Operation::Copy,
        ));
        let mut entry = EntryRead::start(None, "local", 1, "已有", None, RootOperation::Stat);
        entry.finish(Ok(EntryResult::Directory));
        let directory = Source::for_entry(&entry).unwrap();
        assert!(!directory.in_current_rows(&root, &[1], Operation::Copy));
    }

    #[test]
    fn copy_checks_the_source_version_and_the_paths_and_size_in_the_receipt() {
        let source = Source::for_entry(&stat()).unwrap();
        let proposal = Proposal {
            source,
            to: "副本.txt".into(),
            operation: Operation::Copy,
        };
        assert!(
            proposal
                .source
                .matches_file(file_stat(false, 5, SOME_MODIFIED))
        );
        assert!(
            !proposal
                .source
                .matches_file(file_stat(false, 6, SOME_MODIFIED))
        );
        for (from, to, size, valid) in [
            ("报告.txt", "副本.txt", Some(5), true),
            ("wrong.txt", "副本.txt", Some(5), false),
            ("报告.txt", "wrong.txt", Some(5), false),
            ("报告.txt", "副本.txt", Some(6), false),
            ("报告.txt", "副本.txt", None, false),
        ] {
            assert_eq!(
                TransferResponse {
                    ok: None,
                    size,
                    from: from.into(),
                    to: to.into(),
                }
                .confirm(&proposal)
                .is_ok(),
                valid,
            );
        }
        assert!(failure(Error::Http(409), Operation::Copy).needs_refresh());
        assert!(failure(Error::BadResponse, Operation::Copy).needs_refresh());
    }
}
