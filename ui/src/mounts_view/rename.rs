use leptos::prelude::*;
use serde::{Deserialize, Serialize};
use wasm_bindgen_futures::spawn_local;

use super::{
    DirectoryCreation, EntryRead, EntryResult, FileMetadata, MAX_BASENAME_BYTES, RootOperation,
    RootPanel, RootRead, api, api::Error, begin_root_read, current_entry, load_root,
    local_file_path, valid_entry_segment, valid_mount_key,
};

pub(super) enum State {
    Editing(Option<&'static str>),
    Review(Proposal),
    Pending,
    Complete,
    NeedsRefresh(&'static str),
}

impl State {
    pub(super) fn pending(&self) -> bool {
        matches!(self, Self::Pending)
    }

    pub(super) fn needs_refresh(&self) -> bool {
        matches!(self, Self::NeedsRefresh(_))
    }

    pub(super) fn notice(&self) -> Option<&'static str> {
        match self {
            Self::Pending => Some("正在改名…"),
            Self::Complete => Some("条目已改名。"),
            Self::NeedsRefresh(message) => Some(message),
            _ => None,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
struct Source {
    key: String,
    index: usize,
    name: String,
    kind: SourceKind,
}

#[derive(Clone, PartialEq, Eq)]
enum SourceKind {
    Directory,
    File(FileMetadata),
}

impl Source {
    fn for_entry(read: &EntryRead) -> Option<Self> {
        if !valid_mount_key(&read.key) || !valid_entry_segment(&read.name) {
            return None;
        }
        Some(Self {
            key: read.key.clone(),
            index: read.index,
            name: read.name.clone(),
            kind: verified_kind(read)?,
        })
    }

    fn matches(&self, read: &EntryRead) -> bool {
        read.key == self.key
            && read.index == self.index
            && read.name == self.name
            && verified_kind(read).as_ref() == Some(&self.kind)
    }

    fn in_current_rows(&self, root: &RootRead, rows: &[usize]) -> bool {
        root.can_rename(&self.key)
            && rows.contains(&self.index)
            && current_entry(
                root,
                &self.key,
                self.index,
                &self.name,
                matches!(self.kind, SourceKind::Directory),
            )
    }

    async fn recheck_file(&self) -> bool {
        let Some(base) = local_file_path(&self.key, RootOperation::Stat) else {
            return false;
        };
        let encoded = String::from(web_sys::js_sys::encode_uri_component(&self.name));
        let path = format!("{base}?path={encoded}");
        let result = RootOperation::Stat
            .load_entry(&path, &self.name, &self.name, false)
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
    if read.parent.is_some() || !matches!(read.operation, RootOperation::Stat) {
        return None;
    }
    match read.outcome.as_ref()? {
        Ok(EntryResult::Directory) => Some(SourceKind::Directory),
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
}

impl Proposal {
    fn check_target(&self, root: &RootRead) -> Result<(), &'static str> {
        if self.to.len() > MAX_BASENAME_BYTES || !valid_entry_segment(&self.to) {
            return Err("请输入合法的单个条目名称，最多 255 字节。");
        }
        if self.to == self.source.name {
            return Err("新名称与原名称相同。");
        }
        if root
            .current_entries()
            .is_some_and(|entries| entries.iter().any(|entry| entry.name == self.to))
        {
            return Err("同名条目已存在。");
        }
        Ok(())
    }

    fn validate(&self, root: RootPanel) -> Result<String, &'static str> {
        if root.rename_refresh_required.get_untracked()
            || !root.entry.with_untracked(|entry| {
                entry
                    .as_ref()
                    .is_some_and(|entry| self.source.matches(entry))
            })
        {
            return Err("请重新读取并核对根目录条目。");
        }
        root.directory.with_visible_rows(|rows| {
            root.read.with_untracked(|read| {
                let read = read
                    .as_ref()
                    .filter(|read| self.source.in_current_rows(read, rows))
                    .ok_or("请重新读取并核对根目录条目。")?;
                self.check_target(read)?;
                Ok(read.name.clone())
            })
        })
    }
}

#[derive(Serialize)]
struct RenameRequest<'a> {
    from: &'a str,
    to: &'a str,
}

#[derive(Deserialize)]
struct RenameResponse {
    ok: bool,
    from: String,
    to: String,
}

impl RenameResponse {
    fn confirm(self, proposal: &Proposal) -> Result<(), Error> {
        if self.ok && self.from == proposal.source.name && self.to == proposal.to {
            Ok(())
        } else {
            Err(Error::BadResponse)
        }
    }
}

fn failure(error: Error) -> State {
    match error {
        Error::Http(400) => State::Editing(Some("条目名称无效。")),
        Error::Http(409) => State::NeedsRefresh("同名条目已存在。请重新读取根目录清单。"),
        Error::Http(429 | 503) => State::Editing(Some("服务繁忙，请稍后重试。")),
        Error::Http(401) => State::NeedsRefresh("会话已失效，请重新登录。"),
        Error::Http(403 | 404 | 501) => State::NeedsRefresh("无法改名。请重新读取根目录清单。"),
        _ => State::NeedsRefresh("无法确认改名结果。请重新读取根目录清单。"),
    }
}

fn confirm(proposal: Proposal, root: RootPanel, pending: Memo<bool>) {
    if pending.get_untracked()
        || !root
            .rename
            .with_untracked(|state| matches!(state, State::Review(current) if current == &proposal))
    {
        return;
    }
    let mount_name = match proposal.validate(root) {
        Ok(name) => name,
        Err(message) => {
            root.rename.set(State::Editing(Some(message)));
            return;
        }
    };
    let key = &proposal.source.key;
    let Some(list_path) = local_file_path(key, RootOperation::List) else {
        return;
    };
    let path = format!("api/storage/files/{key}/rename");
    batch(|| {
        root.creation.set(DirectoryCreation::Editing(None));
        root.rename.set(State::Pending);
    });
    spawn_local(async move {
        if matches!(proposal.source.kind, SourceKind::File(_)) {
            let verified = proposal.source.recheck_file().await;
            if root.rename.try_with_untracked(State::pending) != Some(true) {
                return;
            }
            if !verified || proposal.validate(root).is_err() {
                batch(|| {
                    root.entry.set(None);
                    root.child.set(None);
                    root.child_entry.set(None);
                    root.rename.set(State::NeedsRefresh(
                        "源文件已变化或无法核对。请重新读取根目录清单。",
                    ));
                });
                return;
            }
        }
        let result = api::post::<RenameResponse>(
            &path,
            &RenameRequest {
                from: &proposal.source.name,
                to: &proposal.to,
            },
        )
        .await
        .and_then(|response| response.confirm(&proposal));
        let state = match result {
            Ok(()) => {
                if begin_root_read(root, &proposal.source.key, &mount_name, RootOperation::List) {
                    load_root(root, list_path, RootOperation::List, true).await;
                }
                State::Complete
            }
            Err(error) => failure(error),
        };
        batch(|| {
            if state.needs_refresh() {
                let _ = root.entry.try_set(None);
                let _ = root.child.try_set(None);
                let _ = root.child_entry.try_set(None);
            }
            let _ = root.rename.try_set(state);
        });
    });
}

pub(super) fn view(
    read: &EntryRead,
    root: RootPanel,
    pending: Memo<bool>,
) -> Option<impl IntoView + use<>> {
    let source = Source::for_entry(read)?;
    if root.rename_refresh_required.get()
        || !root.directory.with_visible_rows(|rows| {
            root.read.with(|read| {
                read.as_ref()
                    .is_some_and(|read| source.in_current_rows(read, rows))
            })
        })
    {
        return None;
    }
    let input = NodeRef::<leptos::html::Input>::new();
    let prepare = move |event: leptos::ev::SubmitEvent| {
        event.prevent_default();
        if pending.get_untracked()
            || !root
                .rename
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
        };
        root.rename.set(match proposal.validate(root) {
            Ok(_) => State::Review(proposal),
            Err(message) => State::Editing(Some(message)),
        });
    };
    Some(view! {
        <section class="configuration-panel" aria-labelledby="mount-rename-heading">
            <h4 id="mount-rename-heading">"改名"</h4>
            <form class="perf-card-body" on:submit=prepare>
                <label for="mount-rename-name">"新名称"</label>
                <input id="mount-rename-name" type="text" maxlength=MAX_BASENAME_BYTES
                    node_ref=input required readonly=move || pending.get()
                        || !root.rename.with(|state| matches!(state, State::Editing(_)))/>
                {move || root.rename.with(|state| match state {
                    State::Review(proposal) => {
                        let proposal = proposal.clone();
                        let prompt = format!("将「{}」改名为「{}」？", proposal.source.name, proposal.to);
                        view! {
                            <p class="configuration-message" role="status">{prompt}</p>
                            <button type="button" class="quiet" disabled=move || pending.get()
                                on:click=move |_| root.rename.set(State::Editing(None))>"取消"</button>
                            <button type="button" disabled=move || pending.get()
                                on:click=move |_| confirm(proposal.clone(), root, pending)>"确认改名"</button>
                        }.into_any()
                    }
                    State::Editing(message) => view! {
                        {message.map(|message| view! { <p class="configuration-message" role="status">{message}</p> })}
                        <button type="submit" disabled=move || pending.get()>"预览改名"</button>
                    }.into_any(),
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
        assert!(source.in_current_rows(&listed(true, READY), &[0]));
        assert!(!source.in_current_rows(&listed(true, READY), &[1]));
        assert!(!source.in_current_rows(&listed(false, READY), &[0]));
        for json in [
            READY.replace("\"renameAvailable\":true,", ""),
            READY.replace("\"renameAvailable\":true", "\"renameAvailable\":false"),
            READY.replace("\"readOnly\":false", "\"readOnly\":true"),
            READY.replace("\"path\":\"\"", "\"path\":\"nested\""),
        ] {
            assert!(!source.in_current_rows(&listed(true, &json), &[0]));
        }
        let mut stale = RootRead::start(
            Some(listed(true, READY)),
            "local",
            "Mount",
            RootOperation::List,
        );
        stale.finish(Err(Error::Connection));
        assert!(stale.entries().is_some());
        assert!(!source.in_current_rows(&stale, &[0]));
        entry.parent = Some("nested".into());
        assert!(Source::for_entry(&entry).is_none());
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
        };
        assert!(proposal.check_target(&root).is_ok());
        for (ok, from, to, accepted) in [
            (true, "报告.txt", "项目 +?.txt", true),
            (false, "报告.txt", "项目 +?.txt", false),
            (true, "wrong.txt", "项目 +?.txt", false),
            (true, "报告.txt", "wrong.txt", false),
        ] {
            assert_eq!(
                RenameResponse {
                    ok,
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
            assert!(proposal.check_target(&root).is_err(), "{to:?}");
        }
        for error in [
            Error::Http(409),
            Error::Http(504),
            Error::Connection,
            Error::BadResponse,
        ] {
            assert!(failure(error).needs_refresh());
        }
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
}
