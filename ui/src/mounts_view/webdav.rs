use std::{collections::HashSet, sync::Arc};

use leptos::{html, prelude::*};
use serde::Deserialize;
use serde_json::json;
use wasm_bindgen_futures::spawn_local;
use web_sys::{AbortController, AbortSignal, Blob, js_sys::Array};

use super::{Driver, MAX_BASENAME_BYTES, MOUNTS_PATH, Mount, valid_mount_key};
use crate::api::{self, Error};

const MAX_ENTRIES: usize = 256;
const MAX_ASSEMBLED_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Listing {
    kind: Driver,
    read_only: bool,
    entries: Vec<Member>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Member {
    name: String,
    is_dir: bool,
    size: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FileMetadata {
    kind: Driver,
    read_only: bool,
    entry: FileEntry,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FileEntry {
    name: String,
    is_dir: bool,
    size: Option<u64>,
    modified: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChecksumReceipt {
    name: String,
    size: u64,
    sha256: String,
}

impl ChecksumReceipt {
    fn validate(self, name: &str, size: Option<u64>) -> Result<Self, Error> {
        if self.name != name
            || self.size > api::MAX_WEBDAV_DOWNLOAD_BYTES
            || size.is_some_and(|size| size != self.size)
            || self.sha256.len() != 64
            || !self
                .sha256
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(Error::BadResponse);
        }
        Ok(self)
    }
}

impl FileMetadata {
    fn validate(self, requested: &str) -> Result<FileEntry, Error> {
        let mut entry = self.entry;
        if !matches!(self.kind, Driver::Webdav)
            || !self.read_only
            || !requestable_name(requested)
            || entry.name != requested
            || entry.is_dir
        {
            return Err(Error::BadResponse);
        }
        if let Some(modified) = entry.modified.take() {
            entry.modified = Some(
                api::read_utc_timestamp(serde_json::Value::String(modified))
                    .map_err(|_| Error::BadResponse)?
                    .ok_or(Error::BadResponse)?,
            );
        }
        Ok(entry)
    }
}

impl Listing {
    fn validate(self) -> Result<Self, Error> {
        if !matches!(self.kind, Driver::Webdav)
            || !self.read_only
            || self.entries.len() > MAX_ENTRIES
        {
            return Err(Error::BadResponse);
        }
        let mut names = HashSet::with_capacity(self.entries.len());
        if !self.entries.iter().all(|member| {
            valid_name(&member.name)
                && names.insert(member.name.as_str())
                && (!member.is_dir || member.size.is_none())
        }) {
            return Err(Error::BadResponse);
        }
        Ok(self)
    }

    fn has_member(&self, name: &str, is_dir: bool) -> bool {
        requestable_name(name)
            && self
                .entries
                .iter()
                .any(|member| member.is_dir == is_dir && member.name == name)
    }
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_BASENAME_BYTES
        && !matches!(name, "." | "..")
        && !name.contains(['/', '\\'])
        && !name.chars().any(char::is_control)
}

fn requestable_name(name: &str) -> bool {
    // The server accepts a narrower set of names as request inputs.
    valid_name(name)
        && name.trim() == name
        && !name.ends_with('.')
        && !name.contains(['%', '?', '#', ':'])
}

fn eligible(mount: &Mount) -> bool {
    mount.enable
        && mount.read_only
        && mount.skip_verify == Some(false)
        && matches!(mount.kind, Driver::Webdav)
        && valid_mount_key(&mount.key)
}

struct Browse {
    id: Arc<()>,
    key: String,
    mount: String,
    root: Option<Result<Listing, Error>>,
    member: Option<MemberRead>,
    download: Option<Download>,
    range_revision: RangeRevision,
    checksum: Option<Checksum>,
}

struct MemberRead {
    id: Arc<()>,
    name: String,
    outcome: Option<Result<MemberDetails, Error>>,
    child_file: Option<ChildFileRead>,
    nested: Option<NestedRead>,
}

struct NestedRead {
    id: Arc<()>,
    name: String,
    outcome: Option<Result<Listing, Error>>,
}

struct ChildFileRead {
    id: Arc<()>,
    name: String,
    outcome: Option<Result<FileEntry, Error>>,
}

enum Download {
    Pending(Arc<()>),
    Assembling(Arc<()>),
    Cancelled,
    VersionUnavailable,
    Finished(Result<(), Error>),
}

#[derive(Default)]
enum RangeRevision {
    #[default]
    Unchecked,
    Unavailable,
    Pinned(String),
    Stale,
}

impl RangeRevision {
    fn guidance(&self) -> Option<&'static str> {
        match self {
            Self::Unchecked => None,
            Self::Unavailable => Some("服务端未提供文件版本，本次范围只能独立使用。"),
            Self::Pinned(_) => Some("后续范围读取将核对已固定的文件版本。"),
            Self::Stale => Some("请重新读取文件元数据，再下载新的范围。"),
        }
    }
}

enum Checksum {
    Pending(Arc<()>),
    Finished(Result<ChecksumReceipt, Error>),
}

struct FileRequest {
    name: String,
    size: Option<u64>,
    body: serde_json::Value,
    range: Option<String>,
    expected_revision: Option<String>,
}

struct AssemblyRequest {
    name: String,
    total: u64,
    body: serde_json::Value,
    revision: Option<String>,
}

#[derive(Clone, Copy)]
struct ByteRange {
    offset: u64,
    length: u64,
}

impl ByteRange {
    fn parse(offset: &str, length: &str, total: u64) -> Option<Self> {
        fn decimal(value: &str) -> Option<u64> {
            if value.is_empty()
                || value.len() > 20
                || !value.bytes().all(|byte| byte.is_ascii_digit())
            {
                return None;
            }
            value.parse().ok()
        }
        let range = Self {
            offset: decimal(offset)?,
            length: decimal(length)?,
        };
        range.end(total)?;
        Some(range)
    }

    fn end(self, total: u64) -> Option<u64> {
        if !(1..=api::MAX_WEBDAV_DOWNLOAD_BYTES).contains(&self.length) {
            return None;
        }
        let end = self.offset.checked_add(self.length)?;
        (end <= total).then_some(end - 1)
    }
}

fn range_filename(name: &str, start: u64, end: u64) -> String {
    let suffix = format!(".bytes-{start}-{end}");
    let mut end = name.len().min(MAX_BASENAME_BYTES - suffix.len());
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{suffix}", &name[..end])
}

fn assembly_allowed(total: u64, revision: &RangeRevision) -> bool {
    (api::MAX_WEBDAV_DOWNLOAD_BYTES + 1..=MAX_ASSEMBLED_BYTES).contains(&total)
        && matches!(
            revision,
            RangeRevision::Unchecked | RangeRevision::Pinned(_)
        )
}

fn assembly_ranges(total: u64) -> impl Iterator<Item = ByteRange> {
    (0..total)
        .step_by(api::MAX_WEBDAV_DOWNLOAD_BYTES as usize)
        .map(move |offset| ByteRange {
            offset,
            length: (total - offset).min(api::MAX_WEBDAV_DOWNLOAD_BYTES),
        })
}

fn file_body(name: &str, parent: Option<&str>, grandparent: Option<&str>) -> serde_json::Value {
    match (parent, grandparent) {
        (Some(parent), Some(grandparent)) => {
            json!({"name": name, "parent": parent, "grandparent": grandparent})
        }
        (Some(parent), None) => json!({"name": name, "parent": parent}),
        (None, _) => json!({"name": name}),
    }
}

async fn read_assembled(
    path: &str,
    mut request: AssemblyRequest,
    signal: &AbortSignal,
    is_current: impl Fn() -> bool,
) -> Result<Option<(Blob, String)>, Error> {
    let chunks = Array::new();
    for range in assembly_ranges(request.total) {
        if signal.aborted() || !is_current() {
            return Err(Error::Connection);
        }
        let end = range.end(request.total).ok_or(Error::BadResponse)?;
        request.body["offset"] = json!(range.offset);
        request.body["length"] = json!(range.length);
        if let Some(revision) = &request.revision {
            request.body["expectedRevision"] = json!(revision);
        }
        let expected_range = format!("bytes {}-{end}/{}", range.offset, request.total);
        let (chunk, revision) = api::post_webdav_download(
            path,
            &request.body,
            Some(range.length),
            Some(&expected_range),
            request.revision.as_deref(),
            Some(signal.clone()),
        )
        .await?;
        // The first response must establish a version before retaining its bytes.
        // The download helper compares every subsequent response against that version.
        let Some(revision) = revision else {
            return Ok(None);
        };
        request.revision = Some(revision);
        chunks.push(chunk.as_ref());
    }
    let revision = request.revision.ok_or(Error::BadResponse)?;
    let blob = Blob::new_with_blob_sequence(chunks.as_ref()).map_err(|_| Error::Connection)?;
    if blob.size() != request.total as f64 {
        return Err(Error::BadResponse);
    }
    let blob = blob
        .slice_with_i32_and_f64_and_content_type(0, blob.size(), "application/octet-stream")
        .map_err(|_| Error::Connection)?;
    Ok(Some((blob, revision)))
}

enum MemberDetails {
    Directory(Listing),
    File(FileEntry),
}

impl Browse {
    fn pending(&self) -> bool {
        self.root.is_none()
            || matches!(
                self.download,
                Some(Download::Pending(_) | Download::Assembling(_))
            )
            || matches!(self.checksum, Some(Checksum::Pending(_)))
            || self.member.as_ref().is_some_and(|member| {
                member.outcome.is_none()
                    || member
                        .nested
                        .as_ref()
                        .is_some_and(|nested| nested.outcome.is_none())
                    || member
                        .child_file
                        .as_ref()
                        .is_some_and(|file| file.outcome.is_none())
            })
    }

    fn begin_member(&mut self, id: &Arc<()>, name: &str, is_dir: bool) -> Option<Arc<()>> {
        if !Arc::ptr_eq(&self.id, id)
            || self.pending()
            || !self.root.as_ref().is_some_and(|root| {
                root.as_ref()
                    .is_ok_and(|root| root.has_member(name, is_dir))
            })
        {
            return None;
        }
        let member_id = Arc::new(());
        self.download = None;
        self.range_revision = RangeRevision::Unchecked;
        self.checksum = None;
        self.member = Some(MemberRead {
            id: member_id.clone(),
            name: name.to_owned(),
            outcome: None,
            child_file: None,
            nested: None,
        });
        Some(member_id)
    }

    fn finish_member(&mut self, member_id: &Arc<()>, outcome: Result<MemberDetails, Error>) {
        let Some(member) = self
            .member
            .as_mut()
            .filter(|member| Arc::ptr_eq(&member.id, member_id) && member.outcome.is_none())
        else {
            return;
        };
        match outcome {
            Err(error @ Error::Http(401 | 403)) => {
                self.root = Some(Err(error));
                self.member = None;
            }
            outcome => member.outcome = Some(outcome),
        }
    }

    fn begin_nested(
        &mut self,
        root_id: &Arc<()>,
        parent_id: &Arc<()>,
        name: &str,
    ) -> Option<(Arc<()>, String)> {
        if !Arc::ptr_eq(&self.id, root_id) || self.pending() {
            return None;
        }
        let parent = self
            .member
            .as_mut()
            .filter(|parent| Arc::ptr_eq(&parent.id, parent_id))?;
        let Some(Ok(MemberDetails::Directory(listing))) = parent.outcome.as_ref() else {
            return None;
        };
        if !listing.has_member(name, true) {
            return None;
        }
        let nested_id = Arc::new(());
        parent.child_file = None;
        parent.nested = Some(NestedRead {
            id: nested_id.clone(),
            name: name.to_owned(),
            outcome: None,
        });
        self.download = None;
        self.range_revision = RangeRevision::Unchecked;
        self.checksum = None;
        Some((nested_id, parent.name.clone()))
    }

    fn finish_nested(
        &mut self,
        parent_id: &Arc<()>,
        nested_id: &Arc<()>,
        outcome: Result<Listing, Error>,
    ) {
        let Some(nested) = self
            .member
            .as_mut()
            .filter(|parent| Arc::ptr_eq(&parent.id, parent_id))
            .and_then(|parent| parent.nested.as_mut())
            .filter(|nested| Arc::ptr_eq(&nested.id, nested_id) && nested.outcome.is_none())
        else {
            return;
        };
        match outcome {
            Err(error @ Error::Http(401 | 403)) => {
                self.root = Some(Err(error));
                self.member = None;
            }
            outcome => nested.outcome = Some(outcome),
        }
    }

    fn begin_child_file(
        &mut self,
        root_id: &Arc<()>,
        parent_id: &Arc<()>,
        nested_id: Option<&Arc<()>>,
        name: &str,
    ) -> Option<(Arc<()>, serde_json::Value)> {
        if !Arc::ptr_eq(&self.id, root_id) || self.pending() {
            return None;
        }
        let parent = self
            .member
            .as_mut()
            .filter(|parent| Arc::ptr_eq(&parent.id, parent_id))?;
        let Some(Ok(MemberDetails::Directory(listing))) = parent.outcome.as_ref() else {
            return None;
        };
        let body = if let Some(nested_id) = nested_id {
            let nested = parent
                .nested
                .as_ref()
                .filter(|nested| Arc::ptr_eq(&nested.id, nested_id))?;
            if !listing.has_member(&nested.name, true)
                || !nested
                    .outcome
                    .as_ref()?
                    .as_ref()
                    .ok()?
                    .has_member(name, false)
            {
                return None;
            }
            file_body(name, Some(&nested.name), Some(&parent.name))
        } else {
            if !listing.has_member(name, false) {
                return None;
            }
            parent.nested = None;
            file_body(name, Some(&parent.name), None)
        };
        let file_id = Arc::new(());
        self.download = None;
        self.range_revision = RangeRevision::Unchecked;
        self.checksum = None;
        parent.child_file = Some(ChildFileRead {
            id: file_id.clone(),
            name: name.to_owned(),
            outcome: None,
        });
        Some((file_id, body))
    }

    fn finish_child_file(
        &mut self,
        parent_id: &Arc<()>,
        file_id: &Arc<()>,
        outcome: Result<FileEntry, Error>,
    ) {
        let Some(file) = self
            .member
            .as_mut()
            .filter(|parent| Arc::ptr_eq(&parent.id, parent_id))
            .and_then(|parent| parent.child_file.as_mut())
            .filter(|file| Arc::ptr_eq(&file.id, file_id) && file.outcome.is_none())
        else {
            return;
        };
        match outcome {
            Err(error @ Error::Http(401 | 403)) => {
                self.root = Some(Err(error));
                self.member = None;
            }
            outcome => file.outcome = Some(outcome),
        }
    }

    fn verified_file(
        &self,
        root_id: &Arc<()>,
        member_id: &Arc<()>,
        child_id: Option<&Arc<()>>,
    ) -> Option<(&FileEntry, serde_json::Value)> {
        if !Arc::ptr_eq(&self.id, root_id) || !valid_mount_key(&self.key) {
            return None;
        }
        let root = self.root.as_ref()?.as_ref().ok()?;
        let member = self
            .member
            .as_ref()
            .filter(|member| Arc::ptr_eq(&member.id, member_id))?;
        match (member.outcome.as_ref()?.as_ref().ok()?, child_id) {
            (MemberDetails::File(file), None) if root.has_member(&file.name, false) => {
                Some((file, file_body(&file.name, None, None)))
            }
            (MemberDetails::Directory(listing), Some(child_id))
                if root.has_member(&member.name, true) =>
            {
                let child = member
                    .child_file
                    .as_ref()
                    .filter(|child| Arc::ptr_eq(&child.id, child_id))?;
                let file = child.outcome.as_ref()?.as_ref().ok()?;
                if let Some(nested) = &member.nested {
                    if !listing.has_member(&nested.name, true) {
                        return None;
                    }
                    nested
                        .outcome
                        .as_ref()?
                        .as_ref()
                        .ok()?
                        .has_member(&file.name, false)
                        .then(|| {
                            (
                                file,
                                file_body(&file.name, Some(&nested.name), Some(&member.name)),
                            )
                        })
                } else {
                    listing
                        .has_member(&file.name, false)
                        .then(|| (file, file_body(&file.name, Some(&member.name), None)))
                }
            }
            _ => None,
        }
    }

    fn file_request(
        &self,
        root_id: &Arc<()>,
        member_id: &Arc<()>,
        child_id: Option<&Arc<()>>,
        range: Option<ByteRange>,
    ) -> Option<FileRequest> {
        if self.pending() {
            return None;
        }
        let (file, mut body) = self.verified_file(root_id, member_id, child_id)?;
        if let Some(range) = range {
            let expected_revision = match &self.range_revision {
                RangeRevision::Pinned(revision) => Some(revision.clone()),
                RangeRevision::Stale => return None,
                RangeRevision::Unchecked | RangeRevision::Unavailable => None,
            };
            let total = file.size?;
            let end = range.end(total)?;
            body["offset"] = json!(range.offset);
            body["length"] = json!(range.length);
            if let Some(revision) = &expected_revision {
                body["expectedRevision"] = json!(revision);
            }
            return Some(FileRequest {
                name: range_filename(&file.name, range.offset, end),
                size: Some(range.length),
                body,
                range: Some(format!("bytes {}-{end}/{total}", range.offset)),
                expected_revision,
            });
        }
        if file
            .size
            .is_some_and(|size| size > api::MAX_WEBDAV_DOWNLOAD_BYTES)
        {
            return None;
        }
        Some(FileRequest {
            name: file.name.clone(),
            size: file.size,
            body,
            range: None,
            expected_revision: None,
        })
    }

    fn assembly_request(
        &self,
        root_id: &Arc<()>,
        member_id: &Arc<()>,
        child_id: Option<&Arc<()>>,
    ) -> Option<AssemblyRequest> {
        if self.pending() {
            return None;
        }
        let (file, body) = self.verified_file(root_id, member_id, child_id)?;
        let total = file
            .size
            .filter(|&size| assembly_allowed(size, &self.range_revision))?;
        let revision = match &self.range_revision {
            RangeRevision::Pinned(revision) => Some(revision.clone()),
            _ => None,
        };
        Some(AssemblyRequest {
            name: file.name.clone(),
            total,
            body,
            revision,
        })
    }

    fn assembling(&self, requested: &Arc<()>) -> bool {
        matches!(&self.download, Some(Download::Assembling(id)) if Arc::ptr_eq(id, requested))
    }

    fn finish_download(
        &mut self,
        requested: &Arc<()>,
        ranged: bool,
        save: impl FnOnce() -> Result<Option<String>, Error>,
    ) {
        if !matches!(&self.download, Some(Download::Pending(id) | Download::Assembling(id)) if Arc::ptr_eq(id, requested))
        {
            return;
        }
        match save() {
            Err(error @ Error::Http(401 | 403)) => {
                self.root = Some(Err(error));
                self.member = None;
                self.download = None;
                self.range_revision = RangeRevision::Unchecked;
                self.checksum = None;
            }
            Ok(revision) => {
                if ranged {
                    self.range_revision =
                        revision.map_or(RangeRevision::Unavailable, RangeRevision::Pinned);
                }
                self.download = Some(Download::Finished(Ok(())));
            }
            Err(error) => {
                if ranged && matches!(error, Error::Http(409 | 416) | Error::BadResponse) {
                    self.range_revision = RangeRevision::Stale;
                }
                self.download = Some(Download::Finished(Err(error)));
            }
        }
    }

    fn begin_checksum(
        &mut self,
        root_id: &Arc<()>,
        member_id: &Arc<()>,
        child_id: Option<&Arc<()>>,
    ) -> Option<(Arc<()>, FileRequest)> {
        let request = self.file_request(root_id, member_id, child_id, None)?;
        let id = Arc::new(());
        self.checksum = Some(Checksum::Pending(id.clone()));
        Some((id, request))
    }

    fn finish_checksum(&mut self, id: &Arc<()>, outcome: Result<ChecksumReceipt, Error>) {
        if !matches!(&self.checksum, Some(Checksum::Pending(pending)) if Arc::ptr_eq(pending, id)) {
            return;
        }
        match outcome {
            Err(error @ Error::Http(401 | 403)) => {
                self.root = Some(Err(error));
                self.member = None;
                self.download = None;
                self.range_revision = RangeRevision::Unchecked;
                self.checksum = None;
            }
            outcome => self.checksum = Some(Checksum::Finished(outcome)),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Panel(
    RwSignal<Option<Browse>>,
    StoredValue<Option<AbortController>, LocalStorage>,
);

impl Panel {
    pub(super) fn new() -> Self {
        let active = StoredValue::new_local(None::<AbortController>);
        let panel = Self(RwSignal::new(None), active);
        on_cleanup(move || panel.abort_active_assembly());
        panel
    }

    pub(super) fn pending(self) -> bool {
        self.0
            .with(|browse| browse.as_ref().is_some_and(Browse::pending))
    }

    pub(super) fn clear(self) {
        self.abort_active_assembly();
        self.0.set(None);
    }

    fn abort_active_assembly(self) {
        if let Some(controller) = self.1.try_update_value(Option::take).flatten() {
            controller.abort();
        }
    }

    fn cancel_assembly(self, id: &Arc<()>) {
        self.0.try_update(|slot| {
            if let Some(browse) = slot.as_mut().filter(|browse| browse.assembling(id)) {
                self.abort_active_assembly();
                browse.download = Some(Download::Cancelled);
            }
        });
    }

    pub(super) fn button(self, mount: &Mount, pending: Memo<bool>) -> Option<AnyView> {
        if !eligible(mount) {
            return None;
        }
        let key = mount.key.clone();
        let name = mount.name.clone();
        let label = format!("读取 WebDAV 根目录 · {name}");
        Some(
            view! {
                <button type="button" class="quiet" aria-label=label disabled=move || pending.get()
                    on:click=move |_| {
                        if !pending.get_untracked() {
                            self.open_root(&key, &name);
                        }
                    }>"读取 WebDAV 根目录"</button>
            }
            .into_any(),
        )
    }

    fn open_root(self, key: &str, name: &str) {
        let key = key.to_owned();
        let id = Arc::new(());
        if self
            .0
            .try_update(|slot| {
                *slot = Some(Browse {
                    id: id.clone(),
                    key: key.clone(),
                    mount: name.to_owned(),
                    root: None,
                    member: None,
                    download: None,
                    range_revision: RangeRevision::default(),
                    checksum: None,
                });
            })
            .is_none()
        {
            return;
        }
        spawn_local(async move {
            let path = format!("{MOUNTS_PATH}/{key}/webdav-list");
            let outcome = api::post_without_body::<Listing>(&path)
                .await
                .and_then(Listing::validate);
            self.0.try_update(|slot| {
                if let Some(browse) = slot.as_mut().filter(|browse| Arc::ptr_eq(&browse.id, &id)) {
                    browse.root = Some(outcome);
                }
            });
        });
    }

    fn open_member(self, id: Arc<()>, name: &str, is_dir: bool) {
        let Some((key, member_id)) = self
            .0
            .try_update(|slot| {
                let browse = slot.as_mut()?;
                let member_id = browse.begin_member(&id, name, is_dir)?;
                Some((browse.key.clone(), member_id))
            })
            .flatten()
        else {
            return;
        };
        let name = name.to_owned();
        spawn_local(async move {
            let request = json!({"name": &name});
            let outcome = if is_dir {
                api::post::<Listing>(&format!("{MOUNTS_PATH}/{key}/webdav-list-child"), &request)
                    .await
                    .and_then(Listing::validate)
                    .map(MemberDetails::Directory)
            } else {
                api::post::<FileMetadata>(
                    &format!("{MOUNTS_PATH}/{key}/webdav-file-stat"),
                    &request,
                )
                .await
                .and_then(|metadata| metadata.validate(&name))
                .map(MemberDetails::File)
            };
            self.0.try_update(|slot| {
                if let Some(browse) = slot.as_mut().filter(|browse| Arc::ptr_eq(&browse.id, &id)) {
                    browse.finish_member(&member_id, outcome);
                }
            });
        });
    }

    fn open_nested(self, id: Arc<()>, parent_id: Arc<()>, name: &str) {
        let Some((key, nested_id, parent)) = self
            .0
            .try_update(|slot| {
                let browse = slot.as_mut()?;
                let (nested_id, parent) = browse.begin_nested(&id, &parent_id, name)?;
                Some((browse.key.clone(), nested_id, parent))
            })
            .flatten()
        else {
            return;
        };
        let name = name.to_owned();
        spawn_local(async move {
            let outcome = api::post::<Listing>(
                &format!("{MOUNTS_PATH}/{key}/webdav-list-child"),
                &json!({"name": name, "parent": parent}),
            )
            .await
            .and_then(Listing::validate);
            self.0.try_update(|slot| {
                if let Some(browse) = slot.as_mut().filter(|browse| Arc::ptr_eq(&browse.id, &id)) {
                    browse.finish_nested(&parent_id, &nested_id, outcome);
                }
            });
        });
    }

    fn open_child_file(
        self,
        id: Arc<()>,
        parent_id: Arc<()>,
        nested_id: Option<&Arc<()>>,
        name: &str,
    ) {
        let Some((key, file_id, body)) = self
            .0
            .try_update(|slot| {
                let browse = slot.as_mut()?;
                let (file_id, body) = browse.begin_child_file(&id, &parent_id, nested_id, name)?;
                Some((browse.key.clone(), file_id, body))
            })
            .flatten()
        else {
            return;
        };
        let name = name.to_owned();
        spawn_local(async move {
            let outcome =
                api::post::<FileMetadata>(&format!("{MOUNTS_PATH}/{key}/webdav-file-stat"), &body)
                    .await
                    .and_then(|metadata| metadata.validate(&name));
            self.0.try_update(|slot| {
                if let Some(browse) = slot.as_mut().filter(|browse| Arc::ptr_eq(&browse.id, &id)) {
                    browse.finish_child_file(&parent_id, &file_id, outcome);
                }
            });
        });
    }

    fn download(
        self,
        root_id: &Arc<()>,
        member_id: &Arc<()>,
        child_id: Option<&Arc<()>>,
        range: Option<ByteRange>,
    ) {
        let Some((id, path, request)) = self
            .0
            .try_update(|slot| {
                let browse = slot.as_mut()?;
                let request = browse.file_request(root_id, member_id, child_id, range)?;
                let action = if range.is_some() {
                    "webdav-file-range"
                } else {
                    "webdav-file-download"
                };
                let path = format!("{MOUNTS_PATH}/{}/{action}", browse.key);
                let id = Arc::new(());
                browse.download = Some(Download::Pending(id.clone()));
                Some((id, path, request))
            })
            .flatten()
        else {
            return;
        };
        spawn_local(async move {
            let result = api::post_webdav_download(
                &path,
                &request.body,
                request.size,
                request.range.as_deref(),
                request.expected_revision.as_deref(),
                None,
            )
            .await;
            self.0.try_update(|slot| {
                if let Some(browse) = slot.as_mut() {
                    browse.finish_download(&id, range.is_some(), || {
                        let (blob, revision) = result?;
                        api::save_blob(&blob, &request.name)?;
                        Ok(revision)
                    });
                }
            });
        });
    }

    fn assemble(self, root_id: &Arc<()>, member_id: &Arc<()>, child_id: Option<&Arc<()>>) {
        let Some((id, path, request, signal)) = self
            .0
            .try_update(|slot| {
                let browse = slot.as_mut()?;
                let request = browse.assembly_request(root_id, member_id, child_id)?;
                let Ok(controller) = AbortController::new() else {
                    browse.download = Some(Download::Finished(Err(Error::Connection)));
                    return None;
                };
                let signal = controller.signal();
                self.1.set_value(Some(controller));
                let id = Arc::new(());
                browse.download = Some(Download::Assembling(id.clone()));
                let path = format!("{MOUNTS_PATH}/{}/webdav-file-range", browse.key);
                Some((id, path, request, signal))
            })
            .flatten()
        else {
            return;
        };
        spawn_local(async move {
            let name = request.name.clone();
            let result = read_assembled(&path, request, &signal, || {
                self.0.try_with_untracked(|slot| {
                    slot.as_ref().is_some_and(|browse| browse.assembling(&id))
                }) == Some(true)
            })
            .await;
            if signal.aborted() {
                return;
            }
            self.0.try_update(|slot| {
                let Some(browse) = slot.as_mut().filter(|browse| browse.assembling(&id)) else {
                    return;
                };
                let _ = self.1.try_update_value(Option::take);
                match result {
                    Ok(Some((blob, revision))) => browse.finish_download(&id, true, || {
                        api::save_blob(&blob, &name)?;
                        Ok(Some(revision))
                    }),
                    Ok(None) => {
                        browse.range_revision = RangeRevision::Unavailable;
                        browse.download = Some(Download::VersionUnavailable);
                    }
                    Err(error) => browse.finish_download(&id, true, || Err(error)),
                }
            });
        });
    }

    fn checksum(self, root_id: &Arc<()>, member_id: &Arc<()>, child_id: Option<&Arc<()>>) {
        let Some((id, path, request)) = self
            .0
            .try_update(|slot| {
                let browse = slot.as_mut()?;
                let (id, request) = browse.begin_checksum(root_id, member_id, child_id)?;
                let path = format!("{MOUNTS_PATH}/{}/webdav-file-sha256", browse.key);
                Some((id, path, request))
            })
            .flatten()
        else {
            return;
        };
        spawn_local(async move {
            let result = api::post::<ChecksumReceipt>(&path, &request.body)
                .await
                .and_then(|receipt| receipt.validate(&request.name, request.size));
            self.0.try_update(|slot| {
                if let Some(browse) = slot.as_mut() {
                    browse.finish_checksum(&id, result);
                }
            });
        });
    }

    fn file_view(
        self,
        root_id: &Arc<()>,
        member_id: &Arc<()>,
        child_id: Option<&Arc<()>>,
        file: &FileEntry,
        revision: &RangeRevision,
        pending: Memo<bool>,
    ) -> impl IntoView + use<> {
        let root_id = root_id.clone();
        let member_id = member_id.clone();
        let child_id = child_id.cloned();
        let range_action = file.size.filter(|size| *size != 0).map(|total| {
            self.range_view(
                total,
                root_id.clone(),
                member_id.clone(),
                child_id.clone(),
                revision,
                pending,
            )
        });
        let assembly_action = file
            .size
            .is_some_and(|size| assembly_allowed(size, revision))
            .then(|| {
                let root_id = root_id.clone();
                let member_id = member_id.clone();
                let child_id = child_id.clone();
                view! {
                    <button type="button" class="quiet" disabled=move || pending.get()
                        on:click=move |_| {
                            if !pending.get_untracked() {
                                self.assemble(&root_id, &member_id, child_id.as_ref());
                            }
                        }>"分段下载完整文件（最多 8 MiB）"</button>
                }
            });
        let action = if file
            .size
            .is_some_and(|size| size > api::MAX_WEBDAV_DOWNLOAD_BYTES)
        {
            status("整文件单次读取上限为 1 MiB。").into_any()
        } else {
            let checksum_root = root_id.clone();
            let checksum_member = member_id.clone();
            let checksum_child = child_id.clone();
            view! {
                <button type="button" class="quiet" disabled=move || pending.get()
                    on:click=move |_| {
                        if !pending.get_untracked() {
                            self.checksum(&checksum_root, &checksum_member, checksum_child.as_ref());
                        }
                    }>"读取 SHA-256"</button>
                <button type="button" class="quiet" disabled=move || pending.get()
                    on:click=move |_| {
                        if !pending.get_untracked() {
                            self.download(&root_id, &member_id, child_id.as_ref(), None);
                        }
                    }>"下载此文件"</button>
            }
            .into_any()
        };
        view! { {file_details(file)}{action}{assembly_action}{range_action} }
    }

    fn range_view(
        self,
        total: u64,
        root_id: Arc<()>,
        member_id: Arc<()>,
        child_id: Option<Arc<()>>,
        revision: &RangeRevision,
        pending: Memo<bool>,
    ) -> impl IntoView + use<> {
        let offset = NodeRef::<html::Input>::new();
        let length = NodeRef::<html::Input>::new();
        let invalid = RwSignal::new(false);
        let blocked = matches!(revision, RangeRevision::Stale);
        let guidance = revision.guidance().map(status);
        let submit =
            move |event: leptos::ev::SubmitEvent| {
                event.prevent_default();
                if blocked || pending.get_untracked() {
                    return;
                }
                let range = offset.get_untracked().zip(length.get_untracked()).and_then(
                    |(offset, length)| ByteRange::parse(&offset.value(), &length.value(), total),
                );
                invalid.set(range.is_none());
                if let Some(range) = range {
                    self.download(&root_id, &member_id, child_id.as_ref(), Some(range));
                }
            };
        view! {
            {guidance}
            <details>
                <summary>"下载指定字节范围"</summary>
                <p class="help">"按文件大小指定一段，最多 1 MiB。服务端须能核对本次读取的文件版本。"</p>
                <form class="configuration-toolbar" on:submit=submit>
                    <label>"字节偏移（从 0 开始）"
                        <input type="text" inputmode="numeric" maxlength="20" value="0" required
                            node_ref=offset disabled=move || blocked || pending.get()/>
                    </label>
                    <label>"字节数"
                        <input type="text" inputmode="numeric" maxlength="7" required
                            value=total.min(api::MAX_WEBDAV_DOWNLOAD_BYTES).to_string()
                            node_ref=length disabled=move || blocked || pending.get()/>
                    </label>
                    <button type="submit" class="quiet" disabled=move || blocked || pending.get()>"下载此范围"</button>
                </form>
                {move || invalid.get().then(|| status("请输入文件范围内的整数偏移和字节数，每段最多 1 MiB。"))}
            </details>
        }
    }

    pub(super) fn view(self, pending: Memo<bool>) -> impl IntoView {
        move || {
            self.0.with(|slot| {
                let browse = slot.as_ref()?;
                let title = browse.mount.clone();
                let root = self.contents(
                    browse.root.as_ref().map(Result::as_ref),
                    "WebDAV 根目录清单",
                    &browse.id,
                    None,
                    pending,
                );
                let member = browse.member.as_ref().map(|member| {
                    self.member_view(&browse.id, member, &browse.range_revision, pending)
                });
                let checksum = browse.checksum.as_ref().map(checksum_details);
                let download = browse.download.as_ref().map(|state| status(match state {
                    Download::Pending(_) => "正在读取下载内容…",
                    Download::Assembling(_) => "正在核对并读取各段…",
                    Download::Cancelled => "已取消分段下载。",
                    Download::VersionUnavailable => "服务端未提供可核对的文件版本。可以独立下载单个范围。",
                    Download::Finished(Ok(())) => "已交给浏览器保存。",
                    Download::Finished(Err(Error::Http(413))) => "请求超过 1 MiB 下载上限。",
                    Download::Finished(Err(Error::Http(409))) => "文件版本已变化，请重新读取文件元数据。",
                    Download::Finished(Err(Error::Http(416))) => "文件大小或范围已变化，请重新读取文件元数据。",
                    Download::Finished(Err(error)) => notice(error),
                }));
                let cancel = match &browse.download {
                    Some(Download::Assembling(id)) => {
                        let id = id.clone();
                        Some(view! {
                            <button type="button" class="quiet"
                                on:click=move |_| self.cancel_assembly(&id)>"取消分段下载"</button>
                        })
                    }
                    _ => None,
                };
                Some(view! {
                    <section class="module-panel configuration-panel" aria-labelledby="webdav-directory-heading"
                        aria-busy=browse.pending().to_string()>
                        <h2 id="webdav-directory-heading">"WebDAV 根目录 · "<bdi>{title}</bdi></h2>
                        {root}
                        {member}
                        {checksum}
                        {download}
                        {cancel}
                    </section>
                })
            })
        }
    }

    fn member_button(
        self,
        id: &Arc<()>,
        parent: Option<(&MemberRead, Option<&NestedRead>)>,
        member: &Member,
        pending: Memo<bool>,
    ) -> Option<AnyView> {
        if !requestable_name(&member.name)
            || (parent.is_some_and(|(_, nested)| nested.is_some()) && member.is_dir)
        {
            return None;
        }
        let id = id.clone();
        let parents = parent
            .map(|(parent, nested)| (parent.id.clone(), nested.map(|nested| nested.id.clone())));
        let name = member.name.clone();
        let is_dir = member.is_dir;
        let action = if is_dir {
            "读取子目录"
        } else {
            "读取文件元数据"
        };
        let label = if let Some((parent, Some(nested))) = parent {
            format!(
                "读取 WebDAV 二级目录文件元数据 · {}/{}/{}",
                parent.name, nested.name, name
            )
        } else if let Some((parent, None)) = parent {
            if is_dir {
                format!("读取 WebDAV 二级目录 · {}/{name}", parent.name)
            } else {
                format!("读取 WebDAV 子目录文件元数据 · {}/{name}", parent.name)
            }
        } else if is_dir {
            format!("读取 WebDAV 子目录 · {name}")
        } else {
            format!("读取 WebDAV 文件元数据 · {name}")
        };
        Some(
            view! {
                <button type="button" class="quiet" aria-label=label disabled=move || pending.get()
                    on:click=move |_| {
                        if pending.get_untracked() {
                            return;
                        }
                        match &parents {
                            Some((parent_id, _)) if is_dir => self.open_nested(id.clone(), parent_id.clone(), &name),
                            Some((parent_id, nested_id)) => self.open_child_file(
                                id.clone(), parent_id.clone(), nested_id.as_ref(), &name,
                            ),
                            None => self.open_member(id.clone(), &name, is_dir),
                        }
                    }>{action}</button>
            }
            .into_any(),
        )
    }

    fn contents(
        self,
        outcome: Option<Result<&Listing, &Error>>,
        table_label: &'static str,
        id: &Arc<()>,
        parent: Option<(&MemberRead, Option<&NestedRead>)>,
        pending: Memo<bool>,
    ) -> AnyView {
        let listing = match outcome {
            None => return status("正在读取 WebDAV 清单…").into_any(),
            Some(Err(error)) => return status(notice(error)).into_any(),
            Some(Ok(listing)) if listing.entries.is_empty() => {
                return status("目录为空。").into_any();
            }
            Some(Ok(listing)) => listing,
        };
        let rows = listing.entries.iter().map(|member| {
            let name = member.name.clone();
            let kind = if member.is_dir { "目录" } else { "文件" };
            let size = file_size(member.size);
            let action = self.member_button(id, parent, member, pending);
            view! {
                <tr><th scope="row"><bdi>{name}</bdi></th><td>{kind}</td><td>{size}</td><td>{action}</td></tr>
            }
        }).collect_view();
        view! {
            <div class="table-scroll">
                <table aria-label=table_label>
                    <thead><tr><th scope="col">"名称"</th><th scope="col">"类型"</th><th scope="col">"大小"</th>
                        <th scope="col">"操作"</th>
                    </tr></thead>
                    <tbody>{rows}</tbody>
                </table>
            </div>
        }.into_any()
    }

    fn member_view(
        self,
        id: &Arc<()>,
        member: &MemberRead,
        revision: &RangeRevision,
        pending: Memo<bool>,
    ) -> impl IntoView + use<> {
        let name = member.name.clone();
        let heading = match member.outcome.as_ref() {
            Some(Ok(MemberDetails::Directory(_))) => "子目录",
            Some(Ok(MemberDetails::File(_))) => "文件元数据",
            _ => "WebDAV 条目",
        };
        let details = match member.outcome.as_ref() {
            None => status("正在读取所选 WebDAV 条目…").into_any(),
            Some(Err(error)) => status(notice(error)).into_any(),
            Some(Ok(MemberDetails::Directory(listing))) => {
                let entries = self.contents(
                    Some(Ok(listing)),
                    "WebDAV 子目录清单",
                    id,
                    Some((member, None)),
                    pending,
                );
                let nested = member.nested.as_ref().map(|nested| {
                    let name = nested.name.clone();
                    let entries = self.contents(
                        nested.outcome.as_ref().map(Result::as_ref),
                        "WebDAV 二级目录清单",
                        id,
                        Some((member, Some(nested))),
                        pending,
                    );
                    view! { <h4>"二级目录 · "<bdi>{name}</bdi></h4>{entries} }
                });
                let file = member.child_file.as_ref().map(|file| {
                    let details = match file.outcome.as_ref() {
                        None => status("正在读取所选文件元数据…").into_any(),
                        Some(Err(error)) => status(notice(error)).into_any(),
                        Some(Ok(entry)) => self
                            .file_view(id, &member.id, Some(&file.id), entry, revision, pending)
                            .into_any(),
                    };
                    let name = file.name.clone();
                    view! { <h4>"文件元数据 · "<bdi>{name}</bdi></h4>{details} }
                });
                view! {
                    {entries}
                    {nested}
                    {file}
                }
                .into_any()
            }
            Some(Ok(MemberDetails::File(file))) => self
                .file_view(id, &member.id, None, file, revision, pending)
                .into_any(),
        };
        view! { <h3>{heading}" · "<bdi>{name}</bdi></h3>{details} }
    }
}

fn checksum_details(checksum: &Checksum) -> AnyView {
    match checksum {
        Checksum::Pending(_) => status("正在读取文件并计算 SHA-256…").into_any(),
        Checksum::Finished(Ok(receipt)) => {
            let description = format!("本次读取的 SHA-256（{} 字节）", receipt.size);
            let digest = receipt.sha256.clone();
            view! {
                <p class="configuration-message" role="status">{description} " " <code>{digest}</code></p>
            }
            .into_any()
        }
        Checksum::Finished(Err(Error::Http(413))) => status("文件超过 1 MiB 读取上限。").into_any(),
        Checksum::Finished(Err(error)) => status(notice(error)).into_any(),
    }
}

fn file_details(file: &FileEntry) -> impl IntoView + use<> {
    let size = file_size(file.size);
    let modified = file
        .modified
        .clone()
        .map(|time| {
            let datetime = time.clone();
            view! { <time datetime=datetime>{time}</time> }.into_any()
        })
        .unwrap_or_else(|| "—".into_any());
    view! {
        <dl class="perf-card-body perf-readings">
            <div><dt>"大小"</dt><dd>{size}</dd></div>
            <div><dt>"修改时间（UTC）"</dt><dd>{modified}</dd></div>
        </dl>
    }
}

fn file_size(size: Option<u64>) -> String {
    size.map(|size| format!("{size} 字节"))
        .unwrap_or_else(|| "—".into())
}

fn status(message: &'static str) -> impl IntoView {
    view! { <p class="configuration-message" role="status">{message}</p> }
}

fn notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "当前会话或出站策略不允许读取此 WebDAV 挂载。",
        Error::Http(404 | 501) => "此实例或挂载未提供该受信 HTTPS WebDAV 读取。",
        Error::Http(502) => "无法核验 WebDAV 响应。请检查挂载的 HTTPS 和信任配置。",
        Error::Http(503) => "WebDAV 读取暂不可用，请稍后重试。",
        Error::Http(504) => "读取 WebDAV 数据超时。",
        _ => error.notice(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(entries: serde_json::Value) -> Result<Listing, Error> {
        serde_json::from_value::<Listing>(
            json!({"kind": "webdav", "readOnly": true, "entries": entries}),
        )
        .map_err(|_| Error::BadResponse)?
        .validate()
    }

    #[test]
    fn webdav_opens_only_observed_requestable_members_of_the_current_root() {
        let listing = parse(json!([
            {"name": "团队 资料", "isDir": true, "size": null},
            {"name": "a#b", "isDir": true, "size": null},
            {"name": "报告?.txt", "isDir": false, "size": 17},
            {"name": "报告.txt", "isDir": false, "size": 21},
        ]))
        .unwrap();
        assert_eq!(listing.entries[2].size, Some(17));
        let id = Arc::new(());
        let mut browse = Browse {
            id: id.clone(),
            key: "observed".into(),
            mount: "Trusted storage".into(),
            root: Some(Ok(listing)),
            member: None,
            download: None,
            range_revision: RangeRevision::default(),
            checksum: None,
        };
        assert!(
            browse
                .begin_member(&Arc::new(()), "团队 资料", true)
                .is_none()
        );
        assert!(browse.begin_member(&id, "报告?.txt", false).is_none());
        assert!(browse.begin_member(&id, "a#b", true).is_none());
        assert!(browse.begin_member(&id, "unknown", false).is_none());
        assert!(browse.begin_member(&id, "团队 资料", false).is_none());
        assert!(browse.begin_member(&id, "报告.txt", true).is_none());
        let member_id = browse.begin_member(&id, "团队 资料", true).unwrap();
        assert!(browse.begin_member(&id, "报告.txt", false).is_none());
        assert_eq!(browse.member.as_ref().unwrap().name, "团队 资料");
        browse.finish_member(&Arc::new(()), Err(Error::Http(403)));
        assert!(browse.pending());
        browse.finish_member(&member_id, Err(Error::Http(502)));
        let member_id = browse.begin_member(&id, "报告.txt", false).unwrap();
        browse.finish_member(&member_id, Err(Error::Http(403)));
        assert!(matches!(browse.root, Some(Err(Error::Http(403)))));
        assert!(browse.member.is_none());
        assert!(browse.begin_member(&id, "报告.txt", false).is_none());
    }

    #[test]
    fn webdav_child_stat_is_bound_to_the_open_directory_and_observed_regular_file() {
        let child_listing = || {
            parse(json!([
                {"name": "报告.txt", "isDir": false},
                {"name": "nested", "isDir": true},
                {"name": "unsafe?.txt", "isDir": false}
            ]))
            .unwrap()
        };
        let id = Arc::new(());
        let mut browse = Browse {
            id: id.clone(),
            key: "observed".into(),
            mount: "Trusted storage".into(),
            root: Some(parse(json!([{"name": "团队 资料", "isDir": true}]))),
            member: None,
            download: None,
            range_revision: RangeRevision::default(),
            checksum: None,
        };
        let parent = browse.begin_member(&id, "团队 资料", true).unwrap();
        assert!(
            browse
                .begin_child_file(&id, &parent, None, "报告.txt")
                .is_none()
        );
        browse.finish_member(&parent, Ok(MemberDetails::Directory(child_listing())));
        for unobserved in ["nested", "nested/报告.txt", "unsafe?.txt", "other.txt"] {
            assert!(
                browse
                    .begin_child_file(&id, &parent, None, unobserved)
                    .is_none()
            );
        }
        assert!(
            browse
                .begin_child_file(&Arc::new(()), &parent, None, "报告.txt")
                .is_none()
        );
        let (file, body) = browse
            .begin_child_file(&id, &parent, None, "报告.txt")
            .unwrap();
        assert_eq!(body, json!({"name": "报告.txt", "parent": "团队 资料"}));
        assert!(browse.pending());
        assert!(browse.begin_member(&id, "团队 资料", true).is_none());
        browse.finish_child_file(&parent, &Arc::new(()), Err(Error::Http(403)));
        assert!(browse.pending());
        browse.finish_child_file(
            &parent,
            &file,
            Ok(FileEntry {
                name: "报告.txt".into(),
                is_dir: false,
                size: Some(12),
                modified: None,
            }),
        );
        assert!(!browse.pending());
        assert!(matches!(
            browse
                .member
                .as_ref()
                .and_then(|member| member.child_file.as_ref())
                .and_then(|file| file.outcome.as_ref()),
            Some(Ok(file)) if file.size == Some(12)
        ));
        let (verified, directory) = browse.verified_file(&id, &parent, Some(&file)).unwrap();
        assert_eq!(verified.name, "报告.txt");
        assert_eq!(
            directory,
            json!({"name": "报告.txt", "parent": "团队 资料"})
        );
        assert!(browse.verified_file(&id, &parent, None).is_none());
        let (checksum, request) = browse.begin_checksum(&id, &parent, Some(&file)).unwrap();
        assert_eq!(
            request.body,
            json!({"name": "报告.txt", "parent": "团队 资料"})
        );
        assert_eq!(request.size, Some(12));
        assert!(
            browse
                .file_request(&id, &parent, Some(&file), None)
                .is_none()
        );
        browse.finish_checksum(&checksum, Err(Error::BadResponse));
        let range = ByteRange::parse("3", "4", 12).unwrap();
        let request = browse
            .file_request(&id, &parent, Some(&file), Some(range))
            .unwrap();
        assert_eq!(
            request.body,
            json!({"name": "报告.txt", "parent": "团队 资料", "offset": 3, "length": 4})
        );
        assert_eq!(request.size, Some(4));
        assert_eq!(request.range.as_deref(), Some("bytes 3-6/12"));
        assert_eq!(request.name, "报告.txt.bytes-3-6");
        assert!(
            browse
                .verified_file(&Arc::new(()), &parent, Some(&file))
                .is_none()
        );

        browse.range_revision = RangeRevision::Pinned("ab".repeat(32));
        let reopened = browse.begin_member(&id, "团队 资料", true).unwrap();
        assert!(matches!(browse.range_revision, RangeRevision::Unchecked));
        browse.finish_member(&reopened, Ok(MemberDetails::Directory(child_listing())));
        assert!(
            browse
                .begin_child_file(&id, &parent, None, "报告.txt")
                .is_none()
        );
        let (new_file, _) = browse
            .begin_child_file(&id, &reopened, None, "报告.txt")
            .unwrap();
        assert!(browse.verified_file(&id, &reopened, Some(&file)).is_none());
        assert!(
            browse
                .file_request(&id, &reopened, Some(&file), Some(range))
                .is_none()
        );
        browse.finish_child_file(&parent, &file, Err(Error::Http(403)));
        assert!(browse.pending());
        assert!(matches!(browse.root, Some(Ok(_))));
        browse.finish_child_file(&reopened, &new_file, Err(Error::Http(403)));
        assert!(matches!(browse.root, Some(Err(Error::Http(403)))));
        assert!(browse.member.is_none());
    }

    #[test]
    fn webdav_nested_file_actions_require_both_observed_collections() {
        let id = Arc::new(());
        let mut browse = Browse {
            id: id.clone(),
            key: "observed".into(),
            mount: "Trusted storage".into(),
            root: Some(parse(json!([{"name": "first", "isDir": true}]))),
            member: None,
            download: None,
            range_revision: RangeRevision::default(),
            checksum: None,
        };
        let parent = browse.begin_member(&id, "first", true).unwrap();
        let parent_listing = || {
            parse(json!([
                {"name": "second", "isDir": true},
                {"name": "root.txt", "isDir": false}
            ]))
            .unwrap()
        };
        assert!(browse.begin_nested(&id, &parent, "second").is_none());
        browse.finish_member(&parent, Ok(MemberDetails::Directory(parent_listing())));
        for unobserved in ["missing", "root.txt", "second/third"] {
            assert!(browse.begin_nested(&id, &parent, unobserved).is_none());
        }
        let (nested, first) = browse.begin_nested(&id, &parent, "second").unwrap();
        assert_eq!(first, "first");
        browse.finish_nested(&parent, &Arc::new(()), Err(Error::Http(403)));
        assert!(browse.pending());
        browse.finish_nested(
            &parent,
            &nested,
            parse(json!([
                {"name": "file.txt", "isDir": false},
                {"name": "third", "isDir": true}
            ])),
        );
        assert!(
            browse
                .begin_child_file(&id, &parent, Some(&nested), "third")
                .is_none()
        );
        assert!(
            browse
                .begin_child_file(&id, &parent, Some(&nested), "root.txt")
                .is_none()
        );
        assert!(
            browse
                .begin_child_file(&id, &parent, Some(&Arc::new(())), "file.txt")
                .is_none()
        );
        let (file, body) = browse
            .begin_child_file(&id, &parent, Some(&nested), "file.txt")
            .unwrap();
        assert_eq!(
            body,
            json!({"name":"file.txt","parent":"second","grandparent":"first"})
        );
        browse.finish_child_file(
            &parent,
            &file,
            Ok(FileEntry {
                name: "file.txt".into(),
                is_dir: false,
                size: Some(32),
                modified: None,
            }),
        );
        let request = browse
            .file_request(&id, &parent, Some(&file), None)
            .unwrap();
        assert_eq!(request.body, body);
        let range = browse
            .file_request(
                &id,
                &parent,
                Some(&file),
                Some(ByteRange {
                    offset: 5,
                    length: 7,
                }),
            )
            .unwrap();
        assert_eq!(
            range.body,
            json!({"name":"file.txt","parent":"second","grandparent":"first","offset":5,"length":7})
        );
        let (checksum, request) = browse.begin_checksum(&id, &parent, Some(&file)).unwrap();
        assert_eq!(request.body, body);
        browse.finish_checksum(&checksum, Err(Error::BadResponse));

        // Selecting another member invalidates every operation tied to the old file.
        let (root_file, request) = browse
            .begin_child_file(&id, &parent, None, "root.txt")
            .unwrap();
        assert_eq!(request, json!({"name":"root.txt","parent":"first"}));
        browse.finish_child_file(&parent, &file, Err(Error::Http(403)));
        assert!(matches!(browse.root, Some(Ok(_))));
        assert!(browse.verified_file(&id, &parent, Some(&file)).is_none());
        browse.finish_child_file(&parent, &root_file, Err(Error::Http(502)));
        let (reopened, _) = browse.begin_nested(&id, &parent, "second").unwrap();
        browse.finish_nested(&parent, &nested, Err(Error::Http(403)));
        assert!(browse.pending());
        browse.finish_nested(&parent, &reopened, Err(Error::Http(403)));
        assert!(matches!(browse.root, Some(Err(Error::Http(403)))));
        assert!(browse.member.is_none());
    }

    #[test]
    fn file_ranges_require_bounded_decimal_input_and_a_known_file_size() {
        for (offset, length, size) in [
            ("", "1", 10),
            (" 0", "1", 10),
            ("+0", "1", 10),
            ("1.5", "1", 10),
            ("0", "0", 10),
            ("0", "1048577", 2_000_000),
            ("10", "1", 10),
            ("9", "2", 10),
            ("18446744073709551615", "1", u64::MAX),
        ] {
            assert!(ByteRange::parse(offset, length, size).is_none());
        }
        assert_eq!(ByteRange::parse("9", "1", 10).unwrap().end(10), Some(9));
        assert_eq!(
            ByteRange::parse("5000000", "1048576", 10_000_000)
                .unwrap()
                .end(10_000_000),
            Some(6_048_575)
        );
        let filename = range_filename(&"界".repeat(85), 9, 9);
        assert!(filename.len() <= MAX_BASENAME_BYTES);
        assert!(filename.ends_with(".bytes-9-9"));
    }

    #[test]
    fn assembly_covers_only_bounded_files_with_contiguous_exact_ranges() {
        let chunk = api::MAX_WEBDAV_DOWNLOAD_BYTES;
        let total = 2 * chunk + 17;
        let ranges: Vec<_> = assembly_ranges(total)
            .map(|range| (range.offset, range.length, range.end(total)))
            .collect();
        assert_eq!(
            ranges,
            vec![
                (0, chunk, Some(chunk - 1)),
                (chunk, chunk, Some(2 * chunk - 1)),
                (2 * chunk, 17, Some(total - 1))
            ]
        );
        assert_eq!(assembly_ranges(MAX_ASSEMBLED_BYTES).count(), 8);
        assert!(assembly_allowed(chunk + 1, &RangeRevision::Unchecked));
        assert!(assembly_allowed(
            MAX_ASSEMBLED_BYTES,
            &RangeRevision::Unchecked
        ));
        for size in [0, chunk, MAX_ASSEMBLED_BYTES + 1, u64::MAX] {
            assert!(!assembly_allowed(size, &RangeRevision::Unchecked));
        }
        for state in [RangeRevision::Unavailable, RangeRevision::Stale] {
            assert!(!assembly_allowed(total, &state));
        }
    }

    #[test]
    fn assembly_reuses_current_metadata_and_rejects_stale_completions() {
        let root = Arc::new(());
        let mut browse = Browse {
            id: root.clone(),
            key: "mount".into(),
            mount: "Trusted storage".into(),
            root: Some(parse(json!([{"name": "报告.txt", "isDir": false}]))),
            member: None,
            download: None,
            range_revision: RangeRevision::Unchecked,
            checksum: None,
        };
        let member = browse.begin_member(&root, "报告.txt", false).unwrap();
        assert!(browse.assembly_request(&root, &member, None).is_none());
        browse.finish_member(
            &member,
            Ok(MemberDetails::File(FileEntry {
                name: "报告.txt".into(),
                is_dir: false,
                size: Some(MAX_ASSEMBLED_BYTES),
                modified: None,
            })),
        );
        let revision = "ab".repeat(32);
        browse.range_revision = RangeRevision::Pinned(revision.clone());
        let request = browse.assembly_request(&root, &member, None).unwrap();
        assert_eq!(request.body, json!({"name": "报告.txt"}));
        assert_eq!(request.name, "报告.txt");
        assert_eq!(request.total, MAX_ASSEMBLED_BYTES);
        assert_eq!(request.revision.as_deref(), Some(revision.as_str()));
        assert!(
            browse
                .assembly_request(&Arc::new(()), &member, None)
                .is_none()
        );

        let active = Arc::new(());
        browse.download = Some(Download::Assembling(active.clone()));
        assert!(browse.pending());
        assert!(browse.assembly_request(&root, &member, None).is_none());
        browse.finish_download(&Arc::new(()), true, || panic!("wrong request cannot save"));
        browse.download = Some(Download::Cancelled);
        browse.finish_download(&active, true, || panic!("cancelled request cannot save"));
        assert!(matches!(browse.download, Some(Download::Cancelled)));
    }

    #[test]
    fn downloads_require_current_file_metadata_and_ignore_stale_completions() {
        let id = Arc::new(());
        let mut browse = Browse {
            id: id.clone(),
            key: "mount".into(),
            mount: "Trusted storage".into(),
            root: Some(parse(json!([{"name": "a.txt", "isDir": false}]))),
            member: None,
            download: None,
            range_revision: RangeRevision::default(),
            checksum: None,
        };
        let member = browse.begin_member(&id, "a.txt", false).unwrap();
        assert!(browse.verified_file(&id, &member, None).is_none());
        browse.finish_member(
            &member,
            Ok(MemberDetails::File(FileEntry {
                name: "a.txt".into(),
                is_dir: false,
                size: Some(12),
                modified: None,
            })),
        );
        assert!(matches!(
            browse.verified_file(&id, &member, None),
            Some((file, body)) if file.size == Some(12) && body == json!({"name":"a.txt"})
        ));
        assert!(
            browse
                .verified_file(&id, &member, Some(&Arc::new(())))
                .is_none()
        );
        let range = ByteRange::parse("1", "1", 12).unwrap();
        let request = browse
            .file_request(&id, &member, None, Some(range))
            .unwrap();
        assert_eq!(request.body, json!({"name":"a.txt","offset":1,"length":1}));
        assert_eq!(request.range.as_deref(), Some("bytes 1-1/12"));
        assert!(
            browse
                .file_request(
                    &id,
                    &member,
                    None,
                    Some(ByteRange {
                        offset: 12,
                        length: 1
                    })
                )
                .is_none()
        );

        let download_id = Arc::new(());
        browse.download = Some(Download::Pending(download_id.clone()));
        assert!(browse.pending());
        assert!(browse.begin_member(&id, "a.txt", false).is_none());
        browse.finish_download(&Arc::new(()), true, || {
            panic!("stale download must not save")
        });
        assert!(browse.pending());
        browse.finish_download(&download_id, true, || Err(Error::Http(403)));
        assert!(matches!(browse.root, Some(Err(Error::Http(403)))));
        assert!(browse.member.is_none());
        assert!(browse.download.is_none());
    }

    #[test]
    fn subsequent_ranges_use_the_selected_file_revision_until_metadata_is_reread() {
        let id = Arc::new(());
        let mut browse = Browse {
            id: id.clone(),
            key: "mount".into(),
            mount: "Trusted storage".into(),
            root: Some(parse(json!([{"name": "a.txt", "isDir": false}]))),
            member: None,
            download: None,
            range_revision: RangeRevision::default(),
            checksum: None,
        };
        let file_entry = || {
            Ok(MemberDetails::File(FileEntry {
                name: "a.txt".into(),
                is_dir: false,
                size: Some(12),
                modified: None,
            }))
        };
        let member = browse.begin_member(&id, "a.txt", false).unwrap();
        browse.finish_member(&member, file_entry());
        let range = ByteRange::parse("1", "1", 12).unwrap();
        let first = Arc::new(());
        browse.download = Some(Download::Pending(first.clone()));
        browse.finish_download(&first, true, || Ok(None));
        assert!(matches!(browse.range_revision, RangeRevision::Unavailable));
        assert!(
            browse
                .file_request(&id, &member, None, Some(range))
                .unwrap()
                .body
                .get("expectedRevision")
                .is_none()
        );

        let revision = "ab".repeat(32);
        let second = Arc::new(());
        browse.download = Some(Download::Pending(second.clone()));
        browse.finish_download(&second, true, || Ok(Some(revision.clone())));
        let request = browse
            .file_request(&id, &member, None, Some(range))
            .unwrap();
        assert_eq!(request.body["expectedRevision"], revision);
        assert_eq!(
            request.expected_revision.as_deref(),
            Some(revision.as_str())
        );
        assert!(
            browse
                .file_request(&id, &member, None, None)
                .unwrap()
                .expected_revision
                .is_none()
        );

        let third = Arc::new(());
        browse.download = Some(Download::Pending(third.clone()));
        browse.finish_download(&second, true, || panic!("late range must not save"));
        browse.finish_download(&third, true, || Err(Error::Http(409)));
        assert!(matches!(browse.range_revision, RangeRevision::Stale));
        assert!(
            browse
                .file_request(&id, &member, None, Some(range))
                .is_none()
        );
        let reread = browse.begin_member(&id, "a.txt", false).unwrap();
        browse.finish_member(&reread, file_entry());
        assert!(matches!(browse.range_revision, RangeRevision::Unchecked));
        assert!(
            browse
                .file_request(&id, &reread, None, Some(range))
                .unwrap()
                .expected_revision
                .is_none()
        );
    }

    #[test]
    fn checksum_response_requires_the_selected_file_and_a_bounded_exact_digest() {
        let digest = "0f".repeat(32);
        let receipt = |name: &str, size, sha256: &str| {
            serde_json::from_value::<ChecksumReceipt>(
                json!({"name": name, "size": size, "sha256": sha256}),
            )
            .unwrap()
            .validate("a.txt", Some(12))
        };
        assert_eq!(receipt("a.txt", 12_u64, &digest).unwrap().sha256, digest);
        for invalid in [
            receipt("b.txt", 12, &digest),
            receipt("a.txt", 13, &digest),
            receipt("a.txt", 12, &digest[..63]),
            receipt("a.txt", 12, &"G".repeat(64)),
        ] {
            assert!(invalid.is_err());
        }
        assert!(
            ChecksumReceipt {
                name: "a.txt".into(),
                size: api::MAX_WEBDAV_DOWNLOAD_BYTES + 1,
                sha256: digest,
            }
            .validate("a.txt", None)
            .is_err()
        );
    }

    #[test]
    fn checksum_attempts_do_not_replace_current_state_with_a_stale_reply() {
        let root_id = Arc::new(());
        let mut browse = Browse {
            id: root_id.clone(),
            key: "mount".into(),
            mount: "Trusted storage".into(),
            root: Some(parse(json!([{"name": "a.txt", "isDir": false}]))),
            member: None,
            download: None,
            range_revision: RangeRevision::default(),
            checksum: None,
        };
        let member = browse.begin_member(&root_id, "a.txt", false).unwrap();
        assert!(browse.begin_checksum(&root_id, &member, None).is_none());
        browse.finish_member(
            &member,
            Ok(MemberDetails::File(FileEntry {
                name: "a.txt".into(),
                is_dir: false,
                size: None,
                modified: None,
            })),
        );
        assert!(
            browse
                .begin_checksum(&Arc::new(()), &member, None)
                .is_none()
        );
        let (old, request) = browse.begin_checksum(&root_id, &member, None).unwrap();
        assert_eq!(request.body, json!({"name": "a.txt"}));
        assert!(browse.pending());
        browse.finish_checksum(&old, Err(Error::BadResponse));
        let (current, _) = browse.begin_checksum(&root_id, &member, None).unwrap();
        browse.finish_checksum(&old, Err(Error::Http(403)));
        assert!(browse.pending());
        assert!(matches!(browse.root, Some(Ok(_))));
        browse.finish_checksum(&current, Err(Error::Http(403)));
        assert!(matches!(browse.root, Some(Err(Error::Http(403)))));
        assert!(browse.member.is_none());
        assert!(browse.checksum.is_none());
        assert!(browse.download.is_none());
    }

    #[test]
    fn file_metadata_requires_the_exact_regular_entry_and_a_valid_optional_utc_timestamp() {
        let reply = |entry: serde_json::Value| {
            serde_json::from_value::<FileMetadata>(
                json!({"kind": "webdav", "readOnly": true, "entry": entry}),
            )
            .map_err(|_| Error::BadResponse)?
            .validate("文档.txt")
        };
        let valid = reply(json!({
            "name": "文档.txt", "isDir": false, "size": 0,
            "modified": "2024-02-29T23:59:59.012Z"
        }))
        .unwrap();
        assert_eq!(valid.size, Some(0));
        assert_eq!(valid.modified.as_deref(), Some("2024-02-29T23:59:59.012Z"));
        let absent = reply(json!({"name": "文档.txt", "isDir": false, "modified": null})).unwrap();
        assert_eq!(absent.size, None);
        assert_eq!(absent.modified, None);
        for invalid in [
            json!({"name": "other.txt", "isDir": false}),
            json!({"name": "文档.txt", "isDir": true}),
            json!({"name": "文档.txt", "isDir": false, "size": -1}),
            json!({"name": "文档.txt", "isDir": false, "modified": "2025-02-29T00:00:00Z"}),
            json!({"name": "文档.txt", "isDir": false, "modified": "2024-02-29T00:00:00+01:00"}),
            json!({"name": "文档.txt", "isDir": false, "modified": false}),
        ] {
            assert!(reply(invalid).is_err());
        }
    }

    #[test]
    fn webdav_rejects_unsafe_names_oversized_lists_and_policy_mismatches() {
        for name in ["", ".", "..", "x/y", "x\\y", "x\0y", &"中".repeat(86)] {
            assert!(parse(json!([{"name": name, "isDir": false}])).is_err());
        }
        assert!(parse(json!([{"name": "dir", "isDir": true, "size": 15}])).is_err());
        assert!(
            parse(
                json!([{"name": "duplicate", "isDir": false}, {"name": "duplicate", "isDir": true}])
            )
            .is_err()
        );
        assert!(
            parse(json!(
                (0..=MAX_ENTRIES)
                    .map(|n| json!({"name": n.to_string(), "isDir": true}))
                    .collect::<Vec<_>>()
            ))
            .is_err()
        );
        for (kind, read_only) in [("local", true), ("webdav", false)] {
            let listing: Listing =
                serde_json::from_value(json!({"kind": kind, "readOnly": read_only, "entries": []}))
                    .unwrap();
            assert!(listing.validate().is_err());
        }
    }

    #[test]
    fn webdav_button_requires_known_read_only_tls_mount_and_exact_key() {
        let mut mount: Mount = serde_json::from_value(json!({
            "key": "trusted", "name": "Trusted", "kind": "webdav", "enable": true,
            "readOnly": true, "skipVerify": false,
        }))
        .unwrap();
        assert!(eligible(&mount));
        mount.skip_verify = None;
        assert!(!eligible(&mount));
        mount.skip_verify = Some(true);
        assert!(!eligible(&mount));
        mount.skip_verify = Some(false);
        mount.key = "trusted/fallback".into();
        assert!(!eligible(&mount));
        mount.key = "trusted".into();
        mount.read_only = false;
        assert!(!eligible(&mount));
        mount.read_only = true;
        mount.enable = false;
        assert!(!eligible(&mount));
        mount.enable = true;
        mount.kind = Driver::Smb;
        assert!(!eligible(&mount));
    }
}
