use std::{collections::HashSet, sync::Arc};

use leptos::prelude::*;
use serde::Deserialize;
use serde_json::json;
use wasm_bindgen_futures::spawn_local;

use super::{Driver, MAX_BASENAME_BYTES, MOUNTS_PATH, Mount, valid_mount_key};
use crate::api::{self, Error};

const MAX_ENTRIES: usize = 256;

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
}

struct MemberRead {
    name: String,
    outcome: Option<Result<MemberDetails, Error>>,
}

enum MemberDetails {
    Directory(Listing),
    File(FileEntry),
}

impl Browse {
    fn pending(&self) -> bool {
        self.root.is_none()
            || self
                .member
                .as_ref()
                .is_some_and(|member| member.outcome.is_none())
    }

    fn begin_member(&mut self, id: &Arc<()>, name: &str, is_dir: bool) -> bool {
        if !Arc::ptr_eq(&self.id, id)
            || self.pending()
            || !self.root.as_ref().is_some_and(|root| {
                root.as_ref()
                    .is_ok_and(|root| root.has_member(name, is_dir))
            })
        {
            return false;
        }
        self.member = Some(MemberRead {
            name: name.to_owned(),
            outcome: None,
        });
        true
    }

    fn finish_member(&mut self, name: &str, outcome: Result<MemberDetails, Error>) {
        let Some(member) = self
            .member
            .as_mut()
            .filter(|member| member.name == name && member.outcome.is_none())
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
}

#[derive(Clone, Copy)]
pub(super) struct Panel(RwSignal<Option<Browse>>);

impl Panel {
    pub(super) fn new() -> Self {
        Self(RwSignal::new(None))
    }

    pub(super) fn pending(self) -> bool {
        self.0
            .with(|browse| browse.as_ref().is_some_and(Browse::pending))
    }

    pub(super) fn clear(self) {
        self.0.set(None);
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
        let Some(key) = self
            .0
            .try_update(|slot| {
                let browse = slot.as_mut()?;
                browse
                    .begin_member(&id, name, is_dir)
                    .then(|| browse.key.clone())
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
                    browse.finish_member(&name, outcome);
                }
            });
        });
    }

    pub(super) fn view(self, pending: Memo<bool>) -> impl IntoView {
        move || {
            self.0.with(|slot| {
                let browse = slot.as_ref()?;
                let title = browse.mount.clone();
                let root = self.contents(
                    browse.root.as_ref().map(Result::as_ref),
                    "WebDAV 根目录清单",
                    Some((&browse.id, pending)),
                );
                let member = browse.member.as_ref().map(|member| self.member_view(member));
                Some(view! {
                    <section class="module-panel configuration-panel" aria-labelledby="webdav-directory-heading"
                        aria-busy=browse.pending().to_string()>
                        <h2 id="webdav-directory-heading">"WebDAV 根目录 · "<bdi>{title}</bdi></h2>
                        {root}
                        {member}
                    </section>
                })
            })
        }
    }

    fn member_button(self, id: &Arc<()>, member: &Member, pending: Memo<bool>) -> Option<AnyView> {
        if !requestable_name(&member.name) {
            return None;
        }
        let id = id.clone();
        let name = member.name.clone();
        let is_dir = member.is_dir;
        let action = if is_dir {
            "读取子目录"
        } else {
            "读取文件元数据"
        };
        let label = if is_dir {
            format!("读取 WebDAV 子目录 · {name}")
        } else {
            format!("读取 WebDAV 文件元数据 · {name}")
        };
        Some(
            view! {
                <button type="button" class="quiet" aria-label=label disabled=move || pending.get()
                    on:click=move |_| {
                        if !pending.get_untracked() {
                            self.open_member(id.clone(), &name, is_dir);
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
        controls: Option<(&Arc<()>, Memo<bool>)>,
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
            let action = controls.map(|(id, pending)| {
                view! { <td>{self.member_button(id, member, pending)}</td> }
            });
            view! {
                <tr><th scope="row"><bdi>{name}</bdi></th><td>{kind}</td><td>{size}</td>{action}</tr>
            }
        }).collect_view();
        view! {
            <div class="table-scroll">
                <table aria-label=table_label>
                    <thead><tr><th scope="col">"名称"</th><th scope="col">"类型"</th><th scope="col">"大小"</th>
                        {controls.is_some().then(|| view! { <th scope="col">"操作"</th> })}
                    </tr></thead>
                    <tbody>{rows}</tbody>
                </table>
            </div>
        }.into_any()
    }

    fn member_view(self, member: &MemberRead) -> impl IntoView + use<> {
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
                self.contents(Some(Ok(listing)), "WebDAV 子目录清单", None)
            }
            Some(Ok(MemberDetails::File(file))) => {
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
                .into_any()
            }
        };
        view! { <h3>{heading}" · "<bdi>{name}</bdi></h3>{details} }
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
        };
        assert!(!browse.begin_member(&Arc::new(()), "团队 资料", true));
        assert!(!browse.begin_member(&id, "报告?.txt", false));
        assert!(!browse.begin_member(&id, "a#b", true));
        assert!(!browse.begin_member(&id, "unknown", false));
        assert!(!browse.begin_member(&id, "团队 资料", false));
        assert!(!browse.begin_member(&id, "报告.txt", true));
        assert!(browse.begin_member(&id, "团队 资料", true));
        assert!(!browse.begin_member(&id, "报告.txt", false));
        assert_eq!(browse.member.as_ref().unwrap().name, "团队 资料");
        browse.finish_member("refreshed", Err(Error::Http(403)));
        assert!(browse.pending());
        browse.finish_member("团队 资料", Err(Error::Http(502)));
        assert!(browse.begin_member(&id, "报告.txt", false));
        browse.finish_member("报告.txt", Err(Error::Http(403)));
        assert!(matches!(browse.root, Some(Err(Error::Http(403)))));
        assert!(browse.member.is_none());
        assert!(!browse.begin_member(&id, "报告.txt", false));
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
