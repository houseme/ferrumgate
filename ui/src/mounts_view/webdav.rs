use std::collections::HashSet;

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

    fn has_child(&self, name: &str) -> bool {
        valid_child_name(name)
            && self
                .entries
                .iter()
                .any(|member| member.is_dir && member.name == name)
    }
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_BASENAME_BYTES
        && !matches!(name, "." | "..")
        && !name.contains(['/', '\\'])
        && !name.chars().any(char::is_control)
}

fn valid_child_name(name: &str) -> bool {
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
    key: String,
    mount: String,
    root: Option<Result<Listing, Error>>,
    child: Option<ChildRead>,
}

struct ChildRead {
    name: String,
    listing: Option<Result<Listing, Error>>,
}

impl Browse {
    fn pending(&self) -> bool {
        self.root.is_none()
            || self
                .child
                .as_ref()
                .is_some_and(|child| child.listing.is_none())
    }

    fn begin_child(&mut self, key: &str, name: &str) -> bool {
        if self.key != key
            || self.pending()
            || !self
                .root
                .as_ref()
                .is_some_and(|root| root.as_ref().is_ok_and(|root| root.has_child(name)))
        {
            return false;
        }
        self.child = Some(ChildRead {
            name: name.to_owned(),
            listing: None,
        });
        true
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
        if self
            .0
            .try_update(|slot| {
                *slot = Some(Browse {
                    key: key.clone(),
                    mount: name.to_owned(),
                    root: None,
                    child: None,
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
                if let Some(browse) = slot.as_mut().filter(|browse| browse.key == key) {
                    browse.root = Some(outcome);
                }
            });
        });
    }

    fn open_child(self, key: &str, name: &str) {
        if self.0.try_update(|slot| {
            slot.as_mut()
                .is_some_and(|browse| browse.begin_child(key, name))
        }) != Some(true)
        {
            return;
        }
        let key = key.to_owned();
        let name = name.to_owned();
        spawn_local(async move {
            let path = format!("{MOUNTS_PATH}/{key}/webdav-list-child");
            let outcome = api::post::<Listing>(&path, &json!({"name": &name}))
                .await
                .and_then(Listing::validate);
            self.0.try_update(|slot| {
                if let Some(child) = slot
                    .as_mut()
                    .filter(|browse| browse.key == key)
                    .and_then(|browse| browse.child.as_mut())
                    .filter(|child| child.name == name)
                {
                    child.listing = Some(outcome);
                }
            });
        });
    }

    pub(super) fn view(self, pending: Memo<bool>) -> impl IntoView {
        move || {
            self.0.with(|slot| slot.as_ref().map(|browse| {
            let title = browse.mount.clone();
            let root = self.contents(browse.root.as_ref(), "WebDAV 根目录清单", Some((&browse.key, pending)));
            let child = browse.child.as_ref().map(|child| {
                let name = child.name.clone();
                let listing = self.contents(child.listing.as_ref(), "WebDAV 子目录清单", None);
                view! { <h3>"子目录 · "<bdi>{name}</bdi></h3>{listing} }
            });
            view! {
                <section class="module-panel configuration-panel" aria-labelledby="webdav-directory-heading"
                    aria-busy=browse.pending().to_string()>
                    <h2 id="webdav-directory-heading">"WebDAV 根目录 · "<bdi>{title}</bdi></h2>
                    {root}
                    {child}
                </section>
            }
        }))
        }
    }

    fn child_button(self, key: &str, member: &Member, pending: Memo<bool>) -> Option<AnyView> {
        if !member.is_dir || !valid_child_name(&member.name) {
            return None;
        }
        let key = key.to_owned();
        let name = member.name.clone();
        let label = format!("读取 WebDAV 子目录 · {name}");
        Some(
            view! {
                <button type="button" class="quiet" aria-label=label disabled=move || pending.get()
                    on:click=move |_| {
                        if !pending.get_untracked() {
                            self.open_child(&key, &name);
                        }
                    }>"读取子目录"</button>
            }
            .into_any(),
        )
    }

    fn contents(
        self,
        outcome: Option<&Result<Listing, Error>>,
        table_label: &'static str,
        controls: Option<(&str, Memo<bool>)>,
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
            let size = member.size.map(|size| format!("{size} 字节")).unwrap_or_else(|| "—".into());
            let action = controls.map(|(key, pending)| {
                view! { <td>{self.child_button(key, member, pending)}</td> }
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
}

fn status(message: &'static str) -> impl IntoView {
    view! { <p class="configuration-message" role="status">{message}</p> }
}

fn notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "当前会话或出站策略不允许读取此 WebDAV 挂载。",
        Error::Http(404 | 501) => "此实例或挂载未启用受信 HTTPS WebDAV 清单。",
        Error::Http(502) => "无法核验 WebDAV 清单。请检查挂载的 HTTPS 和信任配置。",
        Error::Http(503) => "WebDAV 清单服务暂不可用，请稍后重试。",
        Error::Http(504) => "读取 WebDAV 清单超时。",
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
    fn webdav_lists_metadata_and_opens_only_observed_requestable_root_directories() {
        let listing = parse(json!([
            {"name": "团队 资料", "isDir": true, "size": null},
            {"name": "a#b", "isDir": true, "size": null},
            {"name": "报告?.txt", "isDir": false, "size": 17},
        ]))
        .unwrap();
        assert_eq!(listing.entries[2].size, Some(17));
        let mut browse = Browse {
            key: "observed".into(),
            mount: "Trusted storage".into(),
            root: Some(Ok(listing)),
            child: None,
        };
        assert!(!browse.begin_child("wrong", "团队 资料"));
        assert!(!browse.begin_child("observed", "报告?.txt"));
        assert!(!browse.begin_child("observed", "a#b"));
        assert!(!browse.begin_child("observed", "unknown"));
        assert!(browse.begin_child("observed", "团队 资料"));
        assert!(!browse.begin_child("observed", "团队 资料"));
        assert_eq!(browse.child.as_ref().unwrap().name, "团队 资料");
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
