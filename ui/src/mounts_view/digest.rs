use leptos::prelude::*;
use serde::{Deserialize, Serialize};
use wasm_bindgen_futures::spawn_local;

use super::{
    EntryRead, EntryResult, FileMetadata, RootPanel, current_download_target, valid_mount_key,
};
use crate::api::{self, Error};

const MAX_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Serialize)]
struct ChecksumRequest<'a> {
    path: &'a str,
}

#[derive(Deserialize)]
struct ChecksumResponse {
    path: String,
    size: u64,
    sha256: String,
}

impl ChecksumResponse {
    fn for_file(self, path: &str, size: u64) -> Result<String, Error> {
        (self.path == path
            && self.size == size
            && self.sha256.len() == 64
            && self.sha256.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then_some(self.sha256)
        .ok_or(Error::BadResponse)
    }
}

enum State {
    Idle,
    Checking,
    Complete(Result<String, Error>),
}

fn notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "当前会话无权校验此文件。",
        Error::Http(404) => "文件已不存在，或此实例尚未提供 SHA-256 校验。",
        Error::Http(405 | 501) => "此实例尚不支持 SHA-256 校验。",
        Error::Http(409) => "校验期间文件发生变化，请重新查看文件元数据。",
        Error::Http(413) => "文件超过大小上限，请重新查看文件元数据。",
        Error::Http(504) => "文件校验超时，请重试。",
        _ => error.notice(),
    }
}

pub(super) fn view(
    read: &EntryRead,
    file: &FileMetadata,
    root: RootPanel,
    pending: Memo<bool>,
) -> Option<impl IntoView + use<>> {
    let target = current_download_target(read, root)?;
    if !valid_mount_key(&read.key) {
        return None;
    }
    let endpoint = format!("api/storage/files/{}/sha256", read.key);
    let key = read.key.clone();
    let index = read.index;
    let name = read.name.clone();
    let parent = read.parent.clone();
    let selected = if parent.is_some() {
        root.child_entry
    } else {
        root.entry
    };
    let expected_target = target.clone();
    let expected_file = file.clone();
    let size = file.size;
    let current = Memo::new(move |_| {
        !pending.get()
            && !root.refresh_required.get()
            && selected.with(|selection| {
                selection.as_ref().is_some_and(|entry| {
                    entry.key == key
                        && entry.index == index
                        && entry.name == name
                        && entry.parent == parent
                        && matches!(&entry.outcome, Some(Ok(EntryResult::File(file))) if *file == expected_file)
                        && current_download_target(entry, root).as_deref() == Some(expected_target.as_str())
                })
            })
    });
    Some(view! {
        <Show when=move || current.get()>
            <ChecksumControl endpoint=endpoint.clone() target=target.clone() size current/>
        </Show>
    })
}

#[component]
fn ChecksumControl(
    endpoint: String,
    target: String,
    size: u64,
    current: Memo<bool>,
) -> impl IntoView {
    let state = RwSignal::new(State::Idle);
    let check = move |_: leptos::ev::MouseEvent| {
        if current.try_get_untracked() != Some(true)
            || size > MAX_BYTES
            || state.try_with_untracked(|state| matches!(state, State::Checking)) != Some(false)
        {
            return;
        }
        state.set(State::Checking);
        let endpoint = endpoint.clone();
        let target = target.clone();
        spawn_local(async move {
            let result =
                api::post::<ChecksumResponse>(&endpoint, &ChecksumRequest { path: &target })
                    .await
                    .and_then(|receipt| receipt.for_file(&target, size));
            let value = if current.try_get_untracked() == Some(true) {
                State::Complete(result)
            } else {
                State::Idle
            };
            let _ = state.try_set(value);
        });
    };
    view! {
        <button type="button" class="quiet"
            disabled={move || size > MAX_BYTES || state.with(|state| matches!(state, State::Checking))}
            on:click={check}>"校验 SHA-256"</button>
        {(size > MAX_BYTES).then(|| view! { <p class="help">"SHA-256 校验最多支持 64 MiB。"</p> })}
        {move || state.with(|state| match state {
                State::Idle => ().into_any(),
                State::Checking => view! {
                    <p class="configuration-message" role="status">"正在校验文件…"</p>
                }.into_any(),
                State::Complete(Err(error)) => view! {
                    <p class="configuration-message" role="status">{notice(error)}</p>
                }.into_any(),
                State::Complete(Ok(digest)) => view! {
                    <p class="configuration-message" role="status">"SHA-256 " <code>{digest.clone()}</code></p>
                }.into_any(),
        })}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_request_contains_only_the_confined_path() {
        let request = ChecksumRequest {
            path: "nested/file.txt",
        };
        assert_eq!(
            serde_json::to_value(request).unwrap(),
            serde_json::json!({"path": "nested/file.txt"}),
        );
    }

    #[test]
    fn checksum_receipt_requires_exact_file_identity_and_hex_digest() {
        let receipt = |path: &str, size, sha256| ChecksumResponse {
            path: path.into(),
            size,
            sha256,
        };
        let valid = "0a".repeat(32);
        assert_eq!(
            receipt("nested/file.txt", 0, valid.clone())
                .for_file("nested/file.txt", 0)
                .unwrap(),
            valid
        );
        for invalid in [
            receipt("file.txt", 0, valid.clone()),
            receipt("nested/file.txt", 1, valid),
            receipt("nested/file.txt", 0, "g".repeat(64)),
            receipt("nested/file.txt", 0, "0".repeat(63)),
        ] {
            assert!(matches!(
                invalid.for_file("nested/file.txt", 0),
                Err(Error::BadResponse)
            ));
        }
    }
}
