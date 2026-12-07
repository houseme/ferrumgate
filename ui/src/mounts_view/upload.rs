use leptos::{html, prelude::*};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use wasm_bindgen_futures::{JsFuture, spawn_local};
use web_sys::{AbortController, AbortSignal, File, js_sys::Uint8Array};

use super::{
    DirectoryCreation, MAX_BASENAME_BYTES, RootOperation, RootPanel, RootRead, api, api::Error,
    begin_root_read, load_root, local_file_path, transfer, valid_entry_segment, valid_mount_key,
};

const MAX_EXACT_BROWSER_BYTES: f64 = 9_007_199_254_740_991.0;
const HASH_CHUNK_BYTES: usize = 256 * 1024;

pub(super) enum State {
    Idle,
    Hashing,
    Pending,
    Complete,
    Failed(&'static str),
    NeedsRefresh(&'static str),
}

impl State {
    pub(super) fn pending(&self) -> bool {
        matches!(self, Self::Hashing | Self::Pending)
    }

    pub(super) fn needs_refresh(&self) -> bool {
        matches!(self, Self::NeedsRefresh(_))
    }

    pub(super) fn notice(&self) -> Option<&'static str> {
        match self {
            Self::Hashing => Some("正在读取文件并计算 SHA-256…"),
            Self::Pending => Some("正在上传文件…"),
            Self::Complete => Some("文件已上传。"),
            Self::Failed(message) | Self::NeedsRefresh(message) => Some(message),
            Self::Idle => None,
        }
    }
}

fn validate_upload(read: &RootRead, key: &str, name: &str, size: f64) -> Result<u64, &'static str> {
    let limit = read
        .upload_limit(key)
        .ok_or("请重新读取支持上传的可写根目录清单。")?;
    if !valid_mount_key(key) || name.len() > MAX_BASENAME_BYTES || !valid_entry_segment(name) {
        return Err("文件名必须是合法的单个名称，最多 255 字节。");
    }
    if !(0.0..=MAX_EXACT_BROWSER_BYTES).contains(&size)
        || size.fract() != 0.0
        || size as u64 > limit
    {
        return Err("无法确认文件大小，或文件已超过上传上限。");
    }
    if read
        .current_entries()
        .is_some_and(|entries| entries.iter().any(|entry| entry.name == name))
    {
        return Err("同名条目已存在。");
    }
    Ok(size as u64)
}

#[derive(Deserialize)]
struct UploadResponse {
    ok: bool,
    path: String,
    size: u64,
}

impl UploadResponse {
    fn confirm(self, path: &str, size: u64) -> Result<(), Error> {
        if self.ok && self.path == path && self.size == size {
            Ok(())
        } else {
            Err(Error::BadResponse)
        }
    }
}

fn failure(error: Error) -> State {
    match error {
        Error::Http(400) => State::Failed("文件名无效。"),
        Error::Http(409) => State::NeedsRefresh("同名条目已存在。请重新读取根目录清单。"),
        Error::Http(413) => State::Failed("文件超过服务器上传上限。"),
        Error::Http(422) => State::Failed("文件校验失败。请重新选择文件。"),
        Error::Http(429 | 503) => State::Failed("服务繁忙。请重新选择文件并确认。"),
        Error::Http(401) => State::NeedsRefresh("会话已失效，请重新登录。"),
        Error::Http(403 | 404 | 501) => State::NeedsRefresh("当前无法上传。请重新读取根目录清单。"),
        _ => State::NeedsRefresh("无法确认上传结果。请重新读取根目录清单。"),
    }
}

fn file_size(root: RootPanel, key: &str, file: &File) -> Result<u64, &'static str> {
    root.read.with_untracked(|read| {
        let read = read
            .as_ref()
            .ok_or("请重新读取支持上传的可写根目录清单。")?;
        validate_upload(read, key, &file.name(), file.size())
    })
}

async fn file_sha256(file: &File, size: u64, signal: &AbortSignal) -> Option<String> {
    let mut digest = Sha256::new();
    let mut buffer = vec![0; (size.min(HASH_CHUNK_BYTES as u64)) as usize];
    for start in (0..size).step_by(HASH_CHUNK_BYTES) {
        if signal.aborted() {
            return None;
        }
        let end = (start + HASH_CHUNK_BYTES as u64).min(size);
        let chunk = file.slice_with_f64_and_f64(start as f64, end as f64).ok()?;
        let bytes = Uint8Array::new(&JsFuture::from(chunk.array_buffer()).await.ok()?);
        let len = (end - start) as usize;
        if signal.aborted() || bytes.length() as usize != len {
            return None;
        }
        bytes.copy_to(&mut buffer[..len]);
        digest.update(&buffer[..len]);
    }
    (!signal.aborted()).then(|| format!("{:x}", digest.finalize()))
}

pub(super) fn view(
    read: &RootRead,
    root: RootPanel,
    pending: Memo<bool>,
) -> Option<impl IntoView + use<>> {
    if !valid_mount_key(&read.key) || root.refresh_required.get() {
        return None;
    }
    let max_bytes = read.upload_limit(&read.key)?;
    let mount_key = read.key.clone();
    let mount_name = read.name.clone();
    Some(view! { <RootFileUpload mount_key mount_name max_bytes root pending/> })
}

#[component]
fn RootFileUpload(
    mount_key: String,
    mount_name: String,
    max_bytes: u64,
    root: RootPanel,
    pending: Memo<bool>,
) -> impl IntoView {
    let input = NodeRef::<html::Input>::new();
    let selected = RwSignal::new_local(None::<File>);
    let active = StoredValue::new_local(None::<AbortController>);
    let select_key = mount_key.clone();
    on_cleanup(move || {
        if let Some(Some(controller)) = active.try_update_value(Option::take) {
            controller.abort();
        }
    });

    let choose = move |_| {
        if pending.get_untracked() || root.refresh_required.get_untracked() {
            return;
        }
        let Some(input) = input.get_untracked() else {
            return;
        };
        let file = input
            .files()
            .filter(|files| files.length() == 1)
            .and_then(|files| files.get(0));
        batch(|| {
            root.upload.set(State::Idle);
            if let Some(file) = file {
                match file_size(root, &select_key, &file) {
                    Ok(_) => selected.set(Some(file)),
                    Err(message) => {
                        selected.set(None);
                        input.set_value("");
                        root.upload.set(State::Failed(message));
                    }
                }
            } else {
                selected.set(None);
            }
        });
    };

    let confirm = move |_| {
        if pending.get_untracked() || root.refresh_required.get_untracked() {
            return;
        }
        let Some(list_path) = local_file_path(&mount_key, RootOperation::List) else {
            return;
        };
        let Some(file) = selected.try_update(Option::take).flatten() else {
            return;
        };
        if let Some(input) = input.get_untracked() {
            input.set_value("");
        }
        let expected_size = match file_size(root, &mount_key, &file) {
            Ok(size) => size,
            Err(message) => {
                root.upload.set(State::Failed(message));
                return;
            }
        };
        let Ok(controller) = AbortController::new() else {
            root.upload.set(State::Failed("此浏览器无法开始文件上传。"));
            return;
        };
        let signal = controller.signal();
        active.set_value(Some(controller));
        let key = mount_key.clone();
        let mount_name = mount_name.clone();
        let expected_name = file.name();
        batch(|| {
            root.creation.set(DirectoryCreation::Editing(None));
            root.transfer.set(transfer::State::Editing(None));
            root.upload.set(State::Hashing);
        });
        spawn_local(async move {
            let sha256 = file_sha256(&file, expected_size, &signal).await;
            let result = if let Some(sha256) = sha256
                && !signal.aborted()
                && active.try_with_value(Option::is_some) == Some(true)
            {
                let _ = root.upload.try_set(State::Pending);
                Some(
                    api::upload_storage_file::<UploadResponse>(&key, file, signal.clone(), sha256)
                        .await
                        .and_then(|result| result.confirm(&expected_name, expected_size)),
                )
            } else {
                None
            };
            if active.try_update_value(Option::take).flatten().is_none() {
                // The upload control was removed while a browser operation was pending.
                return;
            }
            let state = match result {
                Some(Ok(())) => {
                    if begin_root_read(root, &key, &mount_name, RootOperation::List) {
                        load_root(root, list_path, RootOperation::List, true).await;
                    }
                    State::Complete
                }
                Some(Err(_)) if signal.aborted() => {
                    State::NeedsRefresh("已取消上传请求。请重新读取根目录清单确认结果。")
                }
                Some(Err(error)) => failure(error),
                None if signal.aborted() => State::Failed("已取消"),
                None => State::Failed("无法读取文件。请重新选择文件。"),
            };
            batch(|| {
                if state.needs_refresh() {
                    let _ = root.entry.try_set(None);
                    let _ = root.child.try_set(None);
                    let _ = root.child_entry.try_set(None);
                }
                let _ = root.upload.try_set(state);
            });
        });
    };

    view! {
        <section class="configuration-panel" aria-labelledby="mount-upload-heading">
            <h3 id="mount-upload-heading">"上传文件到根目录"</h3>
            <div class="configuration-toolbar">
                <label for="mount-upload-file">"选择文件"</label>
                <input id="mount-upload-file" type="file" node_ref=input
                    disabled=move || pending.get() on:change=choose/>
                <button type="button" disabled=move || pending.get() || selected.with(Option::is_none)
                    on:click=confirm>"确认上传"</button>
                {move || root.upload.with(State::pending).then(|| view! {
                    <button type="button" class="quiet" on:click=move |_| active.with_value(|controller| {
                        if let Some(controller) = controller { controller.abort(); }
                    })>"取消上传"</button>
                })}
            </div>
            <p class="help">{format!("最大 {max_bytes} 字节。同名文件会被拒绝。")}</p>
            {move || selected.with(|file| file.as_ref().map(|file| view! {
                <p class="configuration-message" role="status">{format!("待上传到根目录：{}（{} 字节）", file.name(), file.size())}</p>
            }))}
        </section>
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mounts_view::MountRootList;

    const ROOT: &str = r#"{"path":"","readOnly":false,"uploadMaxBytes":65536,"entries":[
        {"name":"existing.txt","path":"existing.txt","isDir":false}
    ]}"#;

    fn root(payload: &str, writable: bool) -> RootRead {
        let mut root = RootRead::start(None, "local", "Mount", RootOperation::List);
        root.finish(
            serde_json::from_str::<MountRootList>(payload)
                .unwrap()
                .for_root(writable),
        );
        root
    }

    #[test]
    fn upload_requires_fresh_root_capability_and_safe_bounded_file() {
        let read = root(ROOT, true);
        assert_eq!(
            validate_upload(&read, "local", "项目 +?.txt", 65_536.0),
            Ok(65_536)
        );
        assert_eq!(validate_upload(&read, "local", "empty.txt", 0.0), Ok(0));
        assert!(validate_upload(&read, "other", "a.txt", 1.0).is_err());
        for name in [
            "existing.txt",
            "",
            ".",
            "..",
            "/path",
            "parent/child",
            "a\\b",
            "a%2fb",
            "a\n.txt",
            &"界".repeat(86),
        ] {
            assert!(
                validate_upload(&read, "local", name, 1.0).is_err(),
                "{name:?}"
            );
        }
        for size in [
            65_537.0,
            -1.0,
            0.5,
            f64::NAN,
            f64::INFINITY,
            MAX_EXACT_BROWSER_BYTES + 1.0,
        ] {
            assert!(validate_upload(&read, "local", "new.txt", size).is_err());
        }
        for (payload, writable) in [
            (ROOT.to_owned(), false),
            (ROOT.replace("\"uploadMaxBytes\":65536,", ""), true),
            (ROOT.replace("65536", "0"), true),
            (ROOT.replace("\"path\":\"\"", "\"path\":\"nested\""), true),
            (
                ROOT.replace("\"readOnly\":false", "\"readOnly\":true"),
                true,
            ),
        ] {
            assert!(validate_upload(&root(&payload, writable), "local", "new.txt", 1.0).is_err());
        }
        let mut stale = RootRead::start(Some(read), "local", "Mount", RootOperation::List);
        stale.finish(Err(Error::Connection));
        assert!(stale.entries().is_some());
        assert!(validate_upload(&stale, "local", "new.txt", 1.0).is_err());
    }

    #[test]
    fn upload_acknowledgement_matches_name_bytes_and_success() {
        for (ok, path, size, accepted) in [
            (true, "项目 +?.txt", 5, true),
            (false, "项目 +?.txt", 5, false),
            (true, "项目 +?.txt", 4, false),
            (true, "other.txt", 5, false),
        ] {
            assert_eq!(
                UploadResponse {
                    ok,
                    path: path.into(),
                    size
                }
                .confirm("项目 +?.txt", 5)
                .is_ok(),
                accepted
            );
        }
        for error in [
            Error::Http(409),
            Error::Http(501),
            Error::Http(504),
            Error::Connection,
            Error::BadResponse,
        ] {
            assert!(failure(error).needs_refresh());
        }
        assert!(!failure(Error::Http(413)).needs_refresh());
    }

    #[test]
    fn digest_preflight_locks_the_form_and_a_mismatch_allows_retry() {
        assert!(State::Hashing.pending());
        assert!(State::Pending.pending());
        assert!(!State::Hashing.needs_refresh());
        assert!(matches!(failure(Error::Http(422)), State::Failed(_)));
    }
}
