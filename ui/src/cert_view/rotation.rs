use leptos::{html, prelude::*};
use serde::{Deserialize, Serialize};
use wasm_bindgen::JsValue;
use wasm_bindgen_futures::{JsFuture, spawn_local};
use web_sys::{
    File, SubmitEvent,
    js_sys::{Date, Uint8Array},
};

use super::{Certificate, Source, status};
use crate::api::{self, Error};

const MAX_PEM_BYTES: u32 = 1 << 20;

#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct SavedUpload {
    key: String,
    enabled: bool,
    fingerprint: Option<String>,
    not_after_unix: Option<i64>,
    revision: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RotationRequest<'a> {
    revision: &'a str,
    cert_pem: String,
    key_pem: String,
    issuer_pem: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    preview_receipt: Option<&'a str>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RotationPreview {
    fingerprint: String,
    not_after_unix: Option<i64>,
    names: Vec<String>,
    name_count: usize,
    receipt: String,
}

#[derive(Deserialize)]
struct Receipt {
    ok: bool,
}

pub(super) fn eligible(certificates: &[Certificate], index: usize) -> Option<&str> {
    let certificate = certificates.get(index)?;
    let key = certificate.key.as_str();
    (certificate.source == Source::Upload
        && !key.is_empty()
        && key.len() <= 128
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        && certificates
            .iter()
            .filter(|entry| entry.key.trim() == key)
            .count()
            == 1)
        .then_some(key)
}

fn valid_fingerprint(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn valid_revision(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn valid_expiry(value: Option<i64>) -> bool {
    value.is_none_or(|seconds| (0..=8_640_000_000_000).contains(&seconds))
}

impl RotationPreview {
    fn is_valid(&self) -> bool {
        valid_revision(&self.receipt)
            && valid_fingerprint(&self.fingerprint)
            && valid_expiry(self.not_after_unix)
            && self.names.len() <= 16
            && self.names.len() <= self.name_count
            && self.names.iter().all(|name| {
                !name.is_empty() && name.len() <= 253 && !name.chars().any(char::is_control)
            })
    }
}

async fn read_saved(path: &str, key: &str) -> Result<SavedUpload, Error> {
    let saved: SavedUpload = api::get(path).await?;
    if saved.key == key
        && valid_revision(&saved.revision)
        && saved.fingerprint.as_deref().is_none_or(valid_fingerprint)
        && valid_expiry(saved.not_after_unix)
    {
        Ok(saved)
    } else {
        Err(Error::BadResponse)
    }
}

type Input = NodeRef<html::Input>;

fn file(input: Input) -> Option<File> {
    input.get_untracked()?.files()?.item(0)
}

fn clear_files(inputs: [Input; 3]) {
    for input in inputs {
        if let Some(input) = input.try_get_untracked().flatten() {
            input.set_value("");
        }
    }
}

fn file_size(file: &File) -> Option<u32> {
    let size = file.size();
    ((1.0..=f64::from(MAX_PEM_BYTES)).contains(&size) && size.fract() == 0.0).then_some(size as u32)
}

async fn read_pem(file: File) -> Result<String, Error> {
    let size = file_size(&file).ok_or(Error::BadResponse)?;
    let data = JsFuture::from(file.array_buffer())
        .await
        .map_err(|_| Error::Connection)?;
    let bytes = Uint8Array::new(&data);
    if bytes.length() != size {
        return Err(Error::BadResponse);
    }
    String::from_utf8(bytes.to_vec()).map_err(|_| Error::BadResponse)
}

fn operation_active(
    busy: RwSignal<bool>,
    selected: RwSignal<Option<(String, String)>>,
    key: &str,
) -> bool {
    busy.try_get_untracked() == Some(true)
        && selected.try_with_untracked(|selection| {
            selection
                .as_ref()
                .is_some_and(|(current, _)| current == key)
        }) == Some(true)
}

pub(super) fn panel(
    key: String,
    label: String,
    selected: RwSignal<Option<(String, String)>>,
) -> AnyView {
    let path = format!("api/ssl/certs/{key}/rotation");
    let target = StoredValue::new((key, path));
    let saved = RwSignal::new(None::<SavedUpload>);
    let busy = RwSignal::new(false);
    let review = RwSignal::new(None::<RotationPreview>);
    let notice = RwSignal::new(None::<&'static str>);
    let inputs = [Input::new(), Input::new(), Input::new()];
    let [cert_input, key_input, issuer_input] = inputs;
    on_cleanup(move || clear_files(inputs));
    let reload = move || {
        let (key, path) = target.get_value();
        clear_files(inputs);
        batch(|| {
            busy.set(true);
            saved.set(None);
            review.set(None);
            notice.set(Some("正在读取已保存证书的轮换信息…"));
        });
        spawn_local(async move {
            let result = read_saved(&path, &key).await;
            batch(|| {
                let _ = busy.try_set(false);
                match result {
                    Ok(value) => {
                        let _ = saved.try_set(Some(value));
                        let _ = notice.try_set(None);
                    }
                    Err(error) => {
                        let _ = notice.try_set(Some(read_notice(&error)));
                    }
                }
            });
        });
    };
    reload();

    let preview = move |event: SubmitEvent| {
        event.prevent_default();
        if busy.get_untracked() || review.with_untracked(Option::is_some) {
            return;
        }
        let Some(observed) = saved.get_untracked() else {
            return;
        };
        let (Some(cert), Some(key_file), issuer) =
            (file(cert_input), file(key_input), file(issuer_input))
        else {
            notice.set(Some("请选择证书和配对私钥。"));
            return;
        };
        if file_size(&cert).is_none()
            || file_size(&key_file).is_none()
            || issuer
                .as_ref()
                .is_some_and(|file| file_size(file).is_none())
        {
            notice.set(Some(
                "请选择证书和配对私钥。各 PEM 文件须为 1 字节至 1 MiB。",
            ));
            return;
        }
        let (key, path) = target.get_value();
        busy.set(true);
        notice.set(Some("正在验证证书轮换候选…"));
        spawn_local(async move {
            let active = || operation_active(busy, selected, &key);
            let result = async {
                let request =
                    read_candidate(&observed.revision, None, cert, key_file, issuer, &active)
                        .await?;
                if !active() {
                    return Err(Error::Connection);
                }
                let candidate: RotationPreview =
                    api::post(&format!("{path}/preview"), &request).await?;
                candidate
                    .is_valid()
                    .then_some(candidate)
                    .ok_or(Error::BadResponse)
            }
            .await;
            if active() {
                batch(|| {
                    match result {
                        Ok(candidate) => {
                            let _ = review.try_set(Some(candidate));
                            let _ = notice.try_set(None);
                        }
                        Err(error) => {
                            let _ = notice.try_set(Some(preview_notice(&error)));
                        }
                    }
                    let _ = busy.try_set(false);
                });
            }
        });
    };
    let confirm = move |_| {
        if busy.get_untracked() {
            return;
        }
        let Some(candidate) = review.get_untracked() else {
            return;
        };
        let Some(observed) = saved.get_untracked() else {
            return;
        };
        let (cert, key_file, issuer) = (file(cert_input), file(key_input), file(issuer_input));
        clear_files(inputs);
        review.set(None);
        let (Some(cert), Some(key_file)) = (cert, key_file) else {
            notice.set(Some("请选择证书和配对私钥。"));
            return;
        };
        let (key, path) = target.get_value();
        busy.set(true);
        notice.set(Some("正在复核、保存并重新读取证书…"));
        spawn_local(async move {
            let active = || operation_active(busy, selected, &key);
            let latest = read_saved(&path, &key).await;
            if !active() {
                return;
            }
            let (readback, message) = match latest {
                Ok(value) if value == observed => {
                    match rotate(&path, &observed, candidate, cert, key_file, issuer, active).await
                    {
                        Some(result) => result,
                        None => return,
                    }
                }
                Ok(value) => (
                    Some(value),
                    "证书或配置已变化，请根据最新修订重新选择文件和确认。",
                ),
                Err(error) => (None, read_notice(&error)),
            };
            if active() {
                batch(|| {
                    let _ = saved.try_set(readback);
                    let _ = notice.try_set(Some(message));
                    let _ = busy.try_set(false);
                });
            }
        });
    };
    let heading = format!("轮换证书 · {label}");
    view! {
        <section class="module-panel configuration-panel" aria-labelledby="cert-rotation-heading">
            <h2 id="cert-rotation-heading">{heading}</h2>
            {move || notice.get().map(status)}
            {move || saved.with(|value| value.as_ref().map(saved_details))}
            <div hidden=move || saved.with(Option::is_none) || review.with(Option::is_some) || busy.get()>
            <form class="configuration-toolbar" on:submit=preview>
                <label for="rotation-certificate">"新证书 PEM"</label>
                <input id="rotation-certificate" type="file" accept=".pem,.crt" node_ref=cert_input required/>
                <label for="rotation-private-key">"配对私钥 PEM"</label>
                <input id="rotation-private-key" type="file" accept=".pem,.key" node_ref=key_input required/>
                <label for="rotation-issuer">"颁发者 PEM（可选）"</label>
                <input id="rotation-issuer" type="file" accept=".pem,.crt" node_ref=issuer_input/>
                <button type="submit">"预览证书轮换"</button>
            </form>
            </div>
            <div hidden=move || review.with(Option::is_none)>
                {move || review.with(|value| value.as_ref().map(preview_details))}
                <p>"将所选 PEM 保存至此证书条目？重载或重启后生效。"</p>
                <p class="help">"颁发者文件留空时，保存为空。"</p>
                <button type="button" on:click=confirm>"确认保存证书轮换"</button>
                <button type="button" class="quiet" on:click=move |_| {
                    clear_files(inputs);
                    review.set(None);
                }>"取消本次轮换"</button>
            </div>
            <button type="button" class="quiet" disabled=move || busy.get()
                on:click=move |_| {
                    if !busy.get_untracked() {
                        reload();
                    }
                }>"重新读取轮换信息"</button>
            <button type="button" class="quiet" on:click=move |_| {
                clear_files(inputs);
                selected.set(None);
            }>"关闭证书轮换"</button>
        </section>
    }.into_any()
}

async fn rotate(
    path: &str,
    observed: &SavedUpload,
    candidate: RotationPreview,
    cert: File,
    key_file: File,
    issuer: Option<File>,
    active: impl Fn() -> bool,
) -> Option<(Option<SavedUpload>, &'static str)> {
    let result = read_candidate(
        &observed.revision,
        Some(&candidate.receipt),
        cert,
        key_file,
        issuer,
        &active,
    )
    .await;
    if !active() {
        return None;
    }
    let request = match result {
        Ok(request) => request,
        Err(_) => {
            return Some((
                read_saved(path, &observed.key).await.ok(),
                "无法读取所选 PEM 文件。请重新选择 UTF-8 文件。",
            ));
        }
    };
    let result: Result<Receipt, Error> = api::put(path, &request).await;
    drop(request);
    let readback = read_saved(path, &observed.key).await.ok();
    let message = save_notice(&result, readback.as_ref(), &candidate.fingerprint);
    Some((readback, message))
}

async fn read_candidate<'a>(
    revision: &'a str,
    preview_receipt: Option<&'a str>,
    cert: File,
    key_file: File,
    issuer: Option<File>,
    active: impl Fn() -> bool,
) -> Result<RotationRequest<'a>, Error> {
    let cert_pem = read_pem(cert).await?;
    let issuer_pem = if let Some(issuer) = issuer {
        read_pem(issuer).await?
    } else {
        String::new()
    };
    if !active() {
        return Err(Error::Connection);
    }
    let key_pem = read_pem(key_file).await?;
    Ok(RotationRequest {
        revision,
        cert_pem,
        key_pem,
        issuer_pem,
        preview_receipt,
    })
}

fn saved_details(value: &SavedUpload) -> impl IntoView + use<> {
    certificate_details(
        "已保存叶证书 SHA-256",
        value.fingerprint.as_deref(),
        value.not_after_unix,
    )
}

fn preview_details(value: &RotationPreview) -> impl IntoView + use<> {
    let details = certificate_details(
        "候选叶证书 SHA-256",
        Some(&value.fingerprint),
        value.not_after_unix,
    );
    let names = (!value.names.is_empty()).then(|| value.names.join("、"));
    let omitted = value.name_count.saturating_sub(value.names.len());
    view! {
        {details}
        {names.map(|names| view! { <p>{names}</p> })}
        {(omitted > 0).then(|| format!("另有 {omitted} 个名称未显示。"))}
    }
}

fn certificate_details(
    label: &'static str,
    fingerprint: Option<&str>,
    not_after_unix: Option<i64>,
) -> impl IntoView + use<> {
    let fingerprint = fingerprint.unwrap_or("未提供").to_owned();
    let expires = not_after_unix.map(|seconds| {
        String::from(Date::new(&JsValue::from_f64(seconds as f64 * 1_000.0)).to_iso_string())
    });
    view! {
        <dl class="metrics">
            <div><dt>{label}</dt><dd><code>{fingerprint}</code></dd></div>
            <div><dt>"到期时间（UTC）"</dt><dd>{
                if let Some(date) = expires {
                    let text = date.trim_end_matches(".000Z").replace('T', " ");
                    view! { <time datetime=date>{text}</time> }.into_any()
                } else {
                    "未提供".into_any()
                }
            }</dd></div>
        </dl>
    }
}

fn preview_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(409 | 412) => "证书配置或轮换条件已变化，请重新读取并选择文件。",
        Error::Http(400 | 413 | 422) => "候选 PEM 未通过验证，请核对证书、私钥与有效期。",
        _ => read_notice(error),
    }
}

fn read_notice(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "当前会话无权轮换证书。",
        Error::Http(404 | 405) => "此实例未提供轮换接口，或已保存条目已移除。",
        Error::Http(400 | 409) => "已保存条目已变化或存在冲突，请重新读取证书。",
        _ => error.notice(),
    }
}

fn save_notice(
    result: &Result<Receipt, Error>,
    readback: Option<&SavedUpload>,
    expected: &str,
) -> &'static str {
    match result {
        Ok(Receipt { ok: true })
            if readback.and_then(|value| value.fingerprint.as_deref()) == Some(expected) =>
        {
            "证书轮换已保存并核对指纹。请重载或重启。"
        }
        Ok(Receipt { ok: true }) => "服务已确认保存，请核对已保存指纹后重载或重启。",
        Err(error @ Error::Http(401 | 403 | 404 | 405)) => read_notice(error),
        Err(Error::Http(409 | 412)) => "证书配置或轮换条件已变化，请重新读取、选择文件并确认。",
        Err(Error::Http(400 | 413 | 422)) => {
            "证书、私钥或签发者 PEM 未通过服务验证，请重新确认配置。"
        }
        _ => "无法确认轮换结果，请先核对当前已保存证书。",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn certificate(key: &str, source: &str) -> Certificate {
        serde_json::from_value(json!({
            "key": key, "remark": "", "source": source, "enable": true,
            "domains": [], "notAfter": "", "needsRenewal": false
        }))
        .unwrap()
    }

    #[test]
    fn rotation_requires_an_unambiguous_uploaded_key() {
        assert_eq!(
            eligible(&[certificate("upload-1", "upload")], 0),
            Some("upload-1")
        );
        for key in ["", "../upload", "upload?key", " upload"] {
            assert_eq!(eligible(&[certificate(key, "upload")], 0), None);
        }
        assert_eq!(eligible(&[certificate("stored", "file")], 0), None);
        let ambiguous = [
            certificate("upload-1", "upload"),
            certificate("upload-1 ", "file"),
        ];
        assert_eq!(eligible(&ambiguous, 0), None);
    }

    #[test]
    fn rotation_request_binds_save_to_the_preview() {
        let mut request = RotationRequest {
            revision: "observed",
            cert_pem: "leaf".into(),
            key_pem: "fixture".into(),
            issuer_pem: "".into(),
            preview_receipt: None,
        };
        assert_eq!(
            serde_json::to_value(&request).unwrap(),
            json!({"revision":"observed", "certPem":"leaf", "keyPem":"fixture", "issuerPem":""})
        );
        request.preview_receipt = Some("candidate");
        assert_eq!(
            serde_json::to_value(request).unwrap()["previewReceipt"],
            "candidate"
        );
    }

    #[test]
    fn rotation_preview_rejects_unusable_receipts_and_metadata() {
        let mut preview = RotationPreview {
            fingerprint: "a".repeat(64),
            not_after_unix: Some(1_800_000_000),
            names: vec!["example.test".into()],
            name_count: 1,
            receipt: "r".repeat(43),
        };
        assert!(preview.is_valid());
        preview.receipt.push('=');
        assert!(!preview.is_valid());
        preview.receipt.pop();
        preview.name_count = 0;
        assert!(!preview.is_valid());
    }

    #[test]
    fn rotation_verification_requires_an_acknowledged_write_and_matching_readback() {
        let fingerprint = "a".repeat(64);
        let saved = SavedUpload {
            key: "upload-1".into(),
            enabled: true,
            fingerprint: Some(fingerprint.clone()),
            not_after_unix: Some(1800000000),
            revision: "a".repeat(43),
        };
        let ok = Ok(Receipt { ok: true });
        assert!(save_notice(&ok, Some(&saved), &fingerprint).contains("并核对指纹"));
        assert!(!save_notice(&ok, Some(&saved), &"b".repeat(64)).contains("并核对指纹"));
        assert!(!save_notice(&ok, None, &fingerprint).contains("并核对指纹"));
        assert!(
            save_notice(&Err(Error::Http(412)), Some(&saved), &fingerprint).contains("重新读取")
        );
    }
}
