use std::{rc::Rc, time::Duration};

use leptos::{html, prelude::*};
use serde::{Deserialize, Serialize};
use wasm_bindgen_futures::{JsFuture, spawn_local};
use web_sys::{AbortController, AbortSignal, File, SubmitEvent, js_sys::Uint8Array};

use crate::api::{self, Error, ReleaseUpload};

const MAX_MANIFEST_BYTES: u32 = 1 << 20;
const MAX_SIGNATURE_BYTES: u32 = 64 << 10;
const MAX_ARTIFACT_BYTES: u32 = 128 << 20;
const MAX_ARCHIVE_MEMBERS: u16 = 1024;
const MAX_BINARY_BYTES: u32 = 256 << 20;
const INSPECT_PATH: &str = "api/system/upgrade/artifact/stage/inspect";
const PROOF_LIFETIME: Duration = Duration::from_secs(10 * 60);
const STAGING_LIFETIME: Duration = Duration::from_secs(5 * 60);
const EXPIRED: &str = "核对凭据已过期，请重新核对签名。";
const STAGING_EXPIRED: &str = "暂存制品可能已到期，请重新读取。";

#[derive(Serialize)]
struct Candidate<'a> {
    artifact: &'a str,
    checksums: String,
    signature: String,
    #[serde(rename = "prepareUpload")]
    prepare_upload: bool,
}

#[derive(Clone, Deserialize)]
struct SignedDigest {
    artifact: String,
    sha256: String,
}

impl SignedDigest {
    fn validate(&self, filename: &str) -> Result<(), Error> {
        if self.artifact == filename && valid_hex(&self.sha256, 64) {
            return Ok(());
        }
        Err(Error::BadResponse)
    }
}

#[derive(Deserialize)]
struct Receipt {
    #[serde(flatten)]
    digest: SignedDigest,
    bytes: u32,
}

impl Receipt {
    fn validate(&self, signed: &SignedDigest, bytes: u32) -> Result<(), Error> {
        self.digest.validate(&signed.artifact)?;
        if self.digest.sha256 == signed.sha256 && self.bytes == bytes {
            return Ok(());
        }
        Err(Error::BadResponse)
    }
}

#[derive(Deserialize)]
struct StagedReceipt {
    id: String,
    #[serde(flatten)]
    artifact: Receipt,
}

impl StagedReceipt {
    fn validate(&self) -> Result<(), Error> {
        let name = &self.artifact.digest.artifact;
        if !valid_hex(&self.id, 32)
            || !artifact_name(name)
            || !valid_hex(&self.artifact.digest.sha256, 64)
            || !(1..=MAX_ARTIFACT_BYTES).contains(&self.artifact.bytes)
        {
            return Err(Error::BadResponse);
        }
        Ok(())
    }
}

#[derive(Deserialize)]
struct InspectedArtifact {
    #[serde(flatten)]
    receipt: StagedReceipt,
    #[serde(flatten)]
    layout: ArchiveLayout,
}

impl InspectedArtifact {
    fn layout_for(self, expected: &StagedReceipt) -> Result<ArchiveLayout, Error> {
        let name = &expected.artifact.digest.artifact;
        let windows = windows_archive_parts(name).is_some();
        let is_pe = matches!(self.layout.binary_format, Some(ExecutableFormat::Pe));
        if self.receipt.id != expected.id
            || !inspectable_archive(name)
            || !(1..=MAX_ARCHIVE_MEMBERS).contains(&self.layout.member_count)
            || !(20..=MAX_BINARY_BYTES).contains(&self.layout.binary_bytes)
            || self.layout.binary_format.is_some() != self.layout.binary_architecture.is_some()
            || windows != is_pe
            || (windows
                && !matches!(
                    self.layout.binary_architecture,
                    Some(ExecutableArchitecture::Amd64)
                ))
        {
            return Err(Error::BadResponse);
        }
        self.receipt
            .artifact
            .validate(&expected.artifact.digest, expected.artifact.bytes)?;
        Ok(self.layout)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ArchiveLayout {
    member_count: u16,
    binary_bytes: u32,
    binary_format: Option<ExecutableFormat>,
    binary_architecture: Option<ExecutableArchitecture>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum ExecutableFormat {
    Elf,
    MachO,
    Pe,
}

impl ExecutableFormat {
    fn label(self) -> &'static str {
        match self {
            Self::Elf => "ELF",
            Self::MachO => "Mach-O",
            Self::Pe => "PE",
        }
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ExecutableArchitecture {
    Amd64,
    Arm64,
    Arm,
    Unknown,
}

impl ExecutableArchitecture {
    fn label(self) -> &'static str {
        match self {
            Self::Amd64 => "AMD64",
            Self::Arm64 => "Arm64",
            Self::Arm => "Arm",
            Self::Unknown => "未识别",
        }
    }
}

enum Inspection {
    Idle,
    Pending,
    Complete(ArchiveLayout),
    Failed(&'static str),
}

#[derive(Clone)]
struct Prepared {
    file: File,
    signed: SignedDigest,
    bytes: u32,
    proof: String,
}

enum Stage {
    Idle,
    Preparing,
    Prepared(Prepared),
    Uploading(ReleaseUpload),
    Verified(Receipt),
    Reading,
    Staged {
        receipt: Rc<StagedReceipt>,
        confirm_discard: bool,
        inspection: Inspection,
    },
    Discarding,
    Notice(&'static str),
}

impl Stage {
    fn staged(receipt: StagedReceipt) -> Self {
        Self::Staged {
            receipt: Rc::new(receipt),
            confirm_discard: false,
            inspection: Inspection::Idle,
        }
    }

    fn busy(&self) -> bool {
        matches!(
            self,
            Self::Preparing
                | Self::Uploading(_)
                | Self::Reading
                | Self::Discarding
                | Self::Staged {
                    inspection: Inspection::Pending,
                    ..
                }
        )
    }

    fn finish_inspection(
        &mut self,
        expected: &Rc<StagedReceipt>,
        result: Result<ArchiveLayout, Error>,
    ) {
        if let Self::Staged {
            receipt,
            inspection,
            ..
        } = self
            && Rc::ptr_eq(receipt, expected)
            && matches!(inspection, Inspection::Pending)
        {
            *inspection = match result {
                Ok(layout) => Inspection::Complete(layout),
                Err(error) => Inspection::Failed(inspection_failure(&error)),
            };
        }
    }
}

fn file_size(size: f64, maximum: u32) -> Option<u32> {
    ((1.0..=f64::from(maximum)).contains(&size) && size.fract() == 0.0).then_some(size as u32)
}

fn artifact_name(filename: &str) -> bool {
    !filename.is_empty()
        && filename.len() <= 255
        && filename
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'+'))
        && !filename.ends_with('.')
        && !filename.contains("..")
}

fn windows_archive_parts(filename: &str) -> Option<(&str, &str)> {
    let name = filename.strip_prefix("fgate_")?.strip_suffix(".tar.gz")?;
    let mut fields = name.rsplitn(3, '_');
    let (arch, os, version) = (fields.next()?, fields.next()?, fields.next()?);
    (os == "windows").then_some((version, arch))
}

fn inspectable_archive(filename: &str) -> bool {
    artifact_name(filename)
        && filename.ends_with(".tar.gz")
        && windows_archive_parts(filename)
            .is_none_or(|(version, arch)| !version.is_empty() && arch == "amd64")
}

fn valid_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn selected_file(input: NodeRef<html::Input>) -> Option<File> {
    let files = input.get_untracked()?.files()?;
    (files.length() == 1).then(|| files.get(0)).flatten()
}

fn original_text(bytes: Vec<u8>, size: u32) -> Result<String, Error> {
    if bytes.len() != size as usize {
        return Err(Error::BadResponse);
    }
    String::from_utf8(bytes).map_err(|_| Error::BadResponse)
}

async fn read_text(file: &File, size: u32, signal: &AbortSignal) -> Result<String, Error> {
    if signal.aborted() {
        return Err(Error::Connection);
    }
    // Blob.text() may strip a UTF-8 BOM or replace invalid bytes.
    let data = JsFuture::from(file.array_buffer())
        .await
        .map_err(|_| Error::Connection)?;
    if signal.aborted() {
        return Err(Error::Connection);
    }
    let bytes = Uint8Array::new(&data);
    if bytes.length() != size {
        return Err(Error::BadResponse);
    }
    original_text(bytes.to_vec(), size)
}

fn failure(error: &Error, upload: bool) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "当前会话无权核验发布制品。",
        Error::Http(404) if upload => "此实例未提供发布制品核验。",
        Error::Http(404) => "签名清单未列出该文件名，或此实例未提供签名核对。",
        Error::Http(400) if upload => "核对凭据已失效，或上传内容无法读取。请重新核对签名。",
        Error::Http(400) => "签名、清单或制品文件名未通过核对。",
        Error::Http(408) => "上传核验超时，请重新核对签名。",
        Error::Http(409) => "制品内容与签名清单中的摘要不一致。",
        Error::Http(413) => "上传内容超过大小上限。",
        Error::Http(503) => "制品核验暂不可用，请确认服务已配置发布签名信任。",
        Error::BadResponse if upload => "返回的文件名、摘要或大小未通过核对。",
        Error::BadResponse => "无法读取清单和签名的原始 UTF-8 内容，或服务未返回有效的核对凭据。",
        other => other.notice(),
    }
}

fn staging_failure(error: &Error, upload: bool) -> &'static str {
    match error {
        Error::Http(403) => "当前会话无权管理暂存制品。",
        Error::Http(404 | 405) if upload => "此实例未提供制品暂存。",
        Error::Http(404 | 405) => "没有可用的暂存制品，或此实例未提供制品暂存。",
        Error::Http(409) => "已有暂存制品，或制品摘要不匹配。请读取暂存回执核对。",
        Error::Http(503) => "暂存暂不可用或正在处理。请确认平台支持暂存且服务已配置发布签名信任。",
        Error::BadResponse | Error::Connection => "无法确认暂存结果，请重新读取暂存回执。",
        other => failure(other, upload),
    }
}

fn inspection_failure(error: &Error) -> &'static str {
    match error {
        Error::Http(401) => "会话已失效，请重新登录。",
        Error::Http(403) => "当前会话无权检查归档结构。",
        Error::Http(404) => "暂存回执可能已失效，或此实例未提供归档结构检查。请重新读取回执。",
        Error::Http(405) => "此实例未提供归档结构检查。",
        Error::Http(408) => "归档结构检查超时，请重新读取暂存回执。",
        Error::Http(422) => "归档未通过检查，请核对发布包格式和目标架构。",
        Error::Http(503) => "归档结构检查暂不可用或正在处理。",
        Error::BadResponse => "检查结果与当前暂存回执不符，或超出归档上限。",
        other => other.notice(),
    }
}

#[component]
pub(super) fn VerifyReleaseView() -> impl IntoView {
    let manifest = NodeRef::<html::Input>::new();
    let signature = NodeRef::<html::Input>::new();
    let artifact = NodeRef::<html::Input>::new();
    let step = RwSignal::new_local(Stage::Idle);
    let active = StoredValue::new_local(None::<AbortController>);
    let expires = StoredValue::new(None::<TimeoutHandle>);
    let clear_expiry = move || {
        if let Some(timer) = expires.try_update_value(Option::take).flatten() {
            timer.clear();
        }
    };
    let show_until = move |value: Stage, lifetime: Duration, expired| match set_timeout_with_handle(
        move || {
            let _ = step.try_set(Stage::Notice(expired));
        },
        lifetime,
    ) {
        Ok(timer) => {
            if expires
                .try_update_value(|expiry| *expiry = Some(timer))
                .is_some()
            {
                let _ = step.try_set(value);
            } else {
                timer.clear();
            }
        }
        Err(_) => {
            let _ = step.try_set(Stage::Notice("此浏览器无法跟踪当前凭据或回执的期限。"));
        }
    };
    on_cleanup(move || {
        clear_expiry();
        if let Some(controller) = active.try_update_value(Option::take).flatten() {
            controller.abort();
        }
    });
    let choose = move |_| {
        if !step.with_untracked(Stage::busy) {
            clear_expiry();
            step.set(Stage::Idle);
        }
    };
    let prepare = move |event: SubmitEvent| {
        event.prevent_default();
        if step.with_untracked(Stage::busy) {
            return;
        }
        clear_expiry();
        let (Some(checksums), Some(sig), Some(file)) = (
            selected_file(manifest),
            selected_file(signature),
            selected_file(artifact),
        ) else {
            step.set(Stage::Notice("请选择签名清单、签名和发布制品。"));
            return;
        };
        let name = file.name();
        let (Some(checksums_size), Some(signature_size), Some(bytes)) = (
            file_size(checksums.size(), MAX_MANIFEST_BYTES),
            file_size(sig.size(), MAX_SIGNATURE_BYTES),
            file_size(file.size(), MAX_ARTIFACT_BYTES).filter(|_| artifact_name(&name)),
        ) else {
            step.set(Stage::Notice(
                "请选择大小有效的非空文件，并保留制品原始文件名。",
            ));
            return;
        };
        let Ok(controller) = AbortController::new() else {
            step.set(Stage::Notice("此浏览器无法启动可取消的核验请求。"));
            return;
        };
        let signal = controller.signal();
        active.set_value(Some(controller));
        step.set(Stage::Preparing);
        spawn_local(async move {
            let result = async {
                let input = Candidate {
                    artifact: &name,
                    checksums: read_text(&checksums, checksums_size, &signal).await?,
                    signature: read_text(&sig, signature_size, &signal).await?,
                    prepare_upload: true,
                };
                let (signed, proof) =
                    api::prepare_release_artifact::<SignedDigest>(&input, signal.clone()).await?;
                signed.validate(&name)?;
                Ok::<_, Error>(Prepared {
                    file,
                    signed,
                    bytes,
                    proof,
                })
            }
            .await;
            if active.try_update_value(Option::take).is_none() {
                return;
            }
            if signal.aborted() {
                let _ = step.try_set(Stage::Notice("已取消签名核对。"));
                return;
            }
            match result {
                Ok(prepared) => show_until(Stage::Prepared(prepared), PROOF_LIFETIME, EXPIRED),
                Err(error) => {
                    let _ = step.try_set(Stage::Notice(failure(&error, false)));
                }
            }
        });
    };
    let upload = move |operation: ReleaseUpload| {
        let Some(prepared) = step.with_untracked(|step| match step {
            Stage::Prepared(prepared) => Some(prepared.clone()),
            _ => None,
        }) else {
            return;
        };
        clear_expiry();
        let Ok(controller) = AbortController::new() else {
            step.set(Stage::Notice("此浏览器无法启动可取消的核验请求。"));
            return;
        };
        let signal = controller.signal();
        active.set_value(Some(controller));
        step.set(Stage::Uploading(operation));
        spawn_local(async move {
            let result = async {
                match operation {
                    ReleaseUpload::Verify => {
                        let receipt = api::upload_release_artifact::<Receipt>(
                            operation,
                            prepared.file,
                            signal.clone(),
                            prepared.proof,
                        )
                        .await?;
                        receipt.validate(&prepared.signed, prepared.bytes)?;
                        Ok(Stage::Verified(receipt))
                    }
                    ReleaseUpload::Stage => {
                        let receipt = api::upload_release_artifact::<StagedReceipt>(
                            operation,
                            prepared.file,
                            signal.clone(),
                            prepared.proof,
                        )
                        .await?;
                        receipt.validate()?;
                        receipt
                            .artifact
                            .validate(&prepared.signed, prepared.bytes)?;
                        Ok(Stage::staged(receipt))
                    }
                }
            }
            .await;
            if active.try_update_value(Option::take).is_none() {
                return;
            }
            if signal.aborted() {
                let _ = step.try_set(Stage::Notice(match operation {
                    ReleaseUpload::Verify => "已取消制品核验，请重新核对签名。",
                    ReleaseUpload::Stage => "已取消上传，请读取暂存回执核对结果。",
                }));
                return;
            }
            match result {
                Ok(value @ Stage::Staged { .. }) => {
                    show_until(value, STAGING_LIFETIME, STAGING_EXPIRED)
                }
                Ok(value) => {
                    let _ = step.try_set(value);
                }
                Err(error) => {
                    let message = match operation {
                        ReleaseUpload::Verify => failure(&error, true),
                        ReleaseUpload::Stage => staging_failure(&error, true),
                    };
                    let _ = step.try_set(Stage::Notice(message));
                }
            }
        });
    };
    let read_staging = move |_| {
        if step.with_untracked(Stage::busy) {
            return;
        }
        clear_expiry();
        step.set(Stage::Reading);
        spawn_local(async move {
            let result = api::get::<StagedReceipt>(api::RELEASE_ARTIFACT_STAGE)
                .await
                .and_then(|receipt| {
                    receipt.validate()?;
                    Ok(receipt)
                });
            match result {
                Ok(receipt) => {
                    show_until(Stage::staged(receipt), STAGING_LIFETIME, STAGING_EXPIRED)
                }
                Err(error) => {
                    let _ = step.try_set(Stage::Notice(staging_failure(&error, false)));
                }
            }
        });
    };
    let inspect = move |_| {
        let Some(receipt) = step.with_untracked(|value| match value {
            Stage::Staged {
                receipt,
                confirm_discard: false,
                inspection,
            } if !matches!(inspection, Inspection::Pending)
                && inspectable_archive(&receipt.artifact.digest.artifact) =>
            {
                Some(Rc::clone(receipt))
            }
            _ => None,
        }) else {
            return;
        };
        step.update(|value| {
            if let Stage::Staged { inspection, .. } = value {
                *inspection = Inspection::Pending;
            }
        });
        spawn_local(async move {
            let result = api::post::<InspectedArtifact>(
                INSPECT_PATH,
                &serde_json::json!({"id": &receipt.id}),
            )
            .await
            .and_then(|inspected| inspected.layout_for(&receipt));
            let _ = step.try_update(|value| value.finish_inspection(&receipt, result));
        });
    };
    let confirm_discard = move |confirm| {
        step.update(|value| {
            if let Stage::Staged {
                confirm_discard,
                inspection,
                ..
            } = value
                && !matches!(inspection, Inspection::Pending)
            {
                *confirm_discard = confirm;
            }
        });
    };
    let discard = move |_| {
        let Some(id) = step.with_untracked(|value| match value {
            Stage::Staged {
                receipt,
                confirm_discard: true,
                ..
            } => Some(receipt.id.clone()),
            _ => None,
        }) else {
            return;
        };
        clear_expiry();
        step.set(Stage::Discarding);
        spawn_local(async move {
            let message = match api::discard_staged_release_artifact(&id).await {
                Ok(()) => "已丢弃暂存制品。",
                Err(Error::Http(404)) => "该回执已过期或不再对应当前制品，请重新读取。",
                Err(error) => staging_failure(&error, false),
            };
            let _ = step.try_set(Stage::Notice(message));
        });
    };

    view! {
        <section class="module-panel configuration-panel" aria-labelledby="verify-release-heading"
            aria-busy=move || step.with(Stage::busy).to_string()>
            <h2 id="verify-release-heading">"发布制品核验"</h2>
            <form on:submit=prepare>
                <fieldset disabled=move || step.with(Stage::busy)>
                    <legend>"选择签名清单和待核验制品"</legend>
                    <label for="verify-release-manifest">"校验清单（最大 1 MiB）"</label>
                    <input id="verify-release-manifest" type="file" required node_ref=manifest on:change=choose/>
                    <label for="verify-release-signature">"Minisign 签名（最大 64 KiB）"</label>
                    <input id="verify-release-signature" type="file" required node_ref=signature on:change=choose/>
                    <label for="verify-release-artifact">"发布制品（最大 128 MiB）"</label>
                    <input id="verify-release-artifact" type="file" required node_ref=artifact on:change=choose/>
                    <button type="submit">"核对签名清单"</button>
                </fieldset>
            </form>
            <button class="quiet" type="button" disabled=move || step.with(Stage::busy)
                on:click=read_staging>"读取暂存回执"</button>
            {move || step.with(|step| match step {
                Stage::Idle => ().into_any(),
                Stage::Preparing | Stage::Uploading(_) => view! {
                    <p class="help" role="status">
                        {match step {
                            Stage::Uploading(ReleaseUpload::Verify) => "正在上传并核验制品…",
                            Stage::Uploading(ReleaseUpload::Stage) => "正在上传并暂存制品…",
                            _ => "正在核对签名清单…",
                        }}
                    </p>
                    <button class="quiet" type="button" on:click=move |_| {
                        if let Some(controller) = active.get_value() {
                            controller.abort();
                        }
                    }>"取消当前操作"</button>
                }.into_any(),
                Stage::Notice(message) => view! { <p class="help" role="status">{*message}</p> }.into_any(),
                Stage::Prepared(prepared) => view! {
                    <p class="help" role="status">"签名清单已通过。请核对所选制品后选择上传核验或暂存。暂存最多五分钟。"</p>
                    {summary(&prepared.signed, prepared.bytes)}
                    <button type="button" on:click=move |_| upload(ReleaseUpload::Verify)>"确认上传并核验"</button>
                    <button type="button" on:click=move |_| upload(ReleaseUpload::Stage)>"确认上传并暂存"</button>
                }.into_any(),
                Stage::Verified(receipt) => view! {
                    <p class="help" role="status">"制品已通过核验。"</p>
                    {summary(&receipt.digest, receipt.bytes)}
                }.into_any(),
                Stage::Reading => view! { <p class="help" role="status">"正在读取暂存回执…"</p> }.into_any(),
                Stage::Discarding => view! { <p class="help" role="status">"正在丢弃暂存制品…"</p> }.into_any(),
                Stage::Staged { receipt, confirm_discard: reviewing, inspection } => view! {
                    <p class="help" role="status">"已核对暂存回执。服务端暂存最多五分钟。"</p>
                    {summary(&receipt.artifact.digest, receipt.artifact.bytes)}
                    <dl><dt>"暂存标识"</dt><dd><code>{receipt.id.clone()}</code></dd></dl>
                    {match inspection {
                        Inspection::Idle => ().into_any(),
                        Inspection::Pending => view! {
                            <p class="help" role="status">"正在检查归档结构…"</p>
                        }.into_any(),
                        Inspection::Complete(layout) => view! {
                            <p class="help" role="status">"本次归档结构检查通过。"</p>
                            <dl>
                                <dt>"归档成员数"</dt><dd>{layout.member_count}</dd>
                                <dt>"可执行文件大小（字节）"</dt><dd>{layout.binary_bytes}</dd>
                                {layout.binary_format.zip(layout.binary_architecture).map(|(format, architecture)| view! {
                                    <dt>"二进制格式"</dt><dd>{format.label()}</dd>
                                    <dt>"二进制架构"</dt><dd>{architecture.label()}</dd>
                                })}
                            </dl>
                        }.into_any(),
                        Inspection::Failed(message) => view! {
                            <p class="help" role="status">{*message}</p>
                        }.into_any(),
                    }}
                    {if *reviewing {
                        view! {
                            <button type="button" on:click=discard>"确认丢弃暂存制品"</button>
                            <button class="quiet" type="button" on:click=move |_| confirm_discard(false)>"取消丢弃"</button>
                        }.into_any()
                    } else {
                        view! {
                            {inspectable_archive(&receipt.artifact.digest.artifact).then(|| view! {
                                <button class="quiet" type="button" disabled=matches!(inspection, Inspection::Pending)
                                    on:click=inspect>"检查归档结构"</button>
                            })}
                            <button class="quiet" type="button" disabled=matches!(inspection, Inspection::Pending)
                                on:click=move |_| confirm_discard(true)>"丢弃暂存制品"</button>
                        }.into_any()
                    }}
                }.into_any(),
            })}
        </section>
    }
}

fn summary(digest: &SignedDigest, bytes: u32) -> impl IntoView {
    let artifact = digest.artifact.clone();
    let sha256 = digest.sha256.clone();
    view! {
        <dl>
            <dt>"制品名称"</dt><dd>{artifact}</dd>
            <dt>"SHA-256"</dt><dd><code>{sha256}</code></dd>
            <dt>"大小（字节）"</dt><dd>{bytes}</dd>
        </dl>
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn input_limits_and_name() {
        assert_eq!(file_size(0.0, MAX_SIGNATURE_BYTES), None);
        assert_eq!(file_size(f64::NAN, MAX_SIGNATURE_BYTES), None);
        assert_eq!(file_size(1.2, MAX_SIGNATURE_BYTES), None);
        assert_eq!(
            file_size(f64::from(MAX_ARTIFACT_BYTES), MAX_ARTIFACT_BYTES),
            Some(MAX_ARTIFACT_BYTES)
        );
        assert_eq!(
            file_size(f64::from(MAX_ARTIFACT_BYTES) + 1.0, MAX_ARTIFACT_BYTES),
            None
        );
        assert!(artifact_name("fgate_v1.0.0_linux_amd64.tar.gz"));
        for name in ["", ".", "../fgate", "bad/file", "bad\u{005c}file", "fgate."] {
            assert!(!artifact_name(name));
        }
    }

    #[test]
    fn signed_text_preserves_bom_and_line_endings() {
        let bytes = b"\xef\xbb\xbfmanifest\r\n".to_vec();
        let checksums = original_text(bytes.clone(), bytes.len() as u32).unwrap();
        assert_eq!(checksums.as_bytes(), bytes);
        assert!(original_text(vec![0xff], 1).is_err());
        assert!(original_text(vec![b'a'], 2).is_err());
        let body = serde_json::to_value(Candidate {
            artifact: "fgate.tar.gz",
            checksums,
            signature: "signature\n".into(),
            prepare_upload: true,
        })
        .unwrap();
        assert_eq!(body["prepareUpload"], true);
        assert_eq!(body["checksums"].as_str().unwrap().as_bytes(), bytes);
    }

    #[test]
    fn receipts_must_match_the_signed_file_and_selected_size() {
        let digest = SignedDigest {
            artifact: "fgate.tar.gz".into(),
            sha256: "a".repeat(64),
        };
        for (name, hash, size, accepted) in [
            ("fgate.tar.gz", "a".repeat(64), 1, true),
            ("FGATE.tar.gz", "a".repeat(64), 1, false),
            ("fgate.tar.gz", "b".repeat(64), 1, false),
            ("fgate.tar.gz", "A".repeat(64), 1, false),
            ("fgate.tar.gz", "a".repeat(64), 2, false),
        ] {
            let receipt = serde_json::from_value::<Receipt>(
                json!({"artifact": name, "sha256": hash, "bytes": size}),
            )
            .unwrap();
            assert_eq!(receipt.validate(&digest, 1).is_ok(), accepted);
        }
    }

    #[test]
    fn staged_receipt_must_have_valid_identity_and_bounded_artifact() {
        for (id, name, hash, bytes, valid) in [
            ("0".repeat(32), "fgate.tar.gz", "a".repeat(64), 1, true),
            (
                "0".repeat(32),
                "fgate.tar.gz",
                "a".repeat(64),
                MAX_ARTIFACT_BYTES,
                true,
            ),
            ("A".repeat(32), "fgate.tar.gz", "a".repeat(64), 1, false),
            ("0".repeat(31), "fgate.tar.gz", "a".repeat(64), 1, false),
            ("0".repeat(32), "../fgate.tar.gz", "a".repeat(64), 1, false),
            ("0".repeat(32), "fgate.tar.gz", "z".repeat(64), 1, false),
            ("0".repeat(32), "fgate.tar.gz", "a".repeat(64), 0, false),
            (
                "0".repeat(32),
                "fgate.tar.gz",
                "a".repeat(64),
                MAX_ARTIFACT_BYTES + 1,
                false,
            ),
        ] {
            let staged: StagedReceipt = serde_json::from_value(
                json!({"id": id, "artifact": name, "sha256": hash, "bytes": bytes}),
            )
            .unwrap();
            assert_eq!(staged.validate().is_ok(), valid);
        }
    }

    #[test]
    fn staged_upload_checks_the_observed_signed_artifact_as_well_as_the_id() {
        let staged: StagedReceipt = serde_json::from_value(json!({
            "id": "9".repeat(32),
            "artifact": "fgate.tar.gz",
            "sha256": "a".repeat(64),
            "bytes": 23,
        }))
        .unwrap();
        let mut signed = SignedDigest {
            artifact: "fgate.tar.gz".into(),
            sha256: "a".repeat(64),
        };
        assert!(staged.validate().is_ok());
        assert!(staged.artifact.validate(&signed, 23).is_ok());
        assert!(staged.artifact.validate(&signed, 24).is_err());
        signed.sha256 = "b".repeat(64);
        assert!(staged.artifact.validate(&signed, 23).is_err());
    }

    #[test]
    fn archive_inspection_matches_all_receipt_fields_and_checks_layout_limits() {
        let accepted = json!({
            "id": "9".repeat(32),
            "artifact": "fgate.tar.gz",
            "sha256": "a".repeat(64),
            "bytes": 23,
            "memberCount": MAX_ARCHIVE_MEMBERS,
            "binaryBytes": MAX_BINARY_BYTES,
        });
        let receipt: StagedReceipt = serde_json::from_value(accepted.clone()).unwrap();
        let layout = serde_json::from_value::<InspectedArtifact>(accepted.clone())
            .unwrap()
            .layout_for(&receipt)
            .unwrap();
        assert_eq!(layout.member_count, MAX_ARCHIVE_MEMBERS);
        assert_eq!(layout.binary_bytes, MAX_BINARY_BYTES);
        assert!(layout.binary_format.is_none());
        assert!(layout.binary_architecture.is_none());
        let mut with_header = accepted.clone();
        with_header["binaryFormat"] = json!("mach-o");
        assert!(
            serde_json::from_value::<InspectedArtifact>(with_header.clone())
                .unwrap()
                .layout_for(&receipt)
                .is_err()
        );
        with_header["binaryArchitecture"] = json!("arm64");
        let layout = serde_json::from_value::<InspectedArtifact>(with_header.clone())
            .unwrap()
            .layout_for(&receipt)
            .unwrap();
        assert_eq!(
            layout.binary_format.map(ExecutableFormat::label),
            Some("Mach-O")
        );
        assert_eq!(
            layout
                .binary_architecture
                .map(ExecutableArchitecture::label),
            Some("Arm64")
        );
        with_header["binaryArchitecture"] = json!("unsupported");
        assert!(serde_json::from_value::<InspectedArtifact>(with_header).is_err());
        for (field, invalid) in [
            ("id", json!("8".repeat(32))),
            ("artifact", json!("different.tar.gz")),
            ("sha256", json!("b".repeat(64))),
            ("bytes", json!(24)),
            ("memberCount", json!(0)),
            ("memberCount", json!(MAX_ARCHIVE_MEMBERS + 1)),
            ("binaryBytes", json!(19)),
            ("binaryBytes", json!(MAX_BINARY_BYTES + 1)),
        ] {
            let mut response = accepted.clone();
            response[field] = invalid;
            assert!(
                serde_json::from_value::<InspectedArtifact>(response)
                    .unwrap()
                    .layout_for(&receipt)
                    .is_err(),
                "{field}"
            );
        }
    }

    #[test]
    fn windows_inspection_accepts_only_the_published_target_and_pe_amd64() {
        let filename = "fgate_v1.2.3-rc.1+build_windows_amd64.tar.gz";
        assert!(inspectable_archive(filename));
        assert!(inspectable_archive("fgate_v1.2.3_linux_amd64.tar.gz"));
        assert!(inspectable_archive("fixture.tar.gz"));
        for invalid in [
            "fgate__windows_amd64.tar.gz",
            "fgate_v1.2.3_windows_arm64.tar.gz",
            "fgate_v1.2.3_windows_amd64.zip",
            "../fgate_v1.2.3_windows_amd64.tar.gz",
        ] {
            assert!(!inspectable_archive(invalid), "{invalid}");
        }
        let mut response = json!({
            "id": "9".repeat(32),
            "artifact": filename,
            "sha256": "a".repeat(64),
            "bytes": 23,
            "memberCount": 3,
            "binaryBytes": 512,
            "binaryFormat": "pe",
            "binaryArchitecture": "amd64",
        });
        let receipt: StagedReceipt = serde_json::from_value(response.clone()).unwrap();
        let layout = serde_json::from_value::<InspectedArtifact>(response.clone())
            .unwrap()
            .layout_for(&receipt)
            .unwrap();
        assert_eq!(
            layout.binary_format.map(ExecutableFormat::label),
            Some("PE")
        );
        response["binaryArchitecture"] = json!("arm64");
        assert!(
            serde_json::from_value::<InspectedArtifact>(response.clone())
                .unwrap()
                .layout_for(&receipt)
                .is_err()
        );
        response["binaryArchitecture"] = json!("amd64");
        response["binaryFormat"] = json!("elf");
        assert!(
            serde_json::from_value::<InspectedArtifact>(response.clone())
                .unwrap()
                .layout_for(&receipt)
                .is_err()
        );
        response["binaryFormat"] = json!("pe");
        response["artifact"] = json!("fixture.tar.gz");
        let receipt: StagedReceipt = serde_json::from_value(response.clone()).unwrap();
        assert!(
            serde_json::from_value::<InspectedArtifact>(response)
                .unwrap()
                .layout_for(&receipt)
                .is_err()
        );
    }

    #[test]
    fn a_late_inspection_cannot_restore_an_expired_or_reread_receipt_result() {
        let payload = json!({
            "id": "9".repeat(32),
            "artifact": "fgate.tar.gz",
            "sha256": "a".repeat(64),
            "bytes": 23,
        });
        let original = Rc::new(serde_json::from_value(payload.clone()).unwrap());
        let mut stage = Stage::Notice(STAGING_EXPIRED);
        stage.finish_inspection(
            &original,
            Ok(ArchiveLayout {
                member_count: 1,
                binary_bytes: 20,
                binary_format: None,
                binary_architecture: None,
            }),
        );
        assert!(matches!(stage, Stage::Notice(STAGING_EXPIRED)));

        let reread = Rc::new(serde_json::from_value::<StagedReceipt>(payload).unwrap());
        stage = Stage::Staged {
            receipt: reread.clone(),
            confirm_discard: false,
            inspection: Inspection::Pending,
        };
        assert!(stage.busy());
        stage.finish_inspection(&original, Err(Error::BadResponse));
        assert!(stage.busy());
        stage.finish_inspection(&reread, Err(Error::Http(405)));
        assert!(matches!(
            stage,
            Stage::Staged {
                inspection: Inspection::Failed("此实例未提供归档结构检查。"),
                ..
            }
        ));
    }
}
