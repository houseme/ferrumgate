//! One expiring, private release artifact. Only the verified receipt is published.

use std::{
    fs::File,
    io::{Seek, SeekFrom, Write},
    path::Path,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use axum::{
    Json,
    body::{Body, Bytes},
    extract::{Query, rejection::QueryRejection},
    http::{HeaderMap, Method, StatusCode, header},
};
use data_encoding::HEXLOWER;
use http_body_util::BodyExt;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
    time::Instant,
};

use super::{
    artifact::{
        INVALID_PROOF, MAX_PROOF_BYTES, PROOF_HEADER, ProofSigner, UPLOAD_TIMEOUT, upload_proof,
    },
    download::{
        ExecutableArchitecture, ExecutableFormat, MAX_UPGRADE_ARCHIVE, inspect_release_tar_gz,
    },
};
use crate::{ApiError, ApiJson, ApiRouter, RouteModels};

const PATH: &str = "/api/system/upgrade/artifact/stage";
const INSPECT_PATH: &str = "/api/system/upgrade/artifact/stage/inspect";
const STAGE_TTL: Duration = Duration::from_secs(5 * 60);
const INSPECT_TIMEOUT: Duration = Duration::from_secs(15);
const UNAVAILABLE: ApiError = ApiError::new(
    StatusCode::SERVICE_UNAVAILABLE,
    "release artifact staging is unavailable",
);
const NOT_FOUND: ApiError = ApiError::new(StatusCode::NOT_FOUND, "staged artifact not found");
const EXISTS: ApiError = ApiError::new(
    StatusCode::CONFLICT,
    "discard the current staged artifact before staging another",
);
const NO_STORE: [(header::HeaderName, &str); 1] = [(header::CACHE_CONTROL, "no-store")];
const INVALID_LAYOUT: ApiError = ApiError::new(
    StatusCode::UNPROCESSABLE_ENTITY,
    "staged artifact does not match the expected release tar.gz layout or target",
);

#[derive(Clone, schemars::JsonSchema, serde::Serialize)]
struct Receipt {
    id: String,
    artifact: String,
    sha256: String,
    bytes: u64,
}

#[derive(schemars::JsonSchema, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiptId {
    id: String,
}

#[derive(schemars::JsonSchema, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct InspectedArtifact {
    #[serde(flatten)]
    receipt: Receipt,
    member_count: usize,
    binary_bytes: u64,
    /// Object format reported by the root executable header.
    binary_format: ExecutableFormat,
    /// Recognized release architecture, or unknown for a generic artifact.
    binary_architecture: ExecutableArchitecture,
}

struct Pending {
    receipt: Receipt,
    expires: Instant,
    file: File,
    active: Arc<()>,
    _cancel_expiry: oneshot::Sender<()>,
}

struct Staging {
    root: File,
    pending: Mutex<Option<Pending>>,
}

impl Staging {
    #[cfg(unix)]
    fn open(config_dir: &Path) -> Option<Self> {
        use rustix::fs::{Mode, OFlags, open};

        let root = open(
            config_dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .ok()?;
        Some(Self {
            root: root.into(),
            pending: Mutex::new(None),
        })
    }

    #[cfg(not(unix))]
    fn open(_config_dir: &Path) -> Option<Self> {
        None
    }

    fn active(&self) -> MutexGuard<'_, Option<Pending>> {
        let mut pending = self.pending.lock().expect("release staging lock");
        if pending
            .as_ref()
            .is_some_and(|item| item.expires <= Instant::now())
        {
            pending.take();
        }
        pending
    }

    fn publish(self: &Arc<Self>, file: File, receipt: Receipt) -> Result<Receipt, ApiError> {
        let mut pending = self.active();
        if pending.is_some() {
            return Err(EXISTS);
        }
        let (stop_expiry, stopped) = oneshot::channel();
        let expires = Instant::now() + STAGE_TTL;
        *pending = Some(Pending {
            receipt: receipt.clone(),
            expires,
            file,
            active: Arc::new(()),
            _cancel_expiry: stop_expiry,
        });
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            tokio::select! {
                _ = tokio::time::sleep_until(expires) => {
                    if let Some(staging) = weak.upgrade() {
                        drop(staging.active());
                    }
                }
                _ = stopped => {}
            }
        });
        Ok(receipt)
    }

    async fn inspect(
        &self,
        id: &str,
        permit: OwnedSemaphorePermit,
    ) -> Result<InspectedArtifact, ApiError> {
        let (receipt, mut file, active, expires) = {
            let pending = self.active();
            let item = pending
                .as_ref()
                .filter(|item| item.receipt.id == id)
                .ok_or(NOT_FOUND)?;
            if !item.receipt.artifact.ends_with(".tar.gz") {
                return Err(INVALID_LAYOUT);
            }
            (
                item.receipt.clone(),
                item.file.try_clone().map_err(|_| UNAVAILABLE)?,
                Arc::downgrade(&item.active),
                item.expires,
            )
        };
        let deadline = (Instant::now() + INSPECT_TIMEOUT).min(expires);
        let artifact = receipt.artifact.clone();
        let (worker, _request) = oneshot::channel::<()>();
        let pending_result = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            file.seek(SeekFrom::Start(0)).map_err(|_| UNAVAILABLE)?;
            inspect_release_tar_gz(file, &artifact, || {
                worker.is_closed() || active.strong_count() == 0 || Instant::now() >= deadline
            })
            .map_err(|_| INVALID_LAYOUT)
        });
        let result = tokio::time::timeout_at(deadline, pending_result).await;
        if !self
            .active()
            .as_ref()
            .is_some_and(|item| item.receipt.id == receipt.id)
        {
            return Err(NOT_FOUND);
        }
        if Instant::now() >= deadline {
            return Err(ApiError::new(
                StatusCode::REQUEST_TIMEOUT,
                "artifact inspection timed out",
            ));
        }
        let layout = result
            .map_err(|_| {
                ApiError::new(StatusCode::REQUEST_TIMEOUT, "artifact inspection timed out")
            })?
            .map_err(|_| UNAVAILABLE)??;
        Ok(InspectedArtifact {
            receipt,
            member_count: layout.member_count,
            binary_bytes: layout.binary_bytes,
            binary_format: layout.executable.format,
            binary_architecture: layout.executable.architecture,
        })
    }
}

pub(super) fn mount(
    router: ApiRouter,
    proofs: Option<Arc<ProofSigner>>,
    uploads: Arc<Semaphore>,
    config_dir: Option<&Path>,
) -> ApiRouter {
    let slot = proofs
        .as_ref()
        .and_then(|_| config_dir.and_then(Staging::open))
        .map(Arc::new);
    let read_slot = slot.clone();
    let discard_slot = slot.clone();
    let inspect_slot = slot.clone();
    let inspect_permits = uploads.clone();
    let mut upload_models = RouteModels::default()
        .binary_request()
        .response::<Receipt>()
        .response_status(StatusCode::CREATED)
        .error_response(
            StatusCode::BAD_REQUEST,
            "Invalid or expired proof, or unreadable upload",
        )
        .error_response(StatusCode::REQUEST_TIMEOUT, "Upload deadline exceeded")
        .error_response(
            StatusCode::CONFLICT,
            "A staged artifact exists or the checksum did not match",
        )
        .error_response(StatusCode::PAYLOAD_TOO_LARGE, "Size limit exceeded")
        .error_response(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Expected raw application/octet-stream bytes",
        )
        .error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "Staging unavailable or busy",
        );
    upload_models.parameters.push(serde_json::json!({
        "name": PROOF_HEADER,
        "in": "header",
        "required": true,
        "description": "Short-lived proof returned by the signed checksum preflight",
        "schema": { "type": "string", "maxLength": MAX_PROOF_BYTES }
    }));
    if let Some(request) = &mut upload_models.request {
        request["required"] = true.into();
    }
    router
        .modeled_upload_route(
            Method::POST,
            PATH,
            "Verify and stage one release artifact privately for up to five minutes",
            MAX_UPGRADE_ARCHIVE,
            upload_models,
            move |headers: HeaderMap, body: Body| async move {
                let slot = slot.ok_or(UNAVAILABLE)?;
                let proofs = proofs.ok_or(UNAVAILABLE)?;
                let proof = upload_proof(&headers)?;
                let (artifact, expected) = proofs.verify(proof).ok_or(INVALID_PROOF)?;
                let permit = uploads.try_acquire_owned().map_err(|_| UNAVAILABLE)?;
                if slot.active().is_some() {
                    return Err(EXISTS);
                }
                let id = new_id()?;
                let root = slot.root.try_clone().map_err(|_| UNAVAILABLE)?;
                let (file, sha256, bytes, _permit) = tokio::time::timeout(
                    UPLOAD_TIMEOUT,
                    write_upload(body, root, id.clone(), permit),
                )
                .await
                .map_err(|_| {
                    ApiError::new(StatusCode::REQUEST_TIMEOUT, "upload deadline exceeded")
                })??;
                if !bool::from(sha256.ct_eq(&expected)) {
                    return Err(ApiError::new(
                        StatusCode::CONFLICT,
                        "uploaded bytes do not match the signed checksum",
                    ));
                }
                proofs.verify(proof).ok_or(INVALID_PROOF)?;
                let receipt = slot.publish(
                    file,
                    Receipt {
                        id,
                        artifact: artifact.to_owned(),
                        sha256: HEXLOWER.encode(&sha256),
                        bytes,
                    },
                )?;
                Ok((StatusCode::CREATED, NO_STORE, Json(receipt)))
            },
        )
        .modeled_route(
            Method::GET,
            PATH,
            "Read the current private release artifact staging receipt",
            RouteModels::default()
                .response::<Receipt>()
                .error_response(StatusCode::NOT_FOUND, "No active staged artifact")
                .error_response(StatusCode::SERVICE_UNAVAILABLE, "Staging unavailable"),
            move || async move {
                let slot = read_slot.ok_or(UNAVAILABLE)?;
                let receipt = slot
                    .active()
                    .as_ref()
                    .map(|pending| pending.receipt.clone())
                    .ok_or(NOT_FOUND)?;
                Ok::<_, ApiError>((NO_STORE, Json(receipt)))
            },
        )
        .modeled_upload_route(
            Method::POST,
            INSPECT_PATH,
            "Check the layout of the current staged Unix release archive",
            1024,
            RouteModels::default()
                .request::<ReceiptId>()
                .response::<InspectedArtifact>()
                .error_response(
                    StatusCode::NOT_FOUND,
                    "No staged artifact with the supplied ID",
                )
                .error_response(StatusCode::REQUEST_TIMEOUT, "Inspection deadline exceeded")
                .error_response(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "Unsupported release archive or mismatched layout or target",
                )
                .error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Inspection unavailable or busy",
                ),
            move |ApiJson(request): ApiJson<ReceiptId>| async move {
                let slot = inspect_slot.ok_or(UNAVAILABLE)?;
                let permit = inspect_permits
                    .try_acquire_owned()
                    .map_err(|_| UNAVAILABLE)?;
                Ok::<_, ApiError>((NO_STORE, Json(slot.inspect(&request.id, permit).await?)))
            },
        )
        .modeled_route(
            Method::DELETE,
            PATH,
            "Discard the matching private staged release artifact",
            RouteModels::default()
                .query::<ReceiptId>()
                .response_status(StatusCode::NO_CONTENT)
                .error_response(
                    StatusCode::NOT_FOUND,
                    "No staged artifact with the supplied ID",
                )
                .error_response(StatusCode::SERVICE_UNAVAILABLE, "Staging unavailable"),
            move |query: Result<Query<ReceiptId>, QueryRejection>| async move {
                let slot = discard_slot.ok_or(UNAVAILABLE)?;
                let Query(query) = query.map_err(|_| {
                    ApiError::new(StatusCode::BAD_REQUEST, "invalid staged artifact ID")
                })?;
                let mut pending = slot.active();
                if !pending
                    .as_ref()
                    .is_some_and(|item| item.receipt.id == query.id)
                {
                    return Err(NOT_FOUND);
                }
                pending.take();
                Ok((StatusCode::NO_CONTENT, NO_STORE))
            },
        )
}

fn new_id() -> Result<String, ApiError> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|_| UNAVAILABLE)?;
    Ok(HEXLOWER.encode(&bytes))
}

#[cfg(unix)]
fn private_file(root: &File, id: &str) -> Result<File, ApiError> {
    use rustix::fs::{AtFlags, Mode, OFlags, openat, unlinkat};

    let name = format!(".upgrade-artifact-{id}");
    let file = openat(
        root,
        name.as_str(),
        OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )
    .map_err(|_| UNAVAILABLE)?;
    // Unlink before writing any bytes. The descriptor owns the anonymous file.
    unlinkat(root, name.as_str(), AtFlags::empty()).map_err(|_| UNAVAILABLE)?;
    Ok(file.into())
}

#[cfg(not(unix))]
fn private_file(_root: &File, _id: &str) -> Result<File, ApiError> {
    Err(UNAVAILABLE)
}

async fn write_upload(
    mut body: Body,
    root: File,
    id: String,
    permit: OwnedSemaphorePermit,
) -> Result<(File, [u8; 32], u64, OwnedSemaphorePermit), ApiError> {
    let (sender, mut chunks) = mpsc::channel::<Bytes>(1);
    let write = tokio::task::spawn_blocking(move || {
        let mut file = private_file(&root, &id)?;
        let mut hash = Sha256::new();
        while let Some(chunk) = chunks.blocking_recv() {
            file.write_all(&chunk).map_err(|_| UNAVAILABLE)?;
            hash.update(&chunk);
        }
        Ok::<_, ApiError>((file, hash.finalize().into(), permit))
    });

    let mut bytes = 0;
    while let Some(frame) = body.frame().await {
        let frame = frame
            .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "could not read upload body"))?;
        if let Ok(chunk) = frame.into_data() {
            bytes += chunk.len() as u64;
            if bytes > MAX_UPGRADE_ARCHIVE {
                return Err(ApiError::new(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "artifact exceeds its size limit",
                ));
            }
            sender.send(chunk).await.map_err(|_| UNAVAILABLE)?;
        }
    }
    if bytes == 0 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "uploaded artifact is empty",
        ));
    }
    drop(sender);
    let (file, digest, permit) = write.await.map_err(|_| UNAVAILABLE)??;
    Ok((file, digest, bytes, permit))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use rustix::fs::fstat;
    use std::io::{Read, Seek, SeekFrom};

    #[tokio::test(start_paused = true)]
    async fn staged_bytes_are_anonymous_and_reclaimed_without_another_request() -> anyhow::Result<()>
    {
        let root = tempfile::tempdir()?;
        let slot = Arc::new(Staging::open(root.path()).expect("staging root"));
        let mut file =
            private_file(&slot.root, "fixture").map_err(|error| anyhow::anyhow!("{error:?}"))?;
        file.write_all(b"fixture")?;
        assert_eq!(fstat(&file)?.st_nlink, 0);
        assert_eq!(root.path().read_dir()?.count(), 0);
        file.seek(SeekFrom::Start(0))?;
        slot.publish(
            file,
            Receipt {
                id: new_id().map_err(|error| anyhow::anyhow!("{error:?}"))?,
                artifact: "fixture.tar.gz".into(),
                sha256: HEXLOWER.encode(&Sha256::digest(b"fixture")),
                bytes: 7,
            },
        )
        .map_err(|error| anyhow::anyhow!("{error:?}"))?;
        let mut bytes = Vec::new();
        slot.pending
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .file
            .read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"fixture");
        tokio::time::advance(STAGE_TTL).await;
        tokio::task::yield_now().await;
        // Inspect the mutex directly. active() also cleans expired entries on access.
        assert!(slot.pending.lock().unwrap().is_none());
        Ok(())
    }

    #[test]
    fn staging_root_and_temporary_file_do_not_follow_symlinks() -> anyhow::Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("root");
        std::os::unix::fs::symlink(root.path(), &path)?;
        assert!(Staging::open(&path).is_none());
        let slot = Staging::open(root.path()).expect("staging root");
        let target = root.path().join("protected");
        std::fs::write(&target, b"fixture")?;
        std::os::unix::fs::symlink(&target, root.path().join(".upgrade-artifact-fixture"))?;
        assert!(private_file(&slot.root, "fixture").is_err());
        assert_eq!(std::fs::read(target)?, b"fixture");
        Ok(())
    }

    #[tokio::test]
    async fn canceled_upload_releases_its_private_file_and_shared_permit() -> anyhow::Result<()> {
        let root = tempfile::tempdir()?;
        let slot = Staging::open(root.path()).expect("staging root");
        let uploads = Arc::new(Semaphore::new(1));
        let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(1);
        let task = tokio::spawn(write_upload(
            Body::from_stream(tokio_stream::wrappers::ReceiverStream::new(rx)),
            slot.root,
            "fixture".into(),
            uploads.clone().try_acquire_owned()?,
        ));
        tx.send(Ok(Bytes::from_static(b"first"))).await?;
        tx.send(Ok(Bytes::from_static(b"second"))).await?;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        drop(tx);
        let _permit = tokio::time::timeout(Duration::from_secs(3), uploads.acquire()).await??;
        assert_eq!(root.path().read_dir()?.count(), 0);
        Ok(())
    }
}
