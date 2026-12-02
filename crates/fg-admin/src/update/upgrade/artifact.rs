//! Streaming verification of an uploaded release artifact against a signed manifest entry.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    Json,
    body::Body,
    http::{HeaderMap, Method, StatusCode, header},
};
use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use hmac::{KeyInit, Mac, SimpleHmac};
use http_body_util::BodyExt;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;

use super::download::MAX_UPGRADE_ARCHIVE;
use crate::{ApiError, ApiRouter, RouteModels};

pub(super) const PROOF_HEADER: &str = "x-ferrumgate-artifact-proof";
const PROOF_TTL: Duration = Duration::from_secs(10 * 60);
pub(super) const UPLOAD_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const VERIFY_PATH: &str = "/api/system/upgrade/artifact/verify";
pub(super) const MAX_PROOF_BYTES: usize = 512;
pub(super) const UNAVAILABLE: ApiError = ApiError::new(
    StatusCode::SERVICE_UNAVAILABLE,
    "release artifact verification is unavailable",
);
pub(super) const INVALID_PROOF: ApiError = ApiError::new(
    StatusCode::BAD_REQUEST,
    "invalid or expired release artifact proof",
);

/// Independent per-process proof signer, with a monotonic lifetime.
pub(super) struct ProofSigner {
    key: [u8; 32],
    started: Instant,
}

impl ProofSigner {
    pub(super) fn new() -> Option<Self> {
        let mut key = [0; 32];
        getrandom::fill(&mut key).ok()?;
        Some(Self {
            key,
            started: Instant::now(),
        })
    }

    pub(super) fn prepare(&self, artifact: &str, sha256: &str) -> String {
        let expires = self.started.elapsed().as_secs() + PROOF_TTL.as_secs();
        let payload = format!("{expires}:{sha256}:{artifact}");
        let tag = BASE64URL_NOPAD.encode(&self.mac(&payload).finalize().into_bytes());
        format!("{payload}.{tag}")
    }

    pub(super) fn verify<'a>(&self, proof: &'a str) -> Option<(&'a str, [u8; 32])> {
        if proof.len() > MAX_PROOF_BYTES {
            return None;
        }
        let (payload, tag) = proof.rsplit_once('.')?;
        let tag = BASE64URL_NOPAD.decode(tag.as_bytes()).ok()?;
        self.mac(payload).verify_slice(&tag).ok()?;
        let (expires, claims) = payload.split_once(':')?;
        if self.started.elapsed().as_secs() >= expires.parse::<u64>().ok()? {
            return None;
        }
        let (sha256, artifact) = claims.split_once(':')?;
        let digest = HEXLOWER.decode(sha256.as_bytes()).ok()?.try_into().ok()?;
        Some((artifact, digest))
    }

    fn mac(&self, payload: &str) -> SimpleHmac<Sha256> {
        let mut mac = SimpleHmac::<Sha256>::new_from_slice(&self.key).expect("HMAC key");
        mac.update(b"ferrumgate.release-artifact-proof.v1\0");
        mac.update(payload.as_bytes());
        mac
    }
}

#[derive(schemars::JsonSchema, serde::Serialize)]
struct VerifiedArtifact {
    artifact: String,
    sha256: String,
    bytes: u64,
}

pub(super) fn mount(
    router: ApiRouter,
    proofs: Option<Arc<ProofSigner>>,
    uploads: Arc<Semaphore>,
) -> ApiRouter {
    let mut models = RouteModels::default()
        .binary_request()
        .response::<VerifiedArtifact>()
        .error_response(
            StatusCode::BAD_REQUEST,
            "Invalid or expired proof, empty body, or unreadable upload",
        )
        .error_response(
            StatusCode::REQUEST_TIMEOUT,
            "Upload did not complete within its deadline",
        )
        .error_response(
            StatusCode::CONFLICT,
            "Uploaded bytes do not match the signed checksum",
        )
        .error_response(StatusCode::PAYLOAD_TOO_LARGE, "Size limit exceeded")
        .error_response(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Expected raw application/octet-stream bytes",
        )
        .error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "Verification unavailable or busy",
        );
    models.parameters.push(serde_json::json!({
        "name": PROOF_HEADER,
        "in": "header",
        "required": true,
        "description": "Short-lived proof returned by the signed checksum preflight when prepareUpload is enabled",
        "schema": { "type": "string", "maxLength": MAX_PROOF_BYTES }
    }));
    if let Some(request) = &mut models.request {
        request["required"] = true.into();
    }
    router.modeled_upload_route(
        Method::POST,
        VERIFY_PATH,
        "Stream and verify a release artifact against a prepared signed checksum",
        MAX_UPGRADE_ARCHIVE,
        models,
        move |headers: HeaderMap, body: Body| async move {
            let proofs = proofs.ok_or(UNAVAILABLE)?;
            let proof = upload_proof(&headers)?;
            let (artifact, expected) = proofs.verify(proof).ok_or(INVALID_PROOF)?;
            let _permit = uploads.try_acquire().map_err(|_| {
                ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "verification is busy")
            })?;
            let (sha256, bytes) = tokio::time::timeout(UPLOAD_TIMEOUT, hash_upload(body))
                .await
                .map_err(|_| {
                    ApiError::new(StatusCode::REQUEST_TIMEOUT, "upload deadline exceeded")
                })??;
            if !bool::from(sha256.as_slice().ct_eq(&expected)) {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "uploaded bytes do not match the signed checksum",
                ));
            }
            Ok((
                [(header::CACHE_CONTROL, "no-store")],
                Json(VerifiedArtifact {
                    artifact: artifact.to_owned(),
                    sha256: HEXLOWER.encode(&sha256),
                    bytes,
                }),
            ))
        },
    )
}

pub(super) fn upload_proof(headers: &HeaderMap) -> Result<&str, ApiError> {
    if !headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|media| media.eq_ignore_ascii_case("application/octet-stream"))
        || headers.contains_key(header::CONTENT_ENCODING)
    {
        return Err(ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "expected raw application/octet-stream bytes",
        ));
    }
    let mut fields = headers.get_all(PROOF_HEADER).iter();
    let proof = fields
        .next()
        .and_then(|value| value.to_str().ok())
        .ok_or(INVALID_PROOF)?;
    if fields.next().is_some() {
        return Err(INVALID_PROOF);
    }
    Ok(proof)
}

async fn hash_upload(mut body: Body) -> Result<([u8; 32], u64), ApiError> {
    let mut hash = Sha256::new();
    let mut bytes = 0;
    while let Some(frame) = body.frame().await {
        let frame = frame
            .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "could not read upload body"))?;
        if let Ok(chunk) = frame.into_data() {
            bytes += chunk.len() as u64;
            hash.update(chunk);
        }
    }
    if bytes == 0 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "uploaded artifact is empty",
        ));
    }
    Ok((hash.finalize().into(), bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proof_is_process_local_and_expires() {
        let mut signer = ProofSigner::new().expect("proof signer");
        let digest = "a5".repeat(32);
        let proof = signer.prepare("fixture.tar.gz", &digest);
        assert_eq!(signer.verify(&proof), Some(("fixture.tar.gz", [0xa5; 32])));
        assert!(
            ProofSigner::new()
                .expect("new signer")
                .verify(&proof)
                .is_none()
        );
        signer.started = Instant::now() - PROOF_TTL - Duration::from_secs(1);
        assert!(signer.verify(&proof).is_none());
    }
}
