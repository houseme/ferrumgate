use std::sync::Arc;

use axum::{
    Json,
    http::{Method, StatusCode, header},
};
use tokio::sync::Semaphore;

use super::download::{
    MAX_CHECKSUMS_BODY, MAX_SIGNATURE_BODY, SignatureVerifier, signed_checksum_for,
};
use crate::{ApiError, ApiJson, ApiRouter, RouteModels, http::run_blocking};

const MAX_REQUEST_BYTES: u64 = 2 << 20;
const INVALID_INPUT: ApiError = ApiError::new(
    StatusCode::BAD_REQUEST,
    "invalid release checksums preflight input",
);
const TOO_LARGE: ApiError = ApiError::new(
    StatusCode::PAYLOAD_TOO_LARGE,
    "release checksum manifest or signature exceeds its size limit",
);

#[derive(schemars::JsonSchema, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ChecksumsPreflight {
    /// Exact portable release artifact basename.
    artifact: String,
    /// The original UTF-8 checksums.txt contents with their line endings.
    checksums: String,
    /// The original UTF-8 detached Minisign signature.
    signature: String,
}

#[derive(schemars::JsonSchema, serde::Serialize)]
struct VerifiedChecksum {
    artifact: String,
    sha256: String,
}

impl ChecksumsPreflight {
    fn verify(self, verifier: &SignatureVerifier) -> Result<VerifiedChecksum, ApiError> {
        if self.checksums.len() as u64 > MAX_CHECKSUMS_BODY
            || self.signature.len() as u64 > MAX_SIGNATURE_BODY
        {
            return Err(TOO_LARGE);
        }
        fg_release_sig::artifact_name_key(&self.artifact).map_err(|_| INVALID_INPUT)?;
        verifier
            .verify(self.checksums.as_bytes(), self.signature.as_bytes())
            .map_err(|_| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "release checksum signature verification failed",
                )
            })?;
        let sha256 = signed_checksum_for(self.checksums.as_bytes(), &self.artifact)
            .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid signed checksums file"))?
            .ok_or(ApiError::new(
                StatusCode::NOT_FOUND,
                "artifact is absent from the signed checksums file",
            ))?;
        Ok(VerifiedChecksum {
            artifact: self.artifact,
            sha256,
        })
    }
}

/// Verifies a release manifest using independent build-time trust and returns
/// the signed checksum of one listed artifact.
pub fn mount_checksums_preflight(router: ApiRouter) -> ApiRouter {
    let keys = fg_release_sig::trusted_keys();
    let verifier = (!keys.is_empty()).then(|| {
        Arc::new(SignatureVerifier::from_minisign_keys(
            keys.into_iter().map(str::to_owned).collect(),
        ))
    });
    let workers = Arc::new(Semaphore::new(1));
    router.modeled_upload_route(
        Method::POST,
        "/api/system/upgrade/checksums/preflight",
        "Verify a release checksum manifest and read one signed artifact digest",
        MAX_REQUEST_BYTES,
        RouteModels::default()
            .request::<ChecksumsPreflight>()
            .response::<VerifiedChecksum>()
            .error_response(
                StatusCode::BAD_REQUEST,
                "Invalid input, checksum manifest or signature",
            )
            .error_response(
                StatusCode::NOT_FOUND,
                "Artifact is absent from the signed checksums file",
            )
            .error_response(StatusCode::PAYLOAD_TOO_LARGE, "Size limit exceeded")
            .error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "Verification unavailable or busy",
            ),
        move |ApiJson(candidate): ApiJson<ChecksumsPreflight>| async move {
            let verifier = verifier.ok_or(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "no trusted release signing keys configured",
            ))?;
            let result = run_blocking(
                &workers,
                ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "verification is busy"),
                move || candidate.verify(&verifier),
            )
            .await??;
            Ok::<_, ApiError>(([(header::CACHE_CONTROL, "no-store")], Json(result)))
        },
    )
}

#[cfg(test)]
mod tests {
    use fg_release_sig::{KeyId, SecretKey};

    use super::*;

    #[test]
    fn preflight_verifies_the_original_manifest_against_independent_trust() -> anyhow::Result<()> {
        let key = SecretKey::from_seed(KeyId([41; 8]), [13; 32]);
        let verifier =
            SignatureVerifier::from_minisign_keys(vec![key.public_key().to_pub_file("test trust")]);
        let artifact = "fgate_v1.0.0_linux_amd64.tar.gz";
        let digest = "ab".repeat(32);
        let checksums = format!("{digest}  {artifact}\n");
        let sign = |checksums: &str| -> anyhow::Result<String> {
            Ok(String::from_utf8(key.sign(
                checksums.as_bytes(),
                "fixture signature",
                "test release",
            )?)?)
        };
        let signature = sign(&checksums)?;
        let candidate = |artifact: &str, checksums: &str, signature: &str| ChecksumsPreflight {
            artifact: artifact.to_owned(),
            checksums: checksums.to_owned(),
            signature: signature.to_owned(),
        };
        let result = candidate(artifact, &checksums, &signature)
            .verify(&verifier)
            .unwrap();
        assert_eq!(result.artifact, artifact);
        assert_eq!(result.sha256, digest);

        let forbidden = [
            (artifact, checksums.trim_end(), StatusCode::BAD_REQUEST),
            ("../fgate", checksums.as_str(), StatusCode::BAD_REQUEST),
            ("absent.tar.gz", checksums.as_str(), StatusCode::NOT_FOUND),
        ];
        for (artifact, manifest, status) in forbidden {
            let result = candidate(artifact, manifest, &signature).verify(&verifier);
            assert_eq!(result.err().unwrap().status, status);
        }

        let duplicate = format!("{checksums}{digest}  {}\n", artifact.to_ascii_uppercase());
        let result = candidate(artifact, &duplicate, &sign(&duplicate)?).verify(&verifier);
        assert_eq!(result.err().unwrap().status, StatusCode::BAD_REQUEST);
        let result = candidate(
            artifact,
            &checksums,
            &"a".repeat(MAX_SIGNATURE_BODY as usize + 1),
        )
        .verify(&verifier);
        assert_eq!(result.err().unwrap().status, StatusCode::PAYLOAD_TOO_LARGE);
        let result = candidate(artifact, &checksums, &signature).verify(
            &SignatureVerifier::from_minisign_keys(vec![
                SecretKey::from_seed(KeyId([41; 8]), [14; 32])
                    .public_key()
                    .to_pub_file("different trust"),
            ]),
        );
        assert_eq!(result.err().unwrap().status, StatusCode::BAD_REQUEST);
        Ok(())
    }
}
