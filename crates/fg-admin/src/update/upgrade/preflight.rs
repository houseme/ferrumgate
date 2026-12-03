use std::{path::Path, sync::Arc};

use axum::{
    Json,
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
};
use tokio::sync::Semaphore;

use super::{
    artifact::{self, PROOF_HEADER, ProofSigner},
    download::{MAX_CHECKSUMS_BODY, MAX_SIGNATURE_BODY, SignatureVerifier, signed_checksum_for},
    stage,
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
    /// Include a short-lived proof for verifying the artifact bytes.
    #[serde(default, rename = "prepareUpload")]
    prepare_upload: bool,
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
    mount_with_build_trust(router, None)
}

/// Mounts the release verification and private staging routes for a configuration root.
pub fn mount_checksums_preflight_with_staging(router: ApiRouter, config_dir: &Path) -> ApiRouter {
    mount_with_build_trust(router, Some(config_dir))
}

fn mount_with_build_trust(router: ApiRouter, config_dir: Option<&Path>) -> ApiRouter {
    let keys = fg_release_sig::trusted_keys();
    let verifier = (!keys.is_empty()).then(|| {
        Arc::new(SignatureVerifier::from_minisign_keys(
            keys.into_iter().map(str::to_owned).collect(),
        ))
    });
    mount_with_verifier(router, verifier, config_dir)
}

fn mount_with_verifier(
    router: ApiRouter,
    verifier: Option<Arc<SignatureVerifier>>,
    config_dir: Option<&Path>,
) -> ApiRouter {
    let proofs = verifier
        .as_ref()
        .and_then(|_| ProofSigner::new())
        .map(Arc::new);
    let prepare_proofs = proofs.clone();
    let workers = Arc::new(Semaphore::new(1));
    let router = router.modeled_upload_route(
        Method::POST,
        "/api/system/upgrade/checksums/preflight",
        "Verify a release checksum manifest and read one signed artifact digest",
        MAX_REQUEST_BYTES,
        RouteModels::default()
            .request::<ChecksumsPreflight>()
            .response::<VerifiedChecksum>()
            .response_header(
                PROOF_HEADER,
                "10-minute artifact proof when prepareUpload is requested",
            )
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
            let prepare_proof = if candidate.prepare_upload {
                Some(prepare_proofs.ok_or(artifact::UNAVAILABLE)?)
            } else {
                None
            };
            let result = run_blocking(
                &workers,
                ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "verification is busy"),
                move || candidate.verify(&verifier),
            )
            .await??;
            let mut headers = HeaderMap::new();
            headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            if let Some(proofs) = prepare_proof {
                let proof = proofs.prepare(&result.artifact, &result.sha256);
                let mut value = HeaderValue::from_str(&proof).map_err(|_| ApiError::internal())?;
                value.set_sensitive(true);
                headers.insert(PROOF_HEADER, value);
            }
            Ok::<_, ApiError>((headers, Json(result)))
        },
    );
    let uploads = Arc::new(Semaphore::new(1));
    let router = artifact::mount(router, proofs.clone(), uploads.clone());
    stage::mount(router, proofs, uploads, config_dir)
}

#[cfg(test)]
mod tests {
    use axum::{
        body::{Body, Bytes},
        http::Request,
    };
    use fg_release_sig::{KeyId, SecretKey};
    use http_body::Frame;
    use http_body_util::BodyExt;
    use hyper_util::rt::TokioIo;
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use std::{net::SocketAddr, time::Duration};
    use tokio::net::{TcpListener, TcpStream};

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
            prepare_upload: false,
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

    #[tokio::test]
    async fn artifact_upload_matches_the_verified_manifest_through_the_management_router()
    -> anyhow::Result<()> {
        const MANIFEST_PATH: &str = "/api/system/upgrade/checksums/preflight";
        const ARTIFACT_PATH: &str = "/api/system/upgrade/artifact/verify";
        let config = tempfile::tempdir()?;
        let key = SecretKey::from_seed(KeyId([23; 8]), [9; 32]);
        let verifier = Arc::new(SignatureVerifier::from_minisign_keys(vec![
            key.public_key().to_pub_file("fixture signing trust"),
        ]));
        let router = mount_with_verifier(
            ApiRouter::new(|headers| {
                headers
                    .get(header::COOKIE)
                    .filter(|value| *value == "fixture=session")
                    .map(|_| crate::Principal::Session { read_only: false })
            }),
            Some(verifier),
            Some(config.path()),
        )
        .finish()
        .router;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        let artifact = "ferrumgate-fixture-v0.1.0.tar.gz";
        let sha256 = data_encoding::HEXLOWER.encode(&Sha256::digest(b"fixture artifact"));
        let checksums = format!("{sha256}  {artifact}\n");
        let signature = String::from_utf8(key.sign(checksums.as_bytes(), "fixture", "release")?)?;
        let prepare = |include_proof| {
            let mut request =
                json!({"artifact":artifact, "checksums":checksums, "signature":signature});
            if include_proof {
                request["prepareUpload"] = json!(true);
            }
            Request::post(MANIFEST_PATH)
                .header(header::HOST, address.to_string())
                .header(header::COOKIE, "fixture=session")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(request.to_string()))
        };
        let old = send(address, prepare(false)?).await?;
        assert_eq!(old.0, StatusCode::OK);
        assert!(!old.1.contains_key(PROOF_HEADER));
        assert_eq!(old.2, json!({"artifact":artifact, "sha256":sha256}));

        let prepared = send(address, prepare(true)?).await?;
        assert_eq!(prepared.0, StatusCode::OK);
        let proof = prepared.1[PROOF_HEADER].to_str()?;
        assert_eq!(prepared.1[header::CACHE_CONTROL], "no-store");
        let upload = |path: &str, proof: &str, pieces: &'static [&'static [u8]]| {
            // A stream with no exact length hint takes the chunked upload path.
            let frames = tokio_stream::iter(pieces.iter().map(|piece| {
                Ok::<_, std::convert::Infallible>(Frame::data(Bytes::from_static(piece)))
            }));
            Request::post(path)
                .header(header::HOST, address.to_string())
                .header(header::COOKIE, "fixture=session")
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .header(PROOF_HEADER, proof)
                .body(Body::new(http_body_util::StreamBody::new(frames)))
        };
        let receipt = send(
            address,
            upload(ARTIFACT_PATH, proof, &[b"fixture ", b"artifact"])?,
        )
        .await?;
        assert_eq!(receipt.0, StatusCode::OK);
        assert_eq!(receipt.1[header::CACHE_CONTROL], "no-store");
        assert_eq!(
            receipt.2,
            json!({"artifact":artifact, "sha256":sha256, "bytes":16})
        );

        let mismatch = send(address, upload(ARTIFACT_PATH, proof, &[b"other"])?).await?;
        assert_eq!(mismatch.0, StatusCode::CONFLICT);
        assert!(!mismatch.2.to_string().contains("other"));
        let tampered = proof.replace(artifact, "different.tar.gz");
        assert_eq!(
            send(
                address,
                upload(ARTIFACT_PATH, &tampered, &[b"fixture artifact"])?
            )
            .await?
            .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            send(address, upload(ARTIFACT_PATH, proof, &[])?).await?.0,
            StatusCode::BAD_REQUEST
        );
        let mut unauthenticated = upload(ARTIFACT_PATH, proof, &[b"fixture artifact"])?;
        unauthenticated.headers_mut().remove(header::COOKIE);
        assert_eq!(
            send(address, unauthenticated).await?.0,
            StatusCode::UNAUTHORIZED
        );

        #[cfg(unix)]
        {
            const STAGE: &str = "/api/system/upgrade/artifact/stage";
            const INSPECT: &str = "/api/system/upgrade/artifact/stage/inspect";
            let request = |method, path: &str| {
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header(header::HOST, address.to_string())
                    .header(header::COOKIE, "fixture=session")
                    .body(Body::empty())
            };
            let inspect = |id: &str| {
                Request::post(INSPECT)
                    .header(header::HOST, address.to_string())
                    .header(header::COOKIE, "fixture=session")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({"id":id}).to_string()))
            };
            assert_eq!(
                send(address, upload(STAGE, proof, &[b"other"])?).await?.0,
                StatusCode::CONFLICT
            );
            assert_eq!(std::fs::read_dir(config.path())?.count(), 0);
            assert_eq!(
                send(address, request(Method::GET, STAGE)?).await?.0,
                StatusCode::NOT_FOUND
            );
            let (status, headers, staged) =
                send(address, upload(STAGE, proof, &[b"fixture ", b"artifact"])?).await?;
            assert_eq!(status, StatusCode::CREATED);
            assert_eq!(headers[header::CACHE_CONTROL], "no-store");
            assert_eq!(staged["artifact"], artifact);
            assert_eq!(staged["sha256"], sha256);
            assert_eq!(staged["bytes"], 16);
            let id = staged["id"].as_str().unwrap();
            assert_eq!(id.len(), 32);
            assert_eq!(
                send(address, inspect(id)?).await?.0,
                StatusCode::UNPROCESSABLE_ENTITY
            );
            assert_eq!(std::fs::read_dir(config.path())?.count(), 0);
            assert_eq!(
                send(address, upload(STAGE, proof, &[b"fixture artifact"])?)
                    .await?
                    .0,
                StatusCode::CONFLICT
            );
            assert_eq!(
                send(
                    address,
                    request(Method::DELETE, &format!("{STAGE}?id=stale"))?
                )
                .await?
                .0,
                StatusCode::NOT_FOUND
            );
            assert_eq!(send(address, request(Method::GET, STAGE)?).await?.2, staged);
            assert_eq!(
                send(
                    address,
                    request(Method::DELETE, &format!("{STAGE}?id={id}"))?
                )
                .await?
                .0,
                StatusCode::NO_CONTENT
            );
            assert_eq!(
                send(address, request(Method::GET, STAGE)?).await?.0,
                StatusCode::NOT_FOUND
            );

            use super::super::download::{
                build_test_tar_gz, release_elf_fixture, release_pe_fixture,
            };
            let pe = release_pe_fixture();
            let elf = release_elf_fixture();
            for (artifact, member, binary, supplemental, format) in [
                (
                    artifact,
                    "fgate",
                    elf.as_slice(),
                    "admin-ui/index.html",
                    "elf",
                ),
                (
                    "fgate_v1.2.3_windows_amd64.tar.gz",
                    "fgate.exe",
                    pe.as_slice(),
                    "README.md",
                    "pe",
                ),
            ] {
                let archive = build_test_tar_gz(&[
                    (member, 0o755, binary),
                    ("LICENSE", 0o644, b"fixture license"),
                    (supplemental, 0o644, b"fixture supplemental file"),
                ]);
                let digest = data_encoding::HEXLOWER.encode(&Sha256::digest(&archive));
                let checksums = format!("{digest}  {artifact}\n");
                let signature =
                    String::from_utf8(key.sign(checksums.as_bytes(), "fixture", "release")?)?;
                let prepared = send(
                    address,
                    Request::post(MANIFEST_PATH)
                        .header(header::HOST, address.to_string())
                        .header(header::COOKIE, "fixture=session")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({
                                "artifact":artifact, "checksums":checksums, "signature":signature,
                                "prepareUpload":true
                            })
                            .to_string(),
                        ))?,
                )
                .await?;
                assert_eq!(prepared.0, StatusCode::OK);
                let archive_bytes = archive.len();
                let staged = send(
                    address,
                    Request::post(STAGE)
                        .header(header::HOST, address.to_string())
                        .header(header::COOKIE, "fixture=session")
                        .header(header::CONTENT_TYPE, "application/octet-stream")
                        .header(PROOF_HEADER, &prepared.1[PROOF_HEADER])
                        .body(Body::from(archive))?,
                )
                .await?;
                assert_eq!(staged.0, StatusCode::CREATED);
                let current_id = staged.2["id"].as_str().unwrap();
                assert_eq!(send(address, inspect(id)?).await?.0, StatusCode::NOT_FOUND);
                for _ in 0..2 {
                    let (status, headers, receipt) = send(address, inspect(current_id)?).await?;
                    assert_eq!(status, StatusCode::OK);
                    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
                    assert_eq!(
                        receipt,
                        json!({
                            "id":current_id, "artifact":artifact, "sha256":digest, "bytes":archive_bytes,
                            "memberCount":3, "binaryBytes":binary.len(),
                            "binaryFormat":format, "binaryArchitecture":"amd64",
                        })
                    );
                }
                assert_eq!(
                    send(address, request(Method::GET, STAGE)?).await?.2,
                    staged.2
                );
                assert_eq!(std::fs::read_dir(config.path())?.count(), 0);
                assert_eq!(
                    send(
                        address,
                        request(Method::DELETE, &format!("{STAGE}?id={current_id}"))?
                    )
                    .await?
                    .0,
                    StatusCode::NO_CONTENT
                );
            }
        }
        server.abort();
        Ok(())
    }

    async fn send(
        address: SocketAddr,
        request: Request<Body>,
    ) -> anyhow::Result<(StatusCode, HeaderMap, Value)> {
        tokio::time::timeout(Duration::from_secs(10), async {
            let stream = TcpStream::connect(address).await?;
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
            tokio::spawn(connection);
            let (parts, body) = sender.send_request(request).await?.into_parts();
            let bytes = body.collect().await?.to_bytes();
            let value = if bytes.is_empty() {
                Value::Null
            } else {
                serde_json::from_slice(&bytes)?
            };
            Ok((parts.status, parts.headers, value))
        })
        .await?
    }
}
