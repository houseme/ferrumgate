use std::{collections::BTreeSet, sync::Arc, time::SystemTime};

use axum::{
    Json,
    extract::Path,
    http::{HeaderMap, HeaderValue, Method, StatusCode, header::CACHE_CONTROL},
};
use data_encoding::BASE64URL_NOPAD;
use fg_admin::{ApiError, ApiJson, ApiRouter, RouteModels};
use fg_config::ConfigStore;
use fg_gateway::certs::{
    info::CertInfo,
    model::{Cert, FileConfig},
};
use hmac::{Mac, SimpleHmac};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use tokio::sync::Semaphore;

use super::{
    CONFIG, MAX_PEM_BYTES, save_config, upload_entry_index, validate_upload_material, with_config,
};
use crate::bootstrap::listener_preflight::preview_mac;

const ROUTE: &str = "/api/ssl/certs/{key}/rotation";
const PREVIEW_ROUTE: &str = "/api/ssl/certs/{key}/rotation/preview";
const REVISION_DOMAIN: &[u8] = b"ferrumgate:ssl-upload-rotation:v1\0";
const PREVIEW_DOMAIN: &[u8] = b"ferrumgate:ssl-upload-rotation-preview:v1\0";
const MAX_ROTATION_BODY_BYTES: u64 = 4 * 1024 * 1024;
const MAX_PREVIEW_NAMES: usize = 16;

#[derive(Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct SavedUpload {
    key: String,
    enabled: bool,
    /// Lowercase hexadecimal SHA-256 of the saved leaf, if it can be parsed.
    fingerprint: Option<String>,
    not_after_unix: Option<i64>,
    /// Opaque revision of the exact saved configuration and entry key.
    revision: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RotationRequest {
    revision: String,
    cert_pem: String,
    key_pem: String,
    /// Optional issuer PEM. Omit it to save an empty issuer.
    #[serde(default)]
    issuer_pem: String,
    /// Optional receipt returned by rotation preview for these exact PEM bytes.
    preview_receipt: Option<String>,
}

#[derive(Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct RotationPreview {
    fingerprint: String,
    not_after_unix: Option<i64>,
    /// Up to sixteen DNS and IP SANs for display.
    names: Vec<String>,
    name_count: usize,
    /// Opaque receipt for this candidate and the observed configuration.
    receipt: String,
}

#[derive(Serialize, JsonSchema)]
struct RotationResult {
    ok: bool,
}

pub(super) fn mount(
    router: ApiRouter,
    store: Arc<ConfigStore>,
    workers: Arc<Semaphore>,
) -> ApiRouter {
    let mut key = [0; 32];
    let signing_key = getrandom::fill(&mut key).ok().map(|()| key);
    let (read_store, read_workers) = (store.clone(), workers.clone());
    let (preview_store, preview_workers) = (store.clone(), workers.clone());
    router
        .modeled_route(
            Method::GET,
            ROUTE,
            "Read saved uploaded certificate metadata and its rotation revision",
            RouteModels::default()
                .response::<SavedUpload>()
                .response_header(
                    "cache-control",
                    "Uploaded certificate metadata is not cached",
                ),
            move |Path(key): Path<String>| async move {
                let signing_key = signing_key.ok_or_else(unavailable)?;
                let view = with_config(read_store, read_workers, move |_, raw, config| {
                    inspect(&signing_key, raw, config, key)
                })
                .await?;
                Ok::<_, ApiError>((response_headers(false), view))
            },
        )
        .modeled_upload_route(
            Method::POST,
            PREVIEW_ROUTE,
            "Validate uploaded certificate rotation without saving",
            MAX_ROTATION_BODY_BYTES,
            RouteModels::default()
                .request::<RotationRequest>()
                .response::<RotationPreview>()
                .response_header("cache-control", "Certificate previews are not cached")
                .error_response(
                    StatusCode::CONFLICT,
                    "Rotation is unavailable for the saved certificate",
                )
                .error_response(
                    StatusCode::PRECONDITION_FAILED,
                    "The saved configuration differs from the inspected revision",
                ),
            move |Path(key): Path<String>, ApiJson(request): ApiJson<RotationRequest>| async move {
                let signing_key = signing_key.ok_or_else(unavailable)?;
                let preview =
                    with_config(preview_store, preview_workers, move |store, raw, config| {
                        preview(store, &signing_key, raw, config, &key, request)
                    })
                    .await?;
                Ok::<_, ApiError>((response_headers(false), preview))
            },
        )
        .modeled_upload_route(
            Method::PUT,
            ROUTE,
            "Stage uploaded certificate PEM against an observed rotation revision",
            MAX_ROTATION_BODY_BYTES,
            RouteModels::default()
                .request::<RotationRequest>()
                .response::<RotationResult>()
                .response_header(
                    "x-ferrumgate-activation",
                    "Reload or restart after a saved change",
                )
                .error_response(
                    StatusCode::CONFLICT,
                    "Rotation is unavailable for the saved certificate",
                )
                .error_response(
                    StatusCode::PRECONDITION_FAILED,
                    "The saved configuration or submitted PEM differs from the inspected candidate",
                ),
            move |Path(key): Path<String>, ApiJson(request): ApiJson<RotationRequest>| async move {
                let signing_key = signing_key.ok_or_else(unavailable)?;
                let Json(changed) = with_config(store, workers, move |store, raw, config| {
                    stage(store, &signing_key, raw, config, &key, request)
                })
                .await?;
                Ok::<_, ApiError>((response_headers(changed), Json(RotationResult { ok: true })))
            },
        )
}

fn response_headers(changed: bool) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if changed {
        headers.insert(
            "x-ferrumgate-activation",
            HeaderValue::from_static("reload-or-restart"),
        );
    }
    headers
}

fn unavailable() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "certificate rotation is temporarily unavailable",
    )
}

fn store_error() -> ApiError {
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "could not read certificate configuration",
    )
}

fn rotation_revision(key: &[u8; 32], raw: &[u8], entry_key: &str) -> SimpleHmac<Sha256> {
    preview_mac(
        REVISION_DOMAIN,
        key,
        Some(raw),
        true,
        &[entry_key.to_owned()],
    )
}

fn candidate_receipt(
    signing_key: &[u8; 32],
    raw: &[u8],
    entry_key: &str,
    request: &RotationRequest,
) -> SimpleHmac<Sha256> {
    let mut mac = preview_mac(
        PREVIEW_DOMAIN,
        signing_key,
        Some(raw),
        true,
        &[entry_key.to_owned()],
    );
    for pem in [&request.cert_pem, &request.key_pem, &request.issuer_pem] {
        mac.update(&(pem.len() as u64).to_be_bytes());
        mac.update(pem.as_bytes());
    }
    mac
}

fn verify_tag(
    mac: SimpleHmac<Sha256>,
    value: &str,
    malformed: &'static str,
    stale: &'static str,
) -> Result<(), ApiError> {
    let mut tag = [0; 32];
    if value.len() != 43
        || BASE64URL_NOPAD
            .decode_mut(value.as_bytes(), &mut tag)
            .is_err()
    {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, malformed));
    }
    mac.verify_slice(&tag)
        .map_err(|_| ApiError::new(StatusCode::PRECONDITION_FAILED, stale))
}

fn require_no_pending(store: &ConfigStore) -> Result<(), ApiError> {
    if fg_config::confirm::read_status(store.dir())
        .map_err(|_| store_error())?
        .is_some_and(|pending| pending.modules().any(|module| module == CONFIG))
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "certificate configuration has a pending change",
        ));
    }
    Ok(())
}

fn require_current(store: &ConfigStore, raw: &[u8]) -> Result<(), ApiError> {
    if store
        .raw_matches(CONFIG, Some(raw))
        .map_err(|_| store_error())?
    {
        Ok(())
    } else {
        Err(ApiError::new(
            StatusCode::CONFLICT,
            "certificate configuration changed; read it and retry",
        ))
    }
}

fn expiry(info: &CertInfo) -> Option<i64> {
    info.not_after
        .and_then(|value| value.duration_since(SystemTime::UNIX_EPOCH).ok())
        .and_then(|duration| i64::try_from(duration.as_secs()).ok())
}

fn inspect(
    signing_key: &[u8; 32],
    raw: Option<&[u8]>,
    config: FileConfig,
    key: String,
) -> Result<SavedUpload, ApiError> {
    let cert = &config.certs[upload_entry_index(&config, &key)?];
    let raw = raw.ok_or_else(store_error)?;
    let info = if cert.cert_pem.len() <= MAX_PEM_BYTES {
        CertInfo::parse(&cert.cert_pem).ok()
    } else {
        None
    };
    let not_after_unix = info.as_ref().and_then(expiry);
    let revision = BASE64URL_NOPAD.encode(
        &rotation_revision(signing_key, raw, &key)
            .finalize()
            .into_bytes(),
    );
    Ok(SavedUpload {
        key,
        enabled: cert.enable,
        fingerprint: info.map(|info| info.fingerprint),
        not_after_unix,
        revision,
    })
}

fn preview(
    store: &ConfigStore,
    signing_key: &[u8; 32],
    raw: Option<&[u8]>,
    mut config: FileConfig,
    key: &str,
    request: RotationRequest,
) -> Result<RotationPreview, ApiError> {
    let (index, raw) = observed_upload(signing_key, raw, &config, key, &request)?;
    require_no_pending(store)?;
    let receipt = BASE64URL_NOPAD.encode(
        &candidate_receipt(signing_key, raw, key, &request)
            .finalize()
            .into_bytes(),
    );
    let info = validate_candidate(&mut config.certs[index], config.settings.enable, request)?;
    require_current(store, raw)?;
    let not_after_unix = expiry(&info);
    let name_count = info.dns_names.len() + info.ip_addresses.len();
    let names = info
        .dns_names
        .into_iter()
        .filter(|name| !name.is_empty() && name.len() <= 253 && !name.chars().any(char::is_control))
        .chain(info.ip_addresses.into_iter().map(|ip| ip.to_string()))
        .take(MAX_PREVIEW_NAMES)
        .collect();
    Ok(RotationPreview {
        fingerprint: info.fingerprint,
        not_after_unix,
        names,
        name_count,
        receipt,
    })
}

fn observed_upload<'a>(
    signing_key: &[u8; 32],
    raw: Option<&'a [u8]>,
    config: &FileConfig,
    key: &str,
    request: &RotationRequest,
) -> Result<(usize, &'a [u8]), ApiError> {
    let index = upload_entry_index(config, key)?;
    let raw = raw.ok_or_else(store_error)?;
    verify_tag(
        rotation_revision(signing_key, raw, key),
        &request.revision,
        "invalid uploaded certificate rotation revision",
        "certificate configuration changed since inspection",
    )?;
    if let Some(receipt) = &request.preview_receipt {
        verify_tag(
            candidate_receipt(signing_key, raw, key, request),
            receipt,
            "invalid uploaded certificate preview receipt",
            "certificate materials changed since preview",
        )?;
    }
    Ok((index, raw))
}

fn stage(
    store: &ConfigStore,
    signing_key: &[u8; 32],
    raw: Option<&[u8]>,
    mut config: FileConfig,
    key: &str,
    request: RotationRequest,
) -> Result<bool, ApiError> {
    let (index, raw) = observed_upload(signing_key, raw, &config, key, &request)?;
    let _transaction =
        fg_config::confirm::lock_for_restore(store.dir()).map_err(|_| unavailable())?;
    require_no_pending(store)?;
    let cert = &mut config.certs[index];
    if cert.cert_pem == request.cert_pem
        && cert.key_pem == request.key_pem
        && cert.issuer_pem == request.issuer_pem
    {
        require_current(store, raw)?;
        return Ok(false);
    }
    validate_candidate(cert, config.settings.enable, request)?;

    // Retain the rest of the observed document, including absent default fields.
    let mut document: Value = serde_json::from_slice(raw).map_err(|_| store_error())?;
    let entry = document
        .get_mut("certs")
        .and_then(Value::as_array_mut)
        .and_then(|certs| certs.get_mut(index))
        .and_then(Value::as_object_mut)
        .ok_or_else(store_error)?;
    entry.insert("certPem".into(), std::mem::take(&mut cert.cert_pem).into());
    entry.insert("keyPem".into(), std::mem::take(&mut cert.key_pem).into());
    entry.insert(
        "issuerPem".into(),
        std::mem::take(&mut cert.issuer_pem).into(),
    );
    save_config(store, Some(raw), &document)?;
    Ok(true)
}

fn validate_candidate(
    cert: &mut Cert,
    automatic_renewal: bool,
    request: RotationRequest,
) -> Result<CertInfo, ApiError> {
    if !cert.deploys.is_empty() || (cert.enable && automatic_renewal) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "rotation requires no deployment targets and disabled automatic renewal for an enabled certificate",
        ));
    }
    let previous_pem = std::mem::replace(&mut cert.cert_pem, request.cert_pem);
    cert.key_pem = request.key_pem;
    cert.issuer_pem = request.issuer_pem;
    validate_upload_material(cert)?;
    let candidate = CertInfo::parse(&cert.cert_pem).map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid candidate leaf certificate",
        )
    })?;
    if cert.enable
        && (previous_pem.len() > MAX_PEM_BYTES
            || !CertInfo::parse(&previous_pem)
                .is_ok_and(|current| same_dns_and_ip_sans(&current, &candidate)))
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "rotation must preserve the enabled certificate's DNS and IP names",
        ));
    }

    Ok(candidate)
}

fn same_dns_and_ip_sans(before: &CertInfo, after: &CertInfo) -> bool {
    let dns = |info: &CertInfo| {
        info.dns_names
            .iter()
            .map(|name| name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase())
            .collect::<BTreeSet<_>>()
    };
    dns(before) == dns(after)
        && before.ip_addresses.iter().collect::<BTreeSet<_>>()
            == after.ip_addresses.iter().collect::<BTreeSet<_>>()
}
