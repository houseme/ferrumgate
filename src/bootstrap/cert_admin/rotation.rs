use std::{collections::BTreeSet, sync::Arc, time::SystemTime};

use axum::{
    Json,
    extract::Path,
    http::{HeaderMap, HeaderValue, Method, StatusCode, header::CACHE_CONTROL},
};
use data_encoding::BASE64URL_NOPAD;
use fg_admin::{ApiError, ApiJson, ApiRouter, RouteModels};
use fg_config::ConfigStore;
use fg_gateway::certs::{info::CertInfo, model::FileConfig};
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
const REVISION_DOMAIN: &[u8] = b"ferrumgate:ssl-upload-rotation:v1\0";
const MAX_ROTATION_BODY_BYTES: u64 = 4 * 1024 * 1024;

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
                    "The saved configuration differs from the inspected revision",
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
    let not_after_unix = info
        .as_ref()
        .and_then(|info| info.not_after)
        .and_then(|value| value.duration_since(SystemTime::UNIX_EPOCH).ok())
        .and_then(|duration| i64::try_from(duration.as_secs()).ok());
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

fn stage(
    store: &ConfigStore,
    signing_key: &[u8; 32],
    raw: Option<&[u8]>,
    mut config: FileConfig,
    key: &str,
    request: RotationRequest,
) -> Result<bool, ApiError> {
    let index = upload_entry_index(&config, key)?;
    let raw = raw.ok_or_else(store_error)?;
    let mut tag = [0; 32];
    if request.revision.len() != 43
        || BASE64URL_NOPAD
            .decode_mut(request.revision.as_bytes(), &mut tag)
            .is_err()
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid uploaded certificate rotation revision",
        ));
    }
    rotation_revision(signing_key, raw, key)
        .verify_slice(&tag)
        .map_err(|_| {
            ApiError::new(
                StatusCode::PRECONDITION_FAILED,
                "certificate configuration changed since inspection",
            )
        })?;
    let _transaction =
        fg_config::confirm::lock_for_restore(store.dir()).map_err(|_| unavailable())?;
    if fg_config::confirm::read_status(store.dir())
        .map_err(|_| store_error())?
        .is_some_and(|pending| pending.modules().any(|module| module == CONFIG))
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "certificate configuration has a pending change",
        ));
    }
    let cert = &mut config.certs[index];
    if cert.cert_pem == request.cert_pem
        && cert.key_pem == request.key_pem
        && cert.issuer_pem == request.issuer_pem
    {
        return if store
            .raw_matches(CONFIG, Some(raw))
            .map_err(|_| store_error())?
        {
            Ok(false)
        } else {
            Err(ApiError::new(
                StatusCode::CONFLICT,
                "certificate configuration changed; read it and retry",
            ))
        };
    }
    if !cert.deploys.is_empty() || (cert.enable && config.settings.enable) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "rotation requires no deployment targets and disabled automatic renewal for an enabled certificate",
        ));
    }
    let previous_pem = std::mem::replace(&mut cert.cert_pem, request.cert_pem);
    cert.key_pem = request.key_pem;
    cert.issuer_pem = request.issuer_pem;
    validate_upload_material(cert)?;
    if cert.enable
        && (previous_pem.len() > MAX_PEM_BYTES
            || !same_dns_and_ip_sans(&previous_pem, &cert.cert_pem))
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "rotation must preserve the enabled certificate's DNS and IP names",
        ));
    }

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

fn same_dns_and_ip_sans(before: &str, after: &str) -> bool {
    let (Ok(before), Ok(after)) = (CertInfo::parse(before), CertInfo::parse(after)) else {
        return false;
    };
    let dns = |info: &CertInfo| {
        info.dns_names
            .iter()
            .map(|name| name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase())
            .collect::<BTreeSet<_>>()
    };
    dns(&before) == dns(&after)
        && before.ip_addresses.into_iter().collect::<BTreeSet<_>>()
            == after.ip_addresses.into_iter().collect::<BTreeSet<_>>()
}
