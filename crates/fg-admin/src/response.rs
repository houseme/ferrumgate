use std::{io::Write, sync::Arc, time::Duration};

use axum::{
    body::{Body, Bytes, HttpBody, to_bytes},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use flate2::{Compression, write::GzEncoder};
use tokio::sync::Semaphore;

use crate::{ApiError, localize::Localized, redact::redact};

pub(super) const MAX_TRANSFORMS: usize = 4;
const MAX_RESPONSE: usize = 8 << 20;
const GZIP_MINIMUM: usize = 1024;

/// A gzip variant of a fixed JSON body generated from immutable route metadata.
#[derive(Clone)]
pub(super) struct PreparedGzip(Bytes);

impl PreparedGzip {
    pub(super) fn new(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_RESPONSE {
            return None;
        }
        compress_gzip(bytes).map(Self)
    }
}

pub(super) async fn transform(
    response: Response,
    restricted: bool,
    gzip: bool,
    budget: Arc<Semaphore>,
    localized: Option<Localized>,
) -> Response {
    let status = response.status();
    if status.is_informational()
        || matches!(
            status,
            StatusCode::NO_CONTENT | StatusCode::RESET_CONTENT | StatusCode::NOT_MODIFIED
        )
    {
        return response;
    }
    let (mut parts, body) = response.into_parts();
    let size = body.size_hint().exact();
    let headers = &mut parts.headers;
    let encoded = headers
        .get_all(header::CONTENT_ENCODING)
        .iter()
        .any(|encoding| !encoding.as_bytes().eq_ignore_ascii_case(b"identity"));
    let partial =
        status == StatusCode::PARTIAL_CONTENT || headers.contains_key(header::CONTENT_RANGE);
    let mut content_types = headers.get_all(header::CONTENT_TYPE).iter();
    let json = content_types.next().is_some_and(is_json) && content_types.next().is_none();
    if restricted
        && (((!json || encoded || partial) && size != Some(0))
            || size.is_some_and(|size| size > MAX_RESPONSE as u64))
    {
        return unsafe_response();
    }
    if size == Some(0) {
        if restricted {
            invalidate_body_headers(headers);
        }
        return Response::from_parts(parts, body);
    }
    let compressible = json
        && !encoded
        && !partial
        && (restricted
            || size
                .is_some_and(|size| (GZIP_MINIMUM as u64..=MAX_RESPONSE as u64).contains(&size)));
    if compressible {
        add_vary(headers, "Accept-Encoding");
    }
    let gzip = gzip && compressible;
    let localized = localized.filter(|_| {
        json && !encoded
            && !partial
            && (restricted || size.is_some_and(|size| size <= MAX_RESPONSE as u64))
    });
    if localized.is_some() {
        add_vary(headers, "Accept-Language");
    }
    let translate = localized.as_ref().is_some_and(Localized::translates);
    if !restricted && !gzip && !translate {
        return Response::from_parts(parts, body);
    }

    // Prepared bytes already have the negotiated representation. Serving
    // them requires neither a transform worker nor a blocking task.
    if gzip
        && !restricted
        && !translate
        && let Some(PreparedGzip(bytes)) = parts.extensions.remove::<PreparedGzip>()
    {
        replace_body_headers(headers, bytes.len(), true);
        return Response::from_parts(parts, Body::from(bytes));
    }

    let Ok(permit) = budget.try_acquire_owned() else {
        return if restricted {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "response redaction is busy",
            )
            .into_response()
        } else {
            Response::from_parts(parts, body)
        };
    };
    let Ok(Ok(bytes)) =
        tokio::time::timeout(Duration::from_secs(15), to_bytes(body, MAX_RESPONSE)).await
    else {
        return unsafe_response();
    };
    let task = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let mut bytes = bytes;
        let mut language = None;
        if restricted || translate {
            match serde_json::from_slice(&bytes) {
                Ok(mut value) => {
                    let translated = translate
                        && localized
                            .as_ref()
                            .is_some_and(|locale| locale.translate(&mut value));
                    if restricted {
                        redact(&mut value);
                    }
                    if restricted || translated {
                        let rewritten = serde_json::to_vec(&value).ok()?;
                        if rewritten.len() <= MAX_RESPONSE {
                            bytes = Bytes::from(rewritten);
                            if translated {
                                language = localized.as_ref().map(Localized::header);
                            }
                        } else if restricted {
                            return None;
                        }
                    }
                }
                Err(_) if restricted => return None,
                Err(_) => {}
            }
        }
        if gzip && let Some(compressed) = compress_gzip(&bytes) {
            return Some((compressed, true, language));
        }
        Some((bytes, false, language))
    });
    let Ok(Some((bytes, compressed, language))) = task.await else {
        return unsafe_response();
    };
    if restricted || compressed || language.is_some() {
        replace_body_headers(headers, bytes.len(), compressed);
    }
    if let Some(language) = language {
        headers.insert(header::CONTENT_LANGUAGE, language);
    }
    Response::from_parts(parts, Body::from(bytes))
}

fn compress_gzip(bytes: &[u8]) -> Option<Bytes> {
    if bytes.len() < GZIP_MINIMUM {
        return None;
    }
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(bytes).ok()?;
    let compressed = encoder.finish().ok()?;
    (compressed.len() < bytes.len()).then(|| Bytes::from(compressed))
}

fn replace_body_headers(headers: &mut HeaderMap, size: usize, compressed: bool) {
    invalidate_body_headers(headers);
    headers.remove(header::CONTENT_ENCODING);
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(size));
    if compressed {
        headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    }
}

fn unsafe_response() -> Response {
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "could not safely process response",
    )
    .into_response()
}

fn is_json(value: &HeaderValue) -> bool {
    let Some(value) = value.to_str().ok().and_then(|text| text.split(';').next()) else {
        return false;
    };
    let Some((category, subtype)) = value.trim().split_once('/') else {
        return false;
    };
    category.eq_ignore_ascii_case("application")
        && (subtype.eq_ignore_ascii_case("json")
            || subtype
                .rsplit_once('+')
                .is_some_and(|(_, suffix)| suffix.eq_ignore_ascii_case("json")))
}

fn invalidate_body_headers(headers: &mut HeaderMap) {
    for field in [
        header::CONTENT_LENGTH,
        header::ETAG,
        header::TRANSFER_ENCODING,
        header::TRAILER,
    ] {
        headers.remove(field);
    }
    for field in ["content-md5", "content-digest", "repr-digest", "digest"] {
        headers.remove(field);
    }
}

fn add_vary(headers: &mut HeaderMap, field: &'static str) {
    if !headers
        .get_all(header::VARY)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|name| name.trim() == "*" || name.trim().eq_ignore_ascii_case(field))
    {
        headers.append(header::VARY, HeaderValue::from_static(field));
    }
}

pub(super) fn accepts_gzip(headers: &HeaderMap) -> bool {
    let mut gzip = None;
    let mut wildcard = None;
    for item in headers
        .get_all(header::ACCEPT_ENCODING)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
    {
        let mut parts = item.split(';');
        let coding = parts.next().unwrap_or_default().trim();
        let selected = if coding.eq_ignore_ascii_case("gzip") {
            &mut gzip
        } else if coding == "*" {
            &mut wildcard
        } else {
            continue;
        };
        let allowed = parts.all(|parameter| {
            parameter.split_once('=').is_some_and(|(name, number)| {
                name.trim().eq_ignore_ascii_case("q")
                    && number
                        .trim()
                        .parse::<f32>()
                        .is_ok_and(|q| q > 0.0 && q <= 1.0)
            })
        });
        *selected = Some(selected.unwrap_or(true) && allowed);
    }
    gzip.or(wildcard).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use super::*;
    use axum::Json;

    #[tokio::test]
    async fn prepared_gzip_reuses_the_buffer_and_keeps_transform_policy() {
        let identity = Bytes::from(
            serde_json::to_vec(&serde_json::json!({
                "padding": "x".repeat(2048), "password": "fixture-secret"
            }))
            .unwrap(),
        );
        let prepared_gzip = PreparedGzip::new(&identity).unwrap();
        let response = || {
            let mut response = (
                [(header::CONTENT_TYPE, "application/json")],
                identity.clone(),
            )
                .into_response();
            response.extensions_mut().insert(prepared_gzip.clone());
            response
        };

        let compressed =
            transform(response(), false, true, Arc::new(Semaphore::new(1)), None).await;
        assert_eq!(compressed.headers()[header::CONTENT_ENCODING], "gzip");
        let bytes = to_bytes(compressed.into_body(), MAX_RESPONSE)
            .await
            .unwrap();
        assert_eq!(bytes, prepared_gzip.0);
        assert_eq!(bytes.as_ptr(), prepared_gzip.0.as_ptr());

        let saturated = Arc::new(Semaphore::new(0));
        let cached = transform(response(), false, true, saturated.clone(), None).await;
        assert_eq!(cached.headers()[header::CONTENT_ENCODING], "gzip");
        assert_eq!(cached.headers()[header::VARY], "Accept-Encoding");
        let bytes = to_bytes(cached.into_body(), MAX_RESPONSE).await.unwrap();
        assert_eq!(bytes.as_ptr(), prepared_gzip.0.as_ptr());
        let denied = transform(response(), true, true, saturated, None).await;
        assert_eq!(denied.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            !to_bytes(denied.into_body(), MAX_RESPONSE)
                .await
                .unwrap()
                .windows(b"fixture-secret".len())
                .any(|part| part == b"fixture-secret")
        );

        let restricted = transform(response(), true, true, Arc::new(Semaphore::new(1)), None).await;
        assert_eq!(restricted.headers()[header::CONTENT_ENCODING], "gzip");
        let bytes = to_bytes(restricted.into_body(), MAX_RESPONSE)
            .await
            .unwrap();
        let mut decoded = Vec::new();
        flate2::read::GzDecoder::new(bytes.as_ref())
            .read_to_end(&mut decoded)
            .unwrap();
        let redacted = serde_json::from_slice::<serde_json::Value>(&decoded).unwrap();
        assert_eq!(redacted["password"], crate::SECRET_MASK);
    }

    #[tokio::test]
    async fn saturation_rejects_unredacted_data_and_allows_identity_compression_fallback() {
        let budget = Arc::new(Semaphore::new(0));
        let payload = serde_json::json!({"secret":"fixture-secret", "padding":"x".repeat(2048)});
        let denied = transform(
            Json(&payload).into_response(),
            true,
            true,
            budget.clone(),
            None,
        )
        .await;
        assert_eq!(denied.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = to_bytes(denied.into_body(), MAX_RESPONSE).await.unwrap();
        assert!(
            !std::str::from_utf8(&bytes)
                .unwrap()
                .contains("fixture-secret")
        );

        let original = transform(Json(&payload).into_response(), false, true, budget, None).await;
        assert_eq!(original.status(), StatusCode::OK);
        assert!(!original.headers().contains_key(header::CONTENT_ENCODING));
        let bytes = to_bytes(original.into_body(), MAX_RESPONSE).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
            payload
        );
    }
}
