use std::{collections::HashMap, io::Read, sync::Arc};

use anyhow::{Result, ensure};
use axum::{
    body::{Body, Bytes},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use data_encoding::HEXLOWER;
use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};

use crate::{ApiError, response::accepts_gzip};

#[cfg(unix)]
mod directory;

const MAX_ASSET: usize = 16 << 20;
const MAX_BUNDLE: usize = 64 << 20;

pub struct Asset {
    pub path: &'static str,
    pub content_type: &'static str,
    pub identity: Option<Bytes>,
    pub gzip: Option<Bytes>,
    /// Only set for content-addressed build artifacts.
    pub immutable: bool,
}

#[derive(Clone)]
pub struct AdminAssets(Arc<Bundle>);

struct Bundle {
    index: Representation,
    gateway_index: Option<Representation>,
    assets: HashMap<Box<str>, Representation>,
    allow_wasm: bool,
    _published: Option<Arc<std::path::Path>>,
}

struct Representation {
    content_type: HeaderValue,
    identity: AssetBytes,
    gzip: Option<AssetBytes>,
    cache: HeaderValue,
}

struct AssetBytes {
    bytes: Bytes,
    etag: HeaderValue,
}

impl AssetBytes {
    fn new(bytes: Bytes, coding: &str) -> Self {
        let hash = HEXLOWER.encode(&Sha256::digest(&bytes));
        let etag = format!("\"{coding}-{hash}\"")
            .parse()
            .expect("ASCII entity tag");
        Self { bytes, etag }
    }
}

#[derive(Clone, Copy)]
pub(super) struct StaticResponse;

/// The index was already rendered for the trusted gateway prefix.
#[derive(Clone, Copy)]
pub(super) struct GatewayIndex;

/// An empty response whose length is intentionally unspecified. Axum otherwise
/// inserts Content-Length: 0 based on the exact size of Body::empty().
struct NotModifiedBody;

impl http_body::Body for NotModifiedBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        std::task::Poll::Ready(None)
    }

    fn is_end_stream(&self) -> bool {
        true
    }
}

fn index_representation(index: &str, prefix: &str) -> Result<Representation> {
    let prefix = normalized_prefix(prefix)?;
    ensure!(index.len() <= MAX_ASSET, "management index exceeds 16 MiB");
    ensure!(
        index.contains("<head>"),
        "management index must contain a head element"
    );
    ensure!(
        !index.to_ascii_lowercase().contains("<base"),
        "management index base URL is set by the server"
    );
    let index =
        Bytes::from(index.replacen("<head>", &format!("<head><base href=\"{prefix}/\">"), 1));
    ensure!(
        index.len() <= MAX_ASSET,
        "rendered management index exceeds 16 MiB"
    );
    Ok(Representation {
        content_type: HeaderValue::from_static("text/html; charset=utf-8"),
        identity: AssetBytes::new(index, "identity"),
        gzip: None,
        cache: HeaderValue::from_static("no-cache"),
    })
}

impl AdminAssets {
    /// The prefix is the externally visible base URL. The gateway strips it before routing.
    pub fn new(index: &str, prefix: &str, assets: impl IntoIterator<Item = Asset>) -> Result<Self> {
        let index = index_representation(index, prefix)?;
        let mut size = index.identity.bytes.len();
        let mut representations = HashMap::new();
        for asset in assets {
            ensure!(
                valid_path(asset.path)
                    && asset.path != "/"
                    && asset.path != "/index.html"
                    && asset.path != "/api"
                    && !asset.path.starts_with("/api/")
                    && !asset.path.ends_with(".gz"),
                "invalid management asset path"
            );
            ensure!(
                asset
                    .identity
                    .as_ref()
                    .is_none_or(|bytes| bytes.len() <= MAX_ASSET)
                    && asset
                        .gzip
                        .as_ref()
                        .is_none_or(|bytes| bytes.len() <= MAX_ASSET),
                "management asset exceeds 16 MiB"
            );
            ensure!(representations.len() < 1024, "too many management assets");
            ensure!(
                !asset.immutable || asset.path.starts_with("/assets/"),
                "immutable assets must use the build asset namespace"
            );
            let identity = match asset.identity {
                Some(file) => file,
                None => {
                    let file = asset.gzip.as_ref().ok_or_else(|| {
                        anyhow::anyhow!("management asset is missing its representations")
                    })?;
                    let mut bytes = Vec::new();
                    GzDecoder::new(file.as_ref())
                        .take((MAX_ASSET + 1) as u64)
                        .read_to_end(&mut bytes)?;
                    ensure!(
                        bytes.len() <= MAX_ASSET,
                        "decoded management asset exceeds 16 MiB"
                    );
                    Bytes::from(bytes)
                }
            };
            size += identity.len() + asset.gzip.as_ref().map_or(0, Bytes::len);
            ensure!(size <= MAX_BUNDLE, "management asset bundle exceeds 64 MiB");
            ensure!(
                representations
                    .insert(
                        asset.path.into(),
                        Representation {
                            content_type: HeaderValue::from_str(asset.content_type)?,
                            identity: AssetBytes::new(identity, "identity"),
                            gzip: asset.gzip.map(|bytes| AssetBytes::new(bytes, "gzip")),
                            cache: HeaderValue::from_static(if asset.immutable {
                                "public, max-age=31536000, immutable"
                            } else {
                                "no-cache"
                            }),
                        }
                    )
                    .is_none(),
                "duplicate management asset path"
            );
        }
        Ok(Self(Arc::new(Bundle {
            index,
            gateway_index: None,
            assets: representations,
            allow_wasm: false,
            _published: None,
        })))
    }

    /// Unix directory loading uses anchored, no-follow file opens.
    #[cfg(not(unix))]
    pub fn from_directory(
        _: &std::path::Path,
        _: &std::path::Path,
        _: &str,
        _: Option<&str>,
    ) -> Result<Self> {
        anyhow::bail!("management asset directory loading requires Unix")
    }

    pub(super) fn serve(
        &self,
        path: &str,
        method: &Method,
        headers: &HeaderMap,
        via_gateway: bool,
    ) -> Response {
        if !matches!(*method, Method::GET | Method::HEAD) {
            let mut response =
                ApiError::new(StatusCode::METHOD_NOT_ALLOWED, "method not allowed").into_response();
            response
                .headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
            return response;
        }
        if !valid_path(path) {
            return ApiError::new(StatusCode::NOT_FOUND, "asset not found").into_response();
        }
        let gateway_index = if via_gateway {
            self.0.gateway_index.as_ref()
        } else {
            None
        };
        let (representation, page) = if let Some(asset) = self.0.assets.get(path) {
            (asset, false)
        } else if path == "/"
            || path == "/index.html"
            || (!path.starts_with("/assets/")
                && path
                    .rsplit('/')
                    .next()
                    .is_some_and(|segment| !segment.contains('.')))
        {
            (gateway_index.unwrap_or(&self.0.index), true)
        } else {
            return ApiError::new(StatusCode::NOT_FOUND, "asset not found").into_response();
        };
        // The compatibility gateway can rewrite an embedded index after routing.
        let stable = !page || !via_gateway || gateway_index.is_some();
        let mut response = representation.respond(method, headers, stable);
        if page {
            let policy = if self.0.allow_wasm {
                "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'"
            } else {
                "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'"
            };
            response.headers_mut().insert(
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(policy),
            );
            if gateway_index.is_some() {
                response.extensions_mut().insert(GatewayIndex);
            }
        }
        response
    }
}

impl Representation {
    fn respond(&self, method: &Method, request: &HeaderMap, stable: bool) -> Response {
        let mut status = StatusCode::OK;
        let mut content_range = None;
        let range = request.get(header::RANGE);
        let compressed = self
            .gzip
            .as_ref()
            .filter(|_| range.is_none() && accepts_gzip(request));
        let selected = compressed.unwrap_or(&self.identity);
        let bytes = if stable && matches_entity_tag(request, &selected.etag) {
            status = StatusCode::NOT_MODIFIED;
            Bytes::new()
        } else if *method == Method::GET
            && let Some(range) = range
            && {
                let mut validators = request.get_all(header::IF_RANGE).iter();
                validators.next().is_none_or(|validator| {
                    stable && validator == self.identity.etag && validators.next().is_none()
                })
            }
        {
            match byte_range(range, self.identity.bytes.len()) {
                Some((start, end)) => {
                    status = StatusCode::PARTIAL_CONTENT;
                    content_range =
                        Some(format!("bytes {start}-{end}/{}", self.identity.bytes.len()));
                    self.identity.bytes.slice(start..=end)
                }
                None => {
                    status = StatusCode::RANGE_NOT_SATISFIABLE;
                    content_range = Some(format!("bytes */{}", self.identity.bytes.len()));
                    Bytes::new()
                }
            }
        } else {
            selected.bytes.clone()
        };
        let length = bytes.len();
        let mut response = Response::new(if *method == Method::HEAD {
            Body::empty()
        } else if status == StatusCode::NOT_MODIFIED {
            Body::new(NotModifiedBody)
        } else {
            Body::from(bytes)
        });
        *response.status_mut() = status;
        response.extensions_mut().insert(StaticResponse);
        let headers = response.headers_mut();
        if status != StatusCode::NOT_MODIFIED {
            headers.insert(header::CONTENT_TYPE, self.content_type.clone());
            headers.insert(header::CONTENT_LENGTH, length.into());
            headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
            if compressed.is_some() {
                headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
            }
        } else if *method == Method::HEAD {
            // Axum strips HEAD bodies. Keep a later router from inserting a zero length.
            headers.insert(header::CONTENT_LENGTH, selected.bytes.len().into());
        }
        let cacheable = status.is_success() || status == StatusCode::NOT_MODIFIED;
        headers.insert(
            header::CACHE_CONTROL,
            if cacheable {
                self.cache.clone()
            } else {
                HeaderValue::from_static("no-store")
            },
        );
        if cacheable && stable {
            headers.insert(header::ETAG, selected.etag.clone());
        }
        if self.gzip.is_some() {
            headers.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
        }
        if let Some(range) = content_range {
            headers.insert(header::CONTENT_RANGE, range.parse().expect("numeric range"));
        }
        response
    }
}

fn matches_entity_tag(request: &HeaderMap, etag: &HeaderValue) -> bool {
    request
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .any(|value| weak_etag_matches(value.as_bytes(), etag.as_bytes()))
}

fn weak_etag_matches(value: &[u8], etag: &[u8]) -> bool {
    let mut remaining = value.trim_ascii();
    if remaining == b"*" {
        return true;
    }
    let mut matched = false;
    while !remaining.is_empty() {
        if let Some(rest) = remaining.strip_prefix(b",") {
            remaining = rest.trim_ascii_start();
            continue;
        }
        let tag = remaining.strip_prefix(b"W/").unwrap_or(remaining);
        let Some(opaque) = tag.strip_prefix(b"\"") else {
            return false;
        };
        // A quoted opaque tag may itself contain commas.
        let Some(end) = opaque.iter().position(|&byte| byte == b'"') else {
            return false;
        };
        let suffix = opaque[end + 1..].trim_ascii_start();
        if !suffix.is_empty() && !suffix.starts_with(b",") {
            return false;
        }
        matched |= &tag[..end + 2] == etag;
        remaining = suffix;
    }
    matched
}

pub(super) fn normalized_prefix(prefix: &str) -> Result<&str> {
    let prefix = prefix.strip_suffix('/').unwrap_or(prefix);
    ensure!(
        prefix.len() <= 1024 && (prefix.is_empty() || (valid_path(prefix) && prefix != "/")),
        "invalid management interface prefix"
    );
    Ok(prefix)
}

fn valid_path(path: &str) -> bool {
    if path == "/" {
        return true;
    }
    path.strip_prefix('/').is_some_and(|path| {
        path.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        })
    })
}

fn byte_range(value: &HeaderValue, length: usize) -> Option<(usize, usize)> {
    let final_byte = length.checked_sub(1)?;
    let (start, end) = value
        .to_str()
        .ok()?
        .strip_prefix("bytes=")?
        .split_once('-')?;
    if start.is_empty() {
        let count = end.parse::<usize>().ok()?;
        return (count != 0).then_some((length.saturating_sub(count), final_byte));
    }
    let start = start.parse::<usize>().ok()?;
    let end = if end.is_empty() {
        final_byte
    } else {
        end.parse::<usize>().ok()?.min(final_byte)
    };
    (start <= end).then_some((start, end))
}
