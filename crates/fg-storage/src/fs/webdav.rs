//! Pure-Rust WebDAV client backend (`reqwest` + Basic auth + `skipVerify`, WP-67).
//!
//! Supports `PROPFIND` (Depth 0 & Depth 1 XML multistatus parsing), streaming `GET`
//! (with `Range`), streaming `PUT`, `MKCOL`, `MOVE`, and `DELETE`.

use std::{
    collections::HashSet,
    io,
    ops::Range,
    pin::Pin,
    task::{Context, Poll},
    time::{Duration, SystemTime},
};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use hyper::{
    Method, StatusCode,
    body::{Body, Bytes, Frame},
    header::{
        ACCEPT_ENCODING, AUTHORIZATION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE,
        CONTENT_TYPE, ETAG, HeaderValue, IF_MATCH, RANGE,
    },
};
use percent_encoding::{AsciiSet, CONTROLS, percent_decode_str, utf8_percent_encode};
use sha2::{Digest, Sha256};
use time::{
    OffsetDateTime, UtcOffset,
    format_description::well_known::{Rfc2822, Rfc3339},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    sync::mpsc,
};
use url::Url;

use crate::{
    fs::{
        BoxFuture, ByteRange, ChannelAsyncReader, FileEntry, FsError, ReadStream, StorageFs,
        guess_mime, join_segments, normalize_rel_path,
    },
    model::{Mount, limits},
    validate,
};

/// RFC 3986 path segment percent-encoding set for WebDAV request URLs.
const PATH_SEG_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'`')
    .add(b'{')
    .add(b'}');

const PROPFIND_BODY: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<D:propfind xmlns:D="DAV:">
  <D:prop>
    <D:resourcetype/>
    <D:getcontentlength/>
    <D:getlastmodified/>
    <D:getcontenttype/>
  </D:prop>
</D:propfind>"#;

const CHECK_BODY_LIMIT: usize = 64 * 1024;
const CHECK_CA_LIMIT: usize = 16 * 1024;
pub(crate) const DOWNLOAD_BODY_LIMIT: usize = 1024 * 1024;
pub(crate) const STREAM_FILE_LIMIT: u64 = 1024 * 1024 * 1024;
pub(crate) const MANAGED_COLLECTION_DEPTH: usize = 8;
const MANAGED_LIST_LIMIT: usize = 256;
const MANAGED_MEMBER_NAME_LIMIT: usize = 255;
const MANAGED_LIST_BODY: &str = r#"<D:propfind xmlns:D="DAV:"><D:prop><D:resourcetype/><D:getcontentlength/></D:prop></D:propfind>"#;
const MANAGED_FILE_DOWNLOAD_BODY: &str = r#"<D:propfind xmlns:D="DAV:"><D:prop><D:resourcetype/><D:getcontentlength/><D:getlastmodified/><D:getetag/></D:prop></D:propfind>"#;

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ManagedDavEntry {
    name: String,
    is_dir: bool,
    size: Option<u64>,
}

#[derive(serde::Serialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ManagedDavFile {
    name: String,
    is_dir: bool,
    size: Option<u64>,
    /// Last-modified timestamp reported by the server, in UTC RFC 3339.
    modified: Option<String>,
    /// Opaque strong file version usable for a conditional streaming download.
    #[serde(skip_serializing_if = "Option::is_none")]
    revision: Option<String>,
}

pub(crate) struct ManagedDavRange {
    pub bytes: Vec<u8>,
    pub content_range: String,
    pub revision: String,
}

pub(crate) struct ManagedDavStream {
    pub response: reqwest::Response,
    pub length: u64,
    pub content_range: Option<String>,
    pub revision: String,
}

enum ManagedDavTarget<'a> {
    Collection(&'a [String]),
    File {
        ancestors: &'a [String],
        name: &'a str,
    },
}

/// Checks the one configured HTTPS collection without opening a general remote filesystem.
pub(crate) async fn check_managed_root(mount: &Mount) -> Result<(), FsError> {
    let (client, target) = managed_endpoint(mount, ManagedDavTarget::Collection(&[]))?;
    let xml = managed_propfind(&client, mount, &target, "0", PROPFIND_BODY).await?;
    let collection = extract_first_element(&xml, "multistatus").is_some_and(|multistatus| {
        extract_all_elements(&multistatus, "response")
            .iter()
            .any(|entry| confirms_collection(entry, &target))
    });
    collection.then_some(()).ok_or_else(check_failed)
}

/// Lists direct members of the configured HTTPS root or a bounded descendant collection.
pub(crate) async fn list_managed_collection(
    mount: &Mount,
    collection: &[String],
    max_entries: usize,
) -> Result<Vec<ManagedDavEntry>, FsError> {
    let (client, target) = managed_endpoint(mount, ManagedDavTarget::Collection(collection))?;
    let xml = managed_propfind(&client, mount, &target, "1", MANAGED_LIST_BODY).await?;
    parse_managed_list(&xml, &target, max_entries.min(MANAGED_LIST_LIMIT))
}

/// Reads metadata for one regular file under the configured HTTPS root.
pub(crate) async fn stat_managed_file(
    mount: &Mount,
    ancestors: &[String],
    name: &str,
) -> Result<ManagedDavFile, FsError> {
    let (client, target) = managed_endpoint(mount, ManagedDavTarget::File { ancestors, name })?;
    let xml = managed_propfind(&client, mount, &target, "0", MANAGED_FILE_DOWNLOAD_BODY).await?;
    let (mut file, validator) = parse_managed_file(&xml, &target, name, false)?;
    file.revision = file
        .size
        .zip(validator)
        .map(|(size, etag)| managed_range_revision(mount, &target, &etag, size));
    Ok(file)
}

/// Buffers one verified file so an incomplete or oversized response is never forwarded.
/// When WebDAV provides a strong validator, the read also requires that exact validator.
pub(crate) async fn download_managed_file(
    mount: &Mount,
    ancestors: &[String],
    name: &str,
) -> Result<Vec<u8>, FsError> {
    let (client, target) = managed_endpoint(mount, ManagedDavTarget::File { ancestors, name })?;
    let xml = managed_propfind(&client, mount, &target, "0", MANAGED_FILE_DOWNLOAD_BODY).await?;
    let (metadata, validator) = parse_managed_file(&xml, &target, name, true)?;
    let limit = DOWNLOAD_BODY_LIMIT as u64;
    let too_large = || FsError::TooLarge { limit };
    if metadata.size.is_some_and(|size| size > limit) {
        return Err(too_large());
    }

    let mut request =
        managed_request(&client, mount, Method::GET, target).header(ACCEPT_ENCODING, "identity");
    if let Some(validator) = &validator {
        request = request.header(IF_MATCH, validator.clone());
    }
    read_managed_download(request, validator.as_ref(), metadata.size, None).await
}

/// Reads one bounded byte range of the exact strongly validated WebDAV representation.
pub(crate) async fn download_managed_range(
    mount: &Mount,
    ancestors: &[String],
    name: &str,
    range: &Range<u64>,
    expected_revision: Option<&str>,
) -> Result<ManagedDavRange, FsError> {
    let (client, target) = managed_endpoint(mount, ManagedDavTarget::File { ancestors, name })?;
    let xml = managed_propfind(&client, mount, &target, "0", MANAGED_FILE_DOWNLOAD_BODY).await?;
    let (metadata, validator) = parse_managed_file(&xml, &target, name, true)?;
    let (Some(total_size), Some(validator)) = (metadata.size, validator) else {
        return Err(FsError::Unsupported(
            "WebDAV range reads require a known file size and a strong ETag".into(),
        ));
    };
    let revision = managed_range_revision(mount, &target, &validator, total_size);
    if expected_revision.is_some_and(|expected| expected != revision) {
        return Err(FsError::SourceChanged);
    }
    if range.is_empty() || range.end > total_size {
        return Err(FsError::RangeNotSatisfiable { total_size });
    }
    let start = range.start;
    let last = range.end - 1;
    let length = range.end - start;
    if length > DOWNLOAD_BODY_LIMIT as u64 {
        return Err(FsError::TooLarge {
            limit: DOWNLOAD_BODY_LIMIT as u64,
        });
    }
    let content_range = format!("bytes {start}-{last}/{total_size}");
    let request = managed_request(&client, mount, Method::GET, target)
        .header(ACCEPT_ENCODING, "identity")
        .header(IF_MATCH, validator.clone())
        .header(RANGE, format!("bytes={start}-{last}"));
    let bytes = read_managed_download(
        request,
        Some(&validator),
        Some(length),
        Some(&content_range),
    )
    .await?;
    Ok(ManagedDavRange {
        bytes,
        content_range,
        revision,
    })
}

/// Opens a whole-file or partial body after the server confirms the observed representation.
pub(crate) async fn open_managed_stream(
    mount: &Mount,
    ancestors: &[String],
    name: &str,
    expected_size: u64,
    expected_revision: &str,
    range: Option<&Range<u64>>,
) -> Result<ManagedDavStream, FsError> {
    let (client, target) = managed_endpoint(mount, ManagedDavTarget::File { ancestors, name })?;
    let xml = managed_propfind(&client, mount, &target, "0", MANAGED_FILE_DOWNLOAD_BODY).await?;
    let (metadata, validator) = parse_managed_file(&xml, &target, name, true)?;
    let (Some(size), Some(validator)) = (metadata.size, validator) else {
        return Err(FsError::Unsupported(
            "WebDAV streaming requires a known file size and a strong ETag".into(),
        ));
    };
    if size > STREAM_FILE_LIMIT {
        return Err(FsError::TooLarge {
            limit: STREAM_FILE_LIMIT,
        });
    }
    let revision = managed_range_revision(mount, &target, &validator, size);
    if size != expected_size || expected_revision != revision {
        return Err(FsError::SourceChanged);
    }
    let mut request = managed_request(&client, mount, Method::GET, target)
        .header(ACCEPT_ENCODING, "identity")
        .header(IF_MATCH, validator.clone());
    let (length, content_range) = if let Some(range) = range {
        if range.is_empty() || range.end > size {
            return Err(FsError::RangeNotSatisfiable { total_size: size });
        }
        let start = range.start;
        let last = range.end - 1;
        request = request.header(RANGE, format!("bytes={start}-{last}"));
        (
            range.end - start,
            Some(format!("bytes {start}-{last}/{size}")),
        )
    } else {
        (size, None)
    };
    let response = request.send().await.map_err(|_| download_failed())?;
    if response.status() == StatusCode::PRECONDITION_FAILED {
        return Err(FsError::SourceChanged);
    }
    validate_download_headers(
        &response,
        Some(&validator),
        Some(length),
        content_range.as_deref(),
    )?;
    Ok(ManagedDavStream {
        response,
        length,
        content_range,
        revision,
    })
}

fn managed_range_revision(
    mount: &Mount,
    target: &Url,
    validator: &HeaderValue,
    total_size: u64,
) -> String {
    use std::fmt::Write as _;

    let mut hasher = Sha256::new_with_prefix(b"ferrumgate.webdav.range.revision.v1\0");
    // Keep the identity and validator unambiguous without exposing their values.
    for field in [
        mount.key.as_bytes(),
        target.as_str().as_bytes(),
        mount.username.as_bytes(),
        validator.as_bytes(),
    ] {
        hasher.update((field.len() as u64).to_be_bytes());
        hasher.update(field);
    }
    hasher.update(total_size.to_be_bytes());
    let mut revision = String::with_capacity(64);
    for byte in hasher.finalize() {
        write!(revision, "{byte:02x}").expect("writing to a String cannot fail");
    }
    revision
}

async fn read_managed_download(
    request: reqwest::RequestBuilder,
    validator: Option<&HeaderValue>,
    expected_length: Option<u64>,
    expected_range: Option<&str>,
) -> Result<Vec<u8>, FsError> {
    let mut response = request.send().await.map_err(|_| download_failed())?;
    let length = response.content_length();
    let limit = DOWNLOAD_BODY_LIMIT as u64;
    validate_download_headers(&response, validator, None, expected_range)?;
    if length.is_some_and(|size| size > limit) {
        return Err(FsError::TooLarge { limit });
    }
    if matches!((expected_length, length), (Some(expected), Some(actual)) if expected != actual) {
        return Err(download_failed());
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| download_failed())? {
        if chunk.len() > DOWNLOAD_BODY_LIMIT - bytes.len() {
            return Err(FsError::TooLarge { limit });
        }
        bytes.extend_from_slice(&chunk);
    }
    let actual = bytes.len() as u64;
    if expected_length.is_some_and(|size| size != actual)
        || length.is_some_and(|size| size != actual)
    {
        return Err(download_failed());
    }
    Ok(bytes)
}

fn download_failed() -> FsError {
    FsError::Backend("WebDAV file download failed".into())
}

fn validate_download_headers(
    response: &reqwest::Response,
    validator: Option<&HeaderValue>,
    expected_length: Option<u64>,
    expected_range: Option<&str>,
) -> Result<(), FsError> {
    let status = if expected_range.is_some() {
        StatusCode::PARTIAL_CONTENT
    } else {
        StatusCode::OK
    };
    let mut returned_range = response.headers().get_all(CONTENT_RANGE).iter();
    if response.status() != status
        || returned_range.next().map(HeaderValue::as_bytes) != expected_range.map(str::as_bytes)
        || returned_range.next().is_some()
        || response
            .headers()
            .get_all(CONTENT_ENCODING)
            .iter()
            .any(|value| !value.as_bytes().eq_ignore_ascii_case(b"identity"))
    {
        return Err(download_failed());
    }
    if let Some(expected) = validator {
        let mut returned = response.headers().get_all(ETAG).iter();
        if returned.next() != Some(expected) || returned.next().is_some() {
            return Err(download_failed());
        }
    }
    let length = response.content_length();
    if matches!((expected_length, length), (Some(expected), Some(actual)) if expected != actual) {
        return Err(download_failed());
    }
    Ok(())
}

pub(crate) fn valid_managed_child_name(name: &str) -> bool {
    // Keep aliases for dot segments and filesystem-specific path syntax out of requests.
    !name.is_empty()
        && name.len() <= MANAGED_MEMBER_NAME_LIMIT
        && name.trim() == name
        && !name.ends_with('.')
        && !name.contains(['/', '\\', '%', '?', '#', ':'])
        && !name.chars().any(char::is_control)
}

fn managed_endpoint(
    mount: &Mount,
    member: ManagedDavTarget<'_>,
) -> Result<(reqwest::Client, Url), FsError> {
    let mut target = validate::validate_webdav_url(&mount.url).map_err(|_| invalid_check_url())?;
    if target.scheme() != "https"
        || !target.username().is_empty()
        || target.password().is_some()
        || target.query().is_some()
    {
        return Err(invalid_check_url());
    }
    if !target.path().ends_with('/') {
        target.set_path(&format!("{}/", target.path()));
    }
    let (ancestors, file) = match member {
        ManagedDavTarget::Collection(collection) => (collection, None),
        ManagedDavTarget::File { ancestors, name } => (ancestors, Some(name)),
    };
    let names = ancestors.iter().map(String::as_str).chain(file);
    if ancestors.len() > MANAGED_COLLECTION_DEPTH || !names.clone().all(valid_managed_child_name) {
        return Err(FsError::PathTraversal("invalid WebDAV member path".into()));
    }
    if !ancestors.is_empty() || file.is_some() {
        let mut segments = target
            .path_segments_mut()
            .map_err(|_| invalid_check_url())?;
        segments.pop_if_empty();
        for name in names {
            segments.push(name);
        }
        if file.is_none() {
            segments.push("");
        }
    }
    let pem = mount.webdav_check_ca_pem.as_ref().ok_or_else(|| {
        FsError::Unsupported("WebDAV check requires an explicitly trusted CA".into())
    })?;
    if pem.len() > CHECK_CA_LIMIT {
        return Err(check_failed());
    }
    let certificates =
        reqwest::Certificate::from_pem_bundle(pem.as_bytes()).map_err(|_| check_failed())?;
    if certificates.len() != 1 {
        return Err(check_failed());
    }
    // Use only the configured root. Some platform verifiers may fetch certificate information
    // independently of the HTTP client's origin and redirect policy.
    let client = reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .tls_certs_only(certificates)
        .build()
        .map_err(|_| check_failed())?;
    Ok((client, target))
}

fn managed_request(
    client: &reqwest::Client,
    mount: &Mount,
    method: Method,
    target: Url,
) -> reqwest::RequestBuilder {
    let request = client.request(method, target);
    if mount.username.is_empty() && mount.password.is_empty() {
        request
    } else {
        request.basic_auth(&mount.username, Some(&mount.password))
    }
}

async fn managed_propfind(
    client: &reqwest::Client,
    mount: &Mount,
    target: &Url,
    depth: &'static str,
    body: &'static str,
) -> Result<String, FsError> {
    let method = Method::from_bytes(b"PROPFIND").map_err(|_| check_failed())?;
    let mut response = managed_request(client, mount, method, target.clone())
        .header("Depth", depth)
        .header(CONTENT_TYPE, "application/xml; charset=utf-8")
        .body(body)
        .send()
        .await
        .map_err(|_| check_failed())?;
    if response.status() != StatusCode::MULTI_STATUS
        || response
            .content_length()
            .is_some_and(|size| size > CHECK_BODY_LIMIT as u64)
    {
        return Err(check_failed());
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| check_failed())? {
        if chunk.len() > CHECK_BODY_LIMIT - bytes.len() {
            return Err(check_failed());
        }
        bytes.extend_from_slice(&chunk);
    }
    String::from_utf8(bytes).map_err(|_| check_failed())
}

fn parse_managed_list(
    xml: &str,
    target: &Url,
    max_entries: usize,
) -> Result<Vec<ManagedDavEntry>, FsError> {
    let multistatus = extract_first_element(xml, "multistatus").ok_or_else(check_failed)?;
    let mut saw_root = false;
    let mut names = HashSet::new();
    let mut entries = Vec::new();
    for response in extract_all_elements(&multistatus, "response") {
        let href = managed_member_href(&response, target)?;
        let (is_dir, size) = managed_member_properties(&response)?;
        if href.path() == target.path() || target.path().strip_suffix('/') == Some(href.path()) {
            if saw_root || !is_dir {
                return Err(check_failed());
            }
            saw_root = true;
            continue;
        }
        let segment = href
            .path()
            .strip_prefix(target.path())
            .ok_or_else(check_failed)?;
        let segment = segment.strip_suffix('/').unwrap_or(segment);
        if segment.is_empty() || segment.contains('/') {
            return Err(check_failed());
        }
        let name = percent_decode_str(segment)
            .decode_utf8()
            .map_err(|_| check_failed())?
            .into_owned();
        if name.len() > MANAGED_MEMBER_NAME_LIMIT
            || entries.len() >= max_entries
            || !names.insert(name.clone())
        {
            return Err(check_failed());
        }
        entries.push(ManagedDavEntry { name, is_dir, size });
    }
    saw_root.then_some(entries).ok_or_else(check_failed)
}

fn managed_member_href(response: &str, target: &Url) -> Result<Url, FsError> {
    let mut hrefs = extract_all_elements(response, "href").into_iter();
    let raw = hrefs.next().ok_or_else(check_failed)?;
    let href = unescape_xml(raw.trim());
    // Check the reference before URL resolution can normalize dot segments.
    if hrefs.next().is_some()
        || href.is_empty()
        || raw.contains('<')
        || href.contains(['?', '#', '\\'])
        || href.chars().any(char::is_control)
        || href.split('/').any(|segment| {
            percent_decode_str(segment)
                .decode_utf8()
                .map_or(true, |segment| {
                    matches!(segment.as_ref(), "." | "..")
                        || segment.contains(['/', '\\'])
                        || segment.chars().any(char::is_control)
                })
        })
    {
        return Err(check_failed());
    }
    let href = target.join(&href).map_err(|_| check_failed())?;
    if href.origin() != target.origin()
        || !href.username().is_empty()
        || href.password().is_some()
        || href.query().is_some()
        || href.fragment().is_some()
    {
        return Err(check_failed());
    }
    Ok(href)
}

fn parse_managed_file(
    xml: &str,
    target: &Url,
    name: &str,
    strict_validator: bool,
) -> Result<(ManagedDavFile, Option<HeaderValue>), FsError> {
    let multistatus = extract_all_elements(xml, "multistatus");
    let [multistatus] = multistatus.as_slice() else {
        return Err(check_failed());
    };
    let responses = extract_all_elements(multistatus, "response");
    let [response] = responses.as_slice() else {
        return Err(check_failed());
    };
    let href = managed_member_href(response, target)?;
    if !percent_decode_str(href.path()).eq(percent_decode_str(target.path())) {
        return Err(check_failed());
    }
    let (is_dir, size) = managed_member_properties(response)?;
    if is_dir {
        return Err(check_failed());
    }
    let mut modified = None;
    let mut validator = None;
    let mut invalid_validator = false;
    for part in extract_all_elements(response, "propstat") {
        if let Some(props) = successful_member_properties(&part)? {
            for timestamp in extract_all_elements(&props, "getlastmodified") {
                let parsed = parse_dav_date(&unescape_xml(timestamp.trim()))
                    .and_then(|value| value.checked_to_offset(UtcOffset::UTC))
                    .ok_or_else(check_failed)?;
                if modified
                    .replace(parsed)
                    .is_some_and(|previous| previous != parsed)
                {
                    return Err(check_failed());
                }
            }
            for value in extract_all_elements(&props, "getetag") {
                match managed_entity_tag(&value) {
                    Ok(decoded)
                        if validator
                            .as_ref()
                            .is_none_or(|existing| existing == &decoded) =>
                    {
                        validator = Some(decoded);
                    }
                    _ if strict_validator => return Err(check_failed()),
                    _ => invalid_validator = true,
                }
            }
        }
    }
    let modified = modified
        .map(|value| value.format(&Rfc3339))
        .transpose()
        .map_err(|_| check_failed())?;
    Ok((
        ManagedDavFile {
            name: name.to_owned(),
            is_dir,
            size,
            modified,
            revision: None,
        },
        validator.and_then(|(value, strong)| (strong && !invalid_validator).then_some(value)),
    ))
}

/// Parses one DAV:getetag as an HTTP entity-tag, including its strength.
fn managed_entity_tag(raw: &str) -> Result<(HeaderValue, bool), FsError> {
    if raw.contains('<') {
        return Err(check_failed());
    }
    let tag = unescape_xml(raw.trim_ascii());
    let weak = tag.strip_prefix("W/");
    let opaque = weak
        .unwrap_or(&tag)
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .ok_or_else(check_failed)?;
    // RFC 9110 entity-tag permits quoted opaque bytes, not wildcard or lists.
    if !opaque
        .bytes()
        .all(|byte| matches!(byte, b'!' | b'#'..=b'~' | 0x80..=0xff))
    {
        return Err(check_failed());
    }
    Ok((
        HeaderValue::from_bytes(tag.as_bytes()).map_err(|_| check_failed())?,
        weak.is_none(),
    ))
}

fn successful_member_properties(part: &str) -> Result<Option<String>, FsError> {
    if extract_first_element(part, "status")
        .is_some_and(|status| status.split_ascii_whitespace().nth(1) == Some("200"))
    {
        return extract_first_element(part, "prop")
            .map(Some)
            .ok_or_else(check_failed);
    }
    Ok(None)
}

fn managed_member_properties(response: &str) -> Result<(bool, Option<u64>), FsError> {
    let mut kind = None;
    let mut size = None;
    for part in extract_all_elements(response, "propstat") {
        let Some(props) = successful_member_properties(&part)? else {
            continue;
        };
        for resource_type in extract_all_elements(&props, "resourcetype") {
            let is_dir = has_element(&resource_type, "collection");
            if (!is_dir && !resource_type.trim().is_empty())
                || kind
                    .replace(is_dir)
                    .is_some_and(|previous| previous != is_dir)
            {
                return Err(check_failed());
            }
        }
        for length in extract_all_elements(&props, "getcontentlength") {
            let length = length.trim().parse().map_err(|_| check_failed())?;
            if size
                .replace(length)
                .is_some_and(|previous| previous != length)
            {
                return Err(check_failed());
            }
        }
    }
    let is_dir = kind.ok_or_else(check_failed)?;
    Ok((is_dir, if is_dir { None } else { size }))
}

fn confirms_collection(entry: &str, target: &Url) -> bool {
    let Some(href) = extract_first_element(entry, "href") else {
        return false;
    };
    let Ok(href) = target.join(&unescape_xml(href.trim())) else {
        return false;
    };
    if href.origin() != target.origin()
        || !href.username().is_empty()
        || href.password().is_some()
        || href.query().is_some()
        || href.fragment().is_some()
        || (href.path() != target.path() && target.path().strip_suffix('/') != Some(href.path()))
    {
        return false;
    }
    extract_all_elements(entry, "propstat").iter().any(|part| {
        extract_first_element(part, "status")
            .is_some_and(|status| status.split_ascii_whitespace().nth(1) == Some("200"))
            && extract_first_element(part, "resourcetype")
                .is_some_and(|resource_type| has_element(&resource_type, "collection"))
    })
}

fn invalid_check_url() -> FsError {
    FsError::Unsupported("WebDAV check requires an HTTPS URL without userinfo or query".into())
}

fn check_failed() -> FsError {
    FsError::Backend("WebDAV root check failed".into())
}

/// WebDAV remote client backend.
#[derive(Clone, Debug)]
pub struct WebDavFs {
    base_url: Url,
    base_path_segments: Vec<String>,
    client: reqwest::Client,
    auth_header: Option<HeaderValue>,
    read_only: bool,
    skip_verify: bool,
    max_list_entries: usize,
}

impl WebDavFs {
    /// Builds a [`WebDavFs`] client from a [`Mount`] specification.
    pub fn open(mount: &Mount, max_list_entries: usize) -> Result<Self, FsError> {
        let mut base_url = validate::validate_webdav_url(&mount.url).map_err(FsError::Backend)?;
        // Strip trailing slash from base path for predictable segment joining.
        let base_path_segments = decode_url_path_segments(base_url.path());
        let normalized_base_path = if base_path_segments.is_empty() {
            "/".to_string()
        } else {
            format!(
                "/{}",
                base_path_segments
                    .iter()
                    .map(|s| utf8_percent_encode(s, PATH_SEG_ENCODE_SET).to_string())
                    .collect::<Vec<_>>()
                    .join("/")
            )
        };
        base_url.set_path(&normalized_base_path);

        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(mount.skip_verify)
            .connect_timeout(Duration::from_secs(limits::DEFAULT_CONNECT_TIMEOUT_SECS))
            .timeout(Duration::from_secs(limits::DEFAULT_REMOTE_TIMEOUT_SECS))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|err| {
                FsError::Backend(format!("failed to build WebDAV HTTP client: {err}"))
            })?;

        let auth_header = if !mount.username.is_empty() || !mount.password.is_empty() {
            let encoded = BASE64.encode(format!("{}:{}", mount.username, mount.password));
            let val = HeaderValue::from_str(&format!("Basic {encoded}"))
                .map_err(|err| FsError::Backend(format!("invalid Basic auth header: {err}")))?;
            Some(val)
        } else {
            None
        };

        Ok(Self {
            base_url,
            base_path_segments,
            client,
            auth_header,
            read_only: mount.read_only,
            skip_verify: mount.skip_verify,
            max_list_entries: max_list_entries.max(1),
        })
    }

    pub fn skip_verify(&self) -> bool {
        self.skip_verify
    }

    pub fn base_url(&self) -> &Url {
        &self.base_url
    }

    fn build_url(&self, segments: &[String], trailing_slash: bool) -> Result<Url, FsError> {
        let mut url = self.base_url.clone();
        let all_segs: Vec<String> = self
            .base_path_segments
            .iter()
            .chain(segments.iter())
            .map(|s| utf8_percent_encode(s, PATH_SEG_ENCODE_SET).to_string())
            .collect();
        let mut path = if all_segs.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", all_segs.join("/"))
        };
        if trailing_slash && !path.ends_with('/') {
            path.push('/');
        }
        url.set_path(&path);
        Ok(url)
    }

    fn request(&self, method: Method, url: Url) -> reqwest::RequestBuilder {
        let mut req = self.client.request(method, url);
        if let Some(auth) = &self.auth_header {
            req = req.header(AUTHORIZATION, auth.clone());
        }
        req
    }

    async fn propfind(
        &self,
        segments: &[String],
        depth: &str,
        trailing_slash: bool,
    ) -> Result<String, FsError> {
        let method = Method::from_bytes(b"PROPFIND")
            .map_err(|err| FsError::Backend(format!("invalid PROPFIND method: {err}")))?;
        let url = self.build_url(segments, trailing_slash)?;
        let resp = self
            .request(method, url)
            .header("Depth", depth)
            .header(CONTENT_TYPE, "application/xml; charset=utf-8")
            .body(PROPFIND_BODY)
            .send()
            .await
            .map_err(|err| FsError::Backend(format!("WebDAV PROPFIND failed: {err}")))?;

        let status = resp.status();
        if status == StatusCode::NOT_FOUND {
            return Err(FsError::NotFound(join_segments(segments)));
        }
        if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            return Err(FsError::Backend(format!(
                "WebDAV authentication/permission error (HTTP {})",
                status.as_u16()
            )));
        }
        if !status.is_success() && status != StatusCode::MULTI_STATUS {
            return Err(FsError::Backend(format!(
                "WebDAV PROPFIND returned HTTP {}",
                status.as_u16()
            )));
        }
        resp.text()
            .await
            .map_err(|err| FsError::Backend(format!("failed to read WebDAV PROPFIND body: {err}")))
    }
}

impl StorageFs for WebDavFs {
    fn read_only(&self) -> bool {
        self.read_only
    }

    fn list<'a>(&'a self, rel: &'a str) -> BoxFuture<'a, Result<Vec<FileEntry>, FsError>> {
        Box::pin(async move {
            let segments = normalize_rel_path(rel)?;
            let xml = self.propfind(&segments, "1", true).await?;
            let mut entries = parse_multistatus(&xml, &self.base_path_segments, &segments, false)?;
            entries.sort_by(|a, b| a.name.cmp(&b.name));
            if entries.len() > self.max_list_entries {
                entries.truncate(self.max_list_entries);
            }
            Ok(entries)
        })
    }

    fn stat<'a>(&'a self, rel: &'a str) -> BoxFuture<'a, Result<FileEntry, FsError>> {
        Box::pin(async move {
            let segments = normalize_rel_path(rel)?;
            let xml = self.propfind(&segments, "0", segments.is_empty()).await?;
            let mut entries = parse_multistatus(&xml, &self.base_path_segments, &segments, true)?;
            entries
                .pop()
                .ok_or_else(|| FsError::NotFound(join_segments(&segments)))
        })
    }

    fn read_stream<'a>(
        &'a self,
        rel: &'a str,
        range: Option<ByteRange>,
    ) -> BoxFuture<'a, Result<ReadStream, FsError>> {
        Box::pin(async move {
            let segments = normalize_rel_path(rel)?;
            if segments.is_empty() {
                return Err(FsError::IsADirectory("/".to_string()));
            }
            let clean = join_segments(&segments);
            let filename = segments.last().cloned().unwrap_or_default();
            let url = self.build_url(&segments, false)?;
            let mut req = self.request(Method::GET, url);
            if let Some(r) = range {
                let header = match r.end {
                    Some(end) => format!("bytes={}-{end}", r.start),
                    None => format!("bytes={}-", r.start),
                };
                req = req.header(RANGE, header);
            }

            let mut resp = req
                .send()
                .await
                .map_err(|err| FsError::Backend(format!("WebDAV GET failed: {err}")))?;
            let status = resp.status();
            if status == StatusCode::NOT_FOUND {
                return Err(FsError::NotFound(clean));
            }
            if status == StatusCode::RANGE_NOT_SATISFIABLE {
                let total_size = resp
                    .headers()
                    .get(CONTENT_RANGE)
                    .and_then(|v| v.to_str().ok())
                    .and_then(parse_content_range_total)
                    .unwrap_or(0);
                return Err(FsError::RangeNotSatisfiable { total_size });
            }
            if !status.is_success() {
                return Err(FsError::Backend(format!(
                    "WebDAV GET returned HTTP {}",
                    status.as_u16()
                )));
            }

            let content_length = resp
                .headers()
                .get(CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok());
            let content_type = resp
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(ToString::to_string)
                .or_else(|| Some(guess_mime(&filename)));

            let (resolved_range, total_size) = if status == StatusCode::PARTIAL_CONTENT {
                if let Some((start, end, total)) = resp
                    .headers()
                    .get(CONTENT_RANGE)
                    .and_then(|v| v.to_str().ok())
                    .and_then(parse_content_range)
                {
                    (Some((start, end)), total)
                } else {
                    (None, content_length)
                }
            } else {
                (None, content_length)
            };

            let (tx, rx) = mpsc::channel::<io::Result<Bytes>>(limits::STREAM_CHANNEL_CAPACITY);
            tokio::spawn(async move {
                loop {
                    match resp.chunk().await {
                        Ok(Some(chunk)) => {
                            if tx.send(Ok(chunk)).await.is_err() {
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(err) => {
                            let _ = tx.send(Err(io::Error::other(err.to_string()))).await;
                            break;
                        }
                    }
                }
            });

            Ok(ReadStream {
                reader: Box::new(ChannelAsyncReader::new(rx)),
                total_size,
                content_length,
                range: resolved_range,
                content_type,
            })
        })
    }

    fn write_stream<'a>(
        &'a self,
        rel: &'a str,
        mut reader: Box<dyn AsyncRead + Send + Unpin>,
        content_len: Option<u64>,
        max_bytes: Option<u64>,
    ) -> BoxFuture<'a, Result<u64, FsError>> {
        Box::pin(async move {
            if self.read_only {
                return Err(FsError::ReadOnly);
            }
            let segments = normalize_rel_path(rel)?;
            if segments.is_empty() {
                return Err(FsError::IsADirectory("/".to_string()));
            }
            if let (Some(cl), Some(limit)) = (content_len, max_bytes)
                && cl > limit
            {
                return Err(FsError::TooLarge { limit });
            }

            let url = self.build_url(&segments, false)?;
            let (tx, rx) =
                mpsc::channel::<Result<Bytes, io::Error>>(limits::STREAM_CHANNEL_CAPACITY);
            let body = reqwest::Body::wrap(ChannelHttpBody { rx });

            let mut req = self.request(Method::PUT, url).body(body);
            if let Some(cl) = content_len {
                req = req.header(CONTENT_LENGTH, cl);
            }

            let pump = tokio::spawn(async move {
                let mut buf = vec![0u8; limits::STREAM_CHUNK_BYTES];
                let mut total: u64 = 0;
                loop {
                    match reader.read(&mut buf).await {
                        Ok(0) => return Ok(total),
                        Ok(n) => {
                            let next = total.saturating_add(n as u64);
                            if let Some(limit) = max_bytes
                                && next > limit
                            {
                                let _ = tx
                                    .send(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "upload size limit exceeded",
                                    )))
                                    .await;
                                return Err(FsError::TooLarge { limit });
                            }
                            if tx
                                .send(Ok(Bytes::copy_from_slice(&buf[..n])))
                                .await
                                .is_err()
                            {
                                return Ok(total);
                            }
                            total = next;
                        }
                        Err(err) => {
                            let msg = err.to_string();
                            let _ = tx.send(Err(err)).await;
                            return Err(FsError::Backend(format!("upload read error: {msg}")));
                        }
                    }
                }
            });

            let send_res = req.send().await;
            let pump_res = pump
                .await
                .map_err(|err| FsError::Backend(format!("upload pump task failed: {err}")))?;

            // Surface TooLarge / reader errors before HTTP transport errors caused by aborting the body.
            let written = pump_res?;

            let resp =
                send_res.map_err(|err| FsError::Backend(format!("WebDAV PUT failed: {err}")))?;
            let status = resp.status();
            if status == StatusCode::FORBIDDEN {
                return Err(FsError::ReadOnly);
            }
            if status == StatusCode::CONFLICT || status == StatusCode::NOT_FOUND {
                return Err(FsError::NotFound(join_segments(&segments)));
            }
            if !status.is_success() {
                return Err(FsError::Backend(format!(
                    "WebDAV PUT returned HTTP {}",
                    status.as_u16()
                )));
            }
            Ok(written)
        })
    }

    fn mkdir<'a>(&'a self, rel: &'a str) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            if self.read_only {
                return Err(FsError::ReadOnly);
            }
            let segments = normalize_rel_path(rel)?;
            if segments.is_empty() {
                return Err(FsError::AlreadyExists("/".to_string()));
            }
            let clean = join_segments(&segments);
            let method = Method::from_bytes(b"MKCOL")
                .map_err(|err| FsError::Backend(format!("invalid MKCOL method: {err}")))?;
            let url = self.build_url(&segments, true)?;
            let resp = self
                .request(method, url)
                .send()
                .await
                .map_err(|err| FsError::Backend(format!("WebDAV MKCOL failed: {err}")))?;
            match resp.status() {
                s if s.is_success() => Ok(()),
                StatusCode::METHOD_NOT_ALLOWED => Err(FsError::AlreadyExists(clean)),
                StatusCode::CONFLICT | StatusCode::NOT_FOUND => Err(FsError::NotFound(clean)),
                StatusCode::FORBIDDEN => Err(FsError::ReadOnly),
                other => Err(FsError::Backend(format!(
                    "WebDAV MKCOL returned HTTP {}",
                    other.as_u16()
                ))),
            }
        })
    }

    fn rename<'a>(&'a self, from: &'a str, to: &'a str) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            if self.read_only {
                return Err(FsError::ReadOnly);
            }
            let from_segs = normalize_rel_path(from)?;
            let to_segs = normalize_rel_path(to)?;
            if from_segs.is_empty() || to_segs.is_empty() {
                return Err(FsError::PathTraversal(
                    "cannot rename mount root".to_string(),
                ));
            }
            let method = Method::from_bytes(b"MOVE")
                .map_err(|err| FsError::Backend(format!("invalid MOVE method: {err}")))?;
            let src_url = self.build_url(&from_segs, false)?;
            let dst_url = self.build_url(&to_segs, false)?;
            let resp = self
                .request(method, src_url)
                .header("Destination", dst_url.as_str())
                .header("Overwrite", "T")
                .send()
                .await
                .map_err(|err| FsError::Backend(format!("WebDAV MOVE failed: {err}")))?;

            match resp.status() {
                s if s.is_success() => Ok(()),
                StatusCode::NOT_FOUND | StatusCode::CONFLICT => {
                    Err(FsError::NotFound(join_segments(&from_segs)))
                }
                StatusCode::PRECONDITION_FAILED => {
                    Err(FsError::AlreadyExists(join_segments(&to_segs)))
                }
                StatusCode::FORBIDDEN => Err(FsError::ReadOnly),
                other => Err(FsError::Backend(format!(
                    "WebDAV MOVE returned HTTP {}",
                    other.as_u16()
                ))),
            }
        })
    }

    fn remove<'a>(&'a self, rel: &'a str, recursive: bool) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            if self.read_only {
                return Err(FsError::ReadOnly);
            }
            let segments = normalize_rel_path(rel)?;
            if segments.is_empty() {
                return Err(FsError::PathTraversal(
                    "cannot remove mount root".to_string(),
                ));
            }
            let clean = join_segments(&segments);
            if !recursive {
                let info = self.stat(&clean).await?;
                if info.is_dir {
                    let children = self.list(&clean).await?;
                    if !children.is_empty() {
                        return Err(FsError::Backend(format!(
                            "directory {clean:?} is not empty"
                        )));
                    }
                }
            }

            let url = self.build_url(&segments, false)?;
            let resp = self
                .request(Method::DELETE, url)
                .send()
                .await
                .map_err(|err| FsError::Backend(format!("WebDAV DELETE failed: {err}")))?;

            match resp.status() {
                s if s.is_success() => Ok(()),
                StatusCode::NOT_FOUND => Err(FsError::NotFound(clean)),
                StatusCode::FORBIDDEN => Err(FsError::ReadOnly),
                other => Err(FsError::Backend(format!(
                    "WebDAV DELETE returned HTTP {}",
                    other.as_u16()
                ))),
            }
        })
    }
}

/// Bounded streaming HTTP request body adapter for `reqwest::Body::wrap`.
struct ChannelHttpBody {
    rx: mpsc::Receiver<Result<Bytes, io::Error>>,
}

impl Body for ChannelHttpBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Ready(Some(Ok(bytes))) => Poll::Ready(Some(Ok(Frame::data(bytes)))),
            Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(err))),
        }
    }
}

fn decode_url_path_segments(path: &str) -> Vec<String> {
    path.split('/')
        .filter(|s| !s.is_empty())
        .map(|s| percent_decode_str(s).decode_utf8_lossy().into_owned())
        .collect()
}

fn parse_content_range(header: &str) -> Option<(u64, u64, Option<u64>)> {
    let rest = header.trim().strip_prefix("bytes ")?;
    let (span, total_str) = rest.split_once('/')?;
    let (start_s, end_s) = span.split_once('-')?;
    let start = start_s.trim().parse::<u64>().ok()?;
    let end = end_s.trim().parse::<u64>().ok()?;
    let total = if total_str.trim() == "*" {
        None
    } else {
        Some(total_str.trim().parse::<u64>().ok()?)
    };
    Some((start, end, total))
}

fn parse_content_range_total(header: &str) -> Option<u64> {
    let rest = header.trim().strip_prefix("bytes ")?;
    let (_, total_str) = rest.split_once('/')?;
    total_str.trim().parse::<u64>().ok()
}

/// Parses a WebDAV RFC 4918 `<multistatus>` XML document into [`FileEntry`] records.
///
/// Handles arbitrary XML namespace prefixes (`D:`, `d:`, `dav:`, unprefixed),
/// multiple `<propstat>` elements (selecting only HTTP 200 property blocks),
/// and relative or absolute `<href>` URLs.
pub fn parse_multistatus(
    xml: &str,
    base_path_segments: &[String],
    requested_rel_segments: &[String],
    include_self: bool,
) -> Result<Vec<FileEntry>, FsError> {
    let mut expected_prefix: Vec<String> = base_path_segments.to_vec();
    expected_prefix.extend(requested_rel_segments.iter().cloned());

    let mut entries = Vec::new();
    for response_block in extract_all_elements(xml, "response") {
        let Some(href_raw) = extract_first_element(&response_block, "href") else {
            continue;
        };
        let href = unescape_xml(href_raw.trim());
        let href_path = if href.starts_with("http://") || href.starts_with("https://") {
            match Url::parse(&href) {
                Ok(u) => u.path().to_string(),
                Err(_) => continue,
            }
        } else {
            href.split(['?', '#']).next().unwrap_or(&href).to_string()
        };

        let href_segments = decode_url_path_segments(&href_path);

        // Ensure href lives under base_path_segments.
        if href_segments.len() < base_path_segments.len()
            || !href_segments[..base_path_segments.len()]
                .iter()
                .eq(base_path_segments.iter())
        {
            continue;
        }
        let rel_segments = &href_segments[base_path_segments.len()..];
        let is_self = rel_segments == requested_rel_segments;

        if include_self {
            if !is_self {
                continue;
            }
        } else {
            if is_self {
                continue;
            }
            // Only include direct children of the requested directory.
            if rel_segments.len() != requested_rel_segments.len() + 1
                || !rel_segments[..requested_rel_segments.len()]
                    .iter()
                    .eq(requested_rel_segments.iter())
            {
                continue;
            }
        }

        // Guard against servers injecting `..` in hrefs.
        if rel_segments
            .iter()
            .any(|s| s == ".." || s.contains('\\') || s.contains('\0'))
        {
            continue;
        }

        // Inspect propstat blocks; keep properties from HTTP 200 blocks (or if status omitted).
        let propstats = extract_all_elements(&response_block, "propstat");
        let mut is_dir = href_path.ends_with('/');
        let mut size: u64 = 0;
        let mut modified: Option<SystemTime> = None;
        let mut content_type: Option<String> = None;

        for ps in propstats {
            if let Some(status_text) = extract_first_element(&ps, "status")
                && !status_text.contains(" 200")
            {
                continue;
            }
            let prop_body = extract_first_element(&ps, "prop").unwrap_or(ps);
            if let Some(rt) = extract_first_element(&prop_body, "resourcetype")
                && has_element(&rt, "collection")
            {
                is_dir = true;
            }
            if let Some(len_str) = extract_first_element(&prop_body, "getcontentlength")
                && let Ok(parsed) = unescape_xml(len_str.trim()).parse::<u64>()
            {
                size = parsed;
            }
            if let Some(mod_str) = extract_first_element(&prop_body, "getlastmodified") {
                let cleaned = unescape_xml(mod_str.trim());
                if let Some(date) = parse_dav_date(&cleaned) {
                    modified = Some(SystemTime::from(date));
                }
            }
            if let Some(ct_str) = extract_first_element(&prop_body, "getcontenttype") {
                let cleaned = unescape_xml(ct_str.trim());
                if !cleaned.is_empty() {
                    content_type = Some(cleaned);
                }
            }
        }

        let name = rel_segments.last().cloned().unwrap_or_default();
        let path = rel_segments.join("/");
        let mime = if is_dir {
            None
        } else {
            content_type.or_else(|| Some(guess_mime(&name)))
        };

        entries.push(FileEntry {
            name,
            path,
            is_dir,
            size: if is_dir { 0 } else { size },
            modified,
            mime,
        });
    }
    Ok(entries)
}

fn parse_dav_date(raw: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(raw, &Rfc2822)
        .or_else(|_| OffsetDateTime::parse(raw, &Rfc3339))
        .ok()
}

/// Checks if `xml` contains an opening or self-closing tag with local name `local_name`.
fn has_element(xml: &str, local_name: &str) -> bool {
    let bytes = xml.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'<'
            && let Some((is_close, _is_self_close, name, end_idx)) = parse_tag(xml, i)
        {
            if !is_close && strip_ns(name).eq_ignore_ascii_case(local_name) {
                return true;
            }
            i = end_idx;
            continue;
        }
        i += 1;
    }
    false
}

/// Extracts inner XML content of the first matching element with local name `local_name`.
fn extract_first_element(xml: &str, local_name: &str) -> Option<String> {
    extract_all_elements(xml, local_name).into_iter().next()
}

/// Extracts inner XML content of every top-level matching element with local name `local_name`.
fn extract_all_elements(xml: &str, local_name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = xml.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'<'
            && let Some((is_close, is_self_close, name, end_idx)) = parse_tag(xml, i)
        {
            if !is_close && strip_ns(name).eq_ignore_ascii_case(local_name) {
                if is_self_close {
                    out.push(String::new());
                    i = end_idx;
                    continue;
                }
                // Scan forward to matching closing tag (tracking nesting depth).
                let content_start = end_idx;
                let mut depth = 1usize;
                let mut j = end_idx;
                while j < bytes.len() {
                    if bytes[j] == b'<'
                        && let Some((c_close, c_self, c_name, c_end)) = parse_tag(xml, j)
                    {
                        if strip_ns(c_name).eq_ignore_ascii_case(local_name) {
                            if c_close {
                                depth -= 1;
                                if depth == 0 {
                                    out.push(xml[content_start..j].to_string());
                                    i = c_end;
                                    break;
                                }
                            } else if !c_self {
                                depth += 1;
                            }
                        }
                        j = c_end;
                        continue;
                    }
                    j += 1;
                }
                if depth != 0 {
                    // Unclosed tag; stop scanning.
                    break;
                }
                continue;
            }
            i = end_idx;
            continue;
        }
        i += 1;
    }
    out
}

/// Parses a single `<...>` XML tag starting at `start` (which points to `<`).
/// Returns `(is_closing, is_self_closing, raw_tag_name, index_after_gt)`.
fn parse_tag(xml: &str, start: usize) -> Option<(bool, bool, &str, usize)> {
    let rest = &xml[start + 1..];
    if rest.starts_with("!--") {
        let end = rest.find("-->")?;
        return Some((false, true, "", start + 1 + end + 3));
    }
    if rest.starts_with("![CDATA[") {
        let end = rest.find("]]>")?;
        return Some((false, true, "", start + 1 + end + 3));
    }
    if rest.starts_with('?') || rest.starts_with('!') {
        let end = rest.find('>')?;
        return Some((false, true, "", start + 1 + end + 1));
    }
    let close_pos = rest.find('>')?;
    let inside = rest[..close_pos].trim();
    if inside.is_empty() {
        return None;
    }
    let (is_close, after_slash) = if let Some(stripped) = inside.strip_prefix('/') {
        (true, stripped.trim_start())
    } else {
        (false, inside)
    };
    let is_self_close = !is_close && after_slash.ends_with('/');
    let trimmed = after_slash.trim_end_matches('/').trim_end();
    let name_end = trimmed
        .find(|c: char| c.is_ascii_whitespace() || c == '/')
        .unwrap_or(trimmed.len());
    let name = &trimmed[..name_end];
    Some((is_close, is_self_close, name, start + 1 + close_pos + 1))
}

fn strip_ns(name: &str) -> &str {
    name.rsplit_once(':').map_or(name, |(_, local)| local)
}

fn unescape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(semi) = after.find(';') {
            let entity = &after[..semi];
            match entity {
                "amp" => out.push('&'),
                "lt" => out.push('<'),
                "gt" => out.push('>'),
                "quot" => out.push('"'),
                "apos" => out.push('\''),
                num if num.starts_with("#x") || num.starts_with("#X") => {
                    if let Some(ch) = u32::from_str_radix(&num[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                    {
                        out.push(ch);
                    }
                }
                num if num.starts_with('#') => {
                    if let Some(ch) = num[1..].parse::<u32>().ok().and_then(char::from_u32) {
                        out.push(ch);
                    }
                }
                _ => {
                    out.push('&');
                    out.push_str(entity);
                    out.push(';');
                }
            }
            rest = &after[semi + 1..];
        } else {
            out.push_str(&rest[amp..]);
            break;
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_file_metadata_requires_one_exact_regular_file_response() {
        let target = Url::parse("https://example.test/dav/report.txt").unwrap();
        let response = |href, properties| {
            format!(
                "<D:response><D:href>{href}</D:href><D:propstat><D:prop>{properties}</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
            )
        };
        let parse = |responses: &str| {
            parse_managed_file(
                &format!(r#"<D:multistatus xmlns:D="DAV:">{responses}</D:multistatus>"#),
                &target,
                "report.txt",
                false,
            )
            .map(|(file, _)| file)
        };
        let kind = "<D:resourcetype/>";
        let file = response("/dav/%72eport.txt", kind);
        let metadata = parse(&file).unwrap();
        assert_eq!(metadata.name, "report.txt");
        assert!(!metadata.is_dir);
        assert_eq!(metadata.size, None);
        assert_eq!(metadata.modified, None);

        for href in [
            "/dav/report.txt/",
            "/dav/other.txt",
            "/dav/sub/report.txt",
            "/dav/sub%2Freport.txt",
            "/dav/sub/%2E%2E/report.txt",
            "https://elsewhere.test/dav/report.txt",
        ] {
            assert!(parse(&response(href, kind)).is_err(), "{href}");
        }
        assert!(parse(&format!("{file}{file}")).is_err());
        for properties in [
            "<D:resourcetype><D:collection/></D:resourcetype>",
            "<D:resourcetype/><D:getcontentlength>-5</D:getcontentlength>",
            "<D:resourcetype/><D:getcontentlength>1</D:getcontentlength><D:getcontentlength>2</D:getcontentlength>",
            "<D:resourcetype/><D:getlastmodified>unknown</D:getlastmodified>",
            "<D:resourcetype/><D:getlastmodified>9999-12-31T23:59:59-23:59</D:getlastmodified>",
            "<D:resourcetype/><D:getlastmodified>2026-12-02T22:23:45Z</D:getlastmodified><D:getlastmodified>2026-12-02T12:23:45Z</D:getlastmodified>",
        ] {
            assert!(parse(&response("/dav/report.txt", properties)).is_err());
        }
        let timestamp = "Wed, 02 Dec 2026 22:23:45 GMT";
        let timed = response(
            "/dav/report.txt",
            &format!("{kind}<D:getlastmodified>{timestamp}</D:getlastmodified>"),
        );
        assert_eq!(
            parse(&timed).unwrap().modified.as_deref(),
            Some("2026-12-02T22:23:45Z"),
        );
    }

    #[test]
    fn managed_entity_tag_accepts_one_quoted_opaque_validator() {
        let strong = managed_entity_tag(" &quot;revision&amp;1&quot; ").unwrap();
        assert_eq!(strong, (HeaderValue::from_static("\"revision&1\""), true));
        assert_eq!(
            managed_entity_tag(r#"W/"""#).unwrap(),
            (HeaderValue::from_static(r#"W/"""#), false)
        );
        for invalid in [
            "",
            "*",
            "unquoted",
            r#""one", "two""#,
            r#"w/"weak""#,
            r#""bad space""#,
            r#""<D:element/>""#,
            "&quot;tag&#x0A;Extra&quot;",
        ] {
            assert!(managed_entity_tag(invalid).is_err(), "{invalid:?}");
        }
    }

    #[test]
    fn parse_multistatus_handles_prefixes_entities_and_filters_self() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:">
  <D:response>
    <D:href>/dav/docs/</D:href>
    <D:propstat>
      <D:prop>
        <D:resourcetype><D:collection/></D:resourcetype>
        <D:getlastmodified>Sat, 28 Nov 2026 12:00:00 GMT</D:getlastmodified>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
  <D:response>
    <D:href>/dav/docs/hello%20&amp;%20world.txt</D:href>
    <D:propstat>
      <D:prop>
        <D:resourcetype/>
        <D:getcontentlength>42</D:getcontentlength>
        <D:getcontenttype>text/plain</D:getcontenttype>
        <D:getlastmodified>Sat, 28 Nov 2026 12:34:56 GMT</D:getlastmodified>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
    <D:propstat>
      <D:prop><D:getetag/></D:prop>
      <D:status>HTTP/1.1 404 Not Found</D:status>
    </D:propstat>
  </D:response>
  <D:response>
    <D:href>/dav/docs/sub/</D:href>
    <D:propstat>
      <D:prop>
        <D:resourcetype><D:collection></D:collection></D:resourcetype>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
</D:multistatus>"#;

        let base = vec!["dav".to_string()];
        let req = vec!["docs".to_string()];
        let list = parse_multistatus(xml, &base, &req, false).unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].name, "hello & world.txt");
        assert_eq!(list[0].path, "docs/hello & world.txt");
        assert!(!list[0].is_dir);
        assert_eq!(list[0].size, 42);
        assert_eq!(list[0].mime.as_deref(), Some("text/plain"));
        assert!(list[0].modified.is_some());

        assert_eq!(list[1].name, "sub");
        assert_eq!(list[1].path, "docs/sub");
        assert!(list[1].is_dir);

        let self_stat = parse_multistatus(xml, &base, &req, true).unwrap();
        assert_eq!(self_stat.len(), 1);
        assert!(self_stat[0].is_dir);
        assert_eq!(self_stat[0].path, "docs");
    }
}
