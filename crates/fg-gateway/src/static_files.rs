use std::{
    ffi::OsString,
    fmt,
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use cap_std::{
    ambient_authority,
    fs::{Dir, OpenOptions},
};
use flate2::{Compression, write::GzEncoder};
use futures_util::{
    TryStreamExt,
    future::Either as StreamEither,
    stream::{MapOk, Stream, try_unfold},
};
use http_body_util::{Either, Full, StreamBody};
use hyper::{
    Method, Response, StatusCode,
    body::{Bytes, Frame},
    header::{
        ACCEPT_RANGES, ALLOW, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE,
        CONTENT_TYPE, ETAG, HeaderMap, HeaderName, HeaderValue, IF_MATCH, IF_MODIFIED_SINCE,
        IF_NONE_MATCH, IF_RANGE, IF_UNMODIFIED_SINCE, LAST_MODIFIED, RANGE, VARY,
        X_CONTENT_TYPE_OPTIONS,
    },
};
use percent_encoding::percent_decode_str;
use serde::Deserialize;
use tokio::{
    fs::File,
    io::{AsyncReadExt, AsyncSeekExt, Take},
    sync::{Semaphore, SemaphorePermit, mpsc},
    task::JoinHandle,
};
use tokio_util::io::ReaderStream;

use crate::web::compress;

static FILE_LOOKUPS: Semaphore = Semaphore::const_new(32);
const MAX_GZIP_RESPONSES: u32 = 16;
static GZIP_WORKERS: Semaphore = Semaphore::const_new(MAX_GZIP_RESPONSES as usize);
const CHUNK_BYTES: usize = 64 * 1024;
const GZIP_QUEUE_DEPTH: usize = 2;
const MAX_BYTE_RANGES: usize = 8;

#[derive(Debug, Default)]
pub(crate) struct GzipChunks {
    rx: Option<mpsc::Receiver<io::Result<Bytes>>>,
    // Keep the permit in the worker's output until queued bytes are consumed.
    // On cancellation, dropping rx wakes the worker before detaching it.
    worker: Option<JoinHandle<SemaphorePermit<'static>>>,
}

impl Stream for GzipChunks {
    type Item = io::Result<Bytes>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Option<Self::Item>> {
        let frame = match &mut self.rx {
            Some(rx) => rx.poll_recv(cx),
            None => Poll::Ready(None),
        };
        if matches!(frame, Poll::Ready(None)) {
            self.worker.take();
        }
        frame
    }
}

pub(crate) struct MultipartChunks(Pin<Box<dyn Stream<Item = io::Result<Bytes>> + Send>>);

impl fmt::Debug for MultipartChunks {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MultipartChunks")
            .finish_non_exhaustive()
    }
}

impl Stream for MultipartChunks {
    type Item = io::Result<Bytes>;

    fn poll_next(self: Pin<&mut Self>, ctx: &mut TaskContext<'_>) -> Poll<Option<Self::Item>> {
        self.get_mut().0.as_mut().poll_next(ctx)
    }
}

type FileChunks = MapOk<
    StreamEither<ReaderStream<Take<File>>, StreamEither<GzipChunks, MultipartChunks>>,
    fn(Bytes) -> Frame<Bytes>,
>;
pub(crate) type LocalBody = Either<Full<Bytes>, StreamBody<FileChunks>>;

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct RawStatic {
    root: PathBuf,
    #[serde(default)]
    clean_urls: bool,
    not_found: Option<PathBuf>,
    #[serde(skip)]
    gzip: bool,
}

impl RawStatic {
    pub(crate) fn from_directory_site(
        root: &str,
        clean_urls: bool,
        not_found_page: &str,
        gzip: bool,
    ) -> Self {
        Self {
            root: PathBuf::from(root),
            clean_urls,
            not_found: (!not_found_page.is_empty()).then(|| PathBuf::from(not_found_page)),
            gzip,
        }
    }
}

pub(crate) struct StaticFiles {
    root: Arc<Dir>,
    _published: Arc<Path>,
    clean_urls: bool,
    not_found: Option<PathBuf>,
    gzip: bool,
}

struct OpenStaticFile {
    file: std::fs::File,
    name: PathBuf,
    size: u64,
    modified: Option<SystemTime>,
    etag: Option<HeaderValue>,
    status: StatusCode,
}

impl StaticFiles {
    pub async fn compile(raw: RawStatic, config_dir: &Path, protected: &[PathBuf]) -> Result<Self> {
        ensure!(raw.root.is_absolute(), "static root must be absolute");
        if let Some(path) = &raw.not_found {
            ensure!(
                path.components().next().is_some()
                    && path
                        .components()
                        .all(|part| matches!(part, Component::Normal(_))),
                "not_found must be a relative file inside the static root"
            );
        }
        let root = tokio::fs::canonicalize(&raw.root)
            .await
            .context("resolve static root")?;
        let config_dir = if config_dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            config_dir
        };
        let canonical_config = tokio::fs::canonicalize(config_dir)
            .await
            .context("resolve config directory")?;
        for path in protected {
            let asset = tokio::fs::canonicalize(config_dir.join(path))
                .await
                .context("resolve configured file for static root check")?;
            ensure!(
                !asset.starts_with(&root),
                "static root includes a configured TLS file"
            );
        }
        let (root, published) = tokio::task::spawn_blocking(move || {
            ensure!(
                !fg_core::fsperm::overlap(&canonical_config, &root),
                "static root must be separate from the configuration directory"
            );
            let published = fg_core::fsperm::publish_static_root(&root)?;
            let root =
                Dir::open_ambient_dir(root, ambient_authority()).context("open static root")?;
            Ok::<_, anyhow::Error>((root, published))
        })
        .await
        .context("open static root task")??;
        Ok(Self {
            root: Arc::new(root),
            _published: published,
            clean_urls: raw.clean_urls,
            not_found: raw.not_found,
            gzip: raw.gzip,
        })
    }

    pub async fn serve(
        &self,
        method: &Method,
        path: &str,
        headers: &HeaderMap,
    ) -> Result<Response<LocalBody>, StatusCode> {
        if method != Method::GET && method != Method::HEAD {
            let mut reply = empty_reply(StatusCode::METHOD_NOT_ALLOWED);
            reply
                .headers_mut()
                .insert(ALLOW, HeaderValue::from_static("GET, HEAD"));
            return Ok(reply);
        }
        let relative = decode_path(path).ok_or(StatusCode::BAD_REQUEST)?;
        let directory_url = path.ends_with('/');
        let permit = FILE_LOOKUPS
            .try_acquire()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let root = self.root.clone();
        let clean_urls = self.clean_urls;
        let not_found = self.not_found.clone();
        let result = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            lookup(
                &root,
                &relative,
                directory_url,
                clean_urls,
                not_found.as_deref(),
            )
        })
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::NOT_FOUND)?;

        let OpenStaticFile {
            file,
            name,
            size,
            modified,
            etag,
            mut status,
        } = result;
        let media = mime_guess::from_path(&name).first_or_octet_stream();
        let gzip_available = self.gzip
            && status == StatusCode::OK
            && size >= compress::MIN_COMPRESS_SIZE as u64
            && compress::compressible(media.as_ref());
        let last_modified = modified.and_then(file_modification_date);
        let modified = last_modified.as_ref().map(|(date, _)| *date);
        if status == StatusCode::OK
            && let Some(conditional) = conditional_status(headers, modified, etag.as_ref())
        {
            let mut reply = empty_reply(conditional);
            if let Some((_, value)) = last_modified {
                reply.headers_mut().insert(LAST_MODIFIED, value);
            }
            if let Some(value) = etag {
                reply.headers_mut().insert(ETAG, value);
            }
            if gzip_available {
                reply.headers_mut().insert(VARY, compress::GZIP_VARY);
            }
            return Ok(reply);
        }
        let mut range_header = None;
        let mut multipart = None;
        let mut offset = 0;
        let mut length = size;
        if method == Method::GET && status == StatusCode::OK && !headers.contains_key(IF_RANGE) {
            match requested_ranges(headers, size) {
                Ok(ByteRanges::Single(start, end)) => {
                    status = StatusCode::PARTIAL_CONTENT;
                    offset = start;
                    length = end - start + 1;
                    range_header = Some(format!("bytes {start}-{end}/{size}"));
                }
                Ok(ByteRanges::Multiple(ranges)) => {
                    status = StatusCode::PARTIAL_CONTENT;
                    multipart = Some(ranges);
                }
                Ok(ByteRanges::Full) => {}
                Err(()) => {
                    let mut reply = empty_reply(StatusCode::RANGE_NOT_SATISFIABLE);
                    reply.headers_mut().insert(
                        CONTENT_RANGE,
                        HeaderValue::from_str(&format!("bytes */{size}"))
                            .expect("numeric Content-Range"),
                    );
                    return Ok(reply);
                }
            }
        }

        let accepts_gzip = gzip_available && compress::accepts_gzip(method, headers);
        let gzip = if accepts_gzip && method == Method::GET {
            GZIP_WORKERS.try_acquire().ok()
        } else {
            None
        };
        let encoded = gzip.is_some() || (accepts_gzip && method == Method::HEAD);
        let mut content_type = None;
        let body = if let Some(ranges) = multipart {
            let (chunks, content, total) =
                multipart_body(File::from_std(file), ranges, &media, size)
                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            content_type = Some(content);
            length = total;
            Either::Right(StreamBody::new(
                StreamEither::Right(StreamEither::Right(chunks))
                    .map_ok(Frame::data as fn(Bytes) -> Frame<Bytes>),
            ))
        } else if encoded {
            let chunks = gzip.map_or_else(GzipChunks::default, |permit| {
                gzip_chunks(file, size, permit)
            });
            Either::Right(StreamBody::new(
                StreamEither::Right(StreamEither::Left(chunks))
                    .map_ok(Frame::data as fn(Bytes) -> Frame<Bytes>),
            ))
        } else if method == Method::HEAD || length == 0 {
            Either::Left(Full::default())
        } else {
            let mut file = File::from_std(file);
            if offset != 0 {
                file.seek(io::SeekFrom::Start(offset))
                    .await
                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            }
            Either::Right(StreamBody::new(
                StreamEither::Left(ReaderStream::with_capacity(file.take(length), CHUNK_BYTES))
                    .map_ok(Frame::data as fn(Bytes) -> Frame<Bytes>),
            ))
        };
        let mut reply = Response::new(body);
        *reply.status_mut() = status;
        let headers = reply.headers_mut();
        headers.insert(
            CONTENT_TYPE,
            content_type.unwrap_or_else(|| {
                HeaderValue::from_str(media.as_ref()).expect("valid MIME guess")
            }),
        );
        headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
        if let Some((_, value)) = last_modified {
            headers.insert(LAST_MODIFIED, value);
        }
        if let Some(value) = etag {
            headers.insert(ETAG, value);
        }
        if gzip_available {
            headers.insert(VARY, compress::GZIP_VARY);
        }
        if encoded {
            headers.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        } else {
            headers.insert(CONTENT_LENGTH, HeaderValue::from(length));
            headers.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
            // A transiently saturated encoder pool shouldn't persist an
            // identity representation under a gzip-capable cache key.
            if accepts_gzip {
                headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            }
        }
        if let Some(range) = range_header {
            headers.insert(
                CONTENT_RANGE,
                HeaderValue::from_str(&range).expect("numeric Content-Range"),
            );
        }
        Ok(reply)
    }
}

fn conditional_status(
    headers: &HeaderMap,
    modified: Option<SystemTime>,
    etag: Option<&HeaderValue>,
) -> Option<StatusCode> {
    let mut matches = headers.get_all(IF_MATCH).iter();
    if let Some(first) = matches.next() {
        let result = etag_condition(first, matches, |value| {
            fg_core::http_validators::strong_etag_list_matches(
                value.as_bytes(),
                etag.map(HeaderValue::as_bytes),
            )
        });
        if result == Some(false) {
            return Some(StatusCode::PRECONDITION_FAILED);
        }
    } else if let Some(modified) = modified
        && header_date(headers, IF_UNMODIFIED_SINCE).is_some_and(|since| modified > since)
    {
        return Some(StatusCode::PRECONDITION_FAILED);
    }
    not_modified(headers, modified, etag).then_some(StatusCode::NOT_MODIFIED)
}

fn gzip_chunks(file: std::fs::File, size: u64, permit: SemaphorePermit<'static>) -> GzipChunks {
    let (tx, rx) = mpsc::channel(GZIP_QUEUE_DEPTH);
    let worker = tokio::task::spawn_blocking(move || {
        if let Err(error) = encode_file(file, size, &tx) {
            let _ = tx.blocking_send(Err(error));
        }
        permit
    });
    GzipChunks {
        rx: Some(rx),
        worker: Some(worker),
    }
}

fn encode_file(
    mut file: std::fs::File,
    mut remaining: u64,
    tx: &mpsc::Sender<io::Result<Bytes>>,
) -> io::Result<()> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    let mut buffer = [0; CHUNK_BYTES];
    while remaining != 0 && !tx.is_closed() {
        let size = remaining.min(CHUNK_BYTES as u64) as usize;
        let chunk = &mut buffer[..size];
        file.read_exact(chunk)?;
        remaining -= size as u64;
        encoder.write_all(chunk)?;
        if !encoder.get_ref().is_empty()
            && tx
                .blocking_send(Ok(Bytes::from(std::mem::take(encoder.get_mut()))))
                .is_err()
        {
            return Ok(());
        }
    }
    if !tx.is_closed() {
        let _ = tx.blocking_send(Ok(Bytes::from(encoder.finish()?)));
    }
    Ok(())
}

fn empty_reply(status: StatusCode) -> Response<LocalBody> {
    let mut reply = Response::new(Either::Left(Full::default()));
    *reply.status_mut() = status;
    reply
}

fn decode_path(path: &str) -> Option<PathBuf> {
    let mut relative = PathBuf::new();
    for segment in path
        .trim_matches('/')
        .split('/')
        .filter(|segment| !segment.is_empty())
    {
        let segment = percent_decode_str(segment).decode_utf8().ok()?;
        if segment.contains(['/', '\\', ':', '\0']) || segment == "." || segment == ".." {
            return None;
        }
        if !matches!(
            Path::new(segment.as_ref()).components().next(),
            Some(Component::Normal(_))
        ) {
            return None;
        }
        relative.push(segment.as_ref());
    }
    Some(relative)
}

fn lookup(
    root: &Dir,
    path: &Path,
    directory_url: bool,
    clean_urls: bool,
    fallback: Option<&Path>,
) -> Option<OpenStaticFile> {
    if !directory_url && let Some(found) = open_file(root, path, StatusCode::OK) {
        return Some(found);
    }
    if clean_urls && !directory_url && !path.as_os_str().is_empty() {
        let mut html = OsString::from(path);
        html.push(".html");
        if let Some(found) = open_file(root, Path::new(&html), StatusCode::OK) {
            return Some(found);
        }
    }
    open_file(root, &path.join("index.html"), StatusCode::OK)
        .or_else(|| fallback.and_then(|path| open_file(root, path, StatusCode::NOT_FOUND)))
}

fn open_file(root: &Dir, path: &Path, status: StatusCode) -> Option<OpenStaticFile> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = root.open_with(path, &options).ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() {
        return None;
    }
    let modified = if status == StatusCode::OK {
        metadata.modified().ok().map(|time| time.into_std())
    } else {
        None
    };
    Some(OpenStaticFile {
        file: file.into_std(),
        name: path.to_owned(),
        size: metadata.len(),
        modified,
        #[cfg(unix)]
        etag: if status == StatusCode::OK {
            file_etag(&metadata)
        } else {
            None
        },
        #[cfg(not(unix))]
        etag: None,
        status,
    })
}

#[cfg(unix)]
fn file_etag(metadata: &cap_std::fs::Metadata) -> Option<HeaderValue> {
    use cap_std::fs::MetadataExt;
    use std::hash::{DefaultHasher, Hash, Hasher};

    // Include inode identity and change time to distinguish replacements and
    // changes that preserve length and mtime, without reading the file body.
    let mut hasher = DefaultHasher::new();
    (
        metadata.dev(),
        metadata.ino(),
        metadata.len(),
        metadata.mtime(),
        metadata.mtime_nsec(),
        metadata.ctime(),
        metadata.ctime_nsec(),
    )
        .hash(&mut hasher);
    HeaderValue::try_from(format!("W/\"{:016x}\"", hasher.finish())).ok()
}

fn file_modification_date(modified: SystemTime) -> Option<(SystemTime, HeaderValue)> {
    // HTTP dates use whole seconds. Clamp future file timestamps to the
    // response time and omit timestamps outside the formatter's range.
    let seconds = modified
        .min(SystemTime::now())
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_secs();
    if seconds >= 253_402_300_800 {
        return None;
    }
    let date = UNIX_EPOCH + Duration::from_secs(seconds);
    let header = HeaderValue::try_from(httpdate::fmt_http_date(date)).ok()?;
    Some((date, header))
}

fn not_modified(
    headers: &HeaderMap,
    modified: Option<SystemTime>,
    etag: Option<&HeaderValue>,
) -> bool {
    let mut tags = headers.get_all(IF_NONE_MATCH).iter();
    if let Some(first) = tags.next() {
        return etag_condition(first, tags, |value| {
            fg_core::http_validators::weak_etag_list_matches(
                value.as_bytes(),
                etag.map_or(&[], HeaderValue::as_bytes),
            )
        })
        .unwrap_or(false);
    }
    modified.is_some_and(|modified| {
        header_date(headers, IF_MODIFIED_SINCE).is_some_and(|since| modified <= since)
    })
}

fn etag_condition<'a>(
    first: &'a HeaderValue,
    mut rest: impl Iterator<Item = &'a HeaderValue>,
    compare: impl Fn(&HeaderValue) -> Option<bool>,
) -> Option<bool> {
    if first.as_bytes().trim_ascii() == b"*" {
        return rest.next().is_none().then_some(true);
    }
    let mut matched = false;
    let mut has_tag = false;
    for header in std::iter::once(first).chain(rest) {
        if header
            .as_bytes()
            .iter()
            .all(|byte| *byte == b',' || byte.is_ascii_whitespace())
        {
            continue;
        }
        matched |= compare(header)?;
        has_tag = true;
    }
    has_tag.then_some(matched)
}

fn header_date(headers: &HeaderMap, name: HeaderName) -> Option<SystemTime> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    httpdate::parse_http_date(value.to_str().ok()?).ok()
}

enum ByteRanges {
    Full,
    Single(u64, u64),
    Multiple(Vec<(u64, u64)>),
}

fn requested_ranges(headers: &HeaderMap, size: u64) -> Result<ByteRanges, ()> {
    let mut fields = headers.get_all(RANGE).iter();
    let Some(field) = fields.next() else {
        return Ok(ByteRanges::Full);
    };
    let text = field.to_str().map_err(|_| ())?;
    let Some((unit, range)) = text.split_once('=') else {
        return Ok(ByteRanges::Full);
    };
    if !unit.eq_ignore_ascii_case("bytes") || fields.next().is_some() {
        return Ok(ByteRanges::Full);
    }
    if !range.contains(',') {
        return parse_range(range, size)?
            .map(|(start, end)| ByteRanges::Single(start, end))
            .ok_or(());
    }

    let mut ranges = Vec::new();
    let mut count = 0;
    for (index, member) in range.split(',').enumerate() {
        if index >= MAX_BYTE_RANGES * 2 {
            return Ok(ByteRanges::Full);
        }
        let member = member.trim();
        if member.is_empty() {
            continue;
        }
        count += 1;
        if count > MAX_BYTE_RANGES {
            return Ok(ByteRanges::Full);
        }
        let Some((start, end)) = parse_range(member, size)? else {
            continue;
        };
        if ranges
            .iter()
            .any(|&(left, right)| start <= right && left <= end)
        {
            return Ok(ByteRanges::Full);
        }
        ranges.push((start, end));
    }
    match ranges.as_slice() {
        [] => Err(()),
        [(start, end)] => Ok(ByteRanges::Single(*start, *end)),
        _ if ranges
            .iter()
            .map(|&(start, end)| end - start + 1)
            .sum::<u64>()
            == size =>
        {
            Ok(ByteRanges::Full)
        }
        _ => Ok(ByteRanges::Multiple(ranges)),
    }
}

fn parse_range(range: &str, size: u64) -> Result<Option<(u64, u64)>, ()> {
    let (start, end) = range.trim().split_once('-').ok_or(())?;
    if start.is_empty() {
        let suffix = range_number(end)?;
        return Ok((suffix != 0 && size != 0).then(|| (size.saturating_sub(suffix), size - 1)));
    }
    let start = range_number(start)?;
    let end = if end.is_empty() {
        u64::MAX
    } else {
        range_number(end)?
    };
    if start > end {
        return Err(());
    }
    Ok((start < size).then(|| (start, end.min(size - 1))))
}

fn range_number(text: &str) -> Result<u64, ()> {
    if text.is_empty() {
        return Err(());
    }
    // Values above u64 still compare safely against any possible file size.
    text.bytes().try_fold(0_u64, |value, digit| {
        if !digit.is_ascii_digit() {
            return Err(());
        }
        Ok(value
            .saturating_mul(10)
            .saturating_add(u64::from(digit - b'0')))
    })
}

struct MultipartState {
    file: File,
    parts: std::vec::IntoIter<(u64, u64, Bytes)>,
    remaining: u64,
    closing: Option<Bytes>,
}

fn multipart_body(
    file: File,
    ranges: Vec<(u64, u64)>,
    media: &mime::Mime,
    size: u64,
) -> io::Result<(MultipartChunks, HeaderValue, u64)> {
    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(|error| io::Error::other(error.to_string()))?;
    let boundary = format!("{:032x}", u128::from_ne_bytes(random));
    let content_type = HeaderValue::try_from(format!("multipart/byteranges; boundary={boundary}"))
        .expect("ASCII multipart boundary");
    let closing = Bytes::from(format!("\r\n--{boundary}--\r\n"));
    let mut total = closing.len() as u64;
    let mut parts = Vec::with_capacity(ranges.len());
    for (index, (start, end)) in ranges.into_iter().enumerate() {
        let prefix = if index == 0 { "" } else { "\r\n" };
        let header = Bytes::from(format!(
            "{prefix}--{boundary}\r\nContent-Type: {media}\r\nContent-Range: bytes {start}-{end}/{size}\r\n\r\n"
        ));
        let length = end - start + 1;
        total = total
            .checked_add(length)
            .and_then(|bytes| bytes.checked_add(header.len() as u64))
            .ok_or_else(|| io::Error::other("multipart response length overflow"))?;
        parts.push((start, length, header));
    }
    let state = MultipartState {
        file,
        parts: parts.into_iter(),
        remaining: 0,
        closing: Some(closing),
    };
    let chunks = try_unfold(state, |mut state| async move {
        if state.remaining != 0 {
            let limit = state.remaining.min(CHUNK_BYTES as u64);
            let mut chunk = Vec::with_capacity(limit as usize);
            let read = (&mut state.file).take(limit).read_buf(&mut chunk).await?;
            if read == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            state.remaining -= read as u64;
            return Ok(Some((Bytes::from(chunk), state)));
        }
        if let Some((start, length, header)) = state.parts.next() {
            state.file.seek(io::SeekFrom::Start(start)).await?;
            state.remaining = length;
            return Ok(Some((header, state)));
        }
        Ok(state.closing.take().map(|closing| (closing, state)))
    });
    Ok((MultipartChunks(Box::pin(chunks)), content_type, total))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    use futures_util::StreamExt;
    use http_body_util::BodyExt;
    use tempfile::tempdir;

    /// Compiles a `StaticFiles` rooted at `root` with a throwaway config
    /// directory so the root/config separation check passes.
    async fn compiled(root: &Path, clean_urls: bool, not_found: Option<&str>) -> StaticFiles {
        let config = tempdir().expect("create temp config dir");
        StaticFiles::compile(
            RawStatic {
                root: root.to_path_buf(),
                clean_urls,
                not_found: not_found.map(PathBuf::from),
                gzip: false,
            },
            config.path(),
            &[],
        )
        .await
        .expect("compile static files")
    }

    fn write(root: &Path, relative: &str, contents: &str) {
        let target = root.join(relative);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).expect("create parent directory");
        }
        std::fs::write(target, contents).expect("write test file");
    }

    async fn body_of(reply: Response<LocalBody>) -> Bytes {
        BodyExt::collect(reply.into_body())
            .await
            .expect("collect body")
            .to_bytes()
    }

    #[tokio::test]
    async fn gzip_permit_tracks_queued_data_and_cancellation() {
        static ONE: Semaphore = Semaphore::const_new(1);
        let site = tempdir().unwrap();
        let path = site.path().join("file.html");
        let raw = "A static fixture that compresses to a small response.".repeat(20);
        std::fs::write(&path, &raw).unwrap();
        let open = || std::fs::File::open(&path).unwrap();
        let deadline = Duration::from_secs(2);
        let chunks = gzip_chunks(open(), raw.len() as u64, ONE.try_acquire().unwrap());
        tokio::time::timeout(deadline, async {
            while !chunks.worker.as_ref().unwrap().is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(ONE.try_acquire().is_err(), "queued bytes retain the slot");
        drop(chunks);

        let permit = tokio::time::timeout(deadline, ONE.acquire())
            .await
            .unwrap()
            .unwrap();
        let mut chunks = gzip_chunks(open(), raw.len() as u64, permit);
        let mut compressed = Vec::new();
        while let Some(chunk) = chunks.next().await {
            compressed.extend_from_slice(&chunk.unwrap());
        }
        let mut decoded = Vec::new();
        flate2::read::GzDecoder::new(compressed.as_slice())
            .read_to_end(&mut decoded)
            .unwrap();
        assert_eq!(decoded, raw.as_bytes());
    }

    #[tokio::test]
    async fn gzip_head_stays_negotiated_when_compressors_are_busy() {
        let site = tempdir().unwrap();
        let raw = "Static response fixture. ".repeat(30);
        write(site.path(), "index.html", &raw);
        let mut files = compiled(site.path(), false, None).await;
        files.gzip = true;
        let busy = GZIP_WORKERS.try_acquire_many(MAX_GZIP_RESPONSES).unwrap();
        let mut accept = HeaderMap::new();
        accept.insert(
            hyper::header::ACCEPT_ENCODING,
            HeaderValue::from_static("gzip"),
        );

        let head = files.serve(&Method::HEAD, "/", &accept).await.unwrap();
        assert_eq!(head.headers()[CONTENT_ENCODING], "gzip");
        assert_eq!(head.headers()[VARY], compress::GZIP_VARY);
        assert!(!head.headers().contains_key(CONTENT_LENGTH));
        assert!(!head.headers().contains_key(CACHE_CONTROL));
        assert!(body_of(head).await.is_empty());

        let fallback = files.serve(&Method::GET, "/", &accept).await.unwrap();
        assert!(!fallback.headers().contains_key(CONTENT_ENCODING));
        assert_eq!(fallback.headers()[VARY], compress::GZIP_VARY);
        assert_eq!(fallback.headers()[CACHE_CONTROL], "no-store");
        assert_eq!(fallback.headers()[CONTENT_LENGTH], raw.len().to_string());
        assert_eq!(body_of(fallback).await.as_ref(), raw.as_bytes());
        drop(busy);
    }

    #[tokio::test]
    async fn clean_urls_fallback_chain() {
        let site = tempdir().expect("create temp site root");
        write(site.path(), "about.html", "about via html");
        write(site.path(), "about/index.html", "about via index");
        let files = compiled(site.path(), true, None).await;
        // `/about` itself misses; `$uri.html` must win over `$uri/index.html`.
        let reply = files
            .serve(&Method::GET, "/about", &HeaderMap::new())
            .await
            .expect("serve clean url");
        assert_eq!(reply.status(), StatusCode::OK);
        assert_eq!(body_of(reply).await, Bytes::from_static(b"about via html"));
    }

    #[tokio::test]
    async fn clean_urls_index_fallback() {
        let site = tempdir().expect("create temp site root");
        write(site.path(), "about/index.html", "about via index");
        let files = compiled(site.path(), true, None).await;
        let reply = files
            .serve(&Method::GET, "/about", &HeaderMap::new())
            .await
            .expect("serve clean url index fallback");
        assert_eq!(reply.status(), StatusCode::OK);
        assert_eq!(body_of(reply).await, Bytes::from_static(b"about via index"));
    }

    #[tokio::test]
    async fn not_found_page_served_when_all_miss() {
        let site = tempdir().expect("create temp site root");
        write(site.path(), "404.html", "custom 404 page");
        let files = compiled(site.path(), true, Some("404.html")).await;
        let reply = files
            .serve(&Method::GET, "/missing", &HeaderMap::new())
            .await
            .expect("serve not-found page");
        assert_eq!(reply.status(), StatusCode::NOT_FOUND);
        assert_eq!(reply.headers().get(CONTENT_TYPE).unwrap(), "text/html");
        assert_eq!(body_of(reply).await, Bytes::from_static(b"custom 404 page"));
    }

    #[tokio::test]
    async fn no_clean_urls_no_fallback() {
        let site = tempdir().expect("create temp site root");
        write(site.path(), "about.html", "about via html");
        let files = compiled(site.path(), false, None).await;
        // With clean URLs disabled `/about` must not consult `about.html`.
        let missed = files.serve(&Method::GET, "/about", &HeaderMap::new()).await;
        assert_eq!(missed.unwrap_err(), StatusCode::NOT_FOUND);
        // The exact file still serves directly.
        let direct = files
            .serve(&Method::GET, "/about.html", &HeaderMap::new())
            .await
            .expect("serve exact path");
        assert_eq!(direct.status(), StatusCode::OK);
        assert_eq!(body_of(direct).await, Bytes::from_static(b"about via html"));
    }
}
