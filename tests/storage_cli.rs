#![cfg(all(unix, feature = "mod-storage"))]

use std::{
    net::SocketAddr,
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use fg_auth::{
    AccountManager,
    token::{TokenInput, TokenManager},
};
use fg_config::ConfigStore;
use http_body_util::{BodyExt, Full};
use hyper::{HeaderMap, Method, Request, StatusCode, body::Bytes, header};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    net::TcpStream,
    process::Command,
    time::timeout,
};

const DEADLINE: Duration = Duration::from_secs(8);
const LOCAL_FILES: &str = "/api/storage/files/local";
const MOUNTS: &str = "/api/storage/mounts";
const MKDIR: &str = "/api/storage/files/writable/mkdir";

#[allow(dead_code)]
#[path = "gateway/common.rs"]
mod gateway_fixture;

async fn get(
    address: SocketAddr,
    path: &str,
    token: Option<&str>,
    range: Option<&str>,
) -> Result<(StatusCode, HeaderMap, Bytes)> {
    request(address, Method::GET, path, token, range, None).await
}

async fn request(
    address: SocketAddr,
    method: Method,
    path: &str,
    token: Option<&str>,
    range: Option<&str>,
    json: Option<&str>,
) -> Result<(StatusCode, HeaderMap, Bytes)> {
    let auth = token.map(|token| format!("Bearer {token}"));
    request_with_credentials(
        address,
        method,
        path,
        auth.as_deref().map(|value| (header::AUTHORIZATION, value)),
        range,
        json,
    )
    .await
}

async fn request_with_credentials(
    address: SocketAddr,
    method: Method,
    path: &str,
    credentials: Option<(header::HeaderName, &str)>,
    range: Option<&str>,
    json: Option<&str>,
) -> Result<(StatusCode, HeaderMap, Bytes)> {
    let operation = format!("{method} {path}");
    timeout(DEADLINE, async {
        let stream = TcpStream::connect(address).await?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(connection);
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, address.to_string())
            .header(header::CONNECTION, "close");
        if let Some((name, value)) = credentials {
            request = request.header(name, value);
        }
        if let Some(range) = range {
            request = request.header(header::RANGE, range);
        }
        if json.is_some() {
            request = request.header(header::CONTENT_TYPE, "application/json");
        }
        let body = Bytes::copy_from_slice(json.unwrap_or_default().as_bytes());
        let response = sender.send_request(request.body(Full::new(body))?).await?;
        let (parts, body) = response.into_parts();
        Ok::<_, anyhow::Error>((
            parts.status,
            parts.headers,
            body.collect().await?.to_bytes(),
        ))
    })
    .await
    .with_context(|| format!("{operation} timed out"))?
    .with_context(|| operation)
}

fn token(manager: &TokenManager, level: &str) -> Result<String> {
    Ok(manager
        .create(
            TokenInput {
                name: format!("storage-{level}"),
                scopes: vec![format!("storage:{level}")],
                disabled: false,
                expires_at: None,
                group: None,
            },
            OffsetDateTime::now_utc(),
        )?
        .1)
}

#[tokio::test]
async fn directory_storage_webdav_reads_one_https_collection_and_cancels() -> Result<()> {
    use std::convert::Infallible;

    use futures_util::{StreamExt, stream};
    use http_body_util::StreamBody;
    use hyper::{Response, body::Frame, server::conn::http1, service::service_fn};
    use tokio::{net::TcpListener, sync::mpsc};

    const READY: u8 = 0;
    const HOLD: u8 = 1;
    const REDIRECT: u8 = 2;
    const FOREIGN: u8 = 3;
    const LARGE: u8 = 4;
    const LIST_READY: u8 = 5;
    const LIST_FOREIGN: u8 = 6;
    const LIST_NESTED: u8 = 7;
    const LIST_ENCODED: u8 = 8;
    const LIST_DUPLICATE: u8 = 9;
    const LIST_MANY: u8 = 10;
    const LIST_HOLD: u8 = 11;
    const CHILD_READY: u8 = 12;
    const CHILD_OUTSIDE: u8 = 13;
    const CHILD_NO_ROOT: u8 = 14;
    const CHILD_HOLD: u8 = 15;
    const FILE_STAT: u8 = 16;
    const FILE_STAT_OTHER: u8 = 17;
    const FILE_STAT_HOLD: u8 = 18;
    const CHILD_STAT: u8 = 19;
    const CHILD_STAT_OTHER: u8 = 20;
    const CHILD_STAT_HOLD: u8 = 21;
    const DOWNLOAD_ROOT: u8 = 22;
    const DOWNLOAD_CHILD: u8 = 23;
    const DOWNLOAD_LARGE_STAT: u8 = 24;
    const DOWNLOAD_LARGE_BODY: u8 = 25;
    const DOWNLOAD_REDIRECT: u8 = 26;
    const DOWNLOAD_PARTIAL: u8 = 27;
    const DOWNLOAD_ENCODED: u8 = 28;
    const DOWNLOAD_MISMATCH: u8 = 29;
    const DOWNLOAD_WRONG_FILE: u8 = 30;
    const DOWNLOAD_HOLD: u8 = 31;
    const DOWNLOAD_TAG: u8 = 32;
    const DOWNLOAD_TAG_CHANGED: u8 = 33;
    const DOWNLOAD_TAG_PRECONDITION: u8 = 34;
    const DOWNLOAD_TAG_MISSING: u8 = 35;
    const DOWNLOAD_TAG_DUPLICATE: u8 = 36;
    const DOWNLOAD_TAG_WEAK: u8 = 37;
    const DOWNLOAD_TAG_INVALID: u8 = 38;
    const DOWNLOAD_TAG_CONFLICT: u8 = 39;
    const RANGE_ROOT: u8 = 40;
    const RANGE_CHILD: u8 = 41;
    const RANGE_WEAK_TAG: u8 = 42;
    const RANGE_NO_SIZE: u8 = 43;
    const RANGE_WRONG_TOTAL: u8 = 44;
    const RANGE_DUPLICATE: u8 = 45;
    const RANGE_WRONG_TAG: u8 = 46;
    const RANGE_SHORT: u8 = 47;
    const RANGE_FULL: u8 = 48;
    const RANGE_HOLD: u8 = 49;
    const RANGE_NEXT: u8 = 50;
    const RANGE_CHANGED_REVISION: u8 = 51;
    const RANGE_RESIZED: u8 = 52;
    const CHILD_WITH_FOLDER: u8 = 53;
    const NESTED_LIST: u8 = 54;
    const NESTED_LIST_OUTSIDE: u8 = 55;
    const NESTED_LIST_HOLD: u8 = 56;
    const NESTED_STAT: u8 = 57;
    const NESTED_STAT_OTHER: u8 = 58;
    const NESTED_STAT_HOLD: u8 = 59;
    const NESTED_DOWNLOAD: u8 = 60;
    const NESTED_RANGE: u8 = 61;
    const DEEP_LIST: u8 = 62;
    const DEEP_LIST_OUTSIDE: u8 = 63;
    const DEEP_STAT: u8 = 64;
    const DEEP_DOWNLOAD: u8 = 65;
    const DEEP_RANGE: u8 = 66;
    const STREAM_READY: u8 = 67;
    const STREAM_SHORT: u8 = 68;
    const STREAM_OVERFLOW: u8 = 69;
    const STREAM_HOLD: u8 = 70;
    const STREAM_PRECONDITION: u8 = 71;
    const STREAM_RANGE_READY: u8 = 72;
    const STREAM_RANGE_SHORT: u8 = 73;
    const STREAM_RANGE_WRONG: u8 = 74;
    const STREAM_RANGE_PRECONDITION: u8 = 75;
    const STREAM_BYTES: usize = 9 * 1024 * 1024;
    const STREAM_RANGE_LENGTH: usize = 2 * 1024 * 1024;
    const STREAM_REQUEST_RANGE: &str = "bytes=7340032-";
    const STREAM_UPSTREAM_RANGE: &str = "bytes=7340032-9437183";
    const STREAM_CONTENT_RANGE: &str = "bytes 7340032-9437183/9437184";
    const DEEP_PREFIX_XML: &str = "/dav/sub/inner%20&amp;%20notes/three/four/five/six/seven/eight/";
    const DEEP_ANCESTORS: [&str; 8] = [
        "sub",
        "inner & notes",
        "three",
        "four",
        "five",
        "six",
        "seven",
        "eight",
    ];
    const NESTED_PREFIX_XML: &str = "/dav/sub/inner%20&amp;%20notes/";
    const EXPECTED_TAG: &str = r#""fixture&v1""#;
    const EXPECTED_RANGE: &str = "bytes 1048578-1048581/2097152";
    const FILE_REVISION: &str = "x-ferrumgate-file-revision";
    const CHECK: &str = "/api/storage/mounts/dav/webdav-check";
    const LIST: &str = "/api/storage/mounts/dav/webdav-list";
    const CHILD: &str = "/api/storage/mounts/dav/webdav-list-child";
    const STAT: &str = "/api/storage/mounts/dav/webdav-file-stat";
    const DOWNLOAD: &str = "/api/storage/mounts/dav/webdav-file-download";
    const RANGE: &str = "/api/storage/mounts/dav/webdav-file-range";
    const SHA256: &str = "/api/storage/mounts/dav/webdav-file-sha256";
    const STREAM_PATH: &str = "/api/storage/files/dav/webdav-stream";
    const ROOT_XML: &str = r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/dav/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>"#;
    const FILE_XML: &str = r#"<D:response><D:href>/dav/report%20%26%20notes.txt</D:href><D:propstat><D:prop><D:resourcetype/><D:getcontentlength>19</D:getcontentlength></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"#;
    const DIR_XML: &str = r#"<D:response><D:href>sub/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"#;
    struct StreamDrop(mpsc::UnboundedSender<(u8, bool)>);
    impl Drop for StreamDrop {
        fn drop(&mut self) {
            let _ = self.0.send((STREAM_HOLD, false));
        }
    }
    let fixture = tempfile::tempdir()?;
    let store = ConfigStore::open(fixture.path())?;
    store.save(
        "ferrumgate",
        &json!({"restrictOutbound": true, "disableUpdateCheck": true}),
    )?;
    let ca = gateway_fixture::Ca::new()?;
    ca.write(fixture.path())?;
    let tls = ca.identity("127.0.0.1")?.acceptor(b"http/1.1")?;
    let pem = std::fs::read_to_string(fixture.path().join("ca.pem"))?;
    let peer = TcpListener::bind("127.0.0.1:0").await?;
    let peer_addr = peer.local_addr()?;
    let (seen, mut traffic) = mpsc::unbounded_channel();
    let mode = Arc::new(AtomicU8::new(READY));
    let peer_mode = mode.clone();
    let server = tokio::spawn(async move {
        while let Ok((stream, _)) = peer.accept().await {
            let tls = tls.clone();
            let mode = peer_mode.clone();
            let seen = seen.clone();
            tokio::spawn(async move {
                let Ok(stream) = tls.accept(stream).await else {
                    return;
                };
                let _ = http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(stream),
                        service_fn(move |request: Request<hyper::body::Incoming>| {
                            let mode = mode.load(Ordering::Relaxed);
                            let download_get = matches!(
                                mode,
                                DOWNLOAD_ROOT..=RANGE_RESIZED | NESTED_DOWNLOAD | NESTED_RANGE | DEEP_DOWNLOAD | DEEP_RANGE | STREAM_READY..=STREAM_RANGE_PRECONDITION
                            ) && request.method() == Method::GET;
                            let depth = if matches!(
                                mode,
                                LIST_READY..=CHILD_HOLD | CHILD_WITH_FOLDER..=NESTED_LIST_HOLD | DEEP_LIST | DEEP_LIST_OUTSIDE
                            ) {
                                "1"
                            } else {
                                "0"
                            };
                            let target = match mode {
                                CHILD_READY..=CHILD_HOLD | CHILD_WITH_FOLDER => "/dav/sub/",
                                NESTED_LIST..=NESTED_LIST_HOLD => "/dav/sub/inner%20&%20notes/",
                                NESTED_STAT..=NESTED_RANGE => "/dav/sub/inner%20&%20notes/report%20&%20notes.txt",
                                FILE_STAT..=FILE_STAT_HOLD | DOWNLOAD_ROOT | DOWNLOAD_LARGE_STAT..=RANGE_ROOT | RANGE_WEAK_TAG..=RANGE_RESIZED | STREAM_READY..=STREAM_RANGE_PRECONDITION => "/dav/report%20&%20notes.txt",
                                CHILD_STAT..=CHILD_STAT_HOLD | DOWNLOAD_CHILD | RANGE_CHILD => "/dav/sub%20&%20docs/report%20&%20notes.txt",
                                DEEP_LIST | DEEP_LIST_OUTSIDE => "/dav/sub/inner%20&%20notes/three/four/five/six/seven/eight/",
                                DEEP_STAT..=DEEP_RANGE => "/dav/sub/inner%20&%20notes/three/four/five/six/seven/eight/report%20&%20notes.txt",
                                _ => "/dav/",
                            };
                            let method_and_headers = if download_get {
                                let expects_range = matches!(mode, RANGE_ROOT..=RANGE_RESIZED | NESTED_RANGE | DEEP_RANGE | STREAM_RANGE_READY..=STREAM_RANGE_PRECONDITION);
                                let expects_tag = expects_range || matches!(mode, DOWNLOAD_TAG..=DOWNLOAD_TAG_DUPLICATE | STREAM_READY..=STREAM_PRECONDITION);
                                request.headers().get(header::ACCEPT_ENCODING).is_some_and(|value| value == "identity")
                                    && !request.headers().contains_key("depth")
                                    && if expects_range {
                                        let expected = if matches!(mode, STREAM_RANGE_READY..=STREAM_RANGE_PRECONDITION) {
                                            STREAM_UPSTREAM_RANGE
                                        } else if mode == RANGE_NEXT {
                                            "bytes=1048582-1048583"
                                        } else {
                                            "bytes=1048578-1048581"
                                        };
                                        request.headers().get(header::RANGE).is_some_and(|value| value == expected)
                                    } else {
                                        !request.headers().contains_key(header::RANGE)
                                    }
                                    && if expects_tag {
                                        request.headers().get(header::IF_MATCH).is_some_and(|value| value == EXPECTED_TAG)
                                    } else {
                                        !request.headers().contains_key(header::IF_MATCH)
                                    }
                            } else {
                                request.method().as_str() == "PROPFIND"
                                    && request.headers().get("depth").is_some_and(|value| value == depth)
                            };
                            let valid = method_and_headers
                                && request
                                    .uri()
                                    .path_and_query()
                                    .is_some_and(|path| path == target)
                                && request
                                    .headers()
                                    .get(header::AUTHORIZATION)
                                    .is_some_and(|value| value == "Basic dXNlcjpwYXNz");
                            let seen = seen.clone();
                            async move {
                                let requested_validator = if !download_get && matches!(mode, DOWNLOAD_TAG..=RANGE_RESIZED | NESTED_RANGE | DEEP_RANGE | STREAM_READY..=STREAM_RANGE_PRECONDITION) {
                                    let body = request.into_body().collect().await.ok().map(|body| body.to_bytes());
                                    body.is_some_and(|bytes| bytes.windows(b"<D:getetag/>".len()).any(|part| part == b"<D:getetag/>"))
                                } else {
                                    true
                                };
                                let _ = seen.send((mode, valid && requested_validator));
                                if download_get && matches!(mode, STREAM_READY..=STREAM_RANGE_PRECONDITION) {
                                    if matches!(mode, STREAM_PRECONDITION | STREAM_RANGE_PRECONDITION) {
                                        return Ok(Response::builder().status(StatusCode::PRECONDITION_FAILED)
                                            .body(Full::new(Bytes::new()).boxed_unsync()).unwrap());
                                    }
                                    const PIECE: &[u8] = &[b'x'; 64 * 1024];
                                    let frames = if mode == STREAM_HOLD {
                                        let drop_signal = StreamDrop(seen);
                                        stream::iter([Ok(Frame::data(Bytes::from_static(PIECE)))])
                                            .chain(stream::once(async move {
                                                let _drop_signal = drop_signal;
                                                std::future::pending::<Result<Frame<Bytes>, Infallible>>().await
                                            })).boxed()
                                    } else {
                                        let pieces = match mode {
                                            STREAM_SHORT | STREAM_RANGE_SHORT => 1,
                                            STREAM_RANGE_READY | STREAM_RANGE_WRONG => STREAM_RANGE_LENGTH / PIECE.len(),
                                            _ => STREAM_BYTES / PIECE.len(),
                                        };
                                        stream::iter((0..pieces).map(|_| Ok(Frame::data(Bytes::from_static(PIECE)))))
                                            .chain(stream::iter((mode == STREAM_OVERFLOW).then(|| Ok(Frame::data(Bytes::from_static(b"!")))))).boxed()
                                    };
                                    let mut response = Response::builder().header(header::ETAG, EXPECTED_TAG);
                                    if matches!(mode, STREAM_RANGE_READY..=STREAM_RANGE_WRONG) {
                                        let returned_range = if mode == STREAM_RANGE_WRONG {
                                            "bytes 7340032-9437183/9437185"
                                        } else {
                                            STREAM_CONTENT_RANGE
                                        };
                                        response = response.status(StatusCode::PARTIAL_CONTENT)
                                            .header(header::CONTENT_RANGE, returned_range);
                                    }
                                    return Ok(response.body(StreamBody::new(frames).boxed_unsync()).unwrap());
                                }
                                if download_get {
                                    if matches!(mode, DOWNLOAD_HOLD | RANGE_HOLD) {
                                        std::future::pending::<()>().await;
                                    }
                                    let mut answer = Response::builder().status(StatusCode::OK);
                                    let body = match mode {
                                        DOWNLOAD_REDIRECT => {
                                            answer = answer.status(StatusCode::FOUND)
                                                .header(header::LOCATION, "/other/");
                                            Bytes::new()
                                        }
                                        DOWNLOAD_LARGE_BODY => {
                                            answer = answer.header(header::TRANSFER_ENCODING, "chunked");
                                            Bytes::from(vec![0; 1024 * 1024 + 1])
                                        }
                                        DOWNLOAD_PARTIAL => {
                                            answer = answer.status(StatusCode::PARTIAL_CONTENT)
                                                .header(header::CONTENT_RANGE, "bytes 0-2/19");
                                            Bytes::from_static(b"tru")
                                        }
                                        DOWNLOAD_ENCODED => {
                                            answer = answer.header(header::CONTENT_ENCODING, "gzip");
                                            Bytes::from_static(b"trusted report body")
                                        }
                                        DOWNLOAD_MISMATCH => Bytes::from_static(b"short content"),
                                        DOWNLOAD_TAG => {
                                            answer = answer.header(header::ETAG, EXPECTED_TAG);
                                            Bytes::from_static(b"trusted report body")
                                        }
                                        DOWNLOAD_TAG_CHANGED => {
                                            answer = answer.header(header::ETAG, r#""fixture-v2""#);
                                            Bytes::from_static(b"changed report body")
                                        }
                                        DOWNLOAD_TAG_PRECONDITION => {
                                            answer = answer.status(StatusCode::PRECONDITION_FAILED);
                                            Bytes::new()
                                        }
                                        DOWNLOAD_TAG_DUPLICATE => {
                                            answer = answer.header(header::ETAG, EXPECTED_TAG)
                                                .header(header::ETAG, EXPECTED_TAG);
                                            Bytes::from_static(b"trusted report body")
                                        }
                                        RANGE_ROOT..=RANGE_SHORT | RANGE_NEXT | NESTED_RANGE | DEEP_RANGE => {
                                            let content_range = if mode == RANGE_WRONG_TOTAL {
                                                "bytes 1048578-1048581/2097153"
                                            } else if mode == RANGE_NEXT {
                                                "bytes 1048582-1048583/2097152"
                                            } else {
                                                EXPECTED_RANGE
                                            };
                                            let tag = if mode == RANGE_WRONG_TAG {
                                                r#""fixture-v2""#
                                            } else {
                                                EXPECTED_TAG
                                            };
                                            answer = answer
                                                .status(StatusCode::PARTIAL_CONTENT)
                                                .header(header::CONTENT_RANGE, content_range)
                                                .header(header::ETAG, tag);
                                            if mode == RANGE_DUPLICATE {
                                                answer = answer.header(header::CONTENT_RANGE, EXPECTED_RANGE);
                                            }
                                            if mode == RANGE_SHORT {
                                                answer = answer.header(header::TRANSFER_ENCODING, "chunked");
                                                Bytes::from_static(b"ran")
                                            } else if mode == RANGE_NEXT {
                                                Bytes::from_static(b"e!")
                                            } else {
                                                Bytes::from_static(b"rang")
                                            }
                                        }
                                        _ => Bytes::from_static(b"trusted report body"),
                                    };
                                    return Ok::<_, Infallible>(answer.body(Full::new(body).boxed_unsync()).unwrap());
                                }
                                if matches!(mode, HOLD | LIST_HOLD | CHILD_HOLD | FILE_STAT_HOLD | CHILD_STAT_HOLD | NESTED_LIST_HOLD | NESTED_STAT_HOLD) {
                                    std::future::pending::<()>().await;
                                }
                                let mut answer =
                                    Response::builder().status(StatusCode::MULTI_STATUS);
                                let body = match mode {
                                    REDIRECT => {
                                        answer = answer
                                            .status(StatusCode::FOUND)
                                            .header(header::LOCATION, "/other/");
                                        String::new()
                                    }
                                    FOREIGN => ROOT_XML.replace(
                                        "<D:href>/dav/",
                                        "<D:href>https://other.example.test/dav/",
                                    ),
                                    LARGE => "a".repeat(64 * 1024 + 1),
                                    LIST_READY..=LIST_MANY => {
                                        let file =
                                            match mode {
                                                LIST_FOREIGN => FILE_XML.replace(
                                                    "/dav/report",
                                                    "https://other.example.test/dav/report",
                                                ),
                                                LIST_NESTED => FILE_XML
                                                    .replace("/dav/report", "/dav/sub/report"),
                                                LIST_ENCODED => FILE_XML
                                                    .replace("/dav/report", "/dav/sub%2Freport"),
                                                _ => FILE_XML.to_owned(),
                                            };
                                        let extra = match mode {
                                            LIST_DUPLICATE => {
                                                FILE_XML.replace("report%20", "%72eport%20")
                                            }
                                            LIST_MANY => FILE_XML.replace("report", "other"),
                                            _ => String::new(),
                                        };
                                        let root =
                                            ROOT_XML.strip_suffix("</D:multistatus>").unwrap();
                                        format!("{root}{file}{DIR_XML}{extra}</D:multistatus>")
                                    }
                                    CHILD_READY | CHILD_OUTSIDE | CHILD_NO_ROOT | CHILD_WITH_FOLDER => {
                                        let root = if mode == CHILD_NO_ROOT {
                                            r#"<D:multistatus xmlns:D="DAV:">"#.to_owned()
                                        } else {
                                            ROOT_XML
                                                .strip_suffix("</D:multistatus>")
                                                .unwrap()
                                                .replace("/dav/", "/dav/sub/")
                                        };
                                        let file = if mode == CHILD_OUTSIDE {
                                            FILE_XML.to_owned()
                                        } else {
                                            FILE_XML.replace("/dav/report", "report")
                                        };
                                        let extra = if mode == CHILD_WITH_FOLDER {
                                            DIR_XML.replace(">sub/", ">inner%20%26%20notes/")
                                        } else {
                                            String::new()
                                        };
                                        format!("{root}{file}{extra}</D:multistatus>")
                                    }
                                    NESTED_LIST | NESTED_LIST_OUTSIDE | DEEP_LIST | DEEP_LIST_OUTSIDE => {
                                        let root = ROOT_XML.strip_suffix("</D:multistatus>")
                                            .unwrap()
                                            .replace("/dav/", if mode >= DEEP_LIST { DEEP_PREFIX_XML } else { NESTED_PREFIX_XML });
                                        let path = if matches!(mode, NESTED_LIST | DEEP_LIST) {
                                            "report"
                                        } else {
                                            "/dav/sub/other/report"
                                        };
                                        let file = FILE_XML.replace("/dav/report", path);
                                        format!("{root}{file}</D:multistatus>")
                                    }
                                    FILE_STAT | FILE_STAT_OTHER | CHILD_STAT | CHILD_STAT_OTHER | NESTED_STAT | NESTED_STAT_OTHER | DEEP_STAT => {
                                        let file = FILE_XML.replace(
                                            "</D:prop>",
                                            "<D:getlastmodified>2026-12-02T17:23:45-05:00</D:getlastmodified></D:prop>",
                                        );
                                        let file = match mode {
                                            FILE_STAT_OTHER => file.replace("/dav/report", "/dav/sub/report"),
                                            CHILD_STAT => file.replace("/dav/report", "/dav/sub%20%26%20docs/report"),
                                            CHILD_STAT_OTHER => file.replace("/dav/report", "/dav/other/report"),
                                            NESTED_STAT => file.replace("/dav/", NESTED_PREFIX_XML),
                                            DEEP_STAT => file.replace("/dav/", DEEP_PREFIX_XML),
                                            NESTED_STAT_OTHER => file.replace("/dav/report", "/dav/sub/report"),
                                            _ => file,
                                        };
                                        format!(r#"<D:multistatus xmlns:D="DAV:">{file}</D:multistatus>"#)
                                    }
                                    STREAM_READY..=STREAM_RANGE_PRECONDITION => {
                                        let file = FILE_XML.replace("<D:getcontentlength>19", &format!("<D:getcontentlength>{STREAM_BYTES}"))
                                            .replace("</D:prop>", "<D:getetag>&quot;fixture&amp;v1&quot;</D:getetag></D:prop>");
                                        format!("<D:multistatus xmlns:D=\"DAV:\">{file}</D:multistatus>")
                                    }
                                    DOWNLOAD_ROOT..=DOWNLOAD_TAG_CONFLICT | NESTED_DOWNLOAD | DEEP_DOWNLOAD => {
                                        let file = match mode {
                                            DOWNLOAD_CHILD => FILE_XML.replace("/dav/report", "/dav/sub%20%26%20docs/report"),
                                            NESTED_DOWNLOAD => FILE_XML.replace("/dav/", NESTED_PREFIX_XML),
                                            DEEP_DOWNLOAD => FILE_XML.replace("/dav/", DEEP_PREFIX_XML),
                                            DOWNLOAD_LARGE_STAT => FILE_XML.replace(">19<", ">1048577<"),
                                            DOWNLOAD_LARGE_BODY => FILE_XML.replace("<D:getcontentlength>19</D:getcontentlength>", ""),
                                            DOWNLOAD_WRONG_FILE => FILE_XML.replace("/dav/report", "/dav/other/report"),
                                            DOWNLOAD_TAG..=DOWNLOAD_TAG_DUPLICATE => FILE_XML.replace("</D:prop>", "<D:getetag>&quot;fixture&amp;v1&quot;</D:getetag></D:prop>"),
                                            DOWNLOAD_TAG_WEAK => FILE_XML.replace("</D:prop>", "<D:getetag>W/&quot;fixture&amp;v1&quot;</D:getetag></D:prop>"),
                                            DOWNLOAD_TAG_INVALID => FILE_XML.replace("</D:prop>", "<D:getetag>*</D:getetag></D:prop>"),
                                            DOWNLOAD_TAG_CONFLICT => FILE_XML.replace("</D:prop>", "<D:getetag>&quot;fixture&amp;v1&quot;</D:getetag><D:getetag>&quot;fixture-v2&quot;</D:getetag></D:prop>"),
                                            _ => FILE_XML.to_owned(),
                                        };
                                        format!(r#"<D:multistatus xmlns:D="DAV:">{file}</D:multistatus>"#)
                                    }
                                    RANGE_ROOT..=RANGE_RESIZED | NESTED_RANGE | DEEP_RANGE => {
                                        let size = if mode == RANGE_NO_SIZE {
                                            ""
                                        } else if mode == RANGE_RESIZED {
                                            "<D:getcontentlength>2097153</D:getcontentlength>"
                                        } else {
                                            "<D:getcontentlength>2097152</D:getcontentlength>"
                                        };
                                        let tag = match mode {
                                            RANGE_WEAK_TAG => "W/&quot;fixture&amp;v1&quot;",
                                            RANGE_CHANGED_REVISION => "&quot;fixture&amp;v2&quot;",
                                            _ => "&quot;fixture&amp;v1&quot;",
                                        };
                                        let file = FILE_XML
                                            .replace("<D:getcontentlength>19</D:getcontentlength>", size)
                                            .replace("</D:prop>", &format!("<D:getetag>{tag}</D:getetag></D:prop>"));
                                        let file = match mode {
                                            RANGE_CHILD => file.replace("/dav/report", "/dav/sub%20%26%20docs/report"),
                                            NESTED_RANGE => file.replace("/dav/", NESTED_PREFIX_XML),
                                            DEEP_RANGE => file.replace("/dav/", DEEP_PREFIX_XML),
                                            _ => file,
                                        };
                                        format!(r#"<D:multistatus xmlns:D="DAV:">{file}</D:multistatus>"#)
                                    }
                                    _ => ROOT_XML.to_owned(),
                                };
                                Ok::<_, Infallible>(
                                    answer.body(Full::new(Bytes::from(body)).boxed_unsync()).unwrap(),
                                )
                            }
                        }),
                    )
                    .await;
            });
        }
    });
    let mount = |key: &str, url: String, read_only: bool, skip_verify: bool| {
        json!({
            "key":key, "name":key, "kind":"webdav", "enable":true, "readOnly":read_only,
            "skipVerify":skip_verify, "url":url, "username":"user", "password":"pass",
            "webdavCheckCaPem":pem,
        })
    };
    let target = format!("https://{peer_addr}/dav");
    store.save(
        "storage",
        &json!({"maxListEntries":2,"mounts":[
            mount("dav", target.clone(), true, false),
            mount("plain", format!("http://{peer_addr}/dav"), true, false),
            mount("skipped", target.clone(), true, true),
            mount("writable", target.clone(), false, false),
            {"key":"no-ca", "name":"no-ca", "kind":"webdav", "enable":true,
             "readOnly":true, "url":target, "username":"user", "password":"pass"},
            mount("wrong", format!("https://localhost:{}/dav", peer_addr.port()), true, false),
        ]}),
    )?;
    let (accounts, _) = AccountManager::open(store.clone(), Some("Storage-admin-fixture$123"))?;
    accounts.change_credentials(
        "Storage-admin-fixture$123",
        "operator",
        "Storage-WebDAV$123",
    )?;
    let session = accounts
        .login("operator", "Storage-WebDAV$123")?
        .context("fixture admin session")?;
    let cookie = format!("gately_token={}", session.token);
    drop(accounts);
    let manager = TokenManager::open(store, ["storage".into()], Instant::now())?;
    let reader = token(&manager, "read")?;
    let writer = token(&manager, "write")?;
    drop(manager);

    let mut fgate = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "-c"])
        .arg(fixture.path())
        .args(["--admin-listen", "127.0.0.1:0"])
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_LOG_LEVEL")
        .env_remove("FERRUMGATE_DEMO")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut stderr = BufReader::new(fgate.stderr.take().context("fgate stderr")?).lines();
    let admin = timeout(DEADLINE, async {
        while let Some(line) = stderr.next_line().await? {
            if line.contains("management ready") {
                return line
                    .split_whitespace()
                    .find_map(|field| field.strip_prefix("listen="))
                    .context("management address")?
                    .parse::<SocketAddr>()
                    .map_err(anyhow::Error::from);
            }
        }
        anyhow::bail!("fgate did not start management")
    })
    .await??;
    let check = |path, auth| request(admin, Method::POST, path, auth, None, None);
    assert_eq!(check(CHECK, None).await?.0, StatusCode::UNAUTHORIZED);
    assert_eq!(check(CHECK, Some(&reader)).await?.0, StatusCode::FORBIDDEN);
    assert_eq!(check(CHECK, Some(&writer)).await?.0, StatusCode::FORBIDDEN);
    assert!(traffic.try_recv().is_err());
    assert_eq!(check(LIST, None).await?.0, StatusCode::UNAUTHORIZED);
    assert_eq!(check(LIST, Some(&reader)).await?.0, StatusCode::FORBIDDEN);
    assert_eq!(check(LIST, Some(&writer)).await?.0, StatusCode::FORBIDDEN);
    assert!(traffic.try_recv().is_err());

    let set_restricted = |restricted| {
        let data = json!({"restrictOutbound": restricted}).to_string();
        let cookie = cookie.as_str();
        async move {
            let (status, _, _) = request_with_credentials(
                admin,
                Method::PUT,
                "/api/system/settings",
                Some((header::COOKIE, cookie)),
                None,
                Some(&data),
            )
            .await?;
            anyhow::ensure!(status == StatusCode::OK, "settings update failed");
            Ok::<_, anyhow::Error>(())
        }
    };
    set_restricted(false).await?;
    let (status, _, data) = get(admin, MOUNTS, Some(&reader), None).await?;
    assert_eq!(status, StatusCode::OK);
    let inventory = String::from_utf8(data.to_vec())?;
    assert!(!inventory.contains("BEGIN CERTIFICATE"));
    assert!(!inventory.contains(&peer_addr.to_string()));
    assert!(!inventory.contains("\"user\""));

    assert_eq!(
        check(
            "/api/storage/mounts/dav/webdav-check?path=other",
            Some(&writer)
        )
        .await?
        .0,
        StatusCode::BAD_REQUEST,
    );
    for key in ["plain", "skipped", "writable", "no-ca"] {
        let path = format!("/api/storage/mounts/{key}/webdav-check");
        assert_eq!(
            request(admin, Method::POST, &path, Some(&writer), None, None)
                .await?
                .0,
            StatusCode::NOT_IMPLEMENTED,
        );
    }
    assert_eq!(
        check("/api/storage/mounts/wrong/webdav-check", Some(&writer))
            .await?
            .0,
        StatusCode::BAD_GATEWAY,
    );
    assert!(traffic.try_recv().is_err());

    let (status, _, body) = check(CHECK, Some(&writer)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"ok":true,"kind":"webdav","readOnly":true})
    );
    assert_eq!(traffic.try_recv()?, (READY, true));
    for rejected in [REDIRECT, FOREIGN, LARGE] {
        mode.store(rejected, Ordering::Relaxed);
        let (status, _, body) = check(CHECK, Some(&writer)).await?;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert!(!String::from_utf8(body.to_vec())?.contains(&peer_addr.to_string()));
        assert_eq!(traffic.try_recv()?, (rejected, true));
        assert!(traffic.try_recv().is_err());
    }
    mode.store(HOLD, Ordering::Relaxed);
    let check_inflight = async {
        let result = request(admin, Method::POST, CHECK, Some(&writer), None, None).await?;
        anyhow::ensure!(
            result.0 == StatusCode::FORBIDDEN,
            "in-flight request was not canceled"
        );
        Ok::<_, anyhow::Error>(())
    };
    let restrict_after_request = async {
        assert_eq!(timeout(DEADLINE, traffic.recv()).await?, Some((HOLD, true)));
        set_restricted(true).await
    };
    tokio::try_join!(check_inflight, restrict_after_request)?;
    assert_eq!(check(CHECK, Some(&writer)).await?.0, StatusCode::FORBIDDEN);
    assert!(traffic.try_recv().is_err());

    set_restricted(false).await?;
    mode.store(LIST_READY, Ordering::Relaxed);
    let (status, _, body) = check(LIST, Some(&writer)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"kind":"webdav","readOnly":true,"entries":[
            {"name":"report & notes.txt","isDir":false,"size":19},
            {"name":"sub","isDir":true,"size":null}
        ]})
    );
    assert_eq!(traffic.try_recv()?, (LIST_READY, true));
    for rejected in [
        LIST_FOREIGN,
        LIST_NESTED,
        LIST_ENCODED,
        LIST_DUPLICATE,
        LIST_MANY,
    ] {
        mode.store(rejected, Ordering::Relaxed);
        let (status, _, body) = check(LIST, Some(&writer)).await?;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{rejected}");
        let body = std::str::from_utf8(&body)?;
        assert!(!body.contains("report") && !body.contains("other.example.test"));
        assert_eq!(traffic.try_recv()?, (rejected, true));
    }
    let (status, _, _) = request(admin, Method::POST, LIST, Some(&writer), None, Some("x")).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let query = format!("{LIST}?path=sub");
    assert_eq!(
        check(&query, Some(&writer)).await?.0,
        StatusCode::BAD_REQUEST
    );
    assert!(traffic.try_recv().is_err());

    mode.store(LIST_HOLD, Ordering::Relaxed);
    let listing = async {
        let (status, _, _) = check(LIST, Some(&writer)).await?;
        anyhow::ensure!(
            status == StatusCode::FORBIDDEN,
            "in-flight listing was not canceled"
        );
        Ok::<_, anyhow::Error>(())
    };
    let restrict_after_listing = async {
        assert_eq!(
            timeout(DEADLINE, traffic.recv()).await?,
            Some((LIST_HOLD, true))
        );
        set_restricted(true).await
    };
    tokio::try_join!(listing, restrict_after_listing)?;
    assert_eq!(check(LIST, Some(&writer)).await?.0, StatusCode::FORBIDDEN);
    assert!(traffic.try_recv().is_err());

    let child = |path, body| {
        request_with_credentials(
            admin,
            Method::POST,
            path,
            Some((header::COOKIE, cookie.as_str())),
            None,
            Some(body),
        )
    };
    let chosen = r#"{"name":"sub"}"#;
    assert_eq!(child(CHILD, chosen).await?.0, StatusCode::FORBIDDEN);
    set_restricted(false).await?;
    assert_eq!(
        request(
            admin,
            Method::POST,
            CHILD,
            Some(&writer),
            None,
            Some(chosen)
        )
        .await?
        .0,
        StatusCode::FORBIDDEN,
    );
    for body in [
        r#"{}"#,
        r#"{"name":""}"#,
        r#"{"name":"."}"#,
        r#"{"name":".."}"#,
        r#"{"name":".. "}"#,
        r#"{"name":"..."}"#,
        r#"{"name":"/sub"}"#,
        r#"{"name":"sub/other"}"#,
        r#"{"name":"sub\\other"}"#,
        r#"{"name":"%2e%2e"}"#,
        r#"{"name":"sub?x"}"#,
        r#"{"name":"sub#x"}"#,
        r#"{"name":"sub:other"}"#,
        r#"{"name":"su\u0000b"}"#,
        r#"{"name":"inner","parent":".."}"#,
        r#"{"name":"inner","parent":"sub%2Fother"}"#,
        r#"{"name":"inner","parent":"sub","grandparent":"too-deep"}"#,
        r#"{"name":"inner","parent":"sub","ancestors":[]}"#,
        r#"{"name":"inner","ancestors":["sub",".."]}"#,
        r#"{"name":"inner","ancestors":["sub","other%2Fhome"]}"#,
        r#"{"name":"inner","ancestors":["sub","other/home"]}"#,
        r#"{"name":"inner","ancestors":["sub",0]}"#,
        r#"{"name":"sub","url":"https://other.example.test/"}"#,
    ] {
        assert_eq!(child(CHILD, body).await?.0, StatusCode::BAD_REQUEST);
    }
    let too_long = json!({"name": "中".repeat(86)}).to_string();
    assert_eq!(child(CHILD, &too_long).await?.0, StatusCode::BAD_REQUEST);
    let query = format!("{CHILD}?path=other");
    assert_eq!(child(&query, chosen).await?.0, StatusCode::BAD_REQUEST);
    assert!(traffic.try_recv().is_err());

    let too_deep = json!({"name":"ninth","ancestors":DEEP_ANCESTORS}).to_string();
    assert_eq!(child(CHILD, &too_deep).await?.0, StatusCode::BAD_REQUEST);
    assert!(traffic.try_recv().is_err());

    mode.store(CHILD_READY, Ordering::Relaxed);
    let (status, _, body) = child(CHILD, chosen).await?;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"kind":"webdav","readOnly":true,"entries":[
            {"name":"report & notes.txt","isDir":false,"size":19}
        ]}),
    );
    assert_eq!(traffic.try_recv()?, (CHILD_READY, true));
    for rejected in [CHILD_OUTSIDE, CHILD_NO_ROOT] {
        mode.store(rejected, Ordering::Relaxed);
        let (status, _, body) = child(CHILD, chosen).await?;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert!(!std::str::from_utf8(&body)?.contains("report"));
        assert_eq!(traffic.try_recv()?, (rejected, true));
    }

    mode.store(CHILD_WITH_FOLDER, Ordering::Relaxed);
    let (status, _, body) = child(CHILD, chosen).await?;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?["entries"][1],
        json!({"name":"inner & notes","isDir":true,"size":null})
    );
    assert_eq!(traffic.try_recv()?, (CHILD_WITH_FOLDER, true));

    const NESTED: &str = r#"{"name":"inner & notes","parent":"sub"}"#;
    mode.store(NESTED_LIST, Ordering::Relaxed);
    let (status, _, body) = child(CHILD, NESTED).await?;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"kind":"webdav","readOnly":true,"entries":[
            {"name":"report & notes.txt","isDir":false,"size":19}
        ]})
    );
    assert_eq!(traffic.try_recv()?, (NESTED_LIST, true));
    mode.store(NESTED_LIST_OUTSIDE, Ordering::Relaxed);
    assert_eq!(child(CHILD, NESTED).await?.0, StatusCode::BAD_GATEWAY);
    assert_eq!(traffic.try_recv()?, (NESTED_LIST_OUTSIDE, true));

    let deep_collection = json!({"name": "eight", "ancestors": &DEEP_ANCESTORS[..7]}).to_string();
    mode.store(DEEP_LIST, Ordering::Relaxed);
    let (status, _, body) = child(CHILD, &deep_collection).await?;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?["entries"],
        json!([{"name":"report & notes.txt","isDir":false,"size":19}])
    );
    assert_eq!(traffic.try_recv()?, (DEEP_LIST, true));
    mode.store(DEEP_LIST_OUTSIDE, Ordering::Relaxed);
    assert_eq!(
        child(CHILD, &deep_collection).await?.0,
        StatusCode::BAD_GATEWAY
    );
    assert_eq!(traffic.try_recv()?, (DEEP_LIST_OUTSIDE, true));

    for (collection, hold) in [(chosen, CHILD_HOLD), (NESTED, NESTED_LIST_HOLD)] {
        set_restricted(false).await?;
        mode.store(hold, Ordering::Relaxed);
        let child_inflight = async {
            let (status, _, _) = child(CHILD, collection).await?;
            anyhow::ensure!(
                status == StatusCode::FORBIDDEN,
                "in-flight child listing was not canceled"
            );
            Ok::<_, anyhow::Error>(())
        };
        let restrict_after_child = async {
            assert_eq!(timeout(DEADLINE, traffic.recv()).await?, Some((hold, true)));
            set_restricted(true).await
        };
        tokio::try_join!(child_inflight, restrict_after_child)?;
        assert!(traffic.try_recv().is_err());
    }

    const FILE: &str = r#"{"name":"report & notes.txt"}"#;
    const CHILD_FILE: &str = r#"{"name":"report & notes.txt","parent":"sub & docs"}"#;
    const NESTED_FILE: &str =
        r#"{"name":"report & notes.txt","parent":"inner & notes","grandparent":"sub"}"#;
    let deep_file = json!({"name":"report & notes.txt","ancestors":DEEP_ANCESTORS}).to_string();
    assert_eq!(child(STAT, CHILD_FILE).await?.0, StatusCode::FORBIDDEN);
    set_restricted(false).await?;
    for (auth, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(reader.as_str()), StatusCode::FORBIDDEN),
        (Some(writer.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(
            request(admin, Method::POST, STAT, auth, None, Some(CHILD_FILE))
                .await?
                .0,
            expected
        );
    }
    for body in [
        r#"{"name":"../report.txt"}"#,
        r#"{"name":"sub%2Freport.txt"}"#,
        r#"{"name":"report.txt","url":"https://other.example.test/"}"#,
        r#"{"name":"report.txt","parent":""}"#,
        r#"{"name":"report.txt","parent":".."}"#,
        r#"{"name":"report.txt","parent":"sub/other"}"#,
        r#"{"name":"report.txt","parent":"sub%2Fother"}"#,
        r#"{"name":"report.txt","parent":"sub\\other"}"#,
        r#"{"name":"report.txt","parent":0}"#,
        r#"{"name":"report.txt","grandparent":"sub"}"#,
        r#"{"name":"report.txt","parent":"inner","grandparent":"sub/other"}"#,
        r#"{"name":"report.txt","parent":"..","grandparent":"sub"}"#,
        r#"{"name":"report.txt","parent":"inner","grandparent":"sub","greatGrandparent":"too-deep"}"#,
    ] {
        assert_eq!(child(STAT, body).await?.0, StatusCode::BAD_REQUEST);
    }
    let too_deep = json!({"name":"report.txt","ancestors":vec!["dir"; 9]}).to_string();
    assert_eq!(child(STAT, &too_deep).await?.0, StatusCode::BAD_REQUEST);
    let mixed_path =
        r#"{"name":"report.txt","parent":"one","grandparent":"two","ancestors":["three"]}"#;
    assert_eq!(child(STAT, mixed_path).await?.0, StatusCode::BAD_REQUEST);

    let query = format!("{STAT}?path=other");
    assert_eq!(child(&query, FILE).await?.0, StatusCode::BAD_REQUEST);
    assert!(traffic.try_recv().is_err());

    mode.store(DEEP_STAT, Ordering::Relaxed);
    let (status, _, body) = child(STAT, &deep_file).await?;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    assert_eq!(serde_json::from_slice::<Value>(&body)?["entry"]["size"], 19);
    assert_eq!(traffic.try_recv()?, (DEEP_STAT, true));

    for (file, success, wrong_file, hold) in [
        (FILE, FILE_STAT, FILE_STAT_OTHER, FILE_STAT_HOLD),
        (CHILD_FILE, CHILD_STAT, CHILD_STAT_OTHER, CHILD_STAT_HOLD),
        (
            NESTED_FILE,
            NESTED_STAT,
            NESTED_STAT_OTHER,
            NESTED_STAT_HOLD,
        ),
    ] {
        set_restricted(false).await?;
        mode.store(success, Ordering::Relaxed);
        let (status, _, body) = child(STAT, file).await?;
        assert_eq!(status, StatusCode::OK, "{body:?}");
        assert_eq!(
            serde_json::from_slice::<Value>(&body)?,
            json!({"kind":"webdav", "readOnly":true, "entry":{
                "name":"report & notes.txt", "isDir":false, "size":19, "modified":"2026-12-02T22:23:45Z"
            }})
        );
        assert_eq!(traffic.try_recv()?, (success, true));
        mode.store(wrong_file, Ordering::Relaxed);
        let (status, _, body) = child(STAT, file).await?;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert!(!std::str::from_utf8(&body)?.contains("report"));
        assert_eq!(traffic.try_recv()?, (wrong_file, true));

        mode.store(hold, Ordering::Relaxed);
        let stat_inflight = async {
            let (status, _, _) = child(STAT, file).await?;
            anyhow::ensure!(
                status == StatusCode::FORBIDDEN,
                "file stat was not canceled"
            );
            Ok::<_, anyhow::Error>(())
        };
        let restrict_after_stat = async {
            assert_eq!(timeout(DEADLINE, traffic.recv()).await?, Some((hold, true)));
            set_restricted(true).await
        };
        tokio::try_join!(stat_inflight, restrict_after_stat)?;
        assert!(traffic.try_recv().is_err());
    }

    for path in [DOWNLOAD, SHA256] {
        assert_eq!(child(path, FILE).await?.0, StatusCode::FORBIDDEN);
    }
    set_restricted(false).await?;
    let download_query = format!("{DOWNLOAD}?path=other");
    let sha256_query = format!("{SHA256}?path=other");
    for (path, query) in [
        (DOWNLOAD, download_query.as_str()),
        (SHA256, sha256_query.as_str()),
    ] {
        for (auth, expected) in [
            (None, StatusCode::UNAUTHORIZED),
            (Some(reader.as_str()), StatusCode::FORBIDDEN),
            (Some(writer.as_str()), StatusCode::FORBIDDEN),
        ] {
            assert_eq!(
                request(admin, Method::POST, path, auth, None, Some(CHILD_FILE))
                    .await?
                    .0,
                expected
            );
        }
        assert_eq!(
            request_with_credentials(
                admin,
                Method::POST,
                path,
                Some((header::COOKIE, &cookie)),
                Some("bytes=0-3"),
                Some(FILE),
            )
            .await?
            .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            child(path, r#"{"name":"report.txt","parent":"sub/other"}"#)
                .await?
                .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(child(query, FILE).await?.0, StatusCode::BAD_REQUEST);
    }
    assert!(traffic.try_recv().is_err());

    for (file, success) in [
        (FILE, DOWNLOAD_ROOT),
        (CHILD_FILE, DOWNLOAD_CHILD),
        (NESTED_FILE, NESTED_DOWNLOAD),
        (&deep_file, DEEP_DOWNLOAD),
        (FILE, DOWNLOAD_TAG),
        (FILE, DOWNLOAD_TAG_WEAK),
    ] {
        mode.store(success, Ordering::Relaxed);
        let (status, headers, body) = child(DOWNLOAD, file).await?;
        assert_eq!(status, StatusCode::OK, "{body:?}");
        assert_eq!(body, b"trusted report body".as_slice());
        assert_eq!(headers[header::CONTENT_TYPE], "application/octet-stream");
        assert_eq!(headers[header::CONTENT_LENGTH], "19");
        assert_eq!(
            headers[header::CONTENT_DISPOSITION],
            "attachment; filename=\"report & notes.txt\""
        );
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
        assert_eq!(traffic.try_recv()?, (success, true));
        assert_eq!(traffic.try_recv()?, (success, true));
        assert!(traffic.try_recv().is_err());
    }

    for (file, success) in [
        (CHILD_FILE, DOWNLOAD_CHILD),
        (NESTED_FILE, NESTED_DOWNLOAD),
        (&deep_file, DEEP_DOWNLOAD),
        (FILE, DOWNLOAD_TAG),
    ] {
        mode.store(success, Ordering::Relaxed);
        let (status, headers, body) = child(SHA256, file).await?;
        assert_eq!(status, StatusCode::OK, "{body:?}");
        assert_eq!(
            headers[header::CONTENT_TYPE].to_str()?.split(';').next(),
            Some("application/json")
        );
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
        assert!(!headers.contains_key(header::CONTENT_DISPOSITION));
        assert_eq!(
            serde_json::from_slice::<Value>(&body)?,
            json!({
                "name": "report & notes.txt",
                "size": 19,
                "sha256": "5174af1fa8d8d4e0b7c95b5b311e007e7c5b1c56730c743b51d8ef99361f95d8"
            })
        );
        assert_eq!(traffic.try_recv()?, (success, true));
        assert_eq!(traffic.try_recv()?, (success, true));
        assert!(traffic.try_recv().is_err());
    }

    for (failure, expected, requests) in [
        (DOWNLOAD_LARGE_STAT, StatusCode::PAYLOAD_TOO_LARGE, 1),
        (DOWNLOAD_LARGE_BODY, StatusCode::PAYLOAD_TOO_LARGE, 2),
        (DOWNLOAD_REDIRECT, StatusCode::BAD_GATEWAY, 2),
        (DOWNLOAD_PARTIAL, StatusCode::BAD_GATEWAY, 2),
        (DOWNLOAD_ENCODED, StatusCode::BAD_GATEWAY, 2),
        (DOWNLOAD_MISMATCH, StatusCode::BAD_GATEWAY, 2),
        (DOWNLOAD_WRONG_FILE, StatusCode::BAD_GATEWAY, 1),
        (DOWNLOAD_TAG_CHANGED, StatusCode::BAD_GATEWAY, 2),
        (DOWNLOAD_TAG_PRECONDITION, StatusCode::BAD_GATEWAY, 2),
        (DOWNLOAD_TAG_MISSING, StatusCode::BAD_GATEWAY, 2),
        (DOWNLOAD_TAG_DUPLICATE, StatusCode::BAD_GATEWAY, 2),
        (DOWNLOAD_TAG_INVALID, StatusCode::BAD_GATEWAY, 1),
        (DOWNLOAD_TAG_CONFLICT, StatusCode::BAD_GATEWAY, 1),
    ] {
        mode.store(failure, Ordering::Relaxed);
        let (status, headers, body) = child(DOWNLOAD, FILE).await?;
        assert_eq!(status, expected, "{failure}: {body:?}");
        assert!(!headers.contains_key(header::CONTENT_DISPOSITION));
        assert!(!std::str::from_utf8(&body)?.contains("report"));
        for _ in 0..requests {
            assert_eq!(traffic.try_recv()?, (failure, true));
        }
        assert!(traffic.try_recv().is_err());
    }

    for (failure, expected, requests) in [
        (DOWNLOAD_LARGE_STAT, StatusCode::PAYLOAD_TOO_LARGE, 1),
        (DOWNLOAD_LARGE_BODY, StatusCode::PAYLOAD_TOO_LARGE, 2),
        (DOWNLOAD_TAG_CHANGED, StatusCode::BAD_GATEWAY, 2),
    ] {
        mode.store(failure, Ordering::Relaxed);
        let (status, headers, body) = child(SHA256, FILE).await?;
        assert_eq!(status, expected, "{failure}: {body:?}");
        assert!(!headers.contains_key(header::CONTENT_DISPOSITION));
        let error = serde_json::from_slice::<Value>(&body)?;
        assert!(error.get("sha256").is_none());
        assert!(!std::str::from_utf8(&body)?.contains("report"));
        for _ in 0..requests {
            assert_eq!(traffic.try_recv()?, (failure, true));
        }
        assert!(traffic.try_recv().is_err());
    }

    for path in [DOWNLOAD, SHA256] {
        set_restricted(false).await?;
        mode.store(DOWNLOAD_HOLD, Ordering::Relaxed);
        let read_inflight = async {
            let (status, headers, body) = child(path, FILE).await?;
            anyhow::ensure!(
                status == StatusCode::FORBIDDEN
                    && !headers.contains_key(header::CONTENT_DISPOSITION),
                "file read was not cancelled"
            );
            let error = serde_json::from_slice::<Value>(&body)?;
            anyhow::ensure!(
                error.get("sha256").is_none(),
                "checksum was returned after cancellation"
            );
            Ok::<_, anyhow::Error>(())
        };
        let restrict_after_get = async {
            for _ in 0..2 {
                assert_eq!(
                    timeout(DEADLINE, traffic.recv()).await?,
                    Some((DOWNLOAD_HOLD, true))
                );
            }
            set_restricted(true).await
        };
        tokio::try_join!(read_inflight, restrict_after_get)?;
        assert!(traffic.try_recv().is_err());
    }

    const ROOT_RANGE: &str = r#"{"name":"report & notes.txt","offset":1048578,"length":4}"#;
    const CHILD_RANGE: &str =
        r#"{"name":"report & notes.txt","parent":"sub & docs","offset":1048578,"length":4}"#;
    const NESTED_FILE_RANGE: &str = r#"{"name":"report & notes.txt","parent":"inner & notes","grandparent":"sub","offset":1048578,"length":4}"#;
    assert_eq!(child(RANGE, ROOT_RANGE).await?.0, StatusCode::FORBIDDEN);
    set_restricted(false).await?;
    for (auth, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(reader.as_str()), StatusCode::FORBIDDEN),
        (Some(writer.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(
            request(admin, Method::POST, RANGE, auth, None, Some(ROOT_RANGE))
                .await?
                .0,
            expected
        );
    }
    for body in [
        r#"{"name":"report.txt","offset":0,"length":0}"#,
        r#"{"name":"report.txt","offset":18446744073709551615,"length":1}"#,
        r#"{"name":"report.txt","parent":"sub/other","offset":0,"length":4}"#,
        r#"{"name":"report.txt","grandparent":"sub","offset":0,"length":4}"#,
        r#"{"name":"report.txt","offset":0,"length":4,"url":"https://other.example.test/"}"#,
        r#"{"name":"report & notes.txt","offset":0,"length":4,"expectedRevision":"bad"}"#,
        r#"{"name":"report & notes.txt","offset":0,"length":4,"expectedRevision":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#,
    ] {
        assert_eq!(child(RANGE, body).await?.0, StatusCode::BAD_REQUEST);
    }
    assert_eq!(
        child(
            RANGE,
            r#"{"name":"report.txt","offset":0,"length":1048577}"#
        )
        .await?
        .0,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    let range_query = format!("{RANGE}?path=other");
    assert_eq!(
        child(&range_query, ROOT_RANGE).await?.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        request_with_credentials(
            admin,
            Method::POST,
            RANGE,
            Some((header::COOKIE, cookie.as_str())),
            Some("bytes=0-3"),
            Some(ROOT_RANGE),
        )
        .await?
        .0,
        StatusCode::BAD_REQUEST
    );
    assert!(traffic.try_recv().is_err());

    let deep_range =
        json!({"name":"report & notes.txt","ancestors":DEEP_ANCESTORS,"offset":1048578,"length":4})
            .to_string();
    let mut root_revision = None;
    for (file, success) in [
        (ROOT_RANGE, RANGE_ROOT),
        (CHILD_RANGE, RANGE_CHILD),
        (NESTED_FILE_RANGE, NESTED_RANGE),
        (&deep_range, DEEP_RANGE),
    ] {
        mode.store(success, Ordering::Relaxed);
        let (status, headers, body) = child(RANGE, file).await?;
        assert_eq!(status, StatusCode::OK, "{body:?}");
        assert_eq!(headers["x-ferrumgate-file-range"], EXPECTED_RANGE);
        assert_eq!(headers[header::CONTENT_TYPE], "application/octet-stream");
        assert_eq!(headers[header::CONTENT_LENGTH], "4");
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
        assert_eq!(
            headers[header::CONTENT_DISPOSITION],
            r#"attachment; filename="report & notes.txt.bytes-1048578-1048581""#
        );
        assert!(!headers.contains_key(header::ETAG));
        assert!(!headers.contains_key(header::CONTENT_RANGE));
        let revision = headers[FILE_REVISION].to_str()?;
        assert_eq!(headers.get_all(FILE_REVISION).iter().count(), 1);
        assert_eq!(revision.len(), 64);
        assert!(
            revision
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        );
        if success == RANGE_ROOT {
            root_revision = Some(revision.to_owned());
        } else {
            assert_ne!(Some(revision), root_revision.as_deref());
        }
        assert_eq!(body, "rang");
        assert_eq!(traffic.try_recv()?, (success, true));
        assert_eq!(traffic.try_recv()?, (success, true));
        assert!(traffic.try_recv().is_err());
    }

    let revision = root_revision.context("root range revision")?;
    let revision_body = |file: &str| -> Result<String> {
        let mut request: Value = serde_json::from_str(file)?;
        request["expectedRevision"] = json!(revision);
        Ok(request.to_string())
    };
    let next_body = json!({
        "name": "report & notes.txt",
        "offset": 1048582,
        "length": 2,
        "expectedRevision": revision,
    })
    .to_string();
    mode.store(RANGE_NEXT, Ordering::Relaxed);
    let (status, headers, body) = child(RANGE, &next_body).await?;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    assert_eq!(headers[FILE_REVISION], revision.as_str());
    assert_eq!(
        headers["x-ferrumgate-file-range"],
        "bytes 1048582-1048583/2097152"
    );
    assert_eq!(body, "e!");
    assert_eq!(traffic.try_recv()?, (RANGE_NEXT, true));
    assert_eq!(traffic.try_recv()?, (RANGE_NEXT, true));
    assert!(traffic.try_recv().is_err());

    let root_with_revision = revision_body(ROOT_RANGE)?;
    let child_with_revision = revision_body(CHILD_RANGE)?;
    let nested_with_revision = revision_body(NESTED_FILE_RANGE)?;
    for (request_body, changed) in [
        (&root_with_revision, RANGE_CHANGED_REVISION),
        (&root_with_revision, RANGE_RESIZED),
        (&child_with_revision, RANGE_CHILD),
        (&nested_with_revision, NESTED_RANGE),
    ] {
        mode.store(changed, Ordering::Relaxed);
        let (status, headers, body) = child(RANGE, request_body).await?;
        assert_eq!(status, StatusCode::CONFLICT, "{body:?}");
        assert_eq!(
            serde_json::from_slice::<Value>(&body)?,
            json!({"error": "WebDAV file revision changed"})
        );
        assert!(!headers.contains_key(FILE_REVISION));
        assert!(!headers.contains_key(header::CONTENT_DISPOSITION));
        assert_eq!(traffic.try_recv()?, (changed, true));
        assert!(
            traffic.try_recv().is_err(),
            "conflicts must not fetch the body"
        );
    }

    mode.store(RANGE_ROOT, Ordering::Relaxed);
    let (status, headers, _) = child(
        RANGE,
        r#"{"name":"report & notes.txt","offset":2097152,"length":1}"#,
    )
    .await?;
    assert_eq!(status, StatusCode::RANGE_NOT_SATISFIABLE);
    assert!(!headers.contains_key(header::CONTENT_DISPOSITION));
    assert_eq!(traffic.try_recv()?, (RANGE_ROOT, true));
    assert!(traffic.try_recv().is_err());

    for (failure, expected, requests) in [
        (RANGE_WEAK_TAG, StatusCode::NOT_IMPLEMENTED, 1),
        (RANGE_NO_SIZE, StatusCode::NOT_IMPLEMENTED, 1),
        (RANGE_WRONG_TOTAL, StatusCode::BAD_GATEWAY, 2),
        (RANGE_DUPLICATE, StatusCode::BAD_GATEWAY, 2),
        (RANGE_WRONG_TAG, StatusCode::BAD_GATEWAY, 2),
        (RANGE_SHORT, StatusCode::BAD_GATEWAY, 2),
        (RANGE_FULL, StatusCode::BAD_GATEWAY, 2),
    ] {
        mode.store(failure, Ordering::Relaxed);
        let (status, headers, body) = child(RANGE, ROOT_RANGE).await?;
        assert_eq!(status, expected, "{failure}: {body:?}");
        assert!(!headers.contains_key(header::CONTENT_DISPOSITION));
        assert!(!headers.contains_key("x-ferrumgate-file-range"));
        assert!(!headers.contains_key(FILE_REVISION));
        for _ in 0..requests {
            assert_eq!(traffic.try_recv()?, (failure, true));
        }
        assert!(traffic.try_recv().is_err());
    }

    let stream_base =
        format!("{STREAM_PATH}?path=report%20%26%20notes.txt&expectedSize={STREAM_BYTES}");
    assert_eq!(
        get(admin, &stream_base, None, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        get(admin, &stream_base, Some(&writer), None).await?.0,
        StatusCode::FORBIDDEN
    );
    let download = |path: &str| {
        let path = path.to_owned();
        let cookie = cookie.as_str();
        async move {
            request_with_credentials(
                admin,
                Method::GET,
                &path,
                Some((header::COOKIE, cookie)),
                None,
                None,
            )
            .await
        }
    };
    assert_eq!(download(&stream_base).await?.0, StatusCode::BAD_REQUEST);
    for (query, status) in [
        (
            "path=../report.txt&expectedSize=20",
            StatusCode::BAD_REQUEST,
        ),
        (
            "path=report.txt&expectedSize=1073741825",
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
    ] {
        let invalid_url = format!("{STREAM_PATH}?{query}&expectedRevision={}", "0".repeat(64));
        assert_eq!(download(&invalid_url).await?.0, status);
    }
    assert!(traffic.try_recv().is_err());
    mode.store(STREAM_READY, Ordering::Relaxed);
    let (status, _, bytes) = child(STAT, r#"{"name":"report & notes.txt"}"#).await?;
    assert_eq!(status, StatusCode::OK);
    let metadata = serde_json::from_slice::<Value>(&bytes)?;
    assert_eq!(metadata["entry"]["size"], STREAM_BYTES);
    let revision = metadata["entry"]["revision"]
        .as_str()
        .context("strong metadata revision")?;
    assert_eq!(revision.len(), 64);
    assert_eq!(traffic.try_recv()?, (STREAM_READY, true));
    let stream_url = format!("{stream_base}&expectedRevision={revision}");
    let open_stream =
        |site: &'static str, range: Option<&'static str>, if_range: Option<header::HeaderValue>| {
            let stream_url = stream_url.as_str();
            let cookie = cookie.as_str();
            async move {
                timeout(DEADLINE, async {
                    let stream = TcpStream::connect(admin).await?;
                    let (mut sender, connection) =
                        hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
                    let client = tokio::spawn(connection);
                    let mut request = Request::builder()
                        .uri(stream_url)
                        .header(header::HOST, admin.to_string())
                        .header(header::CONNECTION, "close")
                        .header(header::COOKIE, cookie)
                        .header("sec-fetch-site", site);
                    if let Some(range) = range {
                        request = request.header(header::RANGE, range);
                    }
                    if let Some(if_range) = if_range {
                        request = request.header(header::IF_RANGE, if_range);
                    }
                    let response = sender
                        .send_request(request.body(Full::new(Bytes::new()))?)
                        .await?;
                    Ok::<_, anyhow::Error>((response, client))
                })
                .await?
            }
        };
    let (cross_origin, cross_client) =
        open_stream("same-site", Some(STREAM_REQUEST_RANGE), None).await?;
    assert_eq!(cross_origin.status(), StatusCode::FORBIDDEN);
    cross_client.abort();
    assert!(traffic.try_recv().is_err());

    mode.store(STREAM_READY, Ordering::Relaxed);
    let (status, headers, body) = download(&stream_url).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_LENGTH], STREAM_BYTES.to_string());
    assert_eq!(
        headers[header::CONTENT_DISPOSITION],
        "attachment; filename=\"report & notes.txt\""
    );
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(headers[header::CONTENT_TYPE], "application/octet-stream");
    assert_eq!(headers[FILE_REVISION], revision);
    assert_eq!(headers[header::ETAG], format!("\"{revision}\""));
    assert_eq!(headers[header::ACCEPT_RANGES], "bytes");
    assert_eq!(body.len(), STREAM_BYTES);
    assert!(body.iter().all(|byte| *byte == b'x'));
    for _ in 0..2 {
        assert_eq!(traffic.try_recv()?, (STREAM_READY, true));
    }

    let strong_tag = headers[header::ETAG].clone();
    mode.store(STREAM_RANGE_READY, Ordering::Relaxed);
    let (partial, _) = open_stream(
        "same-origin",
        Some(STREAM_REQUEST_RANGE),
        Some(strong_tag.clone()),
    )
    .await?;
    assert_eq!(partial.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        partial.headers()[header::CONTENT_RANGE],
        STREAM_CONTENT_RANGE
    );
    assert_eq!(
        partial.headers()[header::CONTENT_LENGTH],
        STREAM_RANGE_LENGTH.to_string()
    );
    assert_eq!(partial.headers()[header::ETAG], strong_tag);
    assert_eq!(partial.headers()[FILE_REVISION], revision);
    let bytes = timeout(DEADLINE, partial.into_body().collect())
        .await??
        .to_bytes();
    assert_eq!(bytes.len(), STREAM_RANGE_LENGTH);
    assert!(bytes.iter().all(|byte| *byte == b'x'));
    for _ in 0..2 {
        assert_eq!(traffic.try_recv()?, (STREAM_RANGE_READY, true));
    }

    for bad_range in ["bytes=0-3,4-5", "bytes=bad", "bytes=9437184-"] {
        let (response, _) = open_stream("same-origin", Some(bad_range), None).await?;
        assert_eq!(
            response.status(),
            StatusCode::RANGE_NOT_SATISFIABLE,
            "{bad_range}"
        );
        assert_eq!(
            response.headers()[header::CONTENT_RANGE],
            format!("bytes */{STREAM_BYTES}")
        );
    }
    let (changed, _) = open_stream(
        "same-origin",
        Some(STREAM_REQUEST_RANGE),
        Some(header::HeaderValue::from_static("\"old\"")),
    )
    .await?;
    assert_eq!(changed.status(), StatusCode::PRECONDITION_FAILED);
    assert!(traffic.try_recv().is_err());

    for (mode_value, expected) in [
        (STREAM_RANGE_WRONG, StatusCode::BAD_GATEWAY),
        (STREAM_RANGE_PRECONDITION, StatusCode::CONFLICT),
        (STREAM_RANGE_SHORT, StatusCode::PARTIAL_CONTENT),
    ] {
        mode.store(mode_value, Ordering::Relaxed);
        let (response, _) = open_stream("same-origin", Some(STREAM_REQUEST_RANGE), None).await?;
        assert_eq!(response.status(), expected);
        if mode_value == STREAM_RANGE_SHORT {
            assert!(
                timeout(DEADLINE, response.into_body().collect())
                    .await?
                    .is_err()
            );
        } else {
            assert!(!response.headers().contains_key(header::CONTENT_DISPOSITION));
        }
        for _ in 0..2 {
            assert_eq!(traffic.try_recv()?, (mode_value, true));
        }
    }
    mode.store(STREAM_READY, Ordering::Relaxed);

    let stale_url = format!("{stream_base}&expectedRevision={}", "0".repeat(64));
    let (status, headers, _) = download(&stale_url).await?;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(!headers.contains_key(header::CONTENT_DISPOSITION));
    assert_eq!(traffic.try_recv()?, (STREAM_READY, true));
    assert!(traffic.try_recv().is_err());

    mode.store(STREAM_PRECONDITION, Ordering::Relaxed);
    let (status, headers, _) = download(&stream_url).await?;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(!headers.contains_key(header::CONTENT_DISPOSITION));
    for _ in 0..2 {
        assert_eq!(traffic.try_recv()?, (STREAM_PRECONDITION, true));
    }

    for failure in [STREAM_SHORT, STREAM_OVERFLOW] {
        mode.store(failure, Ordering::Relaxed);
        let (response, _) = open_stream("same-origin", None, None).await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            timeout(DEADLINE, response.into_body().collect())
                .await?
                .is_err()
        );
        for _ in 0..2 {
            assert_eq!(traffic.try_recv()?, (failure, true));
        }
    }

    mode.store(STREAM_HOLD, Ordering::Relaxed);
    let (response, connection) = open_stream("same-origin", None, None).await?;
    let mut body = response.into_body();
    let frame = timeout(DEADLINE, body.frame())
        .await?
        .context("stream first frame")??;
    assert!(frame.data_ref().is_some_and(|data| !data.is_empty()));
    for _ in 0..2 {
        assert_eq!(traffic.try_recv()?, (STREAM_HOLD, true));
    }
    drop(body);
    connection.abort();
    assert_eq!(
        timeout(DEADLINE, traffic.recv()).await?,
        Some((STREAM_HOLD, false))
    );

    mode.store(STREAM_HOLD, Ordering::Relaxed);
    let (response, _) = open_stream("same-origin", None, None).await?;
    let mut body = response.into_body();
    let frame = timeout(DEADLINE, body.frame())
        .await?
        .context("stream first frame")??;
    assert!(frame.data_ref().is_some_and(|data| !data.is_empty()));
    set_restricted(true).await?;
    assert!(timeout(DEADLINE, body.collect()).await?.is_err());
    for _ in 0..2 {
        assert_eq!(traffic.try_recv()?, (STREAM_HOLD, true));
    }
    assert_eq!(
        timeout(DEADLINE, traffic.recv()).await?,
        Some((STREAM_HOLD, false))
    );
    set_restricted(false).await?;

    mode.store(RANGE_HOLD, Ordering::Relaxed);
    let read_inflight = async {
        let (status, headers, _) = child(RANGE, ROOT_RANGE).await?;
        anyhow::ensure!(
            status == StatusCode::FORBIDDEN && !headers.contains_key(header::CONTENT_DISPOSITION),
            "range read was not cancelled"
        );
        Ok::<_, anyhow::Error>(())
    };
    let restrict_after_range_get = async {
        for _ in 0..2 {
            assert_eq!(
                timeout(DEADLINE, traffic.recv()).await?,
                Some((RANGE_HOLD, true))
            );
        }
        set_restricted(true).await
    };
    tokio::try_join!(read_inflight, restrict_after_range_get)?;
    assert!(traffic.try_recv().is_err());

    fgate.kill().await?;
    server.abort();
    Ok(())
}

#[tokio::test]
async fn directory_storage_browses_only_local_mounts_with_scoped_streaming() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let directory = fixture.path().join("private-config");
    let store = ConfigStore::open(&directory)?;
    fg_auth::AccountManager::open(store.clone(), Some("Storage-admin-fixture$123"))?;
    std::fs::write(fixture.path().join("visible.txt"), "0123456789")?;
    std::fs::write(directory.join("hidden.txt"), "protected fixture")?;
    let many = fixture.path().join("many");
    std::fs::create_dir(&many)?;
    for index in 0..5 {
        std::fs::write(many.join(index.to_string()), "")?;
    }

    store.save(
        "storage",
        &json!({
            "maxUploadBytes":65536,
            "maxListEntries":4,
            "mounts":[
                {"key":"local","name":"Local fixture","enable":true,"path":fixture.path(),"readOnly":true},
                {"key":"dav","name":"Deferred remote","enable":true,"kind":"webdav",
                 "url":"http://remote-credential.example.test/","username":"remote-user","password":"remote-password"},
                {"key":"writable","name":"Writable fixture","enable":true,"path":fixture.path()},
                {"key":"disabled","name":"Disabled fixture","enable":false,"path":fixture.path()},
                {"key":"crowded","name":"Crowded fixture","enable":true,"path":many}
            ]
        }),
    )?;
    let tokens = TokenManager::open(store, ["storage".into()], Instant::now())?;
    let reader = token(&tokens, "read")?;
    let writer = token(&tokens, "write")?;
    drop(tokens);

    let mut fgate = Command::new(env!("CARGO_BIN_EXE_fgate"))
        .args(["run", "-c"])
        .arg(&directory)
        .args(["--admin-listen", "127.0.0.1:0"])
        .env_remove("FERRUMGATE_APPLY_DIR")
        .env_remove("FERRUMGATE_LOG_LEVEL")
        .env_remove("FERRUMGATE_DEMO")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut stderr = BufReader::new(fgate.stderr.take().context("fgate stderr")?).lines();
    let admin = timeout(DEADLINE, async {
        while let Some(line) = stderr.next_line().await? {
            if line.contains("management ready") {
                return line
                    .split_whitespace()
                    .find_map(|field| field.strip_prefix("listen="))
                    .context("management address")?
                    .parse()
                    .map_err(anyhow::Error::from);
            }
        }
        anyhow::bail!("fgate did not start management")
    })
    .await??;

    assert_eq!(
        get(admin, MOUNTS, None, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    let (status, _, data) = get(admin, MOUNTS, Some(&reader), None).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!String::from_utf8_lossy(&data).contains("remote-"));
    let inventory: Value = serde_json::from_slice(&data)?;
    assert_eq!(inventory["mounts"][0]["key"], "local");
    assert_eq!(inventory["mounts"][1]["kind"], "webdav");
    assert_eq!(inventory["mounts"][1]["password"], "********");

    const SAVED_COMPARE: &str = "/api/storage/mounts/local/saved/compare";
    let (status, _, body) = get(admin, SAVED_COMPARE, Some(&reader), None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"activeLocal":true, "pendingChanges":{
            "name":false, "group":false, "remark":false, "enable":false,
            "readOnly":false, "path":false
        }})
    );

    let test_path = format!("{MOUNTS}/local/test");
    for (token, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(reader.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(
            request(admin, Method::POST, &test_path, token, None, None)
                .await?
                .0,
            expected
        );
    }
    let (status, _, bytes) =
        request(admin, Method::POST, &test_path, Some(&writer), None, None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes)?,
        json!({"ok": true, "kind": "local", "readOnly": true, "entryCount": 2})
    );
    for (key, expected) in [
        ("dav", StatusCode::NOT_IMPLEMENTED),
        ("disabled", StatusCode::FORBIDDEN),
        ("missing", StatusCode::NOT_FOUND),
        ("crowded", StatusCode::BAD_GATEWAY),
    ] {
        let path = format!("{MOUNTS}/{key}/test");
        let (status, _, bytes) =
            request(admin, Method::POST, &path, Some(&writer), None, None).await?;
        assert_eq!(status, expected, "{key}");
        let message = String::from_utf8_lossy(&bytes);
        assert!(!message.contains("remote-"));
        assert!(!message.contains(fixture.path().to_str().unwrap()));
    }
    let relocated = fixture.path().join("relocated");
    std::fs::rename(&many, &relocated)?;
    std::os::unix::fs::symlink(&directory, &many)?;
    let (status, _, body) = request(
        admin,
        Method::POST,
        &format!("{MOUNTS}/crowded/test"),
        Some(&writer),
        None,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(!String::from_utf8_lossy(&body).contains("protected fixture"));
    std::fs::remove_file(&many)?;
    std::fs::rename(&relocated, &many)?;

    let list = format!("{LOCAL_FILES}/list");
    assert_eq!(
        get(admin, &list, Some(&reader), None).await?.0,
        StatusCode::FORBIDDEN
    );
    let (status, _, data) = get(admin, &list, Some(&writer), None).await?;
    assert_eq!(status, StatusCode::OK);
    let listing: Value = serde_json::from_slice(&data)?;
    assert_eq!(listing["readOnly"], true);
    assert_eq!(listing["renameAvailable"], false);
    assert_eq!(listing["copyAvailable"], false);
    assert!(listing["uploadMaxBytes"].is_null());
    let (status, _, data) = get(
        admin,
        "/api/storage/files/writable/list",
        Some(&writer),
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let writable_listing: Value = serde_json::from_slice(&data)?;
    assert_eq!(writable_listing["readOnly"], false);
    let upload_limit = if cfg!(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple"
    )) {
        Some(65_536_u64)
    } else {
        None
    };
    assert_eq!(writable_listing["uploadMaxBytes"], json!(upload_limit));
    assert_eq!(writable_listing["copyAvailable"], upload_limit.is_some());
    assert_eq!(
        writable_listing["renameAvailable"],
        cfg!(any(
            target_os = "linux",
            target_os = "android",
            target_vendor = "apple"
        ))
    );
    let names: Vec<_> = listing["entries"]
        .as_array()
        .context("listing entries")?
        .iter()
        .map(|entry| entry["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["many", "visible.txt"]);
    assert_eq!(
        get(admin, &format!("{list}?path=many"), Some(&writer), None)
            .await?
            .0,
        StatusCode::BAD_GATEWAY
    );
    assert_eq!(
        get(admin, "/api/storage/files/dav/list", Some(&writer), None)
            .await?
            .0,
        StatusCode::NOT_IMPLEMENTED
    );

    let stat = format!("{LOCAL_FILES}/stat");
    assert_eq!(
        get(admin, &stat, Some(&reader), None).await?.0,
        StatusCode::FORBIDDEN
    );
    let (status, _, data) = get(admin, &stat, Some(&writer), None).await?;
    assert_eq!(status, StatusCode::OK);
    let root: Value = serde_json::from_slice(&data)?;
    assert_eq!(root["readOnly"], true);
    assert_eq!(root["entry"]["isDir"], true);
    assert_eq!(root["entry"]["name"], "");
    assert_eq!(root["entry"]["path"], "");
    assert!(root["entry"].get("mime").is_none());
    let file_stat = format!("{stat}?path=visible.txt");
    for (token, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(reader.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(get(admin, &file_stat, token, None).await?.0, expected);
    }
    let (status, _, data) = get(admin, &file_stat, Some(&writer), None).await?;
    assert_eq!(status, StatusCode::OK);
    let file: Value = serde_json::from_slice(&data)?;
    assert_eq!(file["readOnly"], true);
    assert_eq!(file["entry"]["name"], "visible.txt");
    assert_eq!(file["entry"]["path"], "visible.txt");
    assert_eq!(file["entry"]["isDir"], false);
    assert_eq!(file["entry"]["size"], 10);
    assert_eq!(file["entry"]["mime"], "text/plain");
    let (status, _, data) = get(admin, &format!("{stat}?path=many"), Some(&writer), None).await?;
    assert_eq!(status, StatusCode::OK);
    let dir: Value = serde_json::from_slice(&data)?;
    assert_eq!(dir["entry"]["isDir"], true);
    assert_eq!(dir["entry"]["size"], 0);
    assert!(dir["entry"].get("mime").is_none());

    let encoded_name = "notes +?= # 中文.txt";
    let encoded_file = fixture.path().join(encoded_name);
    std::fs::write(&encoded_file, b"content")?;
    let encoded_target = "notes%20%2B%3F%3D%20%23%20%E4%B8%AD%E6%96%87.txt";
    let encoded_stat = format!("{stat}?path={encoded_target}");
    let (status, _, data) = get(admin, &encoded_stat, Some(&writer), None).await?;
    assert_eq!(status, StatusCode::OK);
    let metadata: Value = serde_json::from_slice(&data)?;
    assert_eq!(metadata["entry"]["name"], encoded_name);
    assert_eq!(metadata["entry"]["path"], encoded_name);
    assert_eq!(metadata["entry"]["size"], 7);
    let encoded_download = format!("{LOCAL_FILES}/download?path={encoded_target}");
    assert_eq!(
        get(admin, &encoded_download, Some(&reader), None).await?.0,
        StatusCode::FORBIDDEN
    );
    let (status, headers, data) = get(admin, &encoded_download, Some(&writer), None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_LENGTH], "7");
    assert_eq!(
        headers[header::CONTENT_DISPOSITION].to_str()?,
        format!("attachment; filename=\"notes +?= # __.txt\"; filename*=UTF-8''{encoded_target}")
    );
    assert_eq!(data, "content");
    std::fs::remove_file(&encoded_file)?;

    std::fs::create_dir(&encoded_file)?;
    let child_name = "项目 +?.txt";
    let encoded_child_name = "%E9%A1%B9%E7%9B%AE%20%2B%3F.txt";
    let child_file = encoded_file.join(child_name);
    std::fs::write(&child_file, "child")?;
    let child_alias = encoded_file.join("protected-alias");
    std::os::unix::fs::symlink(&directory, &child_alias)?;
    let encoded_list = format!("{list}?path={encoded_target}");
    assert_eq!(
        get(admin, &encoded_list, Some(&reader), None).await?.0,
        StatusCode::FORBIDDEN
    );
    let (status, _, data) = get(admin, &encoded_list, Some(&writer), None).await?;
    assert_eq!(status, StatusCode::OK);
    let child: Value = serde_json::from_slice(&data)?;
    assert_eq!(child["path"], encoded_name);
    assert_eq!(child["renameAvailable"], false);
    assert_eq!(child["copyAvailable"], false);
    assert!(child["uploadMaxBytes"].is_null());
    let entries = child["entries"].as_array().context("child entries")?;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["name"], child_name);
    assert_eq!(entries[0]["path"], format!("{encoded_name}/{child_name}"));
    let encoded_child = format!("{encoded_target}%2F{encoded_child_name}");
    let child_stat = format!("{stat}?path={encoded_child}");
    assert_eq!(
        get(admin, &child_stat, Some(&reader), None).await?.0,
        StatusCode::FORBIDDEN
    );
    let (status, _, data) = get(admin, &child_stat, Some(&writer), None).await?;
    assert_eq!(status, StatusCode::OK);
    let entry: Value = serde_json::from_slice(&data)?;
    assert_eq!(entry["entry"]["name"], child_name);
    assert_eq!(
        entry["entry"]["path"],
        format!("{encoded_name}/{child_name}")
    );
    assert_eq!(entry["entry"]["size"], 5);
    let child_download = format!("{LOCAL_FILES}/download?path={encoded_child}");
    assert_eq!(
        get(admin, &child_download, Some(&reader), None).await?.0,
        StatusCode::FORBIDDEN
    );
    let (status, headers, data) = get(admin, &child_download, Some(&writer), None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_LENGTH], "5");
    assert_eq!(
        headers[header::CONTENT_DISPOSITION].to_str()?,
        format!("attachment; filename=\"__ +?.txt\"; filename*=UTF-8''{encoded_child_name}")
    );
    assert_eq!(data, "child");
    let protected_download =
        format!("{LOCAL_FILES}/download?path={encoded_target}%2Fprotected-alias%2Fhidden.txt");
    let (status, _, data) = get(admin, &protected_download, Some(&writer), None).await?;
    assert!(!status.is_success());
    assert!(!String::from_utf8_lossy(&data).contains("protected fixture"));
    let parent_alias = fixture.path().join("parent-alias");
    std::os::unix::fs::symlink(&encoded_file, &parent_alias)?;
    assert!(
        !get(
            admin,
            &format!("{stat}?path=parent-alias%2F{encoded_child_name}"),
            Some(&writer),
            None
        )
        .await?
        .0
        .is_success()
    );
    std::fs::remove_file(parent_alias)?;
    std::fs::remove_file(child_alias)?;
    std::fs::remove_file(child_file)?;
    std::fs::remove_dir(encoded_file)?;

    std::os::unix::fs::symlink(&directory, fixture.path().join("private-alias"))?;
    std::os::unix::fs::symlink(
        fixture.path().join("visible.txt"),
        fixture.path().join("file-alias"),
    )?;
    for (request, status) in [
        (
            format!("{stat}?path=private-config%2Fhidden.txt"),
            StatusCode::NOT_FOUND,
        ),
        (format!("{stat}?path=file-alias"), StatusCode::NOT_FOUND),
        (
            format!("{stat}?path=..%2Fvisible.txt"),
            StatusCode::FORBIDDEN,
        ),
        (
            format!("{stat}?path={}", "a".repeat(4097)),
            StatusCode::BAD_REQUEST,
        ),
        (
            "/api/storage/files/dav/stat?path=visible.txt".to_owned(),
            StatusCode::NOT_IMPLEMENTED,
        ),
        (
            "/api/storage/files/disabled/stat?path=visible.txt".to_owned(),
            StatusCode::FORBIDDEN,
        ),
    ] {
        assert_eq!(
            get(admin, &request, Some(&writer), None).await?.0,
            status,
            "{request}"
        );
    }
    let (status, _, data) = get(
        admin,
        &format!("{stat}?path=private-alias%2Fhidden.txt"),
        Some(&writer),
        None,
    )
    .await?;
    assert!(!status.is_success());
    assert!(!String::from_utf8_lossy(&data).contains("protected fixture"));

    let (status, headers, bytes) = get(
        admin,
        &format!("{LOCAL_FILES}/download?path=visible.txt"),
        Some(&writer),
        Some("bytes=2-5"),
    )
    .await?;
    assert_eq!(status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(bytes, "2345");
    assert_eq!(headers[header::CONTENT_RANGE], "bytes 2-5/10");
    assert_eq!(
        headers[header::CONTENT_DISPOSITION],
        "attachment; filename=\"visible.txt\""
    );
    assert_eq!(
        get(
            admin,
            &format!("{LOCAL_FILES}/download?path=private-config/hidden.txt"),
            Some(&writer),
            None,
        )
        .await?
        .0,
        StatusCode::NOT_FOUND
    );

    for (range, content_range, expected) in [
        ("bytes=-3", "bytes 7-9/10", "789"),
        ("bytes=-20", "bytes 0-9/10", "0123456789"),
    ] {
        let (status, headers, bytes) = get(
            admin,
            &format!("{LOCAL_FILES}/download?path=visible.txt"),
            Some(&writer),
            Some(range),
        )
        .await?;
        assert_eq!(status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(headers[header::CONTENT_RANGE], content_range);
        assert_eq!(bytes, expected);
    }

    let unicode_filename = "报告 100%\".txt";
    std::fs::write(fixture.path().join(unicode_filename), "example")?;
    let (status, headers, bytes) = get(
        admin,
        &format!("{LOCAL_FILES}/download?path=%E6%8A%A5%E5%91%8A+100%25%22.txt"),
        Some(&writer),
        Some("bytes=-2"),
    )
    .await?;
    assert_eq!(status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(headers[header::CONTENT_RANGE], "bytes 5-6/7");
    assert_eq!(
        headers[header::CONTENT_DISPOSITION],
        "attachment; filename=\"__ 100__.txt\"; filename*=UTF-8''%E6%8A%A5%E5%91%8A%20100%25%22.txt"
    );
    assert_eq!(bytes, "le");

    std::fs::write(fixture.path().join("empty.txt"), b"")?;
    for (filename, range, content_range) in [
        ("visible.txt", "bytes=-0", "bytes */10"),
        ("empty.txt", "bytes=-3", "bytes */0"),
    ] {
        let (status, headers, _) = get(
            admin,
            &format!("{LOCAL_FILES}/download?path={filename}"),
            Some(&writer),
            Some(range),
        )
        .await?;
        assert_eq!(status, StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(headers[header::CONTENT_RANGE], content_range);
    }
    let (status, _, _) = get(
        admin,
        &format!("{LOCAL_FILES}/download?path=many"),
        Some(&writer),
        Some("bytes=-3"),
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let create = |endpoint, token, body| request(admin, Method::POST, endpoint, token, None, body);
    const CREATE: &str = r#"{"path":"many/new"}"#;
    for (token, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(reader.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(create(MKDIR, token, Some(CREATE)).await?.0, expected);
        assert!(!many.join("new").exists());
    }
    for (route, expected) in [
        ("/api/storage/files/local/mkdir", StatusCode::FORBIDDEN),
        ("/api/storage/files/disabled/mkdir", StatusCode::FORBIDDEN),
        ("/api/storage/files/dav/mkdir", StatusCode::NOT_IMPLEMENTED),
    ] {
        assert_eq!(
            create(route, Some(&writer), Some(CREATE)).await?.0,
            expected
        );
        assert!(!many.join("new").exists());
    }
    let (code, _, body) = create(MKDIR, Some(&writer), Some(CREATE)).await?;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"ok":true, "path":"many/new"})
    );
    assert!(many.join("new").is_dir());
    assert_eq!(
        create(MKDIR, Some(&writer), Some(CREATE)).await?.0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        create(
            "/api/storage/files/writable/mkdir?path=many%2Ffrom-query",
            Some(&writer),
            None,
        )
        .await?
        .0,
        StatusCode::OK
    );
    assert!(many.join("from-query").is_dir());

    // Existing entries and intermediate links stay untouched.
    let link = fixture.path().join("alias");
    std::os::unix::fs::symlink(&many, &link)?;
    for (payload, failure) in [
        (r#"{"path":"visible.txt"}"#, Some(StatusCode::CONFLICT)),
        (r#"{"path":"alias"}"#, Some(StatusCode::CONFLICT)),
        (r#"{"path":"alias/from-link"}"#, None),
        (
            r#"{"path":"private-config/new"}"#,
            Some(StatusCode::FORBIDDEN),
        ),
        (
            r#"{"path":"missing-parent/new"}"#,
            Some(StatusCode::NOT_FOUND),
        ),
        (r#"{"path":"/"}"#, Some(StatusCode::BAD_REQUEST)),
    ] {
        let code = create(MKDIR, Some(&writer), Some(payload)).await?.0;
        if let Some(expected) = failure {
            assert_eq!(code, expected, "{payload}");
        } else {
            assert!(!code.is_success(), "{payload}");
        }
    }
    assert!(link.is_symlink());
    assert!(!many.join("from-link").exists());
    assert!(!directory.join("new").exists());
    assert!(!fixture.path().join("missing-parent").exists());
    assert_eq!(
        std::fs::read(fixture.path().join("visible.txt"))?,
        b"0123456789"
    );

    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    {
        const RENAME: &str = "/api/storage/files/writable/rename";
        const MOVE: &str = r#"{"from":"rename-source.txt","to":"many/renamed.txt"}"#;
        let source = fixture.path().join("rename-source.txt");
        std::fs::write(&source, "source bytes")?;
        let child = fixture.path().join("rename-child");
        std::fs::create_dir(&child)?;
        std::fs::write(child.join("source.txt"), "child source bytes")?;
        std::fs::write(child.join("occupied.txt"), "keep destination")?;
        let (status, _, listed) = get(
            admin,
            "/api/storage/files/writable/list?path=rename-child",
            Some(&writer),
            None,
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        let listed: Value = serde_json::from_slice(&listed)?;
        assert_eq!(listed["path"], "rename-child");
        assert_eq!(listed["renameAvailable"], true);
        assert_eq!(listed["copyAvailable"], false);
        assert!(listed["uploadMaxBytes"].is_null());
        let collision = r#"{"from":"rename-child/source.txt","to":"rename-child/occupied.txt"}"#;
        assert_eq!(
            create(RENAME, Some(&writer), Some(collision)).await?.0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            std::fs::read(child.join("occupied.txt"))?,
            b"keep destination"
        );
        let rename = r#"{"from":"rename-child/source.txt","to":"rename-child/renamed.txt"}"#;
        let (status, _, body) = create(RENAME, Some(&writer), Some(rename)).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<Value>(&body)?,
            json!({"ok":true,"from":"rename-child/source.txt","to":"rename-child/renamed.txt"})
        );
        assert!(!child.join("source.txt").exists());
        assert_eq!(
            std::fs::read(child.join("renamed.txt"))?,
            b"child source bytes"
        );
        std::fs::remove_file(child.join("occupied.txt"))?;
        std::fs::remove_file(child.join("renamed.txt"))?;
        std::fs::remove_dir(child)?;

        for (credential, expected) in [
            (None, StatusCode::UNAUTHORIZED),
            (Some(reader.as_str()), StatusCode::FORBIDDEN),
        ] {
            assert_eq!(create(RENAME, credential, Some(MOVE)).await?.0, expected);
            assert!(source.is_file());
        }
        for (route, expected) in [
            ("/api/storage/files/local/rename", StatusCode::FORBIDDEN),
            ("/api/storage/files/disabled/rename", StatusCode::FORBIDDEN),
            ("/api/storage/files/dav/rename", StatusCode::NOT_IMPLEMENTED),
        ] {
            assert_eq!(create(route, Some(&writer), Some(MOVE)).await?.0, expected);
            assert!(source.is_file());
        }
        for (payload, expected) in [
            (
                r#"{"from":"rename-source.txt","to":"/"}"#,
                StatusCode::BAD_REQUEST,
            ),
            (
                r#"{"from":"rename-source.txt","to":"../escape.txt"}"#,
                StatusCode::FORBIDDEN,
            ),
            (
                r#"{"from":"private-config","to":"moved-config"}"#,
                StatusCode::FORBIDDEN,
            ),
            (
                r#"{"from":"rename-source.txt","to":"private-config/moved.txt"}"#,
                StatusCode::FORBIDDEN,
            ),
            (
                r#"{"from":"alias","to":"moved-alias"}"#,
                StatusCode::FORBIDDEN,
            ),
            (
                r#"{"from":"rename-source.txt","to":"alias"}"#,
                StatusCode::CONFLICT,
            ),
            (
                r#"{"from":"rename-source.txt","to":"visible.txt"}"#,
                StatusCode::CONFLICT,
            ),
        ] {
            assert_eq!(
                create(RENAME, Some(&writer), Some(payload)).await?.0,
                expected,
                "{payload}"
            );
            assert!(source.is_file());
        }
        let linked_parent = create(
            RENAME,
            Some(&writer),
            Some(r#"{"from":"rename-source.txt","to":"alias/linked.txt"}"#),
        )
        .await?;
        assert!(!linked_parent.0.is_success());
        assert!(!many.join("linked.txt").exists());
        assert!(link.is_symlink());
        assert_eq!(
            std::fs::read(fixture.path().join("visible.txt"))?,
            b"0123456789"
        );
        assert!(!directory.join("moved.txt").exists());
        assert!(!fixture.path().join("moved-config").exists());

        for (length, expected) in [
            (4097, StatusCode::BAD_REQUEST),
            (16 * 1024, StatusCode::PAYLOAD_TOO_LARGE),
        ] {
            let body = json!({"from":"rename-source.txt","to":"x".repeat(length)}).to_string();
            let (status, _, _) = request(
                admin,
                Method::POST,
                RENAME,
                Some(&writer),
                None,
                Some(&body),
            )
            .await?;
            assert_eq!(status, expected);
        }

        let (status, _, body) = create(RENAME, Some(&writer), Some(MOVE)).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<Value>(&body)?,
            json!({"ok":true, "from":"rename-source.txt", "to":"many/renamed.txt"})
        );
        assert!(!source.exists());
        assert_eq!(std::fs::read(many.join("renamed.txt"))?, b"source bytes");

        // Different source names racing for the same destination leave a single
        // winner and preserve the other source's contents.
        let a = fixture.path().join("race-a.txt");
        let b = fixture.path().join("race-b.txt");
        std::fs::write(&a, "A")?;
        std::fs::write(&b, "B")?;
        let (first, second) = tokio::try_join!(
            create(
                RENAME,
                Some(&writer),
                Some(r#"{"from":"race-a.txt","to":"race-target.txt"}"#)
            ),
            create(
                RENAME,
                Some(&writer),
                Some(r#"{"from":"race-b.txt","to":"race-target.txt"}"#)
            ),
        )?;
        let target = fixture.path().join("race-target.txt");
        match (first.0, second.0) {
            (StatusCode::OK, StatusCode::CONFLICT) => {
                assert!(!a.exists());
                assert_eq!(std::fs::read(&b)?, b"B");
                assert_eq!(std::fs::read(&target)?, b"A");
            }
            (StatusCode::CONFLICT, StatusCode::OK) => {
                assert_eq!(std::fs::read(&a)?, b"A");
                assert!(!b.exists());
                assert_eq!(std::fs::read(&target)?, b"B");
            }
            status => anyhow::bail!("unexpected rename race result {status:?}"),
        }

        let folder = fixture.path().join("rename-directory");
        std::fs::create_dir(&folder)?;
        std::fs::write(folder.join("leaf.txt"), "directory bytes")?;
        assert_eq!(
            create(
                RENAME,
                Some(&writer),
                Some(r#"{"from":"rename-directory","to":"many/renamed-directory"}"#)
            )
            .await?
            .0,
            StatusCode::OK
        );
        assert!(!folder.exists());
        assert_eq!(
            std::fs::read(many.join("renamed-directory/leaf.txt"))?,
            b"directory bytes"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    {
        check_managed_uploads(admin, &reader, &writer, fixture.path(), &directory).await?;
        check_managed_copies(admin, &reader, &writer, fixture.path(), &directory).await?;
        check_managed_digest(admin, &reader, &writer, fixture.path()).await?;
    }

    let store = ConfigStore::open(&directory)?;
    let before = store
        .load_raw("storage")?
        .context("storage configuration")?;
    let previous: Value = serde_json::from_slice(&before)?;
    let versions = store.versions("storage")?.len();
    let draft = json!({
        "key": "draft",
        "name": "  Local draft  ",
        "group": "  New  ",
        "remark": "  Staged  ",
        "path": many,
    });
    let body = draft.to_string();
    for (token, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(reader.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(create(MOUNTS, token, Some(&body)).await?.0, expected);
    }
    for (body, expected) in [
        (
            json!({"name":"Protected", "path":directory}).to_string(),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"name":"Relative", "path":"many"}).to_string(),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"name":"Enabled", "path":many, "enable":true}).to_string(),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"key":"local", "name":"Conflict", "path":many}).to_string(),
            StatusCode::CONFLICT,
        ),
        (
            json!({"name":"a".repeat(8192), "path":many}).to_string(),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
    ] {
        assert_eq!(
            request(
                admin,
                Method::POST,
                MOUNTS,
                Some(&writer),
                None,
                Some(&body)
            )
            .await?
            .0,
            expected
        );
    }
    assert_eq!(
        store.load_raw("storage")?.as_deref(),
        Some(before.as_slice())
    );
    assert_eq!(store.versions("storage")?.len(), versions);

    let (status, headers, response) = create(MOUNTS, Some(&writer), Some(&body)).await?;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    assert_eq!(
        serde_json::from_slice::<Value>(&response)?,
        json!({"key":"draft"})
    );
    let saved = store.load_raw("storage")?.context("saved draft")?;
    let document: Value = serde_json::from_slice(&saved)?;
    let mounts = document["mounts"].as_array().context("saved mounts")?;
    let existing = previous["mounts"].as_array().context("previous mounts")?;
    assert_eq!(mounts.len(), existing.len() + 1);
    assert_eq!(&mounts[..existing.len()], existing.as_slice());
    assert_eq!(document["maxListEntries"], previous["maxListEntries"]);
    assert_eq!(store.versions("storage")?.len(), versions + 1);
    assert_eq!(
        create(MOUNTS, Some(&writer), Some(&body)).await?.0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        store.load_raw("storage")?.as_deref(),
        Some(saved.as_slice())
    );
    assert_eq!(store.versions("storage")?.len(), versions + 1);
    let (_, _, data) = get(admin, MOUNTS, Some(&reader), None).await?;
    assert_eq!(serde_json::from_slice::<Value>(&data)?, inventory);

    const DRAFT_ENABLE: &str = "/api/storage/mounts/draft/enable";
    const ENABLE: &str = r#"{"enable":true}"#;
    const DISABLE: &str = r#"{"enable":false}"#;
    let toggle = |token, payload| request(admin, Method::PUT, DRAFT_ENABLE, token, None, payload);
    for (token, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(reader.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(toggle(token, Some(ENABLE)).await?.0, expected);
    }
    assert_eq!(
        toggle(Some(&writer), Some(r#"{"enable":true,"path":"/"}"#))
            .await?
            .0,
        StatusCode::BAD_REQUEST
    );
    let oversized = format!("{{\"enable\":true,\"extra\":\"{}\"}}", "a".repeat(1024));
    assert_eq!(
        request(
            admin,
            Method::PUT,
            DRAFT_ENABLE,
            Some(&writer),
            None,
            Some(&oversized)
        )
        .await?
        .0,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    for (path, expected) in [
        (
            "/api/storage/mounts/dav/enable",
            StatusCode::NOT_IMPLEMENTED,
        ),
        ("/api/storage/mounts/missing/enable", StatusCode::NOT_FOUND),
    ] {
        assert_eq!(
            request(admin, Method::PUT, path, Some(&writer), None, Some(DISABLE))
                .await?
                .0,
            expected
        );
    }
    let (status, headers, _) = toggle(Some(&writer), Some(DISABLE)).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("x-ferrumgate-activation"));

    // Repoint the draft path after creation and before attempting activation.
    std::fs::rename(&many, &relocated)?;
    std::os::unix::fs::symlink(&directory, &many)?;
    let (status, _, response) = toggle(Some(&writer), Some(ENABLE)).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(!String::from_utf8_lossy(&response).contains(fixture.path().to_str().unwrap()));
    std::fs::remove_file(&many)?;
    std::fs::rename(&relocated, &many)?;
    assert_eq!(
        store.load_raw("storage")?.as_deref(),
        Some(saved.as_slice())
    );
    assert_eq!(store.versions("storage")?.len(), versions + 1);

    let (status, headers, response) = toggle(Some(&writer), Some(ENABLE)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    assert_eq!(
        serde_json::from_slice::<Value>(&response)?,
        json!({"ok":true})
    );
    let enabled = store.load_raw("storage")?.context("enabled draft")?;
    let mut expected = document;
    expected["mounts"][existing.len()]["enable"] = json!(true);
    assert_eq!(serde_json::from_slice::<Value>(&enabled)?, expected);
    let (status, headers, _) = toggle(Some(&writer), Some(ENABLE)).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(
        store.load_raw("storage")?.as_deref(),
        Some(enabled.as_slice())
    );
    assert_eq!(store.versions("storage")?.len(), versions + 2);

    let (status, headers, _) = request(
        admin,
        Method::PUT,
        "/api/storage/mounts/writable/enable",
        Some(&writer),
        None,
        Some(DISABLE),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    expected["mounts"][2]["enable"] = json!(false);
    let final_config = store.load_raw("storage")?.context("staged disable")?;
    assert_eq!(serde_json::from_slice::<Value>(&final_config)?, expected);
    assert_eq!(store.versions("storage")?.len(), versions + 3);

    const LOCAL_REMARK: &str = "/api/storage/mounts/local/remark";
    const REMARK: &str = r#"{"remark":"  Backup clients  "}"#;
    for (path, token, payload, status) in [
        (LOCAL_REMARK, None, REMARK, StatusCode::UNAUTHORIZED),
        (
            LOCAL_REMARK,
            Some(reader.as_str()),
            REMARK,
            StatusCode::FORBIDDEN,
        ),
        (
            "/api/storage/mounts/dav/remark",
            Some(writer.as_str()),
            REMARK,
            StatusCode::NOT_IMPLEMENTED,
        ),
        (
            "/api/storage/mounts/missing/remark",
            Some(writer.as_str()),
            REMARK,
            StatusCode::NOT_FOUND,
        ),
        (
            LOCAL_REMARK,
            Some(writer.as_str()),
            r#"{"remark":"new","enable":false}"#,
            StatusCode::BAD_REQUEST,
        ),
        (
            LOCAL_REMARK,
            Some(writer.as_str()),
            r#"{"remark":"new\nline"}"#,
            StatusCode::BAD_REQUEST,
        ),
    ] {
        assert_eq!(
            request(admin, Method::PUT, path, token, None, Some(payload))
                .await?
                .0,
            status
        );
    }
    let too_many_bytes = json!({"remark":"界".repeat(171)}).to_string();
    assert_eq!(
        request(
            admin,
            Method::PUT,
            LOCAL_REMARK,
            Some(&writer),
            None,
            Some(&too_many_bytes)
        )
        .await?
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        store.load_raw("storage")?.as_deref(),
        Some(final_config.as_slice())
    );
    assert_eq!(store.versions("storage")?.len(), versions + 3);

    let (status, headers, body) = request(
        admin,
        Method::PUT,
        LOCAL_REMARK,
        Some(&writer),
        None,
        Some(REMARK),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    assert_eq!(serde_json::from_slice::<Value>(&body)?, json!({"ok":true}));
    let with_remark = store.load_raw("storage")?.context("staged remark")?;
    expected["mounts"][0]["remark"] = json!("Backup clients");
    assert_eq!(serde_json::from_slice::<Value>(&with_remark)?, expected);
    let (status, headers, _) = request(
        admin,
        Method::PUT,
        LOCAL_REMARK,
        Some(&writer),
        None,
        Some(REMARK),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(
        store.load_raw("storage")?.as_deref(),
        Some(with_remark.as_slice())
    );
    assert_eq!(store.versions("storage")?.len(), versions + 4);

    let (status, _, _) = request(
        admin,
        Method::PUT,
        "/api/storage/mounts/draft/remark",
        Some(&writer),
        None,
        Some(r#"{"remark":"  "}"#),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    expected["mounts"][existing.len()]["remark"] = json!("");
    let cleared = store.load_raw("storage")?.context("cleared remark")?;
    assert_eq!(serde_json::from_slice::<Value>(&cleared)?, expected);
    assert_eq!(store.versions("storage")?.len(), versions + 5);

    const LOCAL_NAME: &str = "/api/storage/mounts/local/name";
    const NAME: &str = r#"{"name":"  Local backups  "}"#;
    for (path, token, payload, expected) in [
        (LOCAL_NAME, None, NAME, StatusCode::UNAUTHORIZED),
        (
            LOCAL_NAME,
            Some(reader.as_str()),
            NAME,
            StatusCode::FORBIDDEN,
        ),
        (
            "/api/storage/mounts/dav/name",
            Some(writer.as_str()),
            NAME,
            StatusCode::NOT_IMPLEMENTED,
        ),
        (
            LOCAL_NAME,
            Some(writer.as_str()),
            r#"{"name":"   "}"#,
            StatusCode::BAD_REQUEST,
        ),
        (
            LOCAL_NAME,
            Some(writer.as_str()),
            r#"{"name":"new\nline"}"#,
            StatusCode::BAD_REQUEST,
        ),
        (
            LOCAL_NAME,
            Some(writer.as_str()),
            r#"{"name":"Backup storage","path":"/"}"#,
            StatusCode::BAD_REQUEST,
        ),
    ] {
        assert_eq!(
            request(admin, Method::PUT, path, token, None, Some(payload))
                .await?
                .0,
            expected
        );
    }
    for (name, status) in [
        ("界".repeat(43), StatusCode::BAD_REQUEST),
        ("a".repeat(4096), StatusCode::PAYLOAD_TOO_LARGE),
    ] {
        let payload = json!({"name": name}).to_string();
        assert_eq!(
            request(
                admin,
                Method::PUT,
                LOCAL_NAME,
                Some(&writer),
                None,
                Some(&payload)
            )
            .await?
            .0,
            status
        );
    }
    assert_eq!(
        store.load_raw("storage")?.as_deref(),
        Some(cleared.as_slice())
    );
    assert_eq!(store.versions("storage")?.len(), versions + 5);

    let (status, headers, body) = request(
        admin,
        Method::PUT,
        LOCAL_NAME,
        Some(&writer),
        None,
        Some(NAME),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    assert_eq!(serde_json::from_slice::<Value>(&body)?, json!({"ok":true}));
    let renamed = store.load_raw("storage")?.context("staged mount name")?;
    expected["mounts"][0]["name"] = json!("Local backups");
    assert_eq!(serde_json::from_slice::<Value>(&renamed)?, expected);
    let (status, headers, _) = request(
        admin,
        Method::PUT,
        LOCAL_NAME,
        Some(&writer),
        None,
        Some(NAME),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(
        store.load_raw("storage")?.as_deref(),
        Some(renamed.as_slice())
    );
    assert_eq!(store.versions("storage")?.len(), versions + 6);

    const LOCAL_POLICY: &str = "/api/storage/mounts/local/read-only";
    const WRITABLE: &str = r#"{"readOnly":false}"#;
    const READ_ONLY: &str = r#"{"readOnly":true}"#;
    for (path, token, payload, status) in [
        (LOCAL_POLICY, None, WRITABLE, StatusCode::UNAUTHORIZED),
        (
            LOCAL_POLICY,
            Some(reader.as_str()),
            WRITABLE,
            StatusCode::FORBIDDEN,
        ),
        (
            "/api/storage/mounts/dav/read-only",
            Some(writer.as_str()),
            READ_ONLY,
            StatusCode::NOT_IMPLEMENTED,
        ),
        (
            "/api/storage/mounts/missing/read-only",
            Some(writer.as_str()),
            READ_ONLY,
            StatusCode::NOT_FOUND,
        ),
        (
            LOCAL_POLICY,
            Some(writer.as_str()),
            r#"{"readOnly":false,"path":"/"}"#,
            StatusCode::BAD_REQUEST,
        ),
    ] {
        assert_eq!(
            request(admin, Method::PUT, path, token, None, Some(payload))
                .await?
                .0,
            status
        );
    }
    let oversized = json!({"readOnly":false,"padding":"x".repeat(1024)}).to_string();
    assert_eq!(
        request(
            admin,
            Method::PUT,
            LOCAL_POLICY,
            Some(&writer),
            None,
            Some(&oversized)
        )
        .await?
        .0,
        StatusCode::PAYLOAD_TOO_LARGE
    );

    // A draft's path can change after it was staged, so the writable policy
    // must check it again.
    std::fs::rename(&many, &relocated)?;
    std::os::unix::fs::symlink(&directory, &many)?;
    let (status, _, body) = request(
        admin,
        Method::PUT,
        "/api/storage/mounts/draft/read-only",
        Some(&writer),
        None,
        Some(WRITABLE),
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(!String::from_utf8_lossy(&body).contains(fixture.path().to_str().unwrap()));
    std::fs::remove_file(&many)?;
    std::fs::rename(&relocated, &many)?;
    assert_eq!(
        store.load_raw("storage")?.as_deref(),
        Some(renamed.as_slice())
    );
    assert_eq!(store.versions("storage")?.len(), versions + 6);

    for (path, payload, index, read_only) in [
        (LOCAL_POLICY, WRITABLE, 0, false),
        ("/api/storage/mounts/writable/read-only", READ_ONLY, 2, true),
    ] {
        let (status, headers, body) =
            request(admin, Method::PUT, path, Some(&writer), None, Some(payload)).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers["x-ferrumgate-activation"], "restart");
        assert_eq!(serde_json::from_slice::<Value>(&body)?, json!({"ok":true}));
        expected["mounts"][index]["readOnly"] = json!(read_only);
        let saved = store
            .load_raw("storage")?
            .context("staged read-only policy")?;
        assert_eq!(serde_json::from_slice::<Value>(&saved)?, expected);

        let (status, headers, _) =
            request(admin, Method::PUT, path, Some(&writer), None, Some(payload)).await?;
        assert_eq!(status, StatusCode::OK);
        assert!(!headers.contains_key("x-ferrumgate-activation"));
        assert_eq!(
            store.load_raw("storage")?.as_deref(),
            Some(saved.as_slice())
        );
    }
    assert_eq!(store.versions("storage")?.len(), versions + 8);
    assert_eq!(
        request(
            admin,
            Method::POST,
            "/api/storage/files/local/mkdir",
            Some(&writer),
            None,
            Some(r#"{"path":"staged-policy"}"#),
        )
        .await?
        .0,
        StatusCode::FORBIDDEN
    );
    assert!(!fixture.path().join("staged-policy").exists());

    let (_, _, data) = get(admin, MOUNTS, Some(&reader), None).await?;
    assert_eq!(serde_json::from_slice::<Value>(&data)?, inventory);

    const SAVED_LOCAL: &str = "/api/storage/mounts/local/saved";
    let before_saved_reads = store.load_raw("storage")?.context("saved mount settings")?;
    assert_eq!(
        get(admin, SAVED_LOCAL, None, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    for (path, expected_status) in [
        ("/api/storage/mounts/dav/saved", StatusCode::NOT_IMPLEMENTED),
        ("/api/storage/mounts/missing/saved", StatusCode::NOT_FOUND),
        ("/api/storage/mounts/%21/saved", StatusCode::BAD_REQUEST),
    ] {
        let (status, _, body) = get(admin, path, Some(&reader), None).await?;
        assert_eq!(status, expected_status);
        assert!(!String::from_utf8_lossy(&body).contains("remote-"));
    }
    let (status, _, body) = get(admin, SAVED_LOCAL, Some(&reader), None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"mount":{
            "key":"local", "name":"Local backups", "group":"", "remark":"Backup clients",
            "enable":true, "readOnly":false
        }})
    );
    const LOCAL_GROUP: &str = "/api/storage/mounts/local/group";
    const GROUP: &str = r#"{"group":"  备份节点  "}"#;
    let oversized = json!({"group":"界".repeat(22)}).to_string();
    for (path, token, payload, status) in [
        (LOCAL_GROUP, None, GROUP, StatusCode::UNAUTHORIZED),
        (
            LOCAL_GROUP,
            Some(reader.as_str()),
            GROUP,
            StatusCode::FORBIDDEN,
        ),
        (
            "/api/storage/mounts/dav/group",
            Some(writer.as_str()),
            GROUP,
            StatusCode::NOT_IMPLEMENTED,
        ),
        (
            "/api/storage/mounts/missing/group",
            Some(writer.as_str()),
            GROUP,
            StatusCode::NOT_FOUND,
        ),
        (
            LOCAL_GROUP,
            Some(writer.as_str()),
            r#"{"group":"new\tgroup"}"#,
            StatusCode::BAD_REQUEST,
        ),
        (
            LOCAL_GROUP,
            Some(writer.as_str()),
            oversized.as_str(),
            StatusCode::BAD_REQUEST,
        ),
        (
            LOCAL_GROUP,
            Some(writer.as_str()),
            r#"{"group":"Other","readOnly":true}"#,
            StatusCode::BAD_REQUEST,
        ),
    ] {
        assert_eq!(
            request(admin, Method::PUT, path, token, None, Some(payload))
                .await?
                .0,
            status
        );
    }
    assert_eq!(
        store.load_raw("storage")?.as_deref(),
        Some(before_saved_reads.as_slice())
    );
    assert_eq!(store.versions("storage")?.len(), versions + 8);

    let (status, headers, body) = request(
        admin,
        Method::PUT,
        LOCAL_GROUP,
        Some(&writer),
        None,
        Some(GROUP),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    assert_eq!(serde_json::from_slice::<Value>(&body)?, json!({"ok":true}));
    expected["mounts"][0]["group"] = json!("备份节点");
    let grouped = store.load_raw("storage")?.context("staged mount group")?;
    assert_eq!(serde_json::from_slice::<Value>(&grouped)?, expected);
    let (status, headers, _) = request(
        admin,
        Method::PUT,
        LOCAL_GROUP,
        Some(&writer),
        None,
        Some(GROUP),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("x-ferrumgate-activation"));
    assert_eq!(
        store.load_raw("storage")?.as_deref(),
        Some(grouped.as_slice())
    );
    assert_eq!(store.versions("storage")?.len(), versions + 9);
    let (status, _, data) = get(admin, MOUNTS, Some(&reader), None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(serde_json::from_slice::<Value>(&data)?, inventory);

    // Staged grouping and the saved view do not require the draft's directory.
    std::fs::rename(&many, &relocated)?;
    let (status, headers, _) = request(
        admin,
        Method::PUT,
        "/api/storage/mounts/draft/group",
        Some(&writer),
        None,
        Some(r#"{"group":"  "}"#),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-ferrumgate-activation"], "restart");
    expected["mounts"][existing.len()]["group"] = json!("");
    let before_saved_reads = store.load_raw("storage")?.context("cleared mount group")?;
    assert_eq!(
        serde_json::from_slice::<Value>(&before_saved_reads)?,
        expected
    );
    let (status, _, body) = get(
        admin,
        "/api/storage/mounts/draft/saved",
        Some(&reader),
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"mount":{
            "key":"draft", "name":"Local draft", "group":"", "remark":"",
            "enable":true, "readOnly":true
        }})
    );

    assert_eq!(
        get(admin, SAVED_COMPARE, None, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    for (path, expected_status) in [
        (
            "/api/storage/mounts/dav/saved/compare",
            StatusCode::NOT_IMPLEMENTED,
        ),
        (
            "/api/storage/mounts/missing/saved/compare",
            StatusCode::NOT_FOUND,
        ),
        (
            "/api/storage/mounts/%21/saved/compare",
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let (status, _, body) = get(admin, path, Some(&reader), None).await?;
        assert_eq!(status, expected_status);
        assert!(!String::from_utf8_lossy(&body).contains("remote-"));
    }
    for (path, expected_summary) in [
        (
            SAVED_COMPARE,
            json!({"activeLocal":true, "pendingChanges":{
                "name":true, "group":true, "remark":true, "enable":false,
                "readOnly":true, "path":false
            }}),
        ),
        (
            "/api/storage/mounts/writable/saved/compare",
            json!({"activeLocal":true, "pendingChanges":{
                "name":false, "group":false, "remark":false, "enable":true,
                "readOnly":true, "path":false
            }}),
        ),
        (
            "/api/storage/mounts/draft/saved/compare",
            json!({"activeLocal":false, "pendingChanges":null}),
        ),
    ] {
        let (status, _, body) = get(admin, path, Some(&reader), None).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(serde_json::from_slice::<Value>(&body)?, expected_summary);
    }

    const SAVED_LIST: &str = "/api/storage/mounts/saved";
    assert_eq!(
        get(admin, SAVED_LIST, None, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    let (status, _, body) = get(admin, SAVED_LIST, Some(&reader), None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"mounts":[
            {"key":"local","name":"Local backups","group":"备份节点","remark":"Backup clients",
                "enable":true,"readOnly":false,"activeLocal":true},
            {"key":"writable","name":"Writable fixture","group":"","remark":"",
                "enable":false,"readOnly":true,"activeLocal":true},
            {"key":"disabled","name":"Disabled fixture","group":"","remark":"",
                "enable":false,"readOnly":false,"activeLocal":true},
            {"key":"crowded","name":"Crowded fixture","group":"","remark":"",
                "enable":true,"readOnly":false,"activeLocal":true},
            {"key":"draft","name":"Local draft","group":"","remark":"",
                "enable":true,"readOnly":true,"activeLocal":false}
        ]})
    );
    std::fs::rename(&relocated, &many)?;
    assert_eq!(
        store.load_raw("storage")?.as_deref(),
        Some(before_saved_reads.as_slice())
    );
    assert_eq!(store.versions("storage")?.len(), versions + 10);

    fgate.kill().await?;
    let reloaded = fg_storage::Module::configured(store)?.context("reloaded storage module")?;
    let draft = reloaded
        .manager()
        .get_mount("draft")
        .context("reloaded draft")?;
    assert_eq!(draft.name, "Local draft");
    assert!(draft.group.is_empty());
    assert!(draft.remark.is_empty());
    assert_eq!(draft.path, many);
    assert!(draft.enable);
    assert!(draft.read_only);
    let writable = reloaded
        .manager()
        .get_mount("writable")
        .context("reloaded writable mount")?;
    assert!(!writable.enable);
    assert!(writable.read_only);
    let local = reloaded
        .manager()
        .get_mount("local")
        .context("reloaded local mount")?;
    assert_eq!(local.name, "Local backups");
    assert_eq!(local.group, "备份节点");
    assert_eq!(local.remark, "Backup clients");
    assert!(!local.read_only);
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
async fn check_managed_digest(
    admin: SocketAddr,
    reader: &str,
    writer: &str,
    mount: &std::path::Path,
) -> Result<()> {
    const SHA256: &str = "/api/storage/files/local/sha256";
    const FILE: &str = r#"{"path":"visible.txt"}"#;
    for (credential, status) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(reader), StatusCode::FORBIDDEN),
    ] {
        let (actual, _, _) =
            request(admin, Method::POST, SHA256, credential, None, Some(FILE)).await?;
        assert_eq!(actual, status);
    }
    let (status, _, body) =
        request(admin, Method::POST, SHA256, Some(writer), None, Some(FILE)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({
            "path": "visible.txt", "size": 10,
            "sha256": "84d89877f0d4041efb6bf91a16f0248f2fd573e6af05c19f96bedb9f882f7882"
        })
    );

    let fixtures = tempfile::tempdir_in(mount)?;
    let parent = fixtures
        .path()
        .file_name()
        .and_then(|name| name.to_str())
        .context("checksum fixture path")?;
    let archived = fixtures.path().join("large");
    std::fs::File::create(&archived)?.set_len(fg_storage::limits::MAX_MANAGED_DIGEST_BYTES + 1)?;
    std::os::unix::fs::symlink(mount.join("visible.txt"), fixtures.path().join("symbolic"))?;
    let original = fixtures.path().join("original");
    std::fs::write(&original, "checksum fixture")?;
    std::fs::hard_link(&original, fixtures.path().join("hard"))?;

    for (path, expected) in [
        (String::new(), StatusCode::BAD_REQUEST),
        ("/visible.txt".to_owned(), StatusCode::BAD_REQUEST),
        ("../visible.txt".to_owned(), StatusCode::FORBIDDEN),
        (
            "private-config/hidden.txt".to_owned(),
            StatusCode::FORBIDDEN,
        ),
        (parent.to_owned(), StatusCode::FORBIDDEN),
        (format!("{parent}/missing"), StatusCode::NOT_FOUND),
        (format!("{parent}/symbolic"), StatusCode::FORBIDDEN),
        (format!("{parent}/hard"), StatusCode::FORBIDDEN),
        (format!("{parent}/large"), StatusCode::PAYLOAD_TOO_LARGE),
    ] {
        let input = json!({"path": path}).to_string();
        let (status, _, body) = request(
            admin,
            Method::POST,
            SHA256,
            Some(writer),
            None,
            Some(&input),
        )
        .await?;
        assert_eq!(status, expected, "unexpected response for {path}: {body:?}");
        assert!(!String::from_utf8_lossy(&body).contains(mount.to_str().unwrap()));
    }
    for (path, expected) in [
        ("/api/storage/files/disabled/sha256", StatusCode::FORBIDDEN),
        ("/api/storage/files/dav/sha256", StatusCode::NOT_IMPLEMENTED),
    ] {
        let (status, _, _) =
            request(admin, Method::POST, path, Some(writer), None, Some(FILE)).await?;
        assert_eq!(status, expected);
    }
    assert_eq!(std::fs::read(mount.join("visible.txt"))?, b"0123456789");
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
async fn check_managed_copies(
    admin: SocketAddr,
    reader: &str,
    writer: &str,
    mount: &std::path::Path,
    config: &std::path::Path,
) -> Result<()> {
    const COPY: &str = "/api/storage/files/writable/copy";
    const PAYLOAD: &str = r#"{"from":"visible.txt","to":"copy-fixture.txt"}"#;
    for (credential, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(reader), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(
            request(admin, Method::POST, COPY, credential, None, Some(PAYLOAD))
                .await?
                .0,
            expected
        );
    }
    for (key, expected) in [
        ("local", StatusCode::FORBIDDEN),
        ("disabled", StatusCode::FORBIDDEN),
        ("dav", StatusCode::NOT_IMPLEMENTED),
    ] {
        let route = format!("/api/storage/files/{key}/copy");
        assert_eq!(
            request(
                admin,
                Method::POST,
                &route,
                Some(writer),
                None,
                Some(PAYLOAD)
            )
            .await?
            .0,
            expected
        );
    }
    let linked_source = mount.join("copy-linked-source.txt");
    std::fs::write(&linked_source, "fixture")?;
    let link = mount.join("copy-hardlink.txt");
    std::fs::hard_link(&linked_source, &link)?;
    let symlink = mount.join("copy-symlink.txt");
    std::os::unix::fs::symlink("visible.txt", &symlink)?;
    let oversized = mount.join("copy-oversized.txt");
    std::fs::File::create(&oversized)?.set_len(65_537)?;
    for (payload, expected) in [
        (
            r#"{"from":"copy-hardlink.txt","to":"copy-fixture.txt"}"#,
            StatusCode::FORBIDDEN,
        ),
        (
            r#"{"from":"private-config/hidden.txt","to":"copy-fixture.txt"}"#,
            StatusCode::FORBIDDEN,
        ),
        (
            r#"{"from":"copy-symlink.txt","to":"copy-fixture.txt"}"#,
            StatusCode::FORBIDDEN,
        ),
        (
            r#"{"from":"many","to":"copy-fixture.txt"}"#,
            StatusCode::FORBIDDEN,
        ),
        (
            r#"{"from":"copy-oversized.txt","to":"copy-fixture.txt"}"#,
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
        (
            r#"{"from":"visible.txt","to":"../copy-fixture.txt"}"#,
            StatusCode::FORBIDDEN,
        ),
        (
            r#"{"from":"visible.txt","to":"private-config/copy-fixture.txt"}"#,
            StatusCode::FORBIDDEN,
        ),
    ] {
        let (status, _, body) =
            request(admin, Method::POST, COPY, Some(writer), None, Some(payload)).await?;
        assert_eq!(status, expected, "{payload}: {body:?}");
        assert!(!mount.join("copy-fixture.txt").exists());
        assert!(!config.join("copy-fixture.txt").exists());
    }
    std::fs::remove_file(link)?;
    std::fs::remove_file(linked_source)?;
    std::fs::remove_file(symlink)?;
    std::fs::remove_file(oversized)?;

    let (status, _, body) =
        request(admin, Method::POST, COPY, Some(writer), None, Some(PAYLOAD)).await?;
    assert_eq!(status, StatusCode::CREATED, "{body:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"from":"visible.txt", "to":"copy-fixture.txt", "size":10})
    );
    let target = mount.join("copy-fixture.txt");
    assert_eq!(std::fs::read(&target)?, b"0123456789");
    std::fs::write(&target, "sentinel")?;
    assert_eq!(
        request(admin, Method::POST, COPY, Some(writer), None, Some(PAYLOAD))
            .await?
            .0,
        StatusCode::CONFLICT
    );
    assert_eq!(std::fs::read(&target)?, b"sentinel");
    assert_eq!(std::fs::read(mount.join("visible.txt"))?, b"0123456789");
    std::fs::remove_file(target)?;

    const DIGEST: &str = "/api/storage/files/writable/sha256";
    let source = mount.join("guarded-source.txt");
    let destination = mount.join("guarded-copy.txt");
    std::fs::write(&source, b"first")?;
    let (status, _, body) = request(
        admin,
        Method::POST,
        DIGEST,
        Some(writer),
        None,
        Some(r#"{"path":"guarded-source.txt"}"#),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let first = serde_json::from_slice::<Value>(&body)?;
    let payload = |digest: &str| {
        json!({"from":"guarded-source.txt", "to":"guarded-copy.txt", "expectedSha256":digest})
            .to_string()
    };
    let expected = first["sha256"].as_str().context("observed checksum")?;
    std::fs::write(&source, b"other")?;
    for (digest, expected_status) in [
        ("bad-digest", StatusCode::BAD_REQUEST),
        (expected, StatusCode::CONFLICT),
    ] {
        let (status, _, body) = request(
            admin,
            Method::POST,
            COPY,
            Some(writer),
            None,
            Some(&payload(digest)),
        )
        .await?;
        assert_eq!(status, expected_status, "{body:?}");
        assert!(!destination.exists());
        wait_for_upload_staging(config, 0).await?;
    }
    std::fs::write(&source, b"first")?;
    let (status, _, body) = request(
        admin,
        Method::POST,
        COPY,
        Some(writer),
        None,
        Some(&payload(expected)),
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED, "{body:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&body)?,
        json!({"from":"guarded-source.txt", "to":"guarded-copy.txt", "size":5})
    );
    assert_eq!(std::fs::read(&destination)?, b"first");
    let (status, _, _) = request(
        admin,
        Method::POST,
        COPY,
        Some(writer),
        None,
        Some(&payload(expected)),
    )
    .await?;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(std::fs::read(&destination)?, b"first");
    std::fs::remove_file(destination)?;
    std::fs::remove_file(source)?;
    wait_for_upload_staging(config, 0).await?;
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
async fn check_managed_uploads(
    admin: SocketAddr,
    reader: &str,
    writer: &str,
    root: &std::path::Path,
    config: &std::path::Path,
) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const UPLOAD: &str = "/api/storage/files/writable/upload";
    let upload_path = format!("{UPLOAD}?path=many/complete.bin");
    for (token, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(reader), StatusCode::FORBIDDEN),
    ] {
        let (status, _, _) = request(
            admin,
            Method::POST,
            &upload_path,
            token,
            None,
            Some("bytes"),
        )
        .await?;
        assert_eq!(status, expected);
    }
    for (path, expected) in [
        (
            "/api/storage/files/local/upload?path=write.bin",
            StatusCode::FORBIDDEN,
        ),
        (
            "/api/storage/files/disabled/upload?path=write.bin",
            StatusCode::FORBIDDEN,
        ),
        (
            "/api/storage/files/dav/upload?path=write.bin",
            StatusCode::NOT_IMPLEMENTED,
        ),
        (
            "/api/storage/files/writable/upload?path=/",
            StatusCode::BAD_REQUEST,
        ),
        (
            "/api/storage/files/writable/upload?path=%2E%2E%2Fescape",
            StatusCode::FORBIDDEN,
        ),
        (
            "/api/storage/files/writable/upload?path=private-config/write.bin",
            StatusCode::FORBIDDEN,
        ),
        (
            "/api/storage/files/writable/upload?path=visible.txt",
            StatusCode::CONFLICT,
        ),
        (
            "/api/storage/files/writable/upload?path=alias",
            StatusCode::CONFLICT,
        ),
    ] {
        let (status, _, _) =
            request(admin, Method::POST, path, Some(writer), None, Some("bytes")).await?;
        assert_eq!(status, expected, "{path}");
    }
    let (status, _, _) = request(
        admin,
        Method::POST,
        &upload_path,
        Some(writer),
        None,
        Some(&"x".repeat(65537)),
    )
    .await?;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(!root.join("many/complete.bin").exists());

    let mut upload = start_chunked_upload(admin, &upload_path, writer, &[]).await?;
    wait_for_upload_staging(config, 1).await?;
    assert!(!root.join("many/complete.bin").exists());
    upload.write_all(b"6\r\nsecond\r\n0\r\n\r\n").await?;
    let mut response = Vec::new();
    timeout(DEADLINE, upload.read_to_end(&mut response)).await??;
    assert!(response.starts_with(b"HTTP/1.1 201 "), "{response:?}");
    let target = root.join("many/complete.bin");
    assert_eq!(std::fs::read(&target)?, b"firstsecond");
    assert_eq!(
        std::fs::metadata(&target)?.permissions().mode() & 0o777,
        0o600
    );
    wait_for_upload_staging(config, 0).await?;

    const FULL_SHA256: &str = "da83f63e1a473003712c18f5afc5a79044221943d1083c7c5a7ac7236d85e8d2";
    for (file, ending, expected_status) in [
        (
            "verified.bin",
            &b"6\r\nsecond\r\n0\r\n\r\n"[..],
            StatusCode::CREATED,
        ),
        (
            "mismatched.bin",
            &b"0\r\n\r\n"[..],
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
    ] {
        let path = format!("{UPLOAD}?path={file}");
        let mut upload = start_chunked_upload(admin, &path, writer, &[FULL_SHA256]).await?;
        wait_for_upload_staging(config, 1).await?;
        let target = root.join(file);
        assert!(
            !target.exists(),
            "{file} published before complete verification"
        );
        upload.write_all(ending).await?;
        let mut response = Vec::new();
        timeout(DEADLINE, upload.read_to_end(&mut response)).await??;
        assert!(
            response.starts_with(format!("HTTP/1.1 {} ", expected_status.as_u16()).as_bytes()),
            "{file}: {}",
            String::from_utf8_lossy(&response),
        );
        if expected_status == StatusCode::CREATED {
            assert_eq!(std::fs::read(&target)?, b"firstsecond");
        } else {
            assert!(!target.exists(), "mismatch left a destination file");
        }
        wait_for_upload_staging(config, 0).await?;
    }

    for digest_headers in [&["invalid"][..], &[FULL_SHA256, FULL_SHA256][..]] {
        let path = format!("{UPLOAD}?path=bad-digest.bin");
        let mut upload = start_chunked_upload(admin, &path, writer, digest_headers).await?;
        let mut response = [0; b"HTTP/1.1 400 ".len()];
        timeout(DEADLINE, upload.read_exact(&mut response)).await??;
        assert_eq!(&response, b"HTTP/1.1 400 ");
        drop(upload);
        assert!(!root.join("bad-digest.bin").exists());
        wait_for_upload_staging(config, 0).await?;
    }

    let aborted = start_chunked_upload(
        admin,
        &format!("{UPLOAD}?path=aborted.bin"),
        writer,
        &[FULL_SHA256],
    )
    .await?;
    wait_for_upload_staging(config, 1).await?;
    drop(aborted);
    wait_for_upload_staging(config, 0).await?;
    assert!(!root.join("aborted.bin").exists());

    let path = format!("{UPLOAD}?path=oversized.bin");
    let mut oversized = start_chunked_upload(admin, &path, writer, &[]).await?;
    wait_for_upload_staging(config, 1).await?;
    // The first chunk contains five bytes. Send exactly one byte over the limit
    // and leave the stream open so that a 413 must precede the chunk terminator.
    oversized.write_all(b"fffc\r\n").await?;
    oversized.write_all(&vec![b'x'; 65_532]).await?;
    let expected = b"HTTP/1.1 413 ";
    let mut status_prefix = [0; b"HTTP/1.1 413 ".len()];
    timeout(DEADLINE, oversized.read_exact(&mut status_prefix))
        .await
        .context("chunked upload rejection timed out")?
        .context("read chunked upload rejection status")?;
    assert_eq!(&status_prefix, expected);
    drop(oversized);
    wait_for_upload_staging(config, 0).await?;
    assert!(!root.join("oversized.bin").exists());

    let path = format!("{UPLOAD}?path=occupied.bin");
    let mut pending = start_chunked_upload(admin, &path, writer, &[]).await?;
    wait_for_upload_staging(config, 1).await?;
    std::fs::write(root.join("occupied.bin"), "original")?;
    pending.write_all(b"0\r\n\r\n").await?;
    let mut response = Vec::new();
    timeout(DEADLINE, pending.read_to_end(&mut response)).await??;
    assert!(response.starts_with(b"HTTP/1.1 409 "), "{response:?}");
    wait_for_upload_staging(config, 0).await?;
    assert_eq!(std::fs::read(root.join("occupied.bin"))?, b"original");
    assert!(root.join("alias").is_symlink());
    assert!(!config.join("write.bin").exists());
    assert_eq!(std::fs::read(root.join("visible.txt"))?, b"0123456789");
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
async fn start_chunked_upload(
    admin: SocketAddr,
    path: &str,
    writer: &str,
    digests: &[&str],
) -> Result<TcpStream> {
    use std::fmt::Write as _;
    use tokio::io::AsyncWriteExt;

    let mut stream = TcpStream::connect(admin).await?;
    let mut request = format!(
        "POST {path} HTTP/1.1\r\nHost: {admin}\r\nAuthorization: Bearer {writer}\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n"
    );
    for digest in digests {
        write!(request, "X-FerrumGate-Content-SHA256: {digest}\r\n")?;
    }
    request.push_str("\r\n5\r\nfirst\r\n");
    stream.write_all(request.as_bytes()).await?;
    Ok(stream)
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
async fn wait_for_upload_staging(config: &std::path::Path, expected: usize) -> Result<()> {
    timeout(DEADLINE, async {
        loop {
            let mut count = 0;
            for entry in std::fs::read_dir(config)? {
                if entry?
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".storage-upload-")
                {
                    count += 1;
                }
            }
            if count == expected {
                return Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .context("private upload staging count")?
}
