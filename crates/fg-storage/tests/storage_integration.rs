//! Integration tests for WP-67 (`fg-storage`):
//! - Validation, secret masking & merging, config persistence (`storage.json`)
//! - Local confined mount CRUD, protected config dir rejection & hiding, symlink escape blocking
//! - Path traversal (`..` and encoded variants) rejection
//! - Read-only mount enforcement across Local, WebDAV, and SMB backends
//! - Constant-memory streaming multi-MB upload & download, HTTP Range, upload size limits
//! - WebDAV client end-to-end roundtrip against an in-process WebDAV HTTP server
//! - SMB mount via injectable `SmbClientFactory` (plus `Unsupported` when detached)
//! - Management API (collection CRUD, batch ops, test, online file manager routes) & backup helpers

use std::{
    collections::BTreeMap,
    io::{self, Cursor},
    net::SocketAddr,
    path::PathBuf,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
};

use axum::Router;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use fg_config::ConfigStore;
use fg_core::{fsperm, module::Module as CoreModule};
use fg_storage::{
    ByteRange, Deps, FileConfig, FileEntry, FsError, LocalFs, Module, Mount, MountKind,
    SmbClientFactory, SmbTarget, StorageFs, StorageManager, limits,
};
use http_body_util::{BodyExt, Full};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Bytes, Incoming},
    header::{AUTHORIZATION, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, RANGE},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncReadExt, ReadBuf},
    net::TcpListener,
    sync::watch,
};

// ---------------------------------------------------------------------------
// Test HTTP helper against Axum Router (in-process over loopback TCP)
// ---------------------------------------------------------------------------

async fn spawn_router(router: Router) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    addr
}

async fn send_json(
    client: &reqwest::Client,
    method: Method,
    url: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut req = client.request(method, url);
    if let Some(b) = body {
        req = req
            .header(CONTENT_TYPE, "application/json")
            .body(b.to_string());
    }
    let resp = req.send().await.unwrap();
    let status = resp.status();
    let bytes = resp.bytes().await.unwrap();
    let val: Value = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes) }));
    (status, val)
}

// ---------------------------------------------------------------------------
// Synthetic chunk-tracking AsyncRead for streaming memory-bound verification
// ---------------------------------------------------------------------------

struct PatternStream {
    total: u64,
    emitted: u64,
    max_read_buf: Arc<AtomicUsize>,
    chunks: Arc<AtomicUsize>,
}

impl PatternStream {
    fn new(total: u64) -> (Self, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let max_read_buf = Arc::new(AtomicUsize::new(0));
        let chunks = Arc::new(AtomicUsize::new(0));
        (
            Self {
                total,
                emitted: 0,
                max_read_buf: Arc::clone(&max_read_buf),
                chunks: Arc::clone(&chunks),
            },
            max_read_buf,
            chunks,
        )
    }
}

impl AsyncRead for PatternStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.emitted >= self.total {
            return Poll::Ready(Ok(()));
        }
        let remaining = (self.total - self.emitted) as usize;
        let want = buf.remaining().min(remaining);
        self.max_read_buf
            .fetch_max(buf.remaining(), Ordering::Relaxed);
        self.chunks.fetch_add(1, Ordering::Relaxed);

        let dst = buf.initialize_unfilled_to(want);
        for (i, byte) in dst.iter_mut().enumerate() {
            *byte = ((self.emitted + i as u64) % 251) as u8;
        }
        buf.advance(want);
        self.emitted += want as u64;
        Poll::Ready(Ok(()))
    }
}

// ---------------------------------------------------------------------------
// In-process mock WebDAV server (Basic auth, PROPFIND, GET+Range, PUT, MKCOL, MOVE, DELETE)
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum DavNode {
    Dir,
    File { data: Vec<u8> },
}

#[derive(Default)]
struct MockDavState {
    nodes: BTreeMap<String, DavNode>,
    expected_auth: Option<String>,
    base_prefix: String,
}

impl MockDavState {
    fn new(base_prefix: &str, username: &str, password: &str) -> Self {
        let mut nodes = BTreeMap::new();
        nodes.insert(String::new(), DavNode::Dir);
        let expected_auth = if !username.is_empty() || !password.is_empty() {
            Some(format!(
                "Basic {}",
                BASE64.encode(format!("{username}:{password}"))
            ))
        } else {
            None
        };
        Self {
            nodes,
            expected_auth,
            base_prefix: base_prefix.trim_matches('/').to_string(),
        }
    }

    fn strip_prefix(&self, uri_path: &str) -> Option<String> {
        let decoded = percent_encoding::percent_decode_str(uri_path)
            .decode_utf8_lossy()
            .into_owned();
        let trimmed = decoded.trim_matches('/');
        if self.base_prefix.is_empty() {
            return Some(trimmed.to_string());
        }
        if trimmed == self.base_prefix {
            Some(String::new())
        } else {
            trimmed
                .strip_prefix(&format!("{}/", self.base_prefix))
                .map(ToString::to_string)
        }
    }

    fn href_for(&self, rel: &str, is_dir: bool) -> String {
        let mut path = String::from("/");
        if !self.base_prefix.is_empty() {
            path.push_str(&self.base_prefix);
            if !rel.is_empty() {
                path.push('/');
            }
        }
        if !rel.is_empty() {
            let encoded = rel
                .split('/')
                .map(|s| s.replace(' ', "%20"))
                .collect::<Vec<_>>()
                .join("/");
            path.push_str(&encoded);
        }
        if is_dir && !path.ends_with('/') {
            path.push('/');
        }
        path
    }
}

async fn spawn_mock_webdav(
    base_prefix: &str,
    user: &str,
    pass: &str,
) -> (SocketAddr, Arc<Mutex<MockDavState>>) {
    let state = Arc::new(Mutex::new(MockDavState::new(base_prefix, user, pass)));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_state = Arc::clone(&state);

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&srv_state);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let st = Arc::clone(&st);
                    async move { Ok::<_, hyper::Error>(handle_mock_dav(req, st).await) }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });

    (addr, state)
}

async fn handle_mock_dav(
    req: Request<Incoming>,
    state: Arc<Mutex<MockDavState>>,
) -> Response<Full<Bytes>> {
    // Check auth.
    {
        let guard = state.lock().unwrap();
        if let Some(expected) = &guard.expected_auth {
            let got = req
                .headers()
                .get(AUTHORIZATION)
                .and_then(|v| v.to_str().ok());
            if got != Some(expected.as_str()) {
                return Response::builder()
                    .status(StatusCode::UNAUTHORIZED)
                    .body(Full::new(Bytes::from_static(b"unauthorized")))
                    .unwrap();
            }
        }
    }

    let method = req.method().as_str().to_uppercase();
    let uri_path = req.uri().path().to_string();
    let headers = req.headers().clone();

    let rel = {
        let guard = state.lock().unwrap();
        match guard.strip_prefix(&uri_path) {
            Some(r) => r,
            None => {
                return Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Full::new(Bytes::new()))
                    .unwrap();
            }
        }
    };

    match method.as_str() {
        "PROPFIND" => {
            let depth = headers
                .get("depth")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("1");
            let guard = state.lock().unwrap();
            let Some(node) = guard.nodes.get(&rel) else {
                return Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Full::new(Bytes::new()))
                    .unwrap();
            };

            let mut xml = String::from(
                r#"<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:">"#,
            );
            let append_node = |out: &mut String, path_rel: &str, n: &DavNode| {
                let is_dir = matches!(n, DavNode::Dir);
                let href = guard.href_for(path_rel, is_dir);
                let size = match n {
                    DavNode::Dir => 0,
                    DavNode::File { data } => data.len(),
                };
                let rt = if is_dir { "<D:collection/>" } else { "" };
                out.push_str(&format!(
                    "<D:response><D:href>{href}</D:href><D:propstat><D:prop><D:resourcetype>{rt}</D:resourcetype><D:getcontentlength>{size}</D:getcontentlength><D:getlastmodified>Sat, 28 Nov 2026 12:00:00 GMT</D:getlastmodified></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
                ));
            };

            append_node(&mut xml, &rel, node);
            if depth != "0" && matches!(node, DavNode::Dir) {
                let prefix = if rel.is_empty() {
                    String::new()
                } else {
                    format!("{rel}/")
                };
                for (k, v) in &guard.nodes {
                    if k.is_empty() || k == &rel {
                        continue;
                    }
                    if let Some(rest) = k.strip_prefix(&prefix)
                        && !rest.is_empty()
                        && !rest.contains('/')
                    {
                        append_node(&mut xml, k, v);
                    }
                }
            }
            xml.push_str("</D:multistatus>");
            Response::builder()
                .status(StatusCode::MULTI_STATUS)
                .header(CONTENT_TYPE, "application/xml; charset=utf-8")
                .body(Full::new(Bytes::from(xml)))
                .unwrap()
        }
        "GET" => {
            let guard = state.lock().unwrap();
            match guard.nodes.get(&rel) {
                Some(DavNode::File { data }) => {
                    let total = data.len() as u64;
                    if let Some(range_hdr) = headers.get(RANGE).and_then(|v| v.to_str().ok())
                        && let Some(spec) = range_hdr.strip_prefix("bytes=")
                        && let Some((s, e)) = spec.split_once('-')
                    {
                        let start = s.parse::<u64>().unwrap_or(0);
                        let end = if e.is_empty() {
                            total.saturating_sub(1)
                        } else {
                            e.parse::<u64>()
                                .unwrap_or(total.saturating_sub(1))
                                .min(total.saturating_sub(1))
                        };
                        if total == 0 || start >= total || end < start {
                            return Response::builder()
                                .status(StatusCode::RANGE_NOT_SATISFIABLE)
                                .header(CONTENT_RANGE, format!("bytes */{total}"))
                                .body(Full::new(Bytes::new()))
                                .unwrap();
                        }
                        let slice = data[start as usize..=end as usize].to_vec();
                        return Response::builder()
                            .status(StatusCode::PARTIAL_CONTENT)
                            .header(CONTENT_LENGTH, slice.len().to_string())
                            .header(CONTENT_RANGE, format!("bytes {start}-{end}/{total}"))
                            .body(Full::new(Bytes::from(slice)))
                            .unwrap();
                    }
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_LENGTH, total.to_string())
                        .body(Full::new(Bytes::from(data.clone())))
                        .unwrap()
                }
                _ => Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            }
        }
        "PUT" => {
            let body = req.into_body().collect().await.unwrap().to_bytes().to_vec();
            let mut guard = state.lock().unwrap();
            // Ensure parent exists if nested.
            if let Some((parent, _)) = rel.rsplit_once('/')
                && !matches!(guard.nodes.get(parent), Some(DavNode::Dir))
            {
                return Response::builder()
                    .status(StatusCode::CONFLICT)
                    .body(Full::new(Bytes::new()))
                    .unwrap();
            }
            guard.nodes.insert(rel, DavNode::File { data: body });
            Response::builder()
                .status(StatusCode::CREATED)
                .body(Full::new(Bytes::new()))
                .unwrap()
        }
        "MKCOL" => {
            let mut guard = state.lock().unwrap();
            if guard.nodes.contains_key(&rel) {
                return Response::builder()
                    .status(StatusCode::METHOD_NOT_ALLOWED)
                    .body(Full::new(Bytes::new()))
                    .unwrap();
            }
            if let Some((parent, _)) = rel.rsplit_once('/')
                && !matches!(guard.nodes.get(parent), Some(DavNode::Dir))
            {
                return Response::builder()
                    .status(StatusCode::CONFLICT)
                    .body(Full::new(Bytes::new()))
                    .unwrap();
            }
            guard.nodes.insert(rel, DavNode::Dir);
            Response::builder()
                .status(StatusCode::CREATED)
                .body(Full::new(Bytes::new()))
                .unwrap()
        }
        "MOVE" => {
            let dest_hdr = headers
                .get("destination")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let dest_path = url::Url::parse(dest_hdr)
                .map(|u| u.path().to_string())
                .unwrap_or_else(|_| dest_hdr.to_string());
            let mut guard = state.lock().unwrap();
            let Some(dest_rel) = guard.strip_prefix(&dest_path) else {
                return Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .body(Full::new(Bytes::new()))
                    .unwrap();
            };
            let Some(node) = guard.nodes.remove(&rel) else {
                return Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Full::new(Bytes::new()))
                    .unwrap();
            };
            guard.nodes.insert(dest_rel.clone(), node);
            // Move children if directory.
            let prefix = format!("{rel}/");
            let child_keys: Vec<String> = guard
                .nodes
                .keys()
                .filter(|k| k.starts_with(&prefix))
                .cloned()
                .collect();
            for ck in child_keys {
                if let Some(child) = guard.nodes.remove(&ck) {
                    let suffix = &ck[prefix.len()..];
                    guard.nodes.insert(format!("{dest_rel}/{suffix}"), child);
                }
            }
            Response::builder()
                .status(StatusCode::NO_CONTENT)
                .body(Full::new(Bytes::new()))
                .unwrap()
        }
        "DELETE" => {
            let mut guard = state.lock().unwrap();
            if guard.nodes.remove(&rel).is_none() {
                return Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Full::new(Bytes::new()))
                    .unwrap();
            }
            let prefix = format!("{rel}/");
            let child_keys: Vec<String> = guard
                .nodes
                .keys()
                .filter(|k| k.starts_with(&prefix))
                .cloned()
                .collect();
            for ck in child_keys {
                guard.nodes.remove(&ck);
            }
            Response::builder()
                .status(StatusCode::NO_CONTENT)
                .body(Full::new(Bytes::new()))
                .unwrap()
        }
        _ => Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    }
}

// ---------------------------------------------------------------------------
// Mock SMB client factory (backs an SMB share with a LocalFs tempdir + records targets)
// ---------------------------------------------------------------------------

struct MockSmbFactory {
    share_dir: PathBuf,
    recorded_targets: Arc<Mutex<Vec<SmbTarget>>>,
}

impl SmbClientFactory for MockSmbFactory {
    fn connect(
        &self,
        target: &SmbTarget,
        read_only: bool,
        max_list_entries: usize,
    ) -> Result<Arc<dyn StorageFs>, FsError> {
        self.recorded_targets.lock().unwrap().push(target.clone());
        let root = if target.subpath.is_empty() {
            self.share_dir.clone()
        } else {
            let sub = self.share_dir.join(&target.subpath);
            std::fs::create_dir_all(&sub).map_err(|e| FsError::Backend(e.to_string()))?;
            sub
        };
        let local = LocalFs::open(&root, read_only, max_list_entries)?;
        Ok(Arc::new(local))
    }
}

// ---------------------------------------------------------------------------
// Integration tests (covering WP-67 §6)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn local_list_download_upload_mkdir_rename_delete() {
    let tmp = tempfile::tempdir().unwrap();
    let fs = LocalFs::open(tmp.path(), false, 1000).unwrap();

    // mkdir
    fs.mkdir("docs").await.unwrap();
    // upload (write_stream)
    let payload = b"hello ferrumgate storage!";
    let written = fs
        .write_stream(
            "docs/note.txt",
            Box::new(Cursor::new(payload.to_vec())),
            Some(payload.len() as u64),
            Some(1024 * 1024),
        )
        .await
        .unwrap();
    assert_eq!(written, payload.len() as u64);

    // list root & subdir
    let root_entries = fs.list("").await.unwrap();
    assert_eq!(root_entries.len(), 1);
    assert_eq!(root_entries[0].name, "docs");
    assert!(root_entries[0].is_dir);

    let sub_entries = fs.list("docs").await.unwrap();
    assert_eq!(sub_entries.len(), 1);
    assert_eq!(sub_entries[0].name, "note.txt");
    assert_eq!(sub_entries[0].path, "docs/note.txt");
    assert_eq!(sub_entries[0].size, payload.len() as u64);

    // stat
    let st = fs.stat("docs/note.txt").await.unwrap();
    assert!(!st.is_dir);
    assert_eq!(st.size, payload.len() as u64);

    // download full
    let mut rs = fs.read_stream("docs/note.txt", None).await.unwrap();
    let mut out = Vec::new();
    rs.reader.read_to_end(&mut out).await.unwrap();
    assert_eq!(out, payload);

    // download Range
    let mut partial = fs
        .read_stream(
            "docs/note.txt",
            Some(ByteRange {
                start: 6,
                end: Some(15),
            }),
        )
        .await
        .unwrap();
    assert_eq!(partial.range, Some((6, 15)));
    assert_eq!(partial.total_size, Some(payload.len() as u64));
    let mut part_buf = Vec::new();
    partial.reader.read_to_end(&mut part_buf).await.unwrap();
    assert_eq!(part_buf, b"ferrumgate");

    // rename
    fs.rename("docs/note.txt", "docs/renamed.txt")
        .await
        .unwrap();
    assert!(matches!(
        fs.stat("docs/note.txt").await,
        Err(FsError::NotFound(_))
    ));
    assert!(fs.stat("docs/renamed.txt").await.is_ok());

    // non-recursive delete of non-empty dir fails; recursive succeeds
    assert!(fs.remove("docs", false).await.is_err());
    fs.remove("docs", true).await.unwrap();
    assert!(fs.list("").await.unwrap().is_empty());
}

#[tokio::test]
async fn local_config_dir_hidden_and_direct_mount_rejected() {
    let parent = tempfile::tempdir().unwrap();
    let cfg_dir = parent.path().join("fg-config-protected");
    let pub_dir = parent.path().join("public");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    std::fs::create_dir_all(&pub_dir).unwrap();
    std::fs::write(cfg_dir.join("storage.json"), b"{\"secret\":true}").unwrap();
    std::fs::write(pub_dir.join("readme.txt"), b"ok").unwrap();
    fsperm::protect(&cfg_dir);

    // Opening the protected config dir directly (or a subdir inside it) is rejected.
    assert_eq!(
        LocalFs::open(&cfg_dir, false, 100).err(),
        Some(FsError::Protected)
    );
    let nested = cfg_dir.join("history");
    std::fs::create_dir_all(&nested).unwrap();
    assert_eq!(
        LocalFs::open(&nested, false, 100).err(),
        Some(FsError::Protected)
    );

    // Mounting the parent dir IS allowed, but the protected config dir is completely hidden.
    let fs = LocalFs::open(parent.path(), false, 100).unwrap();
    let entries = fs.list("").await.unwrap();
    assert!(entries.iter().any(|e| e.name == "public"));
    assert!(
        !entries.iter().any(|e| e.name == "fg-config-protected"),
        "protected config dir must be hidden from parent listing"
    );

    // Direct access to hidden config dir or files inside it is denied.
    assert!(fs.list("fg-config-protected").await.is_err());
    assert!(fs.stat("fg-config-protected/storage.json").await.is_err());
    assert!(
        fs.read_stream("fg-config-protected/storage.json", None)
            .await
            .is_err()
    );
    assert!(
        fs.write_stream(
            "fg-config-protected/pwn.txt",
            Box::new(Cursor::new(b"x".to_vec())),
            Some(1),
            None
        )
        .await
        .is_err()
    );
    assert!(fs.remove("fg-config-protected", true).await.is_err());
}

#[cfg(unix)]
#[tokio::test]
async fn local_symlink_outside_rejected_while_intra_root_allowed() {
    use std::os::unix::fs::symlink;

    let outside = tempfile::tempdir().unwrap();
    let secret = outside.path().join("outside-secret.txt");
    std::fs::write(&secret, b"top-secret").unwrap();

    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("real.txt"), b"inside-data").unwrap();
    symlink(
        root.path().join("real.txt"),
        root.path().join("intra-link.txt"),
    )
    .unwrap();
    symlink(&secret, root.path().join("escape-link.txt")).unwrap();
    symlink(outside.path(), root.path().join("escape-dir")).unwrap();

    let fs = LocalFs::open(root.path(), false, 100).unwrap();

    // Escaping symlinks are omitted from listings; intra-root symlink is visible.
    let names: Vec<String> = fs
        .list("")
        .await
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert!(names.contains(&"real.txt".to_string()));
    assert!(names.contains(&"intra-link.txt".to_string()));
    assert!(!names.contains(&"escape-link.txt".to_string()));
    assert!(!names.contains(&"escape-dir".to_string()));

    // Reading intra-root symlink succeeds.
    let mut rs = fs.read_stream("intra-link.txt", None).await.unwrap();
    let mut buf = Vec::new();
    rs.reader.read_to_end(&mut buf).await.unwrap();
    assert_eq!(buf, b"inside-data");

    // Reading, writing, stating, or deleting escaping symlinks is rejected.
    assert!(matches!(
        fs.read_stream("escape-link.txt", None).await,
        Err(FsError::PathTraversal(_))
    ));
    assert!(matches!(
        fs.read_stream("escape-dir/outside-secret.txt", None).await,
        Err(FsError::PathTraversal(_))
    ));
    assert!(matches!(
        fs.write_stream(
            "escape-link.txt",
            Box::new(Cursor::new(b"overwrite".to_vec())),
            Some(9),
            None
        )
        .await,
        Err(FsError::PathTraversal(_))
    ));
    assert!(matches!(
        fs.remove("escape-link.txt", false).await,
        Err(FsError::PathTraversal(_))
    ));
    assert_eq!(std::fs::read(&secret).unwrap(), b"top-secret");
}

#[tokio::test]
async fn read_only_rejects_all_writes_across_local_webdav_and_smb() {
    // 1. Local read-only mount
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("existing.txt"), b"readonly-data").unwrap();
    let local_ro = LocalFs::open(tmp.path(), true, 100).unwrap();

    // 2. WebDAV read-only mount
    let (dav_addr, dav_state) = spawn_mock_webdav("dav", "u", "p").await;
    dav_state.lock().unwrap().nodes.insert(
        "existing.txt".to_string(),
        DavNode::File {
            data: b"readonly-data".to_vec(),
        },
    );
    let dav_mount = Mount {
        key: "davro0000001".into(),
        name: "DAV RO".into(),
        enable: true,
        kind: MountKind::Webdav,
        url: format!("http://{dav_addr}/dav"),
        username: "u".into(),
        password: "p".into(),
        read_only: true,
        ..Default::default()
    };

    // 3. SMB read-only mount via mock factory
    let smb_dir = tempfile::tempdir().unwrap();
    std::fs::write(smb_dir.path().join("existing.txt"), b"readonly-data").unwrap();
    let factory = Arc::new(MockSmbFactory {
        share_dir: smb_dir.path().to_path_buf(),
        recorded_targets: Arc::new(Mutex::new(Vec::new())),
    });
    let smb_mount = Mount {
        key: "smbro0000002".into(),
        name: "SMB RO".into(),
        enable: true,
        kind: MountKind::Smb,
        url: "smb://nas.local/public".into(),
        read_only: true,
        ..Default::default()
    };

    let mgr = StorageManager::in_memory(FileConfig {
        mounts: vec![dav_mount, smb_mount],
        ..Default::default()
    })
    .with_smb_factory(factory);

    let backends: Vec<(&str, Arc<dyn StorageFs>)> = vec![
        ("local", Arc::new(local_ro)),
        ("webdav", mgr.open_mount("davro0000001").unwrap()),
        ("smb", mgr.open_mount("smbro0000002").unwrap()),
    ];

    for (label, fs) in backends {
        assert!(fs.read_only(), "{label} should report read_only=true");
        // Reads succeed.
        let entries = fs.list("").await.unwrap();
        assert_eq!(entries.len(), 1, "{label} list failed");
        let mut rs = fs.read_stream("existing.txt", None).await.unwrap();
        let mut data = Vec::new();
        rs.reader.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"readonly-data", "{label} read failed");

        // All write ops return FsError::ReadOnly.
        assert_eq!(
            fs.write_stream(
                "new.txt",
                Box::new(Cursor::new(b"x".to_vec())),
                Some(1),
                None
            )
            .await,
            Err(FsError::ReadOnly),
            "{label} write_stream must fail with ReadOnly"
        );
        assert_eq!(
            fs.mkdir("newdir").await,
            Err(FsError::ReadOnly),
            "{label} mkdir must fail with ReadOnly"
        );
        assert_eq!(
            fs.rename("existing.txt", "moved.txt").await,
            Err(FsError::ReadOnly),
            "{label} rename must fail with ReadOnly"
        );
        assert_eq!(
            fs.remove("existing.txt", false).await,
            Err(FsError::ReadOnly),
            "{label} remove must fail with ReadOnly"
        );
    }
}

#[tokio::test]
async fn upload_streaming_constant_memory_and_size_limit() {
    let tmp = tempfile::tempdir().unwrap();
    let fs = LocalFs::open(tmp.path(), false, 100).unwrap();

    // Stream a 6 MiB payload through write_stream without ever holding it in RAM.
    let total_size: u64 = 6 * 1024 * 1024;
    let (stream, max_read_buf, chunks) = PatternStream::new(total_size);
    let written = fs
        .write_stream(
            "big.bin",
            Box::new(stream),
            Some(total_size),
            Some(10 * 1024 * 1024),
        )
        .await
        .unwrap();
    assert_eq!(written, total_size);
    assert_eq!(
        max_read_buf.load(Ordering::Relaxed),
        limits::STREAM_CHUNK_BYTES
    );
    assert!(
        chunks.load(Ordering::Relaxed) >= (total_size as usize / limits::STREAM_CHUNK_BYTES),
        "expected chunked streaming reads"
    );

    // Verify full streaming download integrity chunk-by-chunk.
    let mut rs = fs.read_stream("big.bin", None).await.unwrap();
    assert_eq!(rs.total_size, Some(total_size));
    let mut read_buf = vec![0u8; 32 * 1024];
    let mut offset: u64 = 0;
    loop {
        let n = rs.reader.read(&mut read_buf).await.unwrap();
        if n == 0 {
            break;
        }
        for (i, &b) in read_buf[..n].iter().enumerate() {
            assert_eq!(b, ((offset + i as u64) % 251) as u8);
        }
        offset += n as u64;
    }
    assert_eq!(offset, total_size);

    // Upload size limit: upfront check with Content-Length.
    let (s1, _, _) = PatternStream::new(200 * 1024);
    assert_eq!(
        fs.write_stream(
            "too-big-cl.bin",
            Box::new(s1),
            Some(200 * 1024),
            Some(128 * 1024)
        )
        .await,
        Err(FsError::TooLarge { limit: 128 * 1024 })
    );
    assert!(matches!(
        fs.stat("too-big-cl.bin").await,
        Err(FsError::NotFound(_))
    ));

    // Upload size limit: mid-stream check WITHOUT Content-Length (chunked upload) cleans up new file.
    let (s2, _, _) = PatternStream::new(300 * 1024);
    assert_eq!(
        fs.write_stream("too-big-stream.bin", Box::new(s2), None, Some(128 * 1024))
            .await,
        Err(FsError::TooLarge { limit: 128 * 1024 })
    );
    assert!(matches!(
        fs.stat("too-big-stream.bin").await,
        Err(FsError::NotFound(_))
    ));
}

#[tokio::test]
async fn webdav_client_propfind_get_put_mkcol_move_delete_and_skip_verify() {
    let (addr, _state) = spawn_mock_webdav("remote/dav", "alice", "s3cr3t").await;

    let mount = Mount {
        key: "dav000000001".into(),
        name: "Mock DAV".into(),
        enable: true,
        kind: MountKind::Webdav,
        url: format!("http://{addr}/remote/dav"),
        username: "alice".into(),
        password: "s3cr3t".into(),
        skip_verify: false,
        read_only: false,
        ..Default::default()
    };

    let mgr = StorageManager::in_memory(FileConfig {
        mounts: vec![mount.clone()],
        ..Default::default()
    });

    // test_mount verifies live connectivity.
    let test_res = mgr.test_mount(&mount).await.unwrap();
    assert!(test_res.ok);
    assert_eq!(test_res.kind, MountKind::Webdav);
    assert_eq!(test_res.entry_count, 0);

    let fs = mgr.open_mount("dav000000001").unwrap();

    // MKCOL
    fs.mkdir("projects").await.unwrap();
    // PUT (streaming 512 KiB)
    let (stream, max_buf, _) = PatternStream::new(512 * 1024);
    let written = fs
        .write_stream(
            "projects/data.bin",
            Box::new(stream),
            Some(512 * 1024),
            Some(2 * 1024 * 1024),
        )
        .await
        .unwrap();
    assert_eq!(written, 512 * 1024);
    assert_eq!(max_buf.load(Ordering::Relaxed), limits::STREAM_CHUNK_BYTES);

    // PROPFIND Depth 1 & Depth 0
    let entries = fs.list("projects").await.unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "data.bin");
    assert_eq!(entries[0].size, 512 * 1024);

    let st = fs.stat("projects/data.bin").await.unwrap();
    assert!(!st.is_dir);
    assert_eq!(st.size, 512 * 1024);

    // GET with Range
    let mut part = fs
        .read_stream(
            "projects/data.bin",
            Some(ByteRange {
                start: 100,
                end: Some(199),
            }),
        )
        .await
        .unwrap();
    assert_eq!(part.range, Some((100, 199)));
    assert_eq!(part.total_size, Some(512 * 1024));
    let mut buf = Vec::new();
    part.reader.read_to_end(&mut buf).await.unwrap();
    assert_eq!(buf.len(), 100);
    for (i, &b) in buf.iter().enumerate() {
        assert_eq!(b, ((100 + i) % 251) as u8);
    }

    // MOVE
    fs.rename("projects/data.bin", "projects/moved.bin")
        .await
        .unwrap();
    assert!(matches!(
        fs.stat("projects/data.bin").await,
        Err(FsError::NotFound(_))
    ));
    assert!(fs.stat("projects/moved.bin").await.is_ok());

    // DELETE
    fs.remove("projects/moved.bin", false).await.unwrap();
    fs.remove("projects", true).await.unwrap();
    assert!(fs.list("").await.unwrap().is_empty());

    // Wrong credentials fail cleanly.
    let bad_auth = Mount {
        password: "wrong".into(),
        ..mount.clone()
    };
    assert!(mgr.test_mount(&bad_auth).await.is_err());

    // skipVerify flag is wired cleanly on HTTPS WebDAV client construction.
    let https_skip = Mount {
        url: "https://self-signed.local/dav".into(),
        skip_verify: true,
        ..mount
    };
    let dav_skip = fg_storage::WebDavFs::open(&https_skip, 100).unwrap();
    assert!(dav_skip.skip_verify());
}

#[tokio::test]
async fn smb_client_roundtrip_and_unsupported_when_detached() {
    let smb_mount = Mount {
        key: "smb000000001".into(),
        name: "Home NAS SMB".into(),
        enable: true,
        kind: MountKind::Smb,
        url: "smb://192.168.1.50:445/backups/node1".into(),
        username: "backup".into(),
        password: "pw".into(),
        domain: "WORKGROUP".into(),
        read_only: false,
        ..Default::default()
    };

    // Without attached factory, SMB mount returns clear FsError::Unsupported.
    let mgr_detached = StorageManager::in_memory(FileConfig {
        mounts: vec![smb_mount.clone()],
        ..Default::default()
    });
    assert!(matches!(
        mgr_detached.open_mount("smb000000001"),
        Err(FsError::Unsupported(_))
    ));
    assert!(matches!(
        mgr_detached.test_mount(&smb_mount).await,
        Err(FsError::Unsupported(_))
    ));

    // With attached mock factory, full SMB roundtrip + backup helpers work seamlessly.
    let share_tmp = tempfile::tempdir().unwrap();
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let factory = Arc::new(MockSmbFactory {
        share_dir: share_tmp.path().to_path_buf(),
        recorded_targets: Arc::clone(&recorded),
    });
    let mgr = mgr_detached.with_smb_factory(factory);

    let test_res = mgr.test_mount(&smb_mount).await.unwrap();
    assert!(test_res.ok);
    assert_eq!(test_res.kind, MountKind::Smb);

    {
        let targets = recorded.lock().unwrap();
        assert_eq!(targets[0].host, "192.168.1.50");
        assert_eq!(targets[0].port, 445);
        assert_eq!(targets[0].share, "backups");
        assert_eq!(targets[0].subpath, "node1");
        assert_eq!(targets[0].domain, "WORKGROUP");
        assert!(!targets[0].guest);
    }

    let fs = mgr.open_mount("smb000000001").unwrap();
    fs.mkdir("daily").await.unwrap();
    fs.write_stream(
        "daily/cfg.zip",
        Box::new(Cursor::new(b"smb-payload".to_vec())),
        Some(11),
        None,
    )
    .await
    .unwrap();
    let entries: Vec<FileEntry> = fs.list("daily").await.unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "cfg.zip");

    // Path traversal blocked by SmbFs wrapper before reaching backend.
    assert!(matches!(
        fs.read_stream("../escape.txt", None).await,
        Err(FsError::PathTraversal(_))
    ));

    // Backup helper roundtrip on SMB mount.
    let bytes = mgr
        .read_backup_file("smb000000001", "daily", "cfg.zip")
        .await
        .unwrap();
    assert_eq!(bytes, b"smb-payload");
    mgr.delete_backup_file("smb000000001", "daily", "cfg.zip")
        .await
        .unwrap();
    assert!(
        mgr.list_backup_files("smb000000001", "daily")
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn management_routes_crud_secrets_file_manager_and_module_lifecycle() {
    let cfg_tmp = tempfile::tempdir().unwrap();
    let store = ConfigStore::open(cfg_tmp.path()).unwrap();

    let data_tmp = tempfile::tempdir().unwrap();
    let (dav_addr, _) = spawn_mock_webdav("dav", "bob", "hunter2").await;

    let module = Module::new(Arc::clone(&store), Deps::default()).unwrap();
    let manager = module.manager();
    let router = module.mount(Router::new());
    let addr = spawn_router(router).await;
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();

    // 1. Create local mount + WebDAV mount + SMB mount via POST /api/storage/mounts.
    let (status, created_local) = send_json(
        &http,
        Method::POST,
        &format!("{base}/api/storage/mounts"),
        Some(json!({
            "name": "Local Data",
            "group": "nas",
            "enable": true,
            "kind": "local",
            "path": data_tmp.path().to_string_lossy(),
            "readOnly": false
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "resp: {created_local}");
    let local_key = created_local["key"].as_str().unwrap().to_string();
    assert_eq!(local_key.len(), 12);

    let (status, created_dav) = send_json(
        &http,
        Method::POST,
        &format!("{base}/api/storage/mounts"),
        Some(json!({
            "name": "Remote DAV",
            "enable": true,
            "kind": "webdav",
            "url": format!("http://{dav_addr}/dav"),
            "username": "bob",
            "password": "hunter2"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "resp: {created_dav}");
    let dav_key = created_dav["key"].as_str().unwrap().to_string();

    // Creating a mount pointing at the protected config dir is rejected (400).
    let (status, err_body) = send_json(
        &http,
        Method::POST,
        &format!("{base}/api/storage/mounts"),
        Some(json!({
            "name": "Illegal Config",
            "enable": true,
            "kind": "local",
            "path": cfg_tmp.path().to_string_lossy()
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "resp: {err_body}");

    // 2. GET /api/storage/mounts masks password; GET .../secrets reveals plaintext.
    let (status, list_val) = send_json(
        &http,
        Method::GET,
        &format!("{base}/api/storage/mounts"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let mounts = list_val["mounts"].as_array().unwrap();
    assert_eq!(mounts.len(), 2);
    let dav_view = mounts.iter().find(|m| m["key"] == dav_key).unwrap();
    assert_eq!(dav_view["password"], limits::SECRET_MASK);

    let (status, sec_val) = send_json(
        &http,
        Method::GET,
        &format!("{base}/api/storage/mounts/{dav_key}/secrets"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(sec_val["password"], "hunter2");

    // 3. PUT /api/storage/mounts/{key} with masked password preserves stored password.
    let (status, _) = send_json(
        &http,
        Method::PUT,
        &format!("{base}/api/storage/mounts/{dav_key}"),
        Some(json!({
            "name": "Remote DAV Updated",
            "enable": true,
            "kind": "webdav",
            "url": format!("http://{dav_addr}/dav"),
            "username": "bob",
            "password": "********"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, sec_after) = send_json(
        &http,
        Method::GET,
        &format!("{base}/api/storage/mounts/{dav_key}/secrets"),
        None,
    )
    .await;
    assert_eq!(sec_after["password"], "hunter2");

    // 4. Test mount by key & payload.
    let (status, test_val) = send_json(
        &http,
        Method::POST,
        &format!("{base}/api/storage/mounts/{dav_key}/test"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "test resp: {test_val}");
    assert_eq!(test_val["ok"], true);

    // 5. Copy, enable, group, order, batch-enable, batch-delete.
    let (status, copied) = send_json(
        &http,
        Method::POST,
        &format!("{base}/api/storage/mounts/{dav_key}/copy"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let copy_key = copied["key"].as_str().unwrap().to_string();
    assert_ne!(copy_key, dav_key);

    // Reorder all 3 mounts.
    let (status, _) = send_json(
        &http,
        Method::PUT,
        &format!("{base}/api/storage/mounts-order"),
        Some(json!({ "keys": [copy_key, dav_key, local_key] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Group + batch-enable + batch-delete copy.
    let (status, grp) = send_json(
        &http,
        Method::PUT,
        &format!("{base}/api/storage/mounts-group"),
        Some(json!({ "keys": [copy_key], "group": "archive" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(grp["changed"], 1);

    let (status, en) = send_json(
        &http,
        Method::PUT,
        &format!("{base}/api/storage/mounts-enable"),
        Some(json!({ "keys": [copy_key], "enable": true })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(en["changed"], 1);

    let (status, del) = send_json(
        &http,
        Method::POST,
        &format!("{base}/api/storage/mounts-delete"),
        Some(json!({ "keys": [copy_key] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(del["removed"], 1);

    // 6. Online file manager HTTP routes (both `/mounts/{key}/*` and `/files/{key}/*`).
    let (status, _) = send_json(
        &http,
        Method::POST,
        &format!("{base}/api/storage/mounts/{local_key}/mkdir"),
        Some(json!({ "path": "uploads" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Streaming upload 2 MiB via POST /api/storage/mounts/{key}/upload?path=uploads/stream.bin
    let upload_len: usize = 2 * 1024 * 1024;
    let payload: Vec<u8> = (0..upload_len).map(|i| (i % 251) as u8).collect();
    let up_resp = http
        .post(format!(
            "{base}/api/storage/mounts/{local_key}/upload?path=uploads/stream.bin"
        ))
        .body(payload.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(up_resp.status(), StatusCode::OK);
    let up_json: Value = serde_json::from_slice(&up_resp.bytes().await.unwrap()).unwrap();
    assert_eq!(up_json["size"], upload_len as u64);

    // List via upstream `/api/storage/files/{key}/list?path=uploads`.
    let (status, list_files) = send_json(
        &http,
        Method::GET,
        &format!("{base}/api/storage/files/{local_key}/list?path=uploads"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list_files["entries"][0]["name"], "stream.bin");

    // Download full + Range + Suffix Range + Invalid Range (416).
    let dl_range = http
        .get(format!(
            "{base}/api/storage/mounts/{local_key}/download?path=uploads/stream.bin"
        ))
        .header(RANGE, "bytes=100-199")
        .send()
        .await
        .unwrap();
    assert_eq!(dl_range.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        dl_range.headers().get(CONTENT_RANGE).unwrap(),
        &format!("bytes 100-199/{upload_len}")
    );
    let range_bytes = dl_range.bytes().await.unwrap();
    assert_eq!(range_bytes.as_ref(), &payload[100..=199]);

    let dl_suffix = http
        .get(format!(
            "{base}/api/storage/files/{local_key}/download?path=uploads/stream.bin"
        ))
        .header(RANGE, "bytes=-16")
        .send()
        .await
        .unwrap();
    assert_eq!(dl_suffix.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        dl_suffix.bytes().await.unwrap().as_ref(),
        &payload[upload_len - 16..]
    );

    let dl_oob = http
        .get(format!(
            "{base}/api/storage/mounts/{local_key}/download?path=uploads/stream.bin"
        ))
        .header(RANGE, format!("bytes={}-", upload_len + 10))
        .send()
        .await
        .unwrap();
    assert_eq!(dl_oob.status(), StatusCode::RANGE_NOT_SATISFIABLE);

    // Path traversal rejected on HTTP file routes (403).
    for bad in [
        "../etc/passwd",
        "uploads/%2e%2e/%2e%2e/etc/passwd",
        "uploads/%252e%252e/x",
    ] {
        let resp = http
            .get(format!(
                "{base}/api/storage/mounts/{local_key}/list?path={bad}"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "expected 403 for traversal path {bad}"
        );
    }

    // Rename & Delete via HTTP.
    let (status, _) = send_json(
        &http,
        Method::POST,
        &format!("{base}/api/storage/mounts/{local_key}/rename"),
        Some(json!({ "from": "uploads/stream.bin", "to": "uploads/final.bin" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = send_json(
        &http,
        Method::DELETE,
        &format!("{base}/api/storage/mounts/{local_key}/delete?path=uploads/final.bin"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Verify persistence: reload from ConfigStore and check mounts & unmasked password survive.
    let reloaded = StorageManager::load(Arc::clone(&store)).unwrap();
    assert_eq!(reloaded.snapshot().mounts.len(), 2);
    assert_eq!(reloaded.get_mount(&dav_key).unwrap().password, "hunter2");
    assert_eq!(manager.snapshot().mounts.len(), 2);

    // Verify Module::ID and clean drain shutdown.
    assert_eq!(Module::ID, "storage");
    let (tx, rx) = watch::channel(false);
    let task = tokio::spawn(module.run(rx));
    tx.send(true).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn http_routes_read_only_disabled_smb_unsupported_and_upload_limit() {
    let data_tmp = tempfile::tempdir().unwrap();
    std::fs::write(data_tmp.path().join("hello.txt"), b"hello").unwrap();

    let cfg = FileConfig {
        mounts: vec![
            Mount {
                key: "smallcap0001".into(),
                name: "Small Cap".into(),
                enable: true,
                kind: MountKind::Local,
                path: data_tmp.path().to_path_buf(),
                read_only: false,
                ..Default::default()
            },
            Mount {
                key: "readonly0002".into(),
                name: "Read Only".into(),
                enable: true,
                kind: MountKind::Local,
                path: data_tmp.path().to_path_buf(),
                read_only: true,
                ..Default::default()
            },
            Mount {
                key: "smbunsup0003".into(),
                name: "SMB Detached".into(),
                enable: true,
                kind: MountKind::Smb,
                url: "smb://10.0.0.5/media".into(),
                ..Default::default()
            },
        ],
        max_upload_bytes: Some(1024),
        max_list_entries: None,
    };

    let mgr = Arc::new(StorageManager::in_memory(cfg));
    let router = fg_storage::routes::mount(Router::new(), Arc::clone(&mgr));
    let addr = spawn_router(router).await;
    let base = format!("http://{addr}");
    let http = reqwest::Client::builder().no_proxy().build().unwrap();

    // 1. Upload exceeding max_upload_bytes returns 413 Payload Too Large.
    let too_big = vec![b'A'; 2048];
    let resp = http
        .post(format!(
            "{base}/api/storage/mounts/smallcap0001/upload?path=over.bin"
        ))
        .body(too_big)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // Upload within max_upload_bytes succeeds.
    let ok_data = vec![b'B'; 512];
    let resp = http
        .post(format!(
            "{base}/api/storage/mounts/smallcap0001/upload?path=under.bin"
        ))
        .body(ok_data)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 2. Read-only mount rejects upload, mkdir, rename, delete with 403 Forbidden.
    let resp = http
        .post(format!(
            "{base}/api/storage/mounts/readonly0002/upload?path=nope.txt"
        ))
        .body(b"x".to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let (status, _) = send_json(
        &http,
        Method::POST,
        &format!("{base}/api/storage/mounts/readonly0002/mkdir"),
        Some(json!({ "path": "nope" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _) = send_json(
        &http,
        Method::POST,
        &format!("{base}/api/storage/mounts/readonly0002/rename"),
        Some(json!({ "from": "hello.txt", "to": "other.txt" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _) = send_json(
        &http,
        Method::DELETE,
        &format!("{base}/api/storage/mounts/readonly0002/delete?path=hello.txt"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 3. Detached SMB mount returns 501 Not Implemented.
    let (status, _) = send_json(
        &http,
        Method::GET,
        &format!("{base}/api/storage/mounts/smbunsup0003/list"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);

    // 4. Disable mount via PUT /api/storage/mounts/{key}/enable -> file listing returns 403.
    let (status, _) = send_json(
        &http,
        Method::PUT,
        &format!("{base}/api/storage/mounts/smallcap0001/enable"),
        Some(json!({ "enable": false })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = send_json(
        &http,
        Method::GET,
        &format!("{base}/api/storage/mounts/smallcap0001/list"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 5. POST /api/storage/mounts/test tests a raw mount payload without saving.
    let (status, res) = send_json(
        &http,
        Method::POST,
        &format!("{base}/api/storage/mounts/test"),
        Some(json!({
            "name": "Ad-hoc",
            "kind": "local",
            "path": data_tmp.path().to_string_lossy()
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(res["ok"], true);

    // 6. DELETE /api/storage/mounts/{key} removes the mount.
    let (status, res) = send_json(
        &http,
        Method::DELETE,
        &format!("{base}/api/storage/mounts/smbunsup0003"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(res["removed"], 1);
    assert!(mgr.get_mount("smbunsup0003").is_none());
}
