//! Pure-Rust async Docker Engine HTTP/1.1 client over `hyper`, supporting
//! Unix sockets (`unix://`), TCP (`tcp://`/`http://`), and injectable
//! `DockerTransport` (`FnTransport` / `DuplexTransport`) for sandboxed tests.

use std::collections::HashMap;
use std::future::Future;
use std::io::{Cursor, Read, Write};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use flate2::Compression;
use flate2::write::GzEncoder;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::header::{CONNECTION, CONTENT_TYPE, HOST, UPGRADE};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::model::{
    BuildImageRequest, CommitRequest, ContainerInspect, ContainerProcessList, ContainerStats,
    ContainerSummary, DiskUsage, DockerEvent, DockerVersion, ExecSpec, FileEntry, ImageHistoryItem,
    ImageInspect, ImageSearchItem, ImageSummary, NetworkConnectRequest, NetworkCreateRequest,
    NetworkDisconnectRequest, NetworkSummary, PruneRequest, PruneResult, RegistryLogin, SystemInfo,
    VolumeCreateRequest, VolumeSummary, limits,
};
use crate::validate::{
    find_registry_auth, mirror_image_ref, split_image_ref, validate_container_path,
    validate_file_edit_size,
};

/// Object-safe async byte stream used by [`DockerTransport`].
pub trait BoxedIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> BoxedIo for T {}

/// Type-erased async transport stream connected to a Docker Engine endpoint.
pub type TransportStream = Pin<Box<dyn BoxedIo>>;

/// Boxed future returning a connected [`TransportStream`].
pub type ConnectFuture<'a> =
    Pin<Box<dyn Future<Output = Result<TransportStream, DockerError>> + Send + 'a>>;

/// Transport abstraction allowing Unix socket, TCP, or in-memory `tokio::io::duplex` connections.
pub trait DockerTransport: Send + Sync {
    fn connect(&self) -> ConnectFuture<'_>;
}

/// Errors returned by [`DockerClient`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DockerError {
    Unavailable(String),
    NotFound(String),
    Conflict(String),
    BadRequest(String),
    Forbidden(String),
    PayloadTooLarge(String),
    Api { status: u16, message: String },
    Protocol(String),
}

impl DockerError {
    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::Unavailable(_) => StatusCode::BAD_GATEWAY,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::Forbidden(_) => StatusCode::FORBIDDEN,
            Self::PayloadTooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
            Self::Api { status, .. } => {
                StatusCode::from_u16(*status).unwrap_or(StatusCode::BAD_GATEWAY)
            }
            Self::Protocol(_) => StatusCode::BAD_GATEWAY,
        }
    }
}

impl std::fmt::Display for DockerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable(m) => write!(f, "Docker 不可用: {m}"),
            Self::NotFound(m) => write!(f, "资源不存在: {m}"),
            Self::Conflict(m) => write!(f, "操作冲突: {m}"),
            Self::BadRequest(m) => write!(f, "请求无效: {m}"),
            Self::Forbidden(m) => write!(f, "操作被拒绝: {m}"),
            Self::PayloadTooLarge(m) => write!(f, "数据过大: {m}"),
            Self::Api { status, message } => write!(f, "Docker API 错误 ({status}): {message}"),
            Self::Protocol(m) => write!(f, "Docker 通信错误: {m}"),
        }
    }
}

impl std::error::Error for DockerError {}

/// Unix domain socket transport (`unix:///var/run/docker.sock`).
#[cfg(unix)]
pub struct UnixTransport {
    path: PathBuf,
}

#[cfg(unix)]
impl UnixTransport {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

#[cfg(unix)]
impl DockerTransport for UnixTransport {
    fn connect(&self) -> ConnectFuture<'_> {
        let path = self.path.clone();
        Box::pin(async move {
            let stream = tokio::net::UnixStream::connect(&path)
                .await
                .map_err(|e| DockerError::Unavailable(format!("{}: {e}", path.display())))?;
            Ok(Box::pin(stream) as TransportStream)
        })
    }
}

/// Plain TCP transport (`tcp://host:port` or `http://host:port`).
pub struct TcpTransport {
    addr: String,
}

impl TcpTransport {
    pub fn new(addr: impl Into<String>) -> Self {
        Self { addr: addr.into() }
    }
}

impl DockerTransport for TcpTransport {
    fn connect(&self) -> ConnectFuture<'_> {
        let addr = self.addr.clone();
        Box::pin(async move {
            let stream = tokio::net::TcpStream::connect(&addr)
                .await
                .map_err(|e| DockerError::Unavailable(format!("{addr}: {e}")))?;
            Ok(Box::pin(stream) as TransportStream)
        })
    }
}

/// Closure-backed transport for tests (typically returning a `tokio::io::duplex` client end).
pub struct FnTransport<F> {
    connector: F,
}

impl<F> FnTransport<F> {
    pub fn new(connector: F) -> Self {
        Self { connector }
    }
}

impl<F, Fut> DockerTransport for FnTransport<F>
where
    F: Fn() -> Fut + Send + Sync,
    Fut: Future<Output = Result<TransportStream, DockerError>> + Send + 'static,
{
    fn connect(&self) -> ConnectFuture<'_> {
        Box::pin((self.connector)())
    }
}

/// Outcome of pulling an image (with optional mirror fallback).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PullOutcome {
    pub reference: String,
    pub used_mirror: Option<String>,
}

/// Outcome of a Docker Engine HTTP upgrade (exec TTY hijack).
pub struct HijackedExec {
    pub exec_id: String,
    pub stream: TransportStream,
}

/// Async Docker Engine HTTP/1.1 client.
#[derive(Clone)]
pub struct DockerClient {
    transport: Arc<dyn DockerTransport>,
    host_header: String,
}

impl DockerClient {
    /// Creates a client from a Docker host URI (`unix://`, `tcp://`, `http://`, `https://`).
    pub fn from_host(host: &str) -> Result<Self, DockerError> {
        let host = host.trim();
        if let Some(path) = host.strip_prefix("unix://") {
            #[cfg(unix)]
            {
                return Ok(Self {
                    transport: Arc::new(UnixTransport::new(PathBuf::from(path))),
                    host_header: "localhost".to_owned(),
                });
            }
            #[cfg(not(unix))]
            {
                let _ = path;
                return Err(DockerError::BadRequest(
                    "当前平台不支持 unix:// 套接字".into(),
                ));
            }
        }
        if host.starts_with("tcp://") || host.starts_with("http://") || host.starts_with("https://")
        {
            let parsed = url::Url::parse(host)
                .map_err(|e| DockerError::BadRequest(format!("无效的 Docker 地址: {e}")))?;
            let host_str = parsed
                .host_str()
                .ok_or_else(|| DockerError::BadRequest("Docker 地址缺少主机名".into()))?;
            let default_port = if parsed.scheme() == "https" {
                2376
            } else {
                2375
            };
            let port = parsed.port().unwrap_or(default_port);
            let addr = format!("{host_str}:{port}");
            return Ok(Self {
                transport: Arc::new(TcpTransport::new(addr.clone())),
                host_header: addr,
            });
        }
        Err(DockerError::BadRequest(format!(
            "不支持的 Docker 地址协议: {host}"
        )))
    }

    /// Creates a client backed by a custom [`DockerTransport`] (e.g. `FnTransport` over `duplex`).
    pub fn with_transport(transport: Arc<dyn DockerTransport>) -> Self {
        Self {
            transport,
            host_header: "localhost".to_owned(),
        }
    }

    /// A bounded inventory read. Both the request and the connection driver
    /// belong to this future, so dropping it closes the socket immediately.
    pub(crate) async fn inventory_json<T: DeserializeOwned>(
        &self,
        path: &str,
        max_bytes: usize,
    ) -> Result<T, DockerError> {
        let bytes = self.inventory_bytes(path, max_bytes).await?;
        serde_json::from_slice(&bytes).map_err(|error| DockerError::Protocol(error.to_string()))
    }

    pub(crate) async fn inventory_bytes(
        &self,
        path: &str,
        max_bytes: usize,
    ) -> Result<Bytes, DockerError> {
        self.inventory_request(Method::GET, path, move |response| async move {
            if !response.status().is_success() {
                return Err(DockerError::Api {
                    status: response.status().as_u16(),
                    message: String::new(),
                });
            }
            Limited::new(response.into_body(), max_bytes)
                .collect()
                .await
                .map(|collected| collected.to_bytes())
                .map_err(|error| DockerError::Protocol(error.to_string()))
        })
        .await
    }

    pub(crate) async fn inventory_post_status(
        &self,
        path: &str,
    ) -> Result<StatusCode, DockerError> {
        // The endpoint needs only the status. The Engine's body can contain
        // daemon diagnostics and is never buffered or forwarded.
        self.inventory_request(Method::POST, path, |response| async move {
            Ok(response.status())
        })
        .await
    }

    async fn inventory_request<T, F>(
        &self,
        method: Method,
        path: &str,
        handle: impl FnOnce(Response<Incoming>) -> F,
    ) -> Result<T, DockerError>
    where
        F: Future<Output = Result<T, DockerError>>,
    {
        let io = self.transport.connect().await?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(io))
            .await
            .map_err(|error| DockerError::Unavailable(error.to_string()))?;
        let operation = async {
            let request = Request::builder()
                .method(method)
                .uri(path)
                .header(HOST, &self.host_header)
                .header(CONNECTION, "close")
                .body(Full::new(Bytes::new()))
                .map_err(|error| DockerError::Protocol(error.to_string()))?;
            let response = sender
                .send_request(request)
                .await
                .map_err(|error| DockerError::Protocol(error.to_string()))?;
            handle(response).await
        };
        tokio::pin!(operation);
        tokio::select! {
            result = &mut operation => result,
            _ = connection => operation.await,
        }
    }

    /// Encodes a [`RegistryLogin`] into Docker's `X-Registry-Auth` base64 JSON header.
    pub fn encode_registry_auth(auth: &RegistryLogin) -> String {
        let payload = json!({
            "username": auth.username,
            "password": auth.password,
            "serveraddress": auth.server,
        });
        BASE64_STD.encode(payload.to_string().as_bytes())
    }

    async fn send_raw(
        &self,
        method: Method,
        path: &str,
        body: Bytes,
        content_type: Option<&str>,
        extra_headers: &[(&str, String)],
    ) -> Result<Response<Incoming>, DockerError> {
        let io = self.transport.connect().await?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
            .await
            .map_err(|e| DockerError::Unavailable(e.to_string()))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header(HOST, &self.host_header);
        if let Some(ct) = content_type {
            builder = builder.header(CONTENT_TYPE, ct);
        }
        for (k, v) in extra_headers {
            builder = builder.header(*k, v.as_str());
        }
        let req = builder
            .body(Full::new(body))
            .map_err(|e| DockerError::Protocol(e.to_string()))?;

        sender
            .send_request(req)
            .await
            .map_err(|e| DockerError::Protocol(e.to_string()))
    }

    async fn request_bytes(
        &self,
        method: Method,
        path: &str,
        body: Bytes,
        content_type: Option<&str>,
        extra_headers: &[(&str, String)],
    ) -> Result<(StatusCode, Bytes), DockerError> {
        let resp = self
            .send_raw(method, path, body, content_type, extra_headers)
            .await?;
        let status = resp.status();
        let collected = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| DockerError::Protocol(e.to_string()))?
            .to_bytes();
        if status.is_success() {
            return Ok((status, collected));
        }
        Err(map_api_error(status, &collected))
    }

    async fn request_json<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        extra_headers: &[(&str, String)],
    ) -> Result<T, DockerError> {
        let (bytes, ct) = match body {
            Some(v) => (
                Bytes::from(
                    serde_json::to_vec(v).map_err(|e| DockerError::Protocol(e.to_string()))?,
                ),
                Some("application/json"),
            ),
            None => (Bytes::new(), None),
        };
        let (_, resp_bytes) = self
            .request_bytes(method, path, bytes, ct, extra_headers)
            .await?;
        serde_json::from_slice(&resp_bytes)
            .map_err(|e| DockerError::Protocol(format!("解析 Docker 响应失败 ({path}): {e}")))
    }

    async fn request_empty(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(), DockerError> {
        let (bytes, ct) = match body {
            Some(v) => (
                Bytes::from(
                    serde_json::to_vec(v).map_err(|e| DockerError::Protocol(e.to_string()))?,
                ),
                Some("application/json"),
            ),
            None => (Bytes::new(), None),
        };
        let _ = self.request_bytes(method, path, bytes, ct, &[]).await?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // System APIs
    // -----------------------------------------------------------------------

    pub async fn ping(&self) -> Result<DockerVersion, DockerError> {
        let _ = self
            .request_bytes(Method::GET, "/_ping", Bytes::new(), None, &[])
            .await?;
        self.version().await
    }

    pub async fn version(&self) -> Result<DockerVersion, DockerError> {
        self.request_json(Method::GET, "/version", None, &[]).await
    }

    pub async fn info(&self) -> Result<SystemInfo, DockerError> {
        self.request_json(Method::GET, "/info", None, &[]).await
    }

    pub async fn disk_usage(&self) -> Result<DiskUsage, DockerError> {
        let raw: Value = self
            .request_json(Method::GET, "/system/df", None, &[])
            .await?;
        Ok(disk_usage_from_value(&raw))
    }

    pub async fn prune(&self, req: &PruneRequest) -> Result<PruneResult, DockerError> {
        let mut out = PruneResult::default();
        if req.containers {
            let v: Value = self
                .request_json(Method::POST, "/containers/prune", None, &[])
                .await?;
            if let Some(arr) = v.get("ContainersDeleted").and_then(Value::as_array) {
                out.containers_deleted
                    .extend(arr.iter().filter_map(Value::as_str).map(str::to_owned));
            }
            out.space_reclaimed += v.get("SpaceReclaimed").and_then(Value::as_u64).unwrap_or(0);
        }
        if req.images {
            let path = if req.all_unused_images {
                "/images/prune?filters=%7B%22dangling%22%3A%5B%22false%22%5D%7D"
            } else {
                "/images/prune"
            };
            let v: Value = self.request_json(Method::POST, path, None, &[]).await?;
            if let Some(arr) = v.get("ImagesDeleted").and_then(Value::as_array) {
                for item in arr {
                    if let Some(id) = item
                        .get("Deleted")
                        .or_else(|| item.get("Untagged"))
                        .and_then(Value::as_str)
                    {
                        out.images_deleted.push(id.to_owned());
                    }
                }
            }
            out.space_reclaimed += v.get("SpaceReclaimed").and_then(Value::as_u64).unwrap_or(0);
        }
        if req.networks {
            let v: Value = self
                .request_json(Method::POST, "/networks/prune", None, &[])
                .await?;
            if let Some(arr) = v.get("NetworksDeleted").and_then(Value::as_array) {
                out.networks_deleted
                    .extend(arr.iter().filter_map(Value::as_str).map(str::to_owned));
            }
        }
        if req.volumes {
            let v: Value = self
                .request_json(Method::POST, "/volumes/prune", None, &[])
                .await?;
            if let Some(arr) = v.get("VolumesDeleted").and_then(Value::as_array) {
                out.volumes_deleted
                    .extend(arr.iter().filter_map(Value::as_str).map(str::to_owned));
            }
            out.space_reclaimed += v.get("SpaceReclaimed").and_then(Value::as_u64).unwrap_or(0);
        }
        if req.build_cache {
            let v: Value = self
                .request_json(Method::POST, "/build/prune", None, &[])
                .await?;
            out.space_reclaimed += v.get("SpaceReclaimed").and_then(Value::as_u64).unwrap_or(0);
        }
        Ok(out)
    }

    // -----------------------------------------------------------------------
    // Container APIs
    // -----------------------------------------------------------------------

    pub async fn list_containers(&self, all: bool) -> Result<Vec<ContainerSummary>, DockerError> {
        let path = if all {
            "/containers/json?all=true"
        } else {
            "/containers/json"
        };
        self.request_json(Method::GET, path, None, &[]).await
    }

    pub async fn inspect_container(&self, id: &str) -> Result<ContainerInspect, DockerError> {
        let path = format!("/containers/{}/json", encode_seg(id));
        self.request_json(Method::GET, &path, None, &[]).await
    }

    pub async fn inspect_container_raw(&self, id: &str) -> Result<Value, DockerError> {
        let path = format!("/containers/{}/json", encode_seg(id));
        self.request_json(Method::GET, &path, None, &[]).await
    }

    pub async fn create_container(
        &self,
        name: Option<&str>,
        body: &Value,
    ) -> Result<String, DockerError> {
        let path = match name.filter(|n| !n.trim().is_empty()) {
            Some(n) => format!("/containers/create?name={}", encode_query(n.trim())),
            None => "/containers/create".to_owned(),
        };
        let resp: Value = self
            .request_json(Method::POST, &path, Some(body), &[])
            .await?;
        resp.get("Id")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| DockerError::Protocol("create container 响应缺少 Id".into()))
    }

    pub async fn start_container(&self, id: &str) -> Result<(), DockerError> {
        let path = format!("/containers/{}/start", encode_seg(id));
        self.request_empty(Method::POST, &path, None).await
    }

    pub async fn stop_container(&self, id: &str, timeout: Option<u32>) -> Result<(), DockerError> {
        let path = match timeout {
            Some(t) => format!("/containers/{}/stop?t={t}", encode_seg(id)),
            None => format!("/containers/{}/stop", encode_seg(id)),
        };
        self.request_empty(Method::POST, &path, None).await
    }

    pub async fn restart_container(
        &self,
        id: &str,
        timeout: Option<u32>,
    ) -> Result<(), DockerError> {
        let path = match timeout {
            Some(t) => format!("/containers/{}/restart?t={t}", encode_seg(id)),
            None => format!("/containers/{}/restart", encode_seg(id)),
        };
        self.request_empty(Method::POST, &path, None).await
    }

    pub async fn pause_container(&self, id: &str) -> Result<(), DockerError> {
        let path = format!("/containers/{}/pause", encode_seg(id));
        self.request_empty(Method::POST, &path, None).await
    }

    pub async fn unpause_container(&self, id: &str) -> Result<(), DockerError> {
        let path = format!("/containers/{}/unpause", encode_seg(id));
        self.request_empty(Method::POST, &path, None).await
    }

    pub async fn kill_container(&self, id: &str, signal: Option<&str>) -> Result<(), DockerError> {
        let path = match signal.filter(|s| !s.is_empty()) {
            Some(sig) => format!(
                "/containers/{}/kill?signal={}",
                encode_seg(id),
                encode_query(sig)
            ),
            None => format!("/containers/{}/kill", encode_seg(id)),
        };
        self.request_empty(Method::POST, &path, None).await
    }

    pub async fn rename_container(&self, id: &str, new_name: &str) -> Result<(), DockerError> {
        let path = format!(
            "/containers/{}/rename?name={}",
            encode_seg(id),
            encode_query(new_name.trim())
        );
        self.request_empty(Method::POST, &path, None).await
    }

    pub async fn remove_container(
        &self,
        id: &str,
        remove_volumes: bool,
        force: bool,
    ) -> Result<(), DockerError> {
        let path = format!(
            "/containers/{}?v={}&force={}",
            encode_seg(id),
            remove_volumes,
            force
        );
        self.request_empty(Method::DELETE, &path, None).await
    }

    pub async fn commit_container(
        &self,
        id: &str,
        req: &CommitRequest,
    ) -> Result<String, DockerError> {
        let mut query = vec![format!("container={}", encode_query(id))];
        if !req.repo.trim().is_empty() {
            query.push(format!("repo={}", encode_query(req.repo.trim())));
        }
        if !req.tag.trim().is_empty() {
            query.push(format!("tag={}", encode_query(req.tag.trim())));
        }
        if !req.comment.trim().is_empty() {
            query.push(format!("comment={}", encode_query(req.comment.trim())));
        }
        if !req.author.trim().is_empty() {
            query.push(format!("author={}", encode_query(req.author.trim())));
        }
        let path = format!("/commit?{}", query.join("&"));
        let v: Value = self
            .request_json(Method::POST, &path, Some(&json!({})), &[])
            .await?;
        Ok(v.get("Id").and_then(Value::as_str).unwrap_or("").to_owned())
    }

    pub async fn container_top(&self, id: &str) -> Result<ContainerProcessList, DockerError> {
        let path = format!("/containers/{}/top", encode_seg(id));
        self.request_json(Method::GET, &path, None, &[]).await
    }

    pub async fn container_stats_once(&self, id: &str) -> Result<ContainerStats, DockerError> {
        let path = format!("/containers/{}/stats?stream=false", encode_seg(id));
        let raw: Value = self.request_json(Method::GET, &path, None, &[]).await?;
        Ok(compute_container_stats(&raw))
    }

    /// Fetches container logs snapshot (non-follow) and returns demultiplexed UTF-8 text.
    pub async fn container_logs_snapshot(
        &self,
        id: &str,
        timestamps: bool,
        tail: Option<usize>,
    ) -> Result<String, DockerError> {
        let tail_val = tail
            .map(|n| n.min(limits::MAX_LOG_TAIL).to_string())
            .unwrap_or_else(|| "200".to_owned());
        let path = format!(
            "/containers/{}/logs?stdout=true&stderr=true&timestamps={}&tail={}",
            encode_seg(id),
            timestamps,
            tail_val
        );
        let (_, bytes) = self
            .request_bytes(Method::GET, &path, Bytes::new(), None, &[])
            .await?;
        let plain = demux_docker_stream(&bytes);
        Ok(String::from_utf8_lossy(&plain).into_owned())
    }

    /// Streams container logs line by line (supports `follow=true` for WP-52 `fg-guard` `DockerFollow`).
    pub async fn stream_container_logs(
        &self,
        id: &str,
        follow: bool,
        timestamps: bool,
        tail: Option<usize>,
        cancel: CancellationToken,
    ) -> Result<mpsc::Receiver<Result<String, DockerError>>, DockerError> {
        let tail_val = tail
            .map(|n| n.min(limits::MAX_LOG_TAIL).to_string())
            .unwrap_or_else(|| "100".to_owned());
        let path = format!(
            "/containers/{}/logs?stdout=true&stderr=true&follow={}&timestamps={}&tail={}",
            encode_seg(id),
            follow,
            timestamps,
            tail_val
        );
        let resp = self
            .send_raw(Method::GET, &path, Bytes::new(), None, &[])
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp
                .into_body()
                .collect()
                .await
                .map_err(|e| DockerError::Protocol(e.to_string()))?
                .to_bytes();
            return Err(map_api_error(status, &body));
        }

        let (tx, rx) = mpsc::channel(128);
        let mut body = resp.into_body();
        tokio::spawn(async move {
            let mut pending = String::new();
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    frame = body.frame() => {
                        match frame {
                            Some(Ok(frame)) => {
                                if let Some(chunk) = frame.data_ref() {
                                    let plain = demux_docker_stream(chunk);
                                    pending.push_str(&String::from_utf8_lossy(&plain));
                                    while let Some(pos) = pending.find('\n') {
                                        let line = pending[..pos].trim_end_matches('\r').to_owned();
                                        pending.drain(..=pos);
                                        if tx.send(Ok(line)).await.is_err() {
                                            return;
                                        }
                                    }
                                }
                            }
                            Some(Err(err)) => {
                                let _ = tx.send(Err(DockerError::Protocol(err.to_string()))).await;
                                break;
                            }
                            None => {
                                if !pending.is_empty() {
                                    let _ = tx.send(Ok(pending.trim_end_matches('\r').to_owned())).await;
                                }
                                break;
                            }
                        }
                    }
                }
            }
        });
        Ok(rx)
    }

    // -----------------------------------------------------------------------
    // Container Archive & File APIs (<= 1 MiB edit limit)
    // -----------------------------------------------------------------------

    pub async fn get_archive(&self, id: &str, path: &str) -> Result<Bytes, DockerError> {
        let clean =
            validate_container_path(path).map_err(|e| DockerError::BadRequest(e.to_string()))?;
        let uri = format!(
            "/containers/{}/archive?path={}",
            encode_seg(id),
            encode_query(&clean)
        );
        let (_, bytes) = self
            .request_bytes(Method::GET, &uri, Bytes::new(), None, &[])
            .await?;
        Ok(bytes)
    }

    pub async fn put_archive(
        &self,
        id: &str,
        dir_path: &str,
        tar_bytes: Bytes,
    ) -> Result<(), DockerError> {
        let clean = validate_container_path(dir_path)
            .map_err(|e| DockerError::BadRequest(e.to_string()))?;
        let uri = format!(
            "/containers/{}/archive?path={}",
            encode_seg(id),
            encode_query(&clean)
        );
        let _ = self
            .request_bytes(Method::PUT, &uri, tar_bytes, Some("application/x-tar"), &[])
            .await?;
        Ok(())
    }

    /// Lists entries inside a directory in a container via `get_archive`.
    pub async fn list_files(&self, id: &str, dir: &str) -> Result<Vec<FileEntry>, DockerError> {
        let clean =
            validate_container_path(dir).map_err(|e| DockerError::BadRequest(e.to_string()))?;
        let tar_bytes = self.get_archive(id, &clean).await?;
        entries_from_tar(&tar_bytes, &clean)
    }

    /// Reads a single file from a container, enforcing the `<= 1 MiB` online edit cap.
    pub async fn read_file(&self, id: &str, path: &str) -> Result<Vec<u8>, DockerError> {
        let clean =
            validate_container_path(path).map_err(|e| DockerError::BadRequest(e.to_string()))?;
        let tar_bytes = self.get_archive(id, &clean).await?;
        let mut archive = tar::Archive::new(Cursor::new(tar_bytes));
        let entries = archive
            .entries()
            .map_err(|e| DockerError::Protocol(format!("解析容器归档失败: {e}")))?;
        for entry in entries {
            let mut entry = entry.map_err(|e| DockerError::Protocol(e.to_string()))?;
            if entry.header().entry_type().is_file() {
                let size = entry.header().size().unwrap_or(0) as usize;
                validate_file_edit_size(size)
                    .map_err(|e| DockerError::PayloadTooLarge(e.to_string()))?;
                let mut buf = Vec::with_capacity(size);
                entry
                    .read_to_end(&mut buf)
                    .map_err(|e| DockerError::Protocol(e.to_string()))?;
                validate_file_edit_size(buf.len())
                    .map_err(|e| DockerError::PayloadTooLarge(e.to_string()))?;
                return Ok(buf);
            }
        }
        Err(DockerError::NotFound(format!("文件不存在: {clean}")))
    }

    /// Writes a single file (`<= 1 MiB`) into a container by packing a tar archive and calling `put_archive`.
    pub async fn write_file(
        &self,
        id: &str,
        path: &str,
        content: &[u8],
    ) -> Result<(), DockerError> {
        validate_file_edit_size(content.len())
            .map_err(|e| DockerError::PayloadTooLarge(e.to_string()))?;
        let clean =
            validate_container_path(path).map_err(|e| DockerError::BadRequest(e.to_string()))?;
        let (parent, filename) = split_parent_and_name(&clean)?;
        let tar_bytes = pack_single_file_tar(filename, content, 0o644)?;
        self.put_archive(id, parent, Bytes::from(tar_bytes)).await
    }

    /// Uploads multiple files into `dir` as a single tar archive.
    pub async fn upload_files(
        &self,
        id: &str,
        dir: &str,
        files: &[(String, Vec<u8>)],
    ) -> Result<(), DockerError> {
        let clean_dir =
            validate_container_path(dir).map_err(|e| DockerError::BadRequest(e.to_string()))?;
        let mut builder = tar::Builder::new(Vec::new());
        for (name, bytes) in files {
            let safe_name = name.trim_start_matches('/');
            if safe_name.is_empty() || safe_name.contains("..") || safe_name.contains('\0') {
                return Err(DockerError::BadRequest(format!("非法上传文件名: {name}")));
            }
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, safe_name, Cursor::new(bytes))
                .map_err(|e| DockerError::Protocol(e.to_string()))?;
        }
        let tar_bytes = builder
            .into_inner()
            .map_err(|e| DockerError::Protocol(e.to_string()))?;
        self.put_archive(id, &clean_dir, Bytes::from(tar_bytes))
            .await
    }

    /// Downloads a container file or directory as a `.tar.gz` archive.
    pub async fn download_tar_gz(&self, id: &str, path: &str) -> Result<Vec<u8>, DockerError> {
        let tar_bytes = self.get_archive(id, path).await?;
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder
            .write_all(&tar_bytes)
            .map_err(|e| DockerError::Protocol(e.to_string()))?;
        encoder
            .finish()
            .map_err(|e| DockerError::Protocol(e.to_string()))
    }

    /// Creates a directory inside a container via `put_archive`.
    pub async fn mkdir(&self, id: &str, path: &str) -> Result<(), DockerError> {
        let clean =
            validate_container_path(path).map_err(|e| DockerError::BadRequest(e.to_string()))?;
        let (parent, name) = split_parent_and_name(&clean)?;
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Directory);
        header.set_size(0);
        header.set_mode(0o755);
        header.set_cksum();
        builder
            .append_data(&mut header, format!("{name}/"), std::io::empty())
            .map_err(|e| DockerError::Protocol(e.to_string()))?;
        let tar_bytes = builder
            .into_inner()
            .map_err(|e| DockerError::Protocol(e.to_string()))?;
        self.put_archive(id, parent, Bytes::from(tar_bytes)).await
    }

    /// Deletes a path inside a running container via `rm -rf -- <path>` (WP-60 §3.3).
    pub async fn delete_file(&self, id: &str, path: &str) -> Result<(), DockerError> {
        let clean =
            validate_container_path(path).map_err(|e| DockerError::BadRequest(e.to_string()))?;
        if clean == "/" {
            return Err(DockerError::BadRequest("禁止删除根目录 /".into()));
        }
        let inspect = self.inspect_container(id).await?;
        if !inspect.state.running {
            return Err(DockerError::Conflict("删除文件需要容器处于运行状态".into()));
        }
        let _ = self
            .exec_run_command(id, vec!["rm".into(), "-rf".into(), "--".into(), clean])
            .await?;
        Ok(())
    }

    /// Renames a path inside a running container via `mv -- <old> <new>`.
    pub async fn rename_file(
        &self,
        id: &str,
        old_path: &str,
        new_path: &str,
    ) -> Result<(), DockerError> {
        let old_clean = validate_container_path(old_path)
            .map_err(|e| DockerError::BadRequest(e.to_string()))?;
        let new_clean = validate_container_path(new_path)
            .map_err(|e| DockerError::BadRequest(e.to_string()))?;
        let inspect = self.inspect_container(id).await?;
        if !inspect.state.running {
            return Err(DockerError::Conflict(
                "重命名文件需要容器处于运行状态".into(),
            ));
        }
        let _ = self
            .exec_run_command(id, vec!["mv".into(), "--".into(), old_clean, new_clean])
            .await?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Container Exec & TTY Terminal Hijack
    // -----------------------------------------------------------------------

    pub async fn exec_create(&self, id: &str, spec: &ExecSpec) -> Result<String, DockerError> {
        let cmd = if spec.cmd.is_empty() {
            vec!["/bin/sh".to_owned()]
        } else {
            spec.cmd.clone()
        };
        let mut payload = json!({
            "AttachStdin": spec.tty,
            "AttachStdout": true,
            "AttachStderr": true,
            "Tty": spec.tty,
            "Cmd": cmd,
        });
        if !spec.user.trim().is_empty() {
            payload["User"] = json!(spec.user.trim());
        }
        if !spec.working_dir.trim().is_empty() {
            payload["WorkingDir"] = json!(spec.working_dir.trim());
        }
        let path = format!("/containers/{}/exec", encode_seg(id));
        let v: Value = self
            .request_json(Method::POST, &path, Some(&payload), &[])
            .await?;
        v.get("Id")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| DockerError::Protocol("exec create 响应缺少 Id".into()))
    }

    pub async fn exec_run_command(
        &self,
        id: &str,
        cmd: Vec<String>,
    ) -> Result<String, DockerError> {
        let exec_id = self
            .exec_create(
                id,
                &ExecSpec {
                    cmd,
                    tty: false,
                    ..ExecSpec::default()
                },
            )
            .await?;
        let path = format!("/exec/{}/start", encode_seg(&exec_id));
        let body = serde_json::to_vec(&json!({ "Detach": false, "Tty": false }))
            .map_err(|e| DockerError::Protocol(e.to_string()))?;
        let (_, bytes) = self
            .request_bytes(
                Method::POST,
                &path,
                Bytes::from(body),
                Some("application/json"),
                &[],
            )
            .await?;
        let plain = demux_docker_stream(&bytes);
        Ok(String::from_utf8_lossy(&plain).into_owned())
    }

    /// Starts an interactive exec session via HTTP `Upgrade: tcp` hijack, returning a bidirectional TTY stream.
    pub async fn exec_start_hijack(
        &self,
        container_id: &str,
        spec: &ExecSpec,
    ) -> Result<HijackedExec, DockerError> {
        let mut tty_spec = spec.clone();
        tty_spec.tty = true;
        let exec_id = self.exec_create(container_id, &tty_spec).await?;

        let io = self.transport.connect().await?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
            .await
            .map_err(|e| DockerError::Unavailable(e.to_string()))?;
        tokio::spawn(async move {
            let _ = conn.with_upgrades().await;
        });

        let body = serde_json::to_vec(&json!({ "Detach": false, "Tty": true }))
            .map_err(|e| DockerError::Protocol(e.to_string()))?;
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("/exec/{}/start", encode_seg(&exec_id)))
            .header(HOST, &self.host_header)
            .header(CONTENT_TYPE, "application/json")
            .header("Connection", "Upgrade")
            .header(UPGRADE, "tcp")
            .body(Full::new(Bytes::from(body)))
            .map_err(|e| DockerError::Protocol(e.to_string()))?;

        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| DockerError::Protocol(e.to_string()))?;

        if resp.status() != StatusCode::SWITCHING_PROTOCOLS {
            let status = resp.status();
            let err_bytes = resp
                .into_body()
                .collect()
                .await
                .map_err(|e| DockerError::Protocol(e.to_string()))?
                .to_bytes();
            return Err(map_api_error(status, &err_bytes));
        }

        let upgraded = hyper::upgrade::on(resp)
            .await
            .map_err(|e| DockerError::Protocol(format!("exec hijack 失败: {e}")))?;

        if tty_spec.cols > 0 && tty_spec.rows > 0 {
            let _ = self
                .exec_resize(&exec_id, tty_spec.cols, tty_spec.rows)
                .await;
        }

        Ok(HijackedExec {
            exec_id,
            stream: Box::pin(TokioIo::new(upgraded)),
        })
    }

    pub async fn exec_resize(
        &self,
        exec_id: &str,
        cols: u16,
        rows: u16,
    ) -> Result<(), DockerError> {
        let path = format!("/exec/{}/resize?h={rows}&w={cols}", encode_seg(exec_id));
        self.request_empty(Method::POST, &path, None).await
    }

    // -----------------------------------------------------------------------
    // Image APIs (including mirror fallback & retag!)
    // -----------------------------------------------------------------------

    pub async fn list_images(&self) -> Result<Vec<ImageSummary>, DockerError> {
        let mut images: Vec<ImageSummary> = self
            .request_json(Method::GET, "/images/json?all=false", None, &[])
            .await?;
        for img in &mut images {
            img.classify_dangling();
        }
        Ok(images)
    }

    pub async fn inspect_image(&self, id_or_ref: &str) -> Result<ImageInspect, DockerError> {
        let path = format!("/images/{}/json", encode_seg(id_or_ref));
        let mut detail: ImageInspect = self.request_json(Method::GET, &path, None, &[]).await?;
        if let Ok(history) = self.image_history(id_or_ref).await {
            detail.history = history;
        }
        Ok(detail)
    }

    pub async fn image_history(
        &self,
        id_or_ref: &str,
    ) -> Result<Vec<ImageHistoryItem>, DockerError> {
        let path = format!("/images/{}/history", encode_seg(id_or_ref));
        self.request_json(Method::GET, &path, None, &[]).await
    }

    /// Pulls a single image reference directly, streaming progress lines to `on_progress`.
    pub async fn pull_image<F>(
        &self,
        reference: &str,
        auth: Option<&RegistryLogin>,
        cancel: CancellationToken,
        mut on_progress: F,
    ) -> Result<(), DockerError>
    where
        F: FnMut(String),
    {
        let path = format!(
            "/images/create?fromImage={}",
            encode_query(reference.trim())
        );
        let mut headers = Vec::new();
        if let Some(login) = auth {
            headers.push(("X-Registry-Auth", Self::encode_registry_auth(login)));
        }
        self.stream_ndjson_progress(
            Method::POST,
            &path,
            Bytes::new(),
            None,
            &headers,
            cancel,
            &mut on_progress,
        )
        .await
    }

    /// Pulls `reference` with registry auth; if direct pull fails and `mirrors` are configured,
    /// iterates through mirrors, pulls the mirrored reference, retags it to the original `reference`,
    /// and cleans up the temporary mirror tag.
    pub async fn pull_image_with_mirrors<F>(
        &self,
        reference: &str,
        registries: &[RegistryLogin],
        mirrors: &[String],
        cancel: CancellationToken,
        mut on_progress: F,
    ) -> Result<PullOutcome, DockerError>
    where
        F: FnMut(String),
    {
        let reference = reference.trim();
        let auth = find_registry_auth(reference, registries);
        on_progress(format!("拉取镜像: {reference}"));

        let direct_err = match self
            .pull_image(reference, auth, cancel.clone(), &mut on_progress)
            .await
        {
            Ok(()) => {
                return Ok(PullOutcome {
                    reference: reference.to_owned(),
                    used_mirror: None,
                });
            }
            Err(err) => err,
        };

        if cancel.is_cancelled() || mirrors.is_empty() {
            return Err(direct_err);
        }

        let (orig_repo, orig_tag) = split_repo_and_tag_for_retag(reference);

        for mirror in mirrors {
            if cancel.is_cancelled() {
                return Err(DockerError::Api {
                    status: 499,
                    message: "拉取已取消".into(),
                });
            }
            let mirrored_ref = mirror_image_ref(mirror, reference);
            on_progress(format!("直接拉取失败，尝试镜像加速: {mirrored_ref}"));
            let mirror_auth = find_registry_auth(&mirrored_ref, registries);
            if self
                .pull_image(&mirrored_ref, mirror_auth, cancel.clone(), &mut on_progress)
                .await
                .is_ok()
            {
                on_progress(format!("镜像加速拉取成功，重新打标签为 {reference}"));
                self.tag_image(&mirrored_ref, &orig_repo, &orig_tag).await?;
                // Best-effort cleanup of the temporary mirrored tag.
                let _ = self.remove_image(&mirrored_ref, false).await;
                return Ok(PullOutcome {
                    reference: reference.to_owned(),
                    used_mirror: Some(mirror.clone()),
                });
            }
        }

        Err(direct_err)
    }

    pub async fn push_image<F>(
        &self,
        reference: &str,
        auth: Option<&RegistryLogin>,
        cancel: CancellationToken,
        mut on_progress: F,
    ) -> Result<(), DockerError>
    where
        F: FnMut(String),
    {
        let (repo, tag) = split_repo_and_tag_for_retag(reference.trim());
        let path = format!(
            "/images/{}/push?tag={}",
            encode_seg(&repo),
            encode_query(&tag)
        );
        let mut headers = Vec::new();
        if let Some(login) = auth {
            headers.push(("X-Registry-Auth", Self::encode_registry_auth(login)));
        } else {
            // Docker Engine requires X-Registry-Auth header on push even when empty.
            headers.push(("X-Registry-Auth", BASE64_STD.encode(b"{}")));
        }
        self.stream_ndjson_progress(
            Method::POST,
            &path,
            Bytes::new(),
            None,
            &headers,
            cancel,
            &mut on_progress,
        )
        .await
    }

    pub async fn tag_image(&self, source: &str, repo: &str, tag: &str) -> Result<(), DockerError> {
        let mut path = format!(
            "/images/{}/tag?repo={}",
            encode_seg(source.trim()),
            encode_query(repo.trim())
        );
        if !tag.trim().is_empty() {
            path.push_str("&tag=");
            path.push_str(&encode_query(tag.trim()));
        }
        self.request_empty(Method::POST, &path, None).await
    }

    pub async fn remove_image(&self, id_or_ref: &str, force: bool) -> Result<(), DockerError> {
        let path = format!("/images/{}?force={}", encode_seg(id_or_ref), force);
        self.request_empty(Method::DELETE, &path, None).await
    }

    /// Builds an image from either an inline Dockerfile (packed into a tar build context)
    /// or a remote Git URL (`remote`).
    pub async fn build_image<F>(
        &self,
        req: &BuildImageRequest,
        cancel: CancellationToken,
        mut on_progress: F,
    ) -> Result<(), DockerError>
    where
        F: FnMut(String),
    {
        let mut params = Vec::new();
        if !req.tag.trim().is_empty() {
            params.push(format!("t={}", encode_query(req.tag.trim())));
        }
        if req.no_cache {
            params.push("nocache=true".to_owned());
        }
        if !req.build_args.is_empty() {
            let args_json = serde_json::to_string(&req.build_args)
                .map_err(|e| DockerError::Protocol(e.to_string()))?;
            params.push(format!("buildargs={}", encode_query(&args_json)));
        }
        let (body, content_type) = if !req.remote.trim().is_empty() {
            params.push(format!("remote={}", encode_query(req.remote.trim())));
            (Bytes::new(), None)
        } else {
            if req.dockerfile.trim().is_empty() {
                return Err(DockerError::BadRequest(
                    "必须提供 Dockerfile 内容或远程 Git 地址".into(),
                ));
            }
            let tar_bytes = pack_single_file_tar("Dockerfile", req.dockerfile.as_bytes(), 0o644)?;
            (Bytes::from(tar_bytes), Some("application/x-tar"))
        };
        let path = if params.is_empty() {
            "/build".to_owned()
        } else {
            format!("/build?{}", params.join("&"))
        };
        self.stream_ndjson_progress(
            Method::POST,
            &path,
            body,
            content_type,
            &[],
            cancel,
            &mut on_progress,
        )
        .await
    }

    pub async fn import_image(&self, tar_bytes: Bytes) -> Result<String, DockerError> {
        let (_, resp) = self
            .request_bytes(
                Method::POST,
                "/images/load",
                tar_bytes,
                Some("application/x-tar"),
                &[],
            )
            .await?;
        Ok(String::from_utf8_lossy(&resp).into_owned())
    }

    pub async fn export_image(&self, id_or_ref: &str) -> Result<Bytes, DockerError> {
        let path = format!("/images/{}/get", encode_seg(id_or_ref));
        let (_, bytes) = self
            .request_bytes(Method::GET, &path, Bytes::new(), None, &[])
            .await?;
        Ok(bytes)
    }

    pub async fn search_images(
        &self,
        term: &str,
        limit: usize,
    ) -> Result<Vec<ImageSearchItem>, DockerError> {
        let limit = limit.clamp(1, 50);
        let path = format!(
            "/images/search?term={}&limit={limit}",
            encode_query(term.trim())
        );
        self.request_json(Method::GET, &path, None, &[]).await
    }

    /// Queries Docker Engine `/distribution/{name}/json` for the remote manifest digest.
    pub async fn distribution_digest(
        &self,
        reference: &str,
        auth: Option<&RegistryLogin>,
    ) -> Result<String, DockerError> {
        let path = format!("/distribution/{}/json", encode_seg(reference.trim()));
        let mut headers = Vec::new();
        if let Some(login) = auth {
            headers.push(("X-Registry-Auth", Self::encode_registry_auth(login)));
        }
        let v: Value = self
            .request_json(Method::GET, &path, None, &headers)
            .await?;
        v.pointer("/Descriptor/digest")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| DockerError::Protocol("distribution 响应缺少 Descriptor.digest".into()))
    }

    // -----------------------------------------------------------------------
    // Network APIs
    // -----------------------------------------------------------------------

    pub async fn list_networks(&self) -> Result<Vec<NetworkSummary>, DockerError> {
        let mut nets: Vec<NetworkSummary> = self
            .request_json(Method::GET, "/networks", None, &[])
            .await?;
        for n in &mut nets {
            n.builtin = is_builtin_network(&n.name);
        }
        Ok(nets)
    }

    pub async fn inspect_network(&self, id: &str) -> Result<NetworkSummary, DockerError> {
        let path = format!("/networks/{}", encode_seg(id));
        let mut net: NetworkSummary = self.request_json(Method::GET, &path, None, &[]).await?;
        net.builtin = is_builtin_network(&net.name);
        Ok(net)
    }

    pub async fn create_network(&self, req: &NetworkCreateRequest) -> Result<String, DockerError> {
        let name = req.name.trim();
        if name.is_empty() {
            return Err(DockerError::BadRequest("网络名称不能为空".into()));
        }
        let driver = if req.driver.trim().is_empty() {
            "bridge"
        } else {
            req.driver.trim()
        };
        let mut body = json!({
            "Name": name,
            "Driver": driver,
            "Internal": req.internal,
        });
        if !req.subnet.trim().is_empty() {
            let mut cfg = json!({ "Subnet": req.subnet.trim() });
            if !req.gateway.trim().is_empty() {
                cfg["Gateway"] = json!(req.gateway.trim());
            }
            body["IPAM"] = json!({ "Config": [cfg] });
        }
        let v: Value = self
            .request_json(Method::POST, "/networks/create", Some(&body), &[])
            .await?;
        Ok(v.get("Id").and_then(Value::as_str).unwrap_or("").to_owned())
    }

    pub async fn remove_network(&self, id: &str) -> Result<(), DockerError> {
        if let Ok(net) = self.inspect_network(id).await {
            if net.builtin {
                return Err(DockerError::Forbidden(format!(
                    "内置网络 {} 受保护，禁止删除",
                    net.name
                )));
            }
            if !net.containers.is_empty() {
                return Err(DockerError::Conflict(format!(
                    "网络 {} 仍有容器接入，无法删除",
                    net.name
                )));
            }
        }
        let path = format!("/networks/{}", encode_seg(id));
        self.request_empty(Method::DELETE, &path, None).await
    }

    pub async fn connect_network(
        &self,
        id: &str,
        req: &NetworkConnectRequest,
    ) -> Result<(), DockerError> {
        let mut endpoint = serde_json::Map::new();
        if !req.ipv4_address.trim().is_empty() {
            endpoint.insert(
                "IPAMConfig".into(),
                json!({ "IPv4Address": req.ipv4_address.trim() }),
            );
        }
        if !req.aliases.is_empty() {
            endpoint.insert("Aliases".into(), json!(req.aliases));
        }
        let body = json!({
            "Container": req.container.trim(),
            "EndpointConfig": Value::Object(endpoint),
        });
        let path = format!("/networks/{}/connect", encode_seg(id));
        self.request_empty(Method::POST, &path, Some(&body)).await
    }

    pub async fn disconnect_network(
        &self,
        id: &str,
        req: &NetworkDisconnectRequest,
    ) -> Result<(), DockerError> {
        let body = json!({
            "Container": req.container.trim(),
            "Force": req.force,
        });
        let path = format!("/networks/{}/disconnect", encode_seg(id));
        self.request_empty(Method::POST, &path, Some(&body)).await
    }

    // -----------------------------------------------------------------------
    // Volume APIs (including alpine helper container export/import)
    // -----------------------------------------------------------------------

    pub async fn list_volumes(&self) -> Result<Vec<VolumeSummary>, DockerError> {
        let raw: Value = self
            .request_json(Method::GET, "/volumes", None, &[])
            .await?;
        let mut vols: Vec<VolumeSummary> = raw
            .get("Volumes")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        if let Ok(containers) = self.list_containers(true).await {
            let _ = containers;
        }
        // Mark in_use when UsageData.RefCount > 0 if returned by daemon.
        if let Some(arr) = raw.get("Volumes").and_then(Value::as_array) {
            for (vol, item) in vols.iter_mut().zip(arr.iter()) {
                if let Some(rc) = item.pointer("/UsageData/RefCount").and_then(Value::as_i64)
                    && rc > 0
                {
                    vol.in_use = true;
                }
            }
        }
        Ok(vols)
    }

    pub async fn create_volume(
        &self,
        req: &VolumeCreateRequest,
    ) -> Result<VolumeSummary, DockerError> {
        let mut body = json!({
            "Name": req.name.trim(),
            "Labels": req.labels,
        });
        if !req.driver.trim().is_empty() {
            body["Driver"] = json!(req.driver.trim());
        }
        self.request_json(Method::POST, "/volumes/create", Some(&body), &[])
            .await
    }

    pub async fn remove_volume(&self, name: &str, force: bool) -> Result<(), DockerError> {
        let path = format!("/volumes/{}?force={}", encode_seg(name), force);
        self.request_empty(Method::DELETE, &path, None).await
    }

    /// Exports a Docker volume as a `.tar.gz` archive using a temporary `alpine` helper container
    /// (auto-pulling `alpine` if absent and always removing the helper container even on failure).
    pub async fn export_volume(&self, volume_name: &str) -> Result<Vec<u8>, DockerError> {
        let helper_id = self.create_volume_helper(volume_name, true).await?;
        let result = self.download_tar_gz(&helper_id, "/volume").await;
        let _ = self.remove_container(&helper_id, false, true).await;
        result
    }

    /// Imports a `.tar` archive into a Docker volume using a temporary `alpine` helper container
    /// (always removing the helper container on success or failure).
    pub async fn import_volume(
        &self,
        volume_name: &str,
        tar_bytes: Bytes,
    ) -> Result<(), DockerError> {
        let helper_id = self.create_volume_helper(volume_name, false).await?;
        let result = self.put_archive(&helper_id, "/volume", tar_bytes).await;
        let _ = self.remove_container(&helper_id, false, true).await;
        result
    }

    async fn create_volume_helper(
        &self,
        volume_name: &str,
        read_only: bool,
    ) -> Result<String, DockerError> {
        let helper_image = "alpine:latest";
        if self.inspect_image(helper_image).await.is_err() {
            self.pull_image(helper_image, None, CancellationToken::new(), |_| {})
                .await?;
        }
        let bind = if read_only {
            format!("{volume_name}:/volume:ro")
        } else {
            format!("{volume_name}:/volume")
        };
        let body = json!({
            "Image": helper_image,
            "Cmd": ["true"],
            "Labels": { "ferrumgate.volume_helper": "true" },
            "HostConfig": {
                "Binds": [bind]
            }
        });
        self.create_container(None, &body).await
    }

    // -----------------------------------------------------------------------
    // Events Stream API
    // -----------------------------------------------------------------------

    /// Subscribes to Docker Engine `/events` NDJSON stream.
    pub async fn events_stream(
        &self,
        cancel: CancellationToken,
    ) -> Result<mpsc::Receiver<Result<DockerEvent, DockerError>>, DockerError> {
        let resp = self
            .send_raw(Method::GET, "/events", Bytes::new(), None, &[])
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp
                .into_body()
                .collect()
                .await
                .map_err(|e| DockerError::Protocol(e.to_string()))?
                .to_bytes();
            return Err(map_api_error(status, &body));
        }

        let (tx, rx) = mpsc::channel(64);
        let mut body = resp.into_body();
        tokio::spawn(async move {
            let mut buf = String::new();
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    frame = body.frame() => {
                        match frame {
                            Some(Ok(frame)) => {
                                if let Some(chunk) = frame.data_ref() {
                                    buf.push_str(&String::from_utf8_lossy(chunk));
                                    while let Some(pos) = buf.find('\n') {
                                        let line = buf[..pos].trim().to_owned();
                                        buf.drain(..=pos);
                                        if line.is_empty() {
                                            continue;
                                        }
                                        match serde_json::from_str::<DockerEvent>(&line) {
                                            Ok(ev) => {
                                                if tx.send(Ok(ev)).await.is_err() {
                                                    return;
                                                }
                                            }
                                            Err(err) => {
                                                tracing::debug!(%err, "skipping malformed docker event line");
                                            }
                                        }
                                    }
                                }
                            }
                            Some(Err(err)) => {
                                let _ = tx.send(Err(DockerError::Protocol(err.to_string()))).await;
                                break;
                            }
                            None => break,
                        }
                    }
                }
            }
        });
        Ok(rx)
    }

    // -----------------------------------------------------------------------
    // Internal NDJSON stream helper (pull / push / build)
    // -----------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    async fn stream_ndjson_progress<F>(
        &self,
        method: Method,
        path: &str,
        body: Bytes,
        content_type: Option<&str>,
        extra_headers: &[(&str, String)],
        cancel: CancellationToken,
        on_progress: &mut F,
    ) -> Result<(), DockerError>
    where
        F: FnMut(String),
    {
        if cancel.is_cancelled() {
            return Err(DockerError::Api {
                status: 499,
                message: "操作已取消".into(),
            });
        }
        let resp = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                return Err(DockerError::Api {
                    status: 499,
                    message: "操作已取消".into(),
                });
            }
            res = self.send_raw(method, path, body, content_type, extra_headers) => res?,
        };
        let status = resp.status();
        if !status.is_success() {
            let err_bytes = resp
                .into_body()
                .collect()
                .await
                .map_err(|e| DockerError::Protocol(e.to_string()))?
                .to_bytes();
            return Err(map_api_error(status, &err_bytes));
        }

        let mut incoming = resp.into_body();
        let mut buf = String::new();
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    return Err(DockerError::Api {
                        status: 499,
                        message: "操作已取消".into(),
                    });
                }
                frame = incoming.frame() => {
                    match frame {
                        Some(Ok(frame)) => {
                            if let Some(chunk) = frame.data_ref() {
                                buf.push_str(&String::from_utf8_lossy(chunk));
                                while let Some(pos) = buf.find('\n') {
                                    let line = buf[..pos].trim().to_owned();
                                    buf.drain(..=pos);
                                    process_progress_line(&line, on_progress)?;
                                }
                            }
                        }
                        Some(Err(e)) => return Err(DockerError::Protocol(e.to_string())),
                        None => {
                            let tail = buf.trim();
                            if !tail.is_empty() {
                                process_progress_line(tail, on_progress)?;
                            }
                            return Ok(());
                        }
                    }
                }
            }
        }
    }
}

fn process_progress_line<F: FnMut(String)>(
    line: &str,
    on_progress: &mut F,
) -> Result<(), DockerError> {
    if line.is_empty() {
        return Ok(());
    }
    if let Ok(v) = serde_json::from_str::<Value>(line) {
        if let Some(err_msg) = v
            .get("error")
            .and_then(Value::as_str)
            .or_else(|| v.pointer("/errorDetail/message").and_then(Value::as_str))
        {
            return Err(DockerError::Api {
                status: 500,
                message: err_msg.to_owned(),
            });
        }
        if let Some(stream) = v.get("stream").and_then(Value::as_str) {
            let trimmed = stream.trim_end_matches(['\r', '\n']);
            if !trimmed.is_empty() {
                on_progress(trimmed.to_owned());
            }
        } else if let Some(status) = v.get("status").and_then(Value::as_str) {
            let id = v.get("id").and_then(Value::as_str).unwrap_or("");
            let progress = v.get("progress").and_then(Value::as_str).unwrap_or("");
            let formatted = match (id.is_empty(), progress.is_empty()) {
                (true, true) => status.to_owned(),
                (false, true) => format!("{id}: {status}"),
                (true, false) => format!("{status} {progress}"),
                (false, false) => format!("{id}: {status} {progress}"),
            };
            on_progress(formatted);
        }
    } else {
        on_progress(line.to_owned());
    }
    Ok(())
}

fn map_api_error(status: StatusCode, body: &[u8]) -> DockerError {
    let message = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| v.get("message").and_then(Value::as_str).map(str::to_owned))
        .unwrap_or_else(|| {
            let s = String::from_utf8_lossy(body).trim().to_owned();
            if s.is_empty() {
                status
                    .canonical_reason()
                    .unwrap_or("unknown error")
                    .to_owned()
            } else {
                s
            }
        });
    match status {
        StatusCode::NOT_FOUND => DockerError::NotFound(message),
        StatusCode::CONFLICT => DockerError::Conflict(message),
        StatusCode::BAD_REQUEST => DockerError::BadRequest(message),
        StatusCode::FORBIDDEN => DockerError::Forbidden(message),
        _ => DockerError::Api {
            status: status.as_u16(),
            message,
        },
    }
}

pub fn is_builtin_network(name: &str) -> bool {
    matches!(name, "bridge" | "host" | "none")
}

/// Splits an image reference into `(repo, tag)` suitable for Docker Engine `/tag` or `/push`.
pub fn split_repo_and_tag_for_retag(reference: &str) -> (String, String) {
    let (registry, repo, tag) = split_image_ref(reference);
    let full_repo = if registry == "docker.io" {
        if let Some(stripped) = repo.strip_prefix("library/") {
            stripped.to_owned()
        } else {
            repo
        }
    } else {
        format!("{registry}/{repo}")
    };
    let clean_tag = tag.trim_start_matches('@').to_owned();
    (full_repo, clean_tag)
}

/// Demultiplexes Docker's 8-byte framed stdout/stderr stream (`[type, 0, 0, 0, len_be32]`).
/// If the bytes do not look like a Docker multiplexed frame, returns them unmodified (TTY stream).
pub fn demux_docker_stream(input: &[u8]) -> Vec<u8> {
    if input.len() < 8 {
        return input.to_vec();
    }
    let mut pos = 0;
    let mut out = Vec::with_capacity(input.len());
    while pos + 8 <= input.len() {
        let stream_type = input[pos];
        if !matches!(stream_type, 0..=3)
            || input[pos + 1] != 0
            || input[pos + 2] != 0
            || input[pos + 3] != 0
        {
            if pos == 0 {
                return input.to_vec();
            }
            out.extend_from_slice(&input[pos..]);
            return out;
        }
        let len = u32::from_be_bytes([
            input[pos + 4],
            input[pos + 5],
            input[pos + 6],
            input[pos + 7],
        ]) as usize;
        pos += 8;
        if pos + len > input.len() {
            if out.is_empty() {
                return input.to_vec();
            }
            out.extend_from_slice(&input[pos..]);
            return out;
        }
        out.extend_from_slice(&input[pos..pos + len]);
        pos += len;
    }
    if pos < input.len() {
        out.extend_from_slice(&input[pos..]);
    }
    out
}

/// Computes normalized CPU %, memory %, network I/O, block I/O, and PIDs from Docker `/stats` JSON.
pub fn compute_container_stats(raw: &Value) -> ContainerStats {
    let online_cpus = raw
        .pointer("/cpu_stats/online_cpus")
        .and_then(Value::as_u64)
        .filter(|count| *count != 0)
        .or_else(|| {
            raw.pointer("/cpu_stats/cpu_usage/percpu_usage")
                .and_then(Value::as_array)
                .map(|a| a.len() as u64)
        })
        .unwrap_or(1)
        .max(1);

    let counter = |path| raw.pointer(path).and_then(Value::as_u64);
    // The Engine can omit the previous sample or supply zero system ticks
    // before a baseline exists. A container's previous usage may be zero.
    let cpu_percent = match (
        counter("/cpu_stats/cpu_usage/total_usage"),
        counter("/precpu_stats/cpu_usage/total_usage"),
        counter("/cpu_stats/system_cpu_usage"),
        counter("/precpu_stats/system_cpu_usage"),
    ) {
        (Some(cpu), Some(previous_cpu), Some(system), Some(previous_system))
            if previous_system != 0 && system > previous_system && cpu >= previous_cpu =>
        {
            ((cpu - previous_cpu) as f64 / (system - previous_system) as f64)
                * online_cpus as f64
                * 100.0
        }
        _ => 0.0,
    };

    let mem_usage = raw
        .pointer("/memory_stats/usage")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    // Discard a stale cache counter that would zero out the usage gauge.
    let mem_cache = raw
        .pointer("/memory_stats/stats")
        .and_then(|stats| {
            ["total_inactive_file", "inactive_file", "cache"]
                .into_iter()
                .find_map(|field| {
                    stats
                        .get(field)?
                        .as_u64()
                        .filter(|&cache| cache < mem_usage)
                })
        })
        .unwrap_or(0);
    let effective_mem = mem_usage - mem_cache;
    let mem_limit = raw
        .pointer("/memory_stats/limit")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let mem_percent = if mem_limit > 0 {
        (effective_mem as f64 / mem_limit as f64) * 100.0
    } else {
        0.0
    };

    let mut net_rx_bytes = 0u64;
    let mut net_tx_bytes = 0u64;
    if let Some(nets) = raw.get("networks").and_then(Value::as_object) {
        for iface in nets.values() {
            net_rx_bytes = net_rx_bytes
                .saturating_add(iface.get("rx_bytes").and_then(Value::as_u64).unwrap_or(0));
            net_tx_bytes = net_tx_bytes
                .saturating_add(iface.get("tx_bytes").and_then(Value::as_u64).unwrap_or(0));
        }
    }

    let mut blk_read_bytes = 0u64;
    let mut blk_write_bytes = 0u64;
    if let Some(ios) = raw
        .pointer("/blkio_stats/io_service_bytes_recursive")
        .and_then(Value::as_array)
    {
        for entry in ios {
            let op = entry.get("op").and_then(Value::as_str).unwrap_or("");
            let val = entry.get("value").and_then(Value::as_u64).unwrap_or(0);
            if op.eq_ignore_ascii_case("read") {
                blk_read_bytes = blk_read_bytes.saturating_add(val);
            } else if op.eq_ignore_ascii_case("write") {
                blk_write_bytes = blk_write_bytes.saturating_add(val);
            }
        }
    }

    let pids = raw
        .pointer("/pids_stats/current")
        .and_then(Value::as_u64)
        .unwrap_or(0);

    ContainerStats {
        cpu_percent,
        mem_usage: effective_mem,
        mem_limit,
        mem_percent,
        net_rx_bytes,
        net_tx_bytes,
        blk_read_bytes,
        blk_write_bytes,
        pids,
    }
}

pub fn disk_usage_from_value(raw: &Value) -> DiskUsage {
    let images = raw.get("Images").and_then(Value::as_array);
    let images_count = images.map_or(0, Vec::len);
    let images_size: u64 = images
        .map(|arr| {
            arr.iter()
                .filter_map(|i| i.get("Size").and_then(Value::as_i64))
                .map(|s| s.max(0) as u64)
                .sum()
        })
        .unwrap_or(0);

    let containers = raw.get("Containers").and_then(Value::as_array);
    let containers_count = containers.map_or(0, Vec::len);
    let containers_size: u64 = containers
        .map(|arr| {
            arr.iter()
                .filter_map(|c| c.get("SizeRw").and_then(Value::as_i64))
                .map(|s| s.max(0) as u64)
                .sum()
        })
        .unwrap_or(0);

    let volumes = raw.get("Volumes").and_then(Value::as_array);
    let volumes_count = volumes.map_or(0, Vec::len);
    let volumes_size: u64 = volumes
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.pointer("/UsageData/Size").and_then(Value::as_i64))
                .map(|s| s.max(0) as u64)
                .sum()
        })
        .unwrap_or(0);

    let build_cache_size: u64 = raw
        .get("BuildCache")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|b| b.get("Size").and_then(Value::as_i64))
                .map(|s| s.max(0) as u64)
                .sum()
        })
        .unwrap_or(0);

    DiskUsage {
        images_count,
        images_size,
        containers_count,
        containers_size,
        volumes_count,
        volumes_size,
        build_cache_size,
        total_size: images_size + containers_size + volumes_size + build_cache_size,
    }
}

/// Extracts direct child entries of `base_dir` from a Docker `get_archive` tar payload.
pub fn entries_from_tar(tar_bytes: &[u8], base_dir: &str) -> Result<Vec<FileEntry>, DockerError> {
    let mut archive = tar::Archive::new(Cursor::new(tar_bytes));
    let entries = archive
        .entries()
        .map_err(|e| DockerError::Protocol(format!("解析目录归档失败: {e}")))?;

    let mut seen: HashMap<String, FileEntry> = HashMap::new();
    let root_prefix = base_dir
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or("");

    for entry in entries {
        let entry = entry.map_err(|e| DockerError::Protocol(e.to_string()))?;
        let raw_path = entry
            .path()
            .map_err(|e| DockerError::Protocol(e.to_string()))?
            .to_string_lossy()
            .into_owned();
        let trimmed = raw_path.trim_start_matches("./").trim_end_matches('/');
        if trimmed.is_empty() || trimmed == "." {
            continue;
        }
        // Docker `get_archive` on `/etc/app` emits `app/` followed by `app/file.conf`.
        let rel = if !root_prefix.is_empty() {
            if trimmed == root_prefix {
                continue;
            }
            trimmed
                .strip_prefix(&format!("{root_prefix}/"))
                .unwrap_or(trimmed)
        } else {
            trimmed
        };
        if rel.is_empty() || rel.contains('/') {
            continue;
        }
        let full_path = if base_dir == "/" {
            format!("/{rel}")
        } else {
            format!("{}/{rel}", base_dir.trim_end_matches('/'))
        };
        let header = entry.header();
        seen.insert(
            rel.to_owned(),
            FileEntry {
                name: rel.to_owned(),
                path: full_path,
                is_dir: header.entry_type().is_dir(),
                size: header.size().unwrap_or(0),
                mode: header.mode().unwrap_or(0),
                mtime: header.mtime().unwrap_or(0) as i64,
            },
        );
    }

    let mut out: Vec<FileEntry> = seen.into_values().collect();
    out.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));
    Ok(out)
}

fn split_parent_and_name(clean_abs: &str) -> Result<(&str, &str), DockerError> {
    if clean_abs == "/" {
        return Err(DockerError::BadRequest("路径不能为根目录 /".into()));
    }
    let idx = clean_abs
        .rfind('/')
        .ok_or_else(|| DockerError::BadRequest(format!("非法路径: {clean_abs}")))?;
    let parent = if idx == 0 { "/" } else { &clean_abs[..idx] };
    let name = &clean_abs[idx + 1..];
    if name.is_empty() {
        return Err(DockerError::BadRequest(format!("非法路径: {clean_abs}")));
    }
    Ok((parent, name))
}

pub fn pack_single_file_tar(
    filename: &str,
    content: &[u8],
    mode: u32,
) -> Result<Vec<u8>, DockerError> {
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(content.len() as u64);
    header.set_mode(mode);
    header.set_cksum();
    builder
        .append_data(&mut header, filename, Cursor::new(content))
        .map_err(|e| DockerError::Protocol(e.to_string()))?;
    builder
        .into_inner()
        .map_err(|e| DockerError::Protocol(e.to_string()))
}

fn encode_seg(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

fn encode_query(s: &str) -> String {
    encode_seg(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demux_docker_stream_handles_framed_and_raw() {
        let mut framed = Vec::new();
        // stdout: "hello\n"
        framed.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 6]);
        framed.extend_from_slice(b"hello\n");
        // stderr: "warn\n"
        framed.extend_from_slice(&[2, 0, 0, 0, 0, 0, 0, 5]);
        framed.extend_from_slice(b"warn\n");
        assert_eq!(demux_docker_stream(&framed), b"hello\nwarn\n");

        // Plain TTY stream stays intact.
        let tty = b"plain tty output\n";
        assert_eq!(demux_docker_stream(tty), tty);
    }

    #[test]
    fn compute_stats_calculates_cpu_mem_io() {
        let raw = json!({
            "cpu_stats": {
                "cpu_usage": { "total_usage": 300_000_000u64 },
                "system_cpu_usage": 2_000_000_000u64,
                "online_cpus": 2
            },
            "precpu_stats": {
                "cpu_usage": { "total_usage": 100_000_000u64 },
                "system_cpu_usage": 1_000_000_000u64
            },
            "memory_stats": {
                "usage": 150_000_000u64,
                "limit": 1_000_000_000u64,
                "stats": { "cache": 50_000_000u64 }
            },
            "networks": {
                "eth0": { "rx_bytes": 1000, "tx_bytes": 2000 }
            },
            "blkio_stats": {
                "io_service_bytes_recursive": [
                    { "op": "Read", "value": 4096 },
                    { "op": "Write", "value": 8192 }
                ]
            },
            "pids_stats": { "current": 12 }
        });
        let stats = compute_container_stats(&raw);
        assert!((stats.cpu_percent - 40.0).abs() < 0.01);
        assert_eq!(stats.mem_usage, 100_000_000);
        assert!((stats.mem_percent - 10.0).abs() < 0.01);
        assert_eq!(stats.net_rx_bytes, 1000);
        assert_eq!(stats.net_tx_bytes, 2000);
        assert_eq!(stats.blk_read_bytes, 4096);
        assert_eq!(stats.blk_write_bytes, 8192);
        assert_eq!(stats.pids, 12);
    }

    #[test]
    fn registry_auth_encodes_base64_json() {
        let encoded = DockerClient::encode_registry_auth(&RegistryLogin {
            server: "ghcr.io".into(),
            username: "alice".into(),
            password: "secret".into(),
        });
        let decoded = BASE64_STD.decode(encoded).unwrap();
        let v: Value = serde_json::from_slice(&decoded).unwrap();
        assert_eq!(v["username"], "alice");
        assert_eq!(v["password"], "secret");
        assert_eq!(v["serveraddress"], "ghcr.io");
    }
}
