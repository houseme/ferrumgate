//! SafeLine (Chaitin t1k) external detector client (WP-55 §3.3 & §6).
//!
//! Supports TCP (`host:port`) and Unix domain sockets (`unix:/abs/path`), plus
//! an injectable [`SafeLineTransport`] for deterministic in-process testing
//! using [`tokio::io::duplex`].

use std::{fmt, future::Future, io, net::IpAddr, pin::Pin, sync::Arc, time::Duration};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use crate::{model::SafeLine, validate::SafeLineAddr};

/// Wire-level t1k framing constants and bounded frame readers/writers.
pub mod t1k {
    use std::io;

    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

    /// Bit flag marking the final section of a t1k message.
    pub const TAG_MASK_FIN: u8 = 0x80;
    /// Bit mask extracting the 7-bit section type.
    pub const TAG_MASK_TYPE: u8 = 0x7f;

    /// HTTP header section (request head or detector response headers).
    pub const TAG_HEADER: u8 = 0x01;
    /// HTTP body section (capped at `bodyLimitKb`).
    pub const TAG_BODY: u8 = 0x02;
    /// Extra metadata header section (`SrcIP`, etc.).
    pub const TAG_EXTRA_HEADER: u8 = 0x11;
    /// Heartbeat probe / reply section.
    pub const TAG_HEARTBEAT: u8 = 0x41;

    /// Hard upper bound on a single t1k reply section payload (1 MiB).
    pub const MAX_REPLY_SECTION_BYTES: usize = 1024 * 1024;
    /// Hard upper bound on sections per t1k reply message.
    pub const MAX_REPLY_SECTIONS: usize = 16;

    /// One t1k wire frame (`[tag: u8, len: u32 LE, payload: [u8; len]]`).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Frame {
        pub tag: u8,
        pub fin: bool,
        pub payload: Vec<u8>,
    }

    impl Frame {
        pub fn new(tag: u8, fin: bool, payload: impl Into<Vec<u8>>) -> Self {
            Self {
                tag: tag & TAG_MASK_TYPE,
                fin,
                payload: payload.into(),
            }
        }
    }

    /// Writes a single t1k frame to `writer`.
    pub async fn write_frame<W: AsyncWrite + Unpin>(
        writer: &mut W,
        frame: &Frame,
    ) -> io::Result<()> {
        let len = u32::try_from(frame.payload.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "t1k frame payload exceeds u32")
        })?;
        let mut header = [0u8; 5];
        header[0] = (frame.tag & TAG_MASK_TYPE) | if frame.fin { TAG_MASK_FIN } else { 0 };
        header[1..5].copy_from_slice(&len.to_le_bytes());
        writer.write_all(&header).await?;
        if !frame.payload.is_empty() {
            writer.write_all(&frame.payload).await?;
        }
        Ok(())
    }

    /// Reads one bounded t1k frame from `reader`.
    pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Frame> {
        let mut header = [0u8; 5];
        reader.read_exact(&mut header).await?;
        let fin = (header[0] & TAG_MASK_FIN) != 0;
        let tag = header[0] & TAG_MASK_TYPE;
        let len = u32::from_le_bytes([header[1], header[2], header[3], header[4]]) as usize;
        if len > MAX_REPLY_SECTION_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("t1k reply section {len} exceeds limit {MAX_REPLY_SECTION_BYTES}"),
            ));
        }
        let mut payload = vec![0u8; len];
        if len > 0 {
            reader.read_exact(&mut payload).await?;
        }
        Ok(Frame { tag, fin, payload })
    }

    /// Reads a complete t1k message (up to `MAX_REPLY_SECTIONS` frames) until a
    /// frame with `fin == true` arrives.
    pub async fn read_message<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Vec<Frame>> {
        let mut frames = Vec::new();
        loop {
            if frames.len() >= MAX_REPLY_SECTIONS {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "t1k reply exceeded maximum section count",
                ));
            }
            let frame = read_frame(reader).await?;
            let done = frame.fin;
            frames.push(frame);
            if done {
                return Ok(frames);
            }
        }
    }
}

/// Combined async stream trait used by [`SafeLineTransport`].
pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWrite for T {}

/// Boxed future returned by [`SafeLineTransport::connect`].
pub type ConnectFuture<'a> =
    Pin<Box<dyn Future<Output = io::Result<Box<dyn AsyncReadWrite>>> + Send + 'a>>;

/// Transport factory connecting to a SafeLine t1k detector endpoint.
pub trait SafeLineTransport: Send + Sync {
    fn connect<'a>(&'a self, addr: &'a SafeLineAddr) -> ConnectFuture<'a>;
}

/// Default OS socket transport supporting TCP (`host:port`) and Unix sockets (`unix:/abs/path`).
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemTransport;

impl SafeLineTransport for SystemTransport {
    fn connect<'a>(&'a self, addr: &'a SafeLineAddr) -> ConnectFuture<'a> {
        Box::pin(async move {
            match addr {
                SafeLineAddr::Tcp { host, port } => {
                    let stream = tokio::net::TcpStream::connect((host.as_str(), *port)).await?;
                    Ok(Box::new(stream) as Box<dyn AsyncReadWrite>)
                }
                SafeLineAddr::Unix(path) => {
                    #[cfg(unix)]
                    {
                        let stream = tokio::net::UnixStream::connect(path).await?;
                        Ok(Box::new(stream) as Box<dyn AsyncReadWrite>)
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = path;
                        Err(io::Error::new(
                            io::ErrorKind::Unsupported,
                            "unix domain sockets are not supported on this platform",
                        ))
                    }
                }
            }
        })
    }
}

/// Closure-backed transport for deterministic in-process tests (e.g. `tokio::io::duplex`).
pub struct FnTransport<F>(pub F);

impl<F, Fut> SafeLineTransport for FnTransport<F>
where
    F: Fn(&SafeLineAddr) -> Fut + Send + Sync,
    Fut: Future<Output = io::Result<Box<dyn AsyncReadWrite>>> + Send + 'static,
{
    fn connect<'a>(&'a self, addr: &'a SafeLineAddr) -> ConnectFuture<'a> {
        Box::pin((self.0)(addr))
    }
}

/// Request data sent to SafeLine for inspection.
#[derive(Clone, Debug)]
pub struct SafeLineRequest<'a> {
    pub method: &'a str,
    pub uri: &'a str,
    pub protocol: &'a str,
    pub host: &'a str,
    pub headers: &'a [(String, String)],
    pub remote_addr: Option<IpAddr>,
    pub body: &'a [u8],
    pub skip_body: bool,
}

/// Decision returned by SafeLine on a recognized response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SafeLineVerdict {
    Pass,
    Block {
        status: u16,
        event_id: Option<String>,
        reason: Option<String>,
    },
}

impl SafeLineVerdict {
    pub fn is_blocked(&self) -> bool {
        matches!(self, Self::Block { .. })
    }
}

/// Errors indicating SafeLine unavailability or protocol failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SafeLineError {
    InvalidAddress(String),
    Connect(String),
    Timeout,
    Protocol(String),
    UnrecognizedResponse(String),
}

impl fmt::Display for SafeLineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAddress(msg) => write!(f, "invalid SafeLine address: {msg}"),
            Self::Connect(msg) => write!(f, "SafeLine connection failed: {msg}"),
            Self::Timeout => write!(f, "SafeLine detection timed out"),
            Self::Protocol(msg) => write!(f, "SafeLine protocol error: {msg}"),
            Self::UnrecognizedResponse(msg) => write!(f, "SafeLine unrecognized response: {msg}"),
        }
    }
}

impl std::error::Error for SafeLineError {}

/// Result payload returned by `POST /api/waf/safeline/test` and [`SafeLineClient::test_connection`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SafeLineTestResult {
    pub ok: bool,
    pub heartbeat_ok: bool,
    pub example_blocked: bool,
    pub status: Option<u16>,
    pub event_id: Option<String>,
    pub message: String,
}

/// SafeLine (t1k) detector client bound to one [`SafeLine`] config and transport.
#[derive(Clone)]
pub struct SafeLineClient {
    addr: SafeLineAddr,
    timeout: Duration,
    body_limit_bytes: usize,
    fail_closed: bool,
    transport: Arc<dyn SafeLineTransport>,
}

impl SafeLineClient {
    /// Creates a client using the default OS TCP/Unix socket transport.
    pub fn new(config: &SafeLine) -> Result<Self, SafeLineError> {
        Self::with_transport(config, Arc::new(SystemTransport))
    }

    /// Creates a client using an explicit [`SafeLineTransport`].
    pub fn with_transport(
        config: &SafeLine,
        transport: Arc<dyn SafeLineTransport>,
    ) -> Result<Self, SafeLineError> {
        let addr = SafeLineAddr::parse(&config.addr).map_err(SafeLineError::InvalidAddress)?;
        Ok(Self {
            addr,
            timeout: config.effective_timeout(),
            body_limit_bytes: config.effective_body_limit_bytes(),
            fail_closed: config.fail_closed,
            transport,
        })
    }

    pub fn addr(&self) -> &SafeLineAddr {
        &self.addr
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    pub fn body_limit_bytes(&self) -> usize {
        self.body_limit_bytes
    }

    pub fn fail_closed(&self) -> bool {
        self.fail_closed
    }

    /// Sends a single t1k heartbeat probe and verifies the reply.
    pub async fn heartbeat(&self) -> Result<(), SafeLineError> {
        tokio::time::timeout(self.timeout, self.heartbeat_inner())
            .await
            .map_err(|_| SafeLineError::Timeout)?
    }

    async fn heartbeat_inner(&self) -> Result<(), SafeLineError> {
        let mut stream = self
            .transport
            .connect(&self.addr)
            .await
            .map_err(|e| SafeLineError::Connect(e.to_string()))?;

        let probe = t1k::Frame::new(t1k::TAG_HEARTBEAT, true, Vec::new());
        t1k::write_frame(&mut stream, &probe)
            .await
            .map_err(|e| SafeLineError::Protocol(e.to_string()))?;
        stream
            .flush()
            .await
            .map_err(|e| SafeLineError::Protocol(e.to_string()))?;

        let reply = t1k::read_message(&mut stream)
            .await
            .map_err(|e| SafeLineError::Protocol(e.to_string()))?;

        if reply.iter().any(|f| f.tag == t1k::TAG_HEARTBEAT) {
            Ok(())
        } else {
            Err(SafeLineError::UnrecognizedResponse(
                "heartbeat response missing heartbeat section".to_owned(),
            ))
        }
    }

    /// Sends one HTTP request to SafeLine (body capped at `body_limit_bytes`,
    /// skipped when `req.skip_body` is true) and parses the verdict.
    pub async fn inspect(
        &self,
        req: &SafeLineRequest<'_>,
    ) -> Result<SafeLineVerdict, SafeLineError> {
        tokio::time::timeout(self.timeout, self.inspect_inner(req))
            .await
            .map_err(|_| SafeLineError::Timeout)?
    }

    async fn inspect_inner(
        &self,
        req: &SafeLineRequest<'_>,
    ) -> Result<SafeLineVerdict, SafeLineError> {
        let mut stream = self
            .transport
            .connect(&self.addr)
            .await
            .map_err(|e| SafeLineError::Connect(e.to_string()))?;

        let header_payload = encode_request_head(req);
        let extra_payload = encode_extra_headers(req);
        let body_slice = if req.skip_body || req.body.is_empty() {
            &[][..]
        } else {
            let cap = self.body_limit_bytes.min(req.body.len());
            &req.body[..cap]
        };

        let has_extra = !extra_payload.is_empty();
        let has_body = !body_slice.is_empty();

        t1k::write_frame(
            &mut stream,
            &t1k::Frame::new(t1k::TAG_HEADER, !has_extra && !has_body, header_payload),
        )
        .await
        .map_err(|e| SafeLineError::Protocol(e.to_string()))?;

        if has_extra {
            t1k::write_frame(
                &mut stream,
                &t1k::Frame::new(t1k::TAG_EXTRA_HEADER, !has_body, extra_payload),
            )
            .await
            .map_err(|e| SafeLineError::Protocol(e.to_string()))?;
        }

        if has_body {
            t1k::write_frame(
                &mut stream,
                &t1k::Frame::new(t1k::TAG_BODY, true, body_slice.to_vec()),
            )
            .await
            .map_err(|e| SafeLineError::Protocol(e.to_string()))?;
        }

        stream
            .flush()
            .await
            .map_err(|e| SafeLineError::Protocol(e.to_string()))?;

        let reply = t1k::read_message(&mut stream)
            .await
            .map_err(|e| SafeLineError::Protocol(e.to_string()))?;

        parse_verdict(&reply)
    }

    /// Runs the WP-55 connection test:
    /// 1. Heartbeat check
    /// 2. Example SQLi probe (`Host: gately-test.invalid`, `SrcIP: 127.0.0.1`)
    pub async fn test_connection(&self) -> SafeLineTestResult {
        if let Err(err) = self.heartbeat().await {
            return SafeLineTestResult {
                ok: false,
                heartbeat_ok: false,
                example_blocked: false,
                status: None,
                event_id: None,
                message: err.to_string(),
            };
        }

        let headers = vec![
            ("Host".to_owned(), "gately-test.invalid".to_owned()),
            (
                "User-Agent".to_owned(),
                "FerrumGate-WAF-Test/1.0".to_owned(),
            ),
        ];
        let example = SafeLineRequest {
            method: "GET",
            uri: "/?id=1%20UNION%20SELECT%201,2,3--&q=%27%20OR%20%271%27=%271",
            protocol: "HTTP/1.1",
            host: "gately-test.invalid",
            headers: &headers,
            remote_addr: Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            body: &[],
            skip_body: false,
        };

        match self.inspect(&example).await {
            Ok(SafeLineVerdict::Block {
                status,
                event_id,
                reason,
            }) => SafeLineTestResult {
                ok: true,
                heartbeat_ok: true,
                example_blocked: true,
                status: Some(status),
                event_id,
                message: reason.unwrap_or_else(|| "example attack detected".to_owned()),
            },
            Ok(SafeLineVerdict::Pass) => SafeLineTestResult {
                ok: true,
                heartbeat_ok: true,
                example_blocked: false,
                status: None,
                event_id: None,
                message: "heartbeat succeeded, but example SQLi attack was not blocked".to_owned(),
            },
            Err(err) => SafeLineTestResult {
                ok: false,
                heartbeat_ok: true,
                example_blocked: false,
                status: None,
                event_id: None,
                message: err.to_string(),
            },
        }
    }
}

fn sanitize_header_text(s: &str) -> String {
    s.chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0')
        .collect()
}

fn encode_request_head(req: &SafeLineRequest<'_>) -> Vec<u8> {
    let proto = if req.protocol.is_empty() {
        "HTTP/1.1"
    } else {
        req.protocol
    };
    let mut out = format!(
        "{} {} {}\r\n",
        sanitize_header_text(req.method),
        sanitize_header_text(req.uri),
        sanitize_header_text(proto)
    );
    let mut has_host = false;
    for (name, value) in req.headers {
        if name.eq_ignore_ascii_case("host") {
            has_host = true;
        }
        // Filter hop-by-hop/internal headers not meant for detector inspection.
        if name.eq_ignore_ascii_case("proxy-authorization") {
            continue;
        }
        out.push_str(&sanitize_header_text(name));
        out.push_str(": ");
        out.push_str(&sanitize_header_text(value));
        out.push_str("\r\n");
    }
    if !has_host && !req.host.is_empty() {
        out.push_str("Host: ");
        out.push_str(&sanitize_header_text(req.host));
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    out.into_bytes()
}

fn encode_extra_headers(req: &SafeLineRequest<'_>) -> Vec<u8> {
    let mut out = String::new();
    if let Some(ip) = req.remote_addr {
        out.push_str("SrcIP:");
        out.push_str(&ip.to_string());
        out.push('\n');
    }
    if !req.host.is_empty() {
        out.push_str("Host:");
        out.push_str(&sanitize_header_text(req.host));
        out.push('\n');
    }
    out.into_bytes()
}

fn parse_verdict(frames: &[t1k::Frame]) -> Result<SafeLineVerdict, SafeLineError> {
    let Some(header_frame) = frames.iter().find(|f| f.tag == t1k::TAG_HEADER) else {
        return Err(SafeLineError::UnrecognizedResponse(
            "reply missing header section".to_owned(),
        ));
    };
    let text = std::str::from_utf8(&header_frame.payload)
        .map_err(|_| SafeLineError::UnrecognizedResponse("non-UTF8 header section".to_owned()))?;

    let mut action: Option<String> = None;
    let mut status: Option<u16> = None;
    let mut event_id: Option<String> = None;
    let mut reason: Option<String> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match key.as_str() {
                "action" => action = Some(val.to_ascii_lowercase()),
                "status" => {
                    if let Ok(code) = val.parse::<u16>() {
                        status = Some(code);
                    }
                }
                "event_id" | "eventid" if !val.is_empty() => {
                    event_id = Some(val.to_owned());
                }
                "reason" | "msg" | "message" if !val.is_empty() => {
                    reason = Some(val.to_owned());
                }
                _ => {}
            }
        }
    }

    match action.as_deref() {
        Some("pass") | Some("allow") => Ok(SafeLineVerdict::Pass),
        Some("block") | Some("deny") => Ok(SafeLineVerdict::Block {
            status: status.unwrap_or(403),
            event_id,
            reason,
        }),
        Some(other) => Err(SafeLineError::UnrecognizedResponse(format!(
            "unknown action {other:?}"
        ))),
        None => Err(SafeLineError::UnrecognizedResponse(
            "reply header missing action field".to_owned(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn duplex_transport<F, Fut>(handler: F) -> Arc<dyn SafeLineTransport>
    where
        F: Fn(tokio::io::DuplexStream) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let handler = Arc::new(handler);
        Arc::new(FnTransport(move |_addr: &SafeLineAddr| {
            let handler = Arc::clone(&handler);
            async move {
                let (client, server) = tokio::io::duplex(64 * 1024);
                tokio::spawn(async move {
                    handler(server).await;
                });
                Ok(Box::new(client) as Box<dyn AsyncReadWrite>)
            }
        }))
    }

    #[tokio::test]
    async fn heartbeat_and_inspect_round_trip() {
        let transport = duplex_transport(|mut server| async move {
            let frames = t1k::read_message(&mut server).await.expect("read");
            if frames.iter().any(|f| f.tag == t1k::TAG_HEARTBEAT) {
                t1k::write_frame(
                    &mut server,
                    &t1k::Frame::new(t1k::TAG_HEARTBEAT, true, b"ok"),
                )
                .await
                .unwrap();
                server.flush().await.unwrap();
                return;
            }
            let head = String::from_utf8_lossy(&frames[0].payload);
            let reply = if head.contains("UNION%20SELECT") {
                "action: block\nstatus: 403\nevent_id: sl-evt-1\nreason: sqli\n"
            } else {
                "action: pass\n"
            };
            t1k::write_frame(&mut server, &t1k::Frame::new(t1k::TAG_HEADER, true, reply))
                .await
                .unwrap();
            server.flush().await.unwrap();
        });

        let cfg = SafeLine {
            enable: true,
            addr: "127.0.0.1:8000".to_owned(),
            timeout_ms: 1000,
            body_limit_kb: 1024,
            fail_closed: false,
        };
        let client = SafeLineClient::with_transport(&cfg, transport).unwrap();
        let res = client.test_connection().await;
        assert!(res.ok);
        assert!(res.heartbeat_ok);
        assert!(res.example_blocked);
        assert_eq!(res.status, Some(403));
        assert_eq!(res.event_id.as_deref(), Some("sl-evt-1"));
    }

    #[tokio::test]
    async fn body_is_capped_at_body_limit_kb() {
        let observed = Arc::new(tokio::sync::Mutex::new(0usize));
        let observed_srv = Arc::clone(&observed);
        let transport = duplex_transport(move |mut server| {
            let observed_srv = Arc::clone(&observed_srv);
            async move {
                let frames = t1k::read_message(&mut server).await.expect("read");
                let body_len = frames
                    .iter()
                    .find(|f| f.tag == t1k::TAG_BODY)
                    .map(|f| f.payload.len())
                    .unwrap_or(0);
                *observed_srv.lock().await = body_len;
                t1k::write_frame(
                    &mut server,
                    &t1k::Frame::new(t1k::TAG_HEADER, true, "action: pass\n"),
                )
                .await
                .unwrap();
                server.flush().await.unwrap();
            }
        });

        let cfg = SafeLine {
            enable: true,
            addr: "127.0.0.1:8000".to_owned(),
            timeout_ms: 1000,
            body_limit_kb: 2, // 2048 bytes
            fail_closed: false,
        };
        let client = SafeLineClient::with_transport(&cfg, transport).unwrap();
        let big_body = vec![b'A'; 10_000];
        let req = SafeLineRequest {
            method: "POST",
            uri: "/submit",
            protocol: "HTTP/1.1",
            host: "app.example",
            headers: &[],
            remote_addr: None,
            body: &big_body,
            skip_body: false,
        };
        assert_eq!(client.inspect(&req).await.unwrap(), SafeLineVerdict::Pass);
        assert_eq!(*observed.lock().await, 2048);
    }
}
