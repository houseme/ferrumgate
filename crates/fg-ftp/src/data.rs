//! FTP data channel transport, passive port pool (`passiveStart..=passiveEnd`),
//! active mode connection (`PORT` / `EPRT`), and optional TLS data wrapping
//! (`PBSZ 0` + `PROT P`).

use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU16, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use fg_net::openports::{OpenPorts, Release};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::TlsAcceptor;

/// Type alias for a boxed `Send` future.
pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Marker trait for async bidirectional data streams (`TcpStream`, `DuplexStream`, etc.).
pub trait AsyncDataIo: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

impl<T> AsyncDataIo for T where T: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

/// Type-erased raw data stream before optional FTPS `PROT P` wrapping.
pub type BoxedDataIo = Box<dyn AsyncDataIo>;

/// An established FTP data channel stream (either plain or TLS-wrapped).
pub enum DataStream {
    Plain(BoxedDataIo),
    Tls(Box<tokio_rustls::server::TlsStream<BoxedDataIo>>),
}

impl DataStream {
    /// Upgrades a raw data stream to TLS when `PROT P` is active.
    pub async fn wrap_tls(
        raw: BoxedDataIo,
        acceptor: &TlsAcceptor,
        timeout: Duration,
    ) -> io::Result<Self> {
        let tls = tokio::time::timeout(timeout, acceptor.accept(raw))
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "data TLS handshake timed out")
            })??;
        Ok(Self::Tls(Box::new(tls)))
    }
}

impl AsyncRead for DataStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for DataStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// One pending passive listener opened by `PASV` or `EPSV`.
pub trait PassiveListener: Send {
    /// Bound socket address (port is advertised in `227` / `229`).
    fn local_addr(&self) -> SocketAddr;

    /// Accepts the single incoming client data connection.
    fn accept(self: Box<Self>) -> BoxFut<'static, io::Result<(BoxedDataIo, SocketAddr)>>;
}

/// Abstraction over TCP data connections so production uses real TCP sockets
/// while sandboxed tests can inject an in-memory duplex transport.
pub trait DataTransport: Send + Sync {
    /// Opens a passive listener on `bind_ip` for the given control peer.
    fn open_passive(
        &self,
        bind_ip: IpAddr,
        control_peer: IpAddr,
        range: Option<(u16, u16)>,
        open_ports: Option<Arc<OpenPorts>>,
    ) -> BoxFut<'static, io::Result<Box<dyn PassiveListener>>>;

    /// Opens an active data connection to `target` (for `PORT` / `EPRT`).
    fn connect_active(&self, target: SocketAddr) -> BoxFut<'static, io::Result<BoxedDataIo>>;
}

/// Round-robin passive TCP port allocator across a configured range.
pub struct PassivePortPool {
    cursor: AtomicU16,
}

impl Default for PassivePortPool {
    fn default() -> Self {
        Self::new()
    }
}

impl PassivePortPool {
    pub fn new() -> Self {
        let mut seed = [0u8; 2];
        let _ = getrandom::fill(&mut seed);
        Self {
            cursor: AtomicU16::new(u16::from_le_bytes(seed)),
        }
    }

    /// Binds a TCP listener on `bind_ip` either using an OS ephemeral port
    /// (`range == None`) or scanning `start..=end` starting at the rotating
    /// cursor.
    pub async fn bind_tcp(
        &self,
        bind_ip: IpAddr,
        range: Option<(u16, u16)>,
    ) -> io::Result<TcpListener> {
        let Some((start, end)) = range else {
            return TcpListener::bind(SocketAddr::new(bind_ip, 0)).await;
        };
        if start == 0 || start > end {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid passive port range",
            ));
        }

        let span = u32::from(end) - u32::from(start) + 1;
        let offset = u32::from(self.cursor.fetch_add(1, Ordering::Relaxed)) % span;
        let mut last_err = None;
        for step in 0..span {
            let port = start + ((offset + step) % span) as u16;
            match TcpListener::bind(SocketAddr::new(bind_ip, port)).await {
                Ok(listener) => return Ok(listener),
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::AddrInUse, "no passive port available")
        }))
    }
}

struct TcpPassiveListener {
    listener: TcpListener,
    local_addr: SocketAddr,
    control_peer: IpAddr,
    _hold: Option<Release>,
}

impl PassiveListener for TcpPassiveListener {
    fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    fn accept(self: Box<Self>) -> BoxFut<'static, io::Result<(BoxedDataIo, SocketAddr)>> {
        Box::pin(async move {
            loop {
                let (stream, peer) = self.listener.accept().await?;
                if peer.ip().to_canonical() == self.control_peer {
                    let _ = stream.set_nodelay(true);
                    return Ok((Box::new(stream) as BoxedDataIo, peer));
                }
            }
        })
    }
}

/// Production TCP data transport backed by `PassivePortPool` and Tokio TCP.
pub struct TcpDataTransport {
    pool: Arc<PassivePortPool>,
}

impl Default for TcpDataTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl TcpDataTransport {
    pub fn new() -> Self {
        Self {
            pool: Arc::new(PassivePortPool::new()),
        }
    }
}

impl DataTransport for TcpDataTransport {
    fn open_passive(
        &self,
        bind_ip: IpAddr,
        control_peer: IpAddr,
        range: Option<(u16, u16)>,
        open_ports: Option<Arc<OpenPorts>>,
    ) -> BoxFut<'static, io::Result<Box<dyn PassiveListener>>> {
        let pool = Arc::clone(&self.pool);
        Box::pin(async move {
            let listener = pool.bind_tcp(bind_ip, range).await?;
            let local_addr = listener.local_addr()?;
            // Hold ephemeral passive ports open in OpenPorts while the listener
            // awaits the client connection (configured ranges are already in
            // OpenPorts via `set`).
            let hold = if range.is_none() {
                open_ports.map(|p| p.hold(local_addr))
            } else {
                None
            };
            Ok(Box::new(TcpPassiveListener {
                listener,
                local_addr,
                control_peer: control_peer.to_canonical(),
                _hold: hold,
            }) as Box<dyn PassiveListener>)
        })
    }

    fn connect_active(&self, target: SocketAddr) -> BoxFut<'static, io::Result<BoxedDataIo>> {
        Box::pin(async move {
            let stream = TcpStream::connect(target).await?;
            let _ = stream.set_nodelay(true);
            Ok(Box::new(stream) as BoxedDataIo)
        })
    }
}

/// Pending data connection configured by `PASV`, `EPSV`, `PORT`, or `EPRT`.
pub enum PendingDataChannel {
    Passive(Box<dyn PassiveListener>),
    Active(SocketAddr),
}

impl PendingDataChannel {
    /// Establishes the data stream (accepting passive or connecting active),
    /// enforcing `timeout`, and optionally upgrading to TLS when `PROT P` is set.
    pub async fn establish(
        self,
        transport: &dyn DataTransport,
        timeout: Duration,
        tls_acceptor: Option<&TlsAcceptor>,
        data_tls: bool,
    ) -> io::Result<DataStream> {
        let raw = match self {
            Self::Passive(listener) => {
                let (stream, _peer) = tokio::time::timeout(timeout, listener.accept())
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "passive data connection timed out")
                    })??;
                stream
            }
            Self::Active(target) => tokio::time::timeout(timeout, transport.connect_active(target))
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "active data connection timed out")
                })??,
        };

        if data_tls {
            let acceptor = tls_acceptor.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "PROT P requested without TLS acceptor",
                )
            })?;
            DataStream::wrap_tls(raw, acceptor, timeout).await
        } else {
            Ok(DataStream::Plain(raw))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[tokio::test]
    async fn passive_port_pool_binds_within_range() {
        let pool = PassivePortPool::new();
        // Probe a free port first so we pick a small range that has at least one free port.
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = probe.local_addr().unwrap().port();
        drop(probe);

        let start = base.saturating_sub(2).max(1024);
        let end = base.saturating_add(2);
        let listener = pool
            .bind_tcp(IpAddr::V4(Ipv4Addr::LOCALHOST), Some((start, end)))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(
            (start..=end).contains(&port),
            "port {port} outside {start}..={end}"
        );
    }
}
