//! Custom TCP accept loop for the management listener: hostile peers are
//! refused at accept time (`Close` drops the socket, `Drop` holds it
//! silently within bounded slots) before any HTTP parsing happens, and
//! every served connection gets its peer address and accept time as
//! request extensions.

use std::{convert::Infallible, net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Context, Result};
use axum::{
    Router,
    body::Body,
    extract::{ConnectInfo, Request},
    http::Request as HttpRequest,
    middleware::{self, Next},
    response::Response,
};
use fg_admin::access::{
    AccessConfig, DenyMode,
    listener::{AcceptAction, HoldSlots, TcpAcceptedAt, accept_action},
};
use fg_net::ClientAddr;
use hyper::{body::Incoming, service::Service as HyperService};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder,
    service::TowerToHyperService,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    sync::{Semaphore, watch},
    task::JoinHandle,
};
use tokio_rustls::TlsAcceptor;

/// How long in-flight connections may finish after the drain signal
/// before they are aborted (the caller bounds the whole drain again).
pub(crate) const DRAIN_WINDOW: Duration = Duration::from_secs(3);
const TLS_HANDSHAKE_WINDOW: Duration = Duration::from_secs(5);
static TLS_HANDSHAKES: Semaphore = Semaphore::const_new(128);

/// Accept-time posture resolved from the startup settings snapshot.
#[derive(Clone, Copy)]
pub struct ServeOptions {
    pub lan_only: bool,
    pub deny_mode: DenyMode,
}

/// Serves `router` on `listener` until the listener fails or `drain`
/// fires. On drain: stop accepting, let in-flight connections finish
/// within [`DRAIN_WINDOW`], then abort whatever is left (held sockets go
/// immediately — they are hostile peers being tarpitted, not work to
/// finish).
pub async fn serve_tcp(
    listener: TcpListener,
    router: Router,
    options: ServeOptions,
    drain: watch::Receiver<bool>,
) -> Result<()> {
    serve(listener, router, options, drain, None).await
}

pub(crate) async fn serve_tls(
    listener: TcpListener,
    router: Router,
    options: ServeOptions,
    drain: watch::Receiver<bool>,
    tls: TlsAcceptor,
) -> Result<()> {
    serve(listener, router, options, drain, Some(tls)).await
}

async fn serve(
    listener: TcpListener,
    router: Router,
    options: ServeOptions,
    mut drain: watch::Receiver<bool>,
    tls: Option<TlsAcceptor>,
) -> Result<()> {
    let listening_address = listener
        .local_addr()
        .context("management listener address")?;
    let slots = HoldSlots::new();
    let mut builder = Builder::new(TokioExecutor::new());
    // CONNECT protocol, so HTTP/2 WebSockets keep working (parity with
    // `axum::serve`).
    builder.http2().enable_connect_protocol();
    let config = AccessConfig {
        lan_only: options.lan_only,
        deny_mode: options.deny_mode,
        ..AccessConfig::default()
    };
    let mut connections: Vec<JoinHandle<()>> = Vec::new();
    let mut holds: Vec<JoinHandle<()>> = Vec::new();
    let connection_signals = drain.clone();
    loop {
        tokio::select! {
            biased;
            _ = drain.wait_for(|&draining| draining) => break,
            accepted = listener.accept() => {
                let (stream, peer) = accepted.context("accept management connection")?;
                let accepted_at = TcpAcceptedAt::now(listening_address);
                // Reap finished tasks so the vectors stay bounded.
                connections.retain(|handle| !handle.is_finished());
                holds.retain(|handle| !handle.is_finished());
                match accept_action(
                    peer,
                    &ClientAddr {
                        ip: peer.ip(),
                        via: None,
                        verified: false,
                    },
                    // The ban list lands with WP-26/WP-50.
                    false,
                    &config,
                ) {
                    AcceptAction::Close => drop(stream),
                    AcceptAction::Hold => {
                        let slots = Arc::clone(&slots);
                        holds.push(tokio::spawn(async move {
                            slots.hold(stream).await;
                        }));
                    }
                    AcceptAction::Serve => {
                        let handshake = if let Some(tls) = &tls {
                            let Ok(permit) = TLS_HANDSHAKES.try_acquire() else {
                                continue;
                            };
                            Some((tls.clone(), permit))
                        } else {
                            None
                        };
                        let service = RouterService::new(with_connection(&router, peer, accepted_at));
                        let builder = builder.clone();
                        let mut connection_drain = connection_signals.clone();
                        connections.push(tokio::spawn(async move {
                            if let Some((acceptor, permit)) = handshake {
                                let accepted = tokio::select! {
                                    biased;
                                    _ = connection_drain.wait_for(|&draining| draining) => return,
                                    result = tokio::time::timeout(TLS_HANDSHAKE_WINDOW, acceptor.accept(stream)) => result,
                                };
                                drop(permit);
                                if let Ok(Ok(stream)) = accepted {
                                    serve_connection(stream, builder, service, connection_drain).await;
                                }
                            } else {
                                serve_connection(stream, builder, service, connection_drain).await;
                            }
                        }));
                    }
                }
            }
        }
    }
    for handle in holds.drain(..) {
        handle.abort();
    }
    // Give in-flight connections the bounded window, then abort the rest.
    let deadline = tokio::time::Instant::now() + DRAIN_WINDOW;
    for mut handle in connections.drain(..) {
        if tokio::time::timeout_at(deadline, &mut handle)
            .await
            .is_err()
        {
            handle.abort();
        }
    }
    Ok(())
}

async fn serve_connection<I>(
    stream: I,
    builder: Builder<TokioExecutor>,
    service: RouterService,
    mut drain: watch::Receiver<bool>,
) where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let connection = builder.serve_connection_with_upgrades(TokioIo::new(stream), service);
    tokio::pin!(connection);
    let draining = tokio::select! {
        biased;
        _ = drain.wait_for(|&draining| draining) => true,
        _ = &mut connection => false,
    };
    if draining {
        connection.as_mut().graceful_shutdown();
        let _ = connection.await;
    }
}

/// Clones the router and wraps it with a per-connection layer that
/// supplies transport metadata on every request of the accepted connection.
/// The raw accept loop bypasses axum's make-service metadata insertion.
fn with_connection(router: &Router, peer: SocketAddr, accepted_at: TcpAcceptedAt) -> Router {
    router.clone().layer(middleware::from_fn(
        move |mut request: Request, next: Next| async move {
            request.extensions_mut().insert(ConnectInfo(peer));
            request.extensions_mut().insert(accepted_at);
            next.run(request).await
        },
    ))
}

/// Serves an axum `Router` through hyper's connection machinery: hyper
/// hands over `Request<Incoming>`, the router wants
/// `Request<axum::body::Body>`. `TowerToHyperService` does the trait
/// bridging; this wrapper only maps the body type (axum's own serve loop
/// wraps the same way with `tower`'s `map_request`, which is not a direct
/// dependency here).
#[derive(Clone)]
struct RouterService(TowerToHyperService<Router>);

impl RouterService {
    fn new(router: Router) -> Self {
        Self(TowerToHyperService::new(router))
    }
}

impl HyperService<HttpRequest<Incoming>> for RouterService {
    type Response = Response;
    type Error = Infallible;
    type Future = <TowerToHyperService<Router> as HyperService<HttpRequest<Body>>>::Future;

    fn call(&self, request: HttpRequest<Incoming>) -> Self::Future {
        self.0.call(request.map(Body::new))
    }
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use axum::{Extension, routing::get};
    use http_body_util::{BodyExt, Empty};
    use hyper::{StatusCode, body::Bytes, client::conn::http1};
    use tokio::{net::TcpStream, sync::mpsc, time::timeout};

    use super::*;

    type Client = http1::SendRequest<Empty<Bytes>>;

    async fn connect(address: SocketAddr) -> Result<Client> {
        let stream = TcpStream::connect(address).await?;
        let (sender, connection) = http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(connection);
        Ok(sender)
    }

    async fn request(client: &mut Client, claimed_time: &str) -> Result<()> {
        let response = client
            .send_request(
                HttpRequest::builder()
                    .uri("/")
                    .header("host", "localhost")
                    .header("x-ferrumgate-tcp-accepted-at", claimed_time)
                    .body(Empty::new())?,
            )
            .await?;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        response.into_body().collect().await?;
        Ok(())
    }

    #[tokio::test]
    async fn management_drain_closes_idle_keep_alive_before_the_drain_deadline() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let (drain, stopped) = watch::channel(false);
        let server = tokio::spawn(serve_tcp(
            listener,
            Router::new().route("/", get(|| async { StatusCode::NO_CONTENT })),
            ServeOptions {
                lan_only: false,
                deny_mode: DenyMode::Default,
            },
            stopped,
        ));
        let mut client = connect(address).await?;
        request(&mut client, "1970-01-01T00:00:00Z").await?;

        drain.send_replace(true);
        timeout(Duration::from_secs(2), server).await???;
        drop(client);
        Ok(())
    }

    #[tokio::test]
    async fn tcp_accept_time_is_shared_only_by_requests_on_the_same_connection() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let (observed, mut arrivals) = mpsc::channel(3);
        let router = Router::new().route(
            "/",
            get(
                move |ConnectInfo(peer): ConnectInfo<SocketAddr>,
                      Extension(accepted_at): Extension<TcpAcceptedAt>| {
                    let observed = observed.clone();
                    async move {
                        observed.send((peer, accepted_at)).await.unwrap();
                        StatusCode::NO_CONTENT
                    }
                },
            ),
        );
        let (drain, stopped) = watch::channel(false);
        let server = tokio::spawn(serve_tcp(
            listener,
            router,
            ServeOptions {
                lan_only: false,
                deny_mode: DenyMode::Default,
            },
            stopped,
        ));

        let result = timeout(Duration::from_secs(5), async {
            let before = SystemTime::now();
            let mut first = connect(address).await?;
            request(&mut first, "1970-01-01T00:00:00Z").await?;
            let original = arrivals.recv().await.context("initial request")?;
            assert!(original.1.system_time() >= before);

            request(&mut first, "2099-12-31T23:59:59Z").await?;
            assert_eq!(
                arrivals.recv().await.context("reused HTTP connection")?,
                original
            );

            // Some systems have a coarse wall clock. Open the second socket
            // only after the clock can express a strictly later timestamp.
            while SystemTime::now() <= original.1.system_time() {
                tokio::task::yield_now().await;
            }
            let mut second = connect(address).await?;
            request(&mut second, "1970-01-01T00:00:00Z").await?;
            let fresh = arrivals.recv().await.context("fresh HTTP connection")?;
            assert_ne!(original.0, fresh.0);
            assert!(fresh.1.system_time() > original.1.system_time());
            Ok::<_, anyhow::Error>(())
        })
        .await;

        let _ = drain.send(true);
        timeout(Duration::from_secs(5), server).await???;
        result??;
        Ok(())
    }
}
