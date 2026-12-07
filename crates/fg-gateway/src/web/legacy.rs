use std::{
    net::SocketAddr,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use anyhow::Result;
use arc_swap::ArcSwap;
use fg_core::{events::EventBus, module::Module};
use hyper::{
    server::conn::{http1, http2},
    service::service_fn,
};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    sync::{Semaphore, watch},
    task::JoinSet,
    time::{Instant, sleep, sleep_until, timeout, timeout_at},
};

use super::idle_write::IdleWrite;
use crate::{
    config::{Settings, milliseconds},
    proxy::{Disconnect, RedirectPlainHttp},
    server::Generation,
    tls::ConnectionIdentity,
    web::model::PlainHttpMode,
};

pub(crate) struct Web {
    pub slot: usize,
    pub lease: u64,
    pub listener: TcpListener,
    pub extra: Option<TcpListener>,
    pub firewall: Option<fg_net::fwopen::Opening>,
    pub settings: Settings,
    pub state: Arc<ArcSwap<Generation>>,
    pub generations: watch::Receiver<Arc<Generation>>,
    pub events: EventBus,
    pub shared_connections: Option<Arc<Semaphore>>,
}

impl Module for Web {
    const ID: &'static str = "webservice";

    async fn run(self, mut drain: watch::Receiver<bool>) -> Result<()> {
        let Self {
            slot,
            lease,
            listener,
            extra,
            firewall,
            settings,
            state,
            mut generations,
            events,
            shared_connections,
        } = self;
        let main_port = if extra.is_some() {
            listener.local_addr()?.port()
        } else {
            0
        };
        let mut connections = JoinSet::new();
        let mut http = http1::Builder::new();
        http.timer(TokioTimer::new())
            .max_buf_size(32 * 1024)
            .header_read_timeout(milliseconds(settings.header_timeout_ms));

        let mut h2 = http2::Builder::new(TokioExecutor::new());
        h2.max_concurrent_streams(100)
            .max_header_list_size(32 * 1024)
            .initial_stream_window_size(65_535)
            .initial_connection_window_size(1024 * 1024)
            .max_send_buf_size(64 * 1024);

        let handshake_timeout = milliseconds(settings.tls_handshake_timeout_ms);
        let sniff_timeout = milliseconds(settings.header_timeout_ms);
        {
            let health = async {
                loop {
                    let current = generations.borrow_and_update().clone();
                    let Some(listener) = current.web_listener(slot, lease) else {
                        break;
                    };
                    tokio::select! {
                        _ = listener.proxy.monitor_health(&events) => {
                            if generations.changed().await.is_err() {
                                break;
                            }
                        }
                        next = generations.changed() => {
                            if next.is_err() {
                                break;
                            }
                        }
                    }
                }
            };
            tokio::pin!(health);

            // A listener waits for a common slot only after accept, with at
            // most one waiting socket. An idle listener owns no allowance.
            let mut pending = None;
            'accept: loop {
                let ((stream, peer, from_extra), deadline, permit) = loop {
                    let pending_deadline = pending.as_ref().map(|(_, deadline)| *deadline);
                    tokio::select! {
                        biased;
                        _ = drain.changed() => break 'accept,
                        _ = &mut health => break 'accept,
                        Some(result) = connections.join_next(), if !connections.is_empty() => {
                            if let Err(error) = result {
                                tracing::warn!(%error, "connection task failed");
                            }
                        }
                        _ = async {
                            sleep_until(pending_deadline.expect("admission has a deadline")).await;
                        }, if pending_deadline.is_some() => {
                            pending = None;
                        }
                        permit = async {
                            shared_connections.as_ref()
                                .expect("only shared listeners wait for admission")
                                .clone().acquire_owned().await
                                .expect("Web admission semaphore is never closed")
                        }, if pending.is_some() => {
                            let (accepted, deadline) = pending.take().expect("socket is waiting");
                            break (accepted, deadline, Some(permit));
                        }
                        accepted = async {
                            let main = listener.accept();
                            let Some(extra) = &extra else {
                                return main.await.map(|(stream, peer)| (stream, peer, false));
                            };
                            tokio::select! {
                                accepted = main => accepted.map(|(stream, peer)| (stream, peer, false)),
                                accepted = extra.accept() => accepted.map(|(stream, peer)| (stream, peer, true)),
                            }
                        }, if pending.is_none() && connections.len() < settings.max_connections => {
                            let accepted = match accepted {
                                Ok(accepted) => accepted,
                                Err(error) => {
                                    tracing::warn!(%error, "accept failed");
                                    sleep(Duration::from_millis(50)).await;
                                    continue;
                                }
                            };
                            let deadline = Instant::now() + milliseconds(settings.connection_lifetime_ms);
                            if shared_connections.is_none() {
                                break (accepted, deadline, None);
                            }
                            pending = Some((accepted, deadline));
                        }
                    }
                };
                let _ = stream.set_nodelay(true);
                let (tls, plain_http) = {
                    let current = state.load();
                    let Some(listener) = current.web_listener(slot, lease) else {
                        continue;
                    };
                    (listener.tls.clone(), listener.plain_http)
                };
                let state = state.clone();
                let mut drain = drain.clone();
                let http = http.clone();
                let h2 = h2.clone();
                connections.spawn(async move {
                    let _permit = permit;
                    let endpoint = (slot, lease);
                    let _ = timeout_at(deadline, async {
                        if from_extra {
                            serve_http(&http, stream, &state, endpoint, peer, Http1Ingress::ExtraPlain(main_port), drain)
                                .await;
                        } else if let Some(tls) = tls {
                            if plain_http != PlainHttpMode::Off {
                                // Keep the first byte in the socket for the selected parser.
                                let mut first = [0];
                                let peeked = tokio::select! {
                                    biased;
                                    _ = drain.changed() => return,
                                    result = timeout(sniff_timeout, stream.peek(&mut first)) => result,
                                };
                                if !matches!(peeked, Ok(Ok(1))) {
                                    return;
                                }
                                if first[0] != 0x16 {
                                    serve_http(&http, stream, &state, endpoint, peer, Http1Ingress::MixedPlain, drain)
                                        .await;
                                    return;
                                }
                            }
                            let negotiated = tokio::select! {
                                biased;
                                _ = drain.changed() => return,
                                result = timeout(handshake_timeout, tls.accept(stream)) => result,
                            };
                            match negotiated {
                                Ok(Ok((stream, identity))) => {
                                    let http2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
                                    if http2 {
                                        serve_h2(&h2, stream, &state, endpoint, peer, identity, drain)
                                            .await;
                                    } else {
                                        serve_http(
                                            &http,
                                            stream,
                                            &state,
                                            endpoint,
                                            peer,
                                            Http1Ingress::Tls(&identity),
                                            drain,
                                        )
                                        .await;
                                    }
                                }
                                _ => tracing::debug!("TLS handshake failed or timed out"),
                            }
                        } else {
                            serve_http(&http, stream, &state, endpoint, peer, Http1Ingress::Plain, drain)
                                .await;
                        }
                    })
                    .await;
                });
            }
        }
        drop(listener);
        drop(extra);
        drop(firewall);
        if timeout(milliseconds(settings.shutdown_timeout_ms), async {
            while connections.join_next().await.is_some() {}
        })
        .await
        .is_err()
        {
            connections.shutdown().await;
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Http1Ingress<'a> {
    Plain,
    MixedPlain,
    ExtraPlain(u16),
    Tls(&'a ConnectionIdentity),
}

async fn serve_http(
    http: &http1::Builder,
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    state: &ArcSwap<Generation>,
    endpoint: (usize, u64),
    peer: SocketAddr,
    ingress: Http1Ingress<'_>,
    mut drain: watch::Receiver<bool>,
) {
    let write_idle = state
        .load()
        .web_listener(endpoint.0, endpoint.1)
        .and_then(|listener| listener.client_write_idle);
    let upgraded = write_idle.map(|_| Arc::new(AtomicBool::new(false)));
    let stream = IdleWrite::new(stream, write_idle, upgraded.clone());
    let tunnel = OnceLock::new();
    let result = {
        let service = service_fn(|mut request: hyper::Request<hyper::body::Incoming>| async {
            let current = state.load_full();
            let listener = current
                .web_listener(endpoint.0, endpoint.1)
                .ok_or(Disconnect)?;
            let tls_identity = match ingress {
                Http1Ingress::Plain => None,
                Http1Ingress::Tls(identity) => Some(identity),
                Http1Ingress::MixedPlain => {
                    match listener.plain_http {
                        PlainHttpMode::Off => return Err(Disconnect),
                        PlainHttpMode::Redirect => {
                            request
                                .extensions_mut()
                                .insert(RedirectPlainHttp { https_port: None });
                        }
                        PlainHttpMode::Serve => {}
                    }
                    None
                }
                Http1Ingress::ExtraPlain(main_port) => {
                    if let Some(configured) = listener.extra_https_port {
                        let port = if configured == 0 {
                            main_port
                        } else {
                            configured
                        };
                        request.extensions_mut().insert(RedirectPlainHttp {
                            https_port: Some(port),
                        });
                    }
                    None
                }
            };
            listener
                .proxy
                .forward(request, peer, tls_identity, Some(&tunnel))
                .await
        });
        let connection = http
            .serve_connection(TokioIo::new(stream), service)
            .with_upgrades();
        tokio::pin!(connection);
        tokio::select! {
            biased;
            _ = drain.changed() => {
                connection.as_mut().graceful_shutdown();
                connection.await
            }
            result = &mut connection => result,
        }
    };
    if let Err(error) = result {
        tracing::debug!(%error, "HTTP connection closed");
        return;
    }
    if let Some((tunnel, _permit, _backend_attempt)) = tunnel.into_inner() {
        if let Some(upgraded) = upgraded {
            upgraded.store(true, Ordering::Relaxed);
        }
        // Keep the tunnel inside the accepted connection's task and deadline.
        tokio::select! {
            biased;
            _ = drain.wait_for(|draining| *draining) => {}
            _ = tunnel.relay() => {}
        }
    }
}

async fn serve_h2(
    http: &http2::Builder<TokioExecutor>,
    stream: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    state: &ArcSwap<Generation>,
    endpoint: (usize, u64),
    peer: SocketAddr,
    tls_identity: ConnectionIdentity,
    mut drain: watch::Receiver<bool>,
) {
    let write_idle = state
        .load()
        .web_listener(endpoint.0, endpoint.1)
        .and_then(|listener| listener.client_write_idle);
    let stream = IdleWrite::new(stream, write_idle, None);
    let service = service_fn(|request| {
        let current = state.load_full();
        let index = current.web_listener_index(endpoint.0, endpoint.1);
        let tls_identity = tls_identity.clone();
        async move {
            current.web[index.ok_or(Disconnect)?]
                .proxy
                .forward(request, peer, Some(&tls_identity), None)
                .await
        }
    });
    let connection = http.serve_connection(TokioIo::new(stream), service);
    tokio::pin!(connection);
    let result = tokio::select! {
        biased;
        _ = drain.changed() => {
            connection.as_mut().graceful_shutdown();
            connection.await
        }
        result = &mut connection => result,
    };
    if let Err(error) = result {
        tracing::debug!(%error, "HTTP/2 connection closed");
    }
}
