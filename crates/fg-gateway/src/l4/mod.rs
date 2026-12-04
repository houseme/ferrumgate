use std::{io, net::SocketAddr, sync::Arc};

use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use fg_core::module::Module;
use fg_net::banlist::BanTable;
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::watch,
    task::JoinSet,
};

use crate::{
    forward_metrics::{self, ForwardStats, Series, TcpRelayUsage},
    server::{Generation, GuardedListenerStartupError},
    tcp_forward::TcpForward,
    udp_forward::UdpForward,
};

/// Directory forwarding sockets successfully bound at process startup.
#[derive(Clone, Copy, Debug)]
pub struct StartupListenerCounts {
    pub tcp: usize,
    pub udp: usize,
}

pub(crate) struct L4 {
    tcp: Vec<(TcpForward, TcpListener)>,
    udp: Vec<(UdpForward, UdpSocket)>,
    metrics: Option<TcpListener>,
    tcp_usage: Option<TcpRelayUsage>,
    state: Arc<ArcSwap<Generation>>,
    bans: Option<Arc<BanTable>>,
}

impl L4 {
    pub async fn prepare(
        tcp: &[TcpForward],
        udp: &[UdpForward],
        metrics_listen: Option<SocketAddr>,
        state: Arc<ArcSwap<Generation>>,
        bans: Option<Arc<BanTable>>,
        guarded: bool,
    ) -> Result<Self> {
        let mut tcp_listeners = Vec::with_capacity(tcp.len());
        for (index, rule) in tcp.iter().enumerate() {
            let listener = TcpListener::bind(rule.listen)
                .await
                .with_context(|| format!("bind tcp_forward[{index}] listener"));
            let listener = if guarded {
                listener.context(GuardedListenerStartupError)?
            } else {
                listener?
            };
            tcp_listeners.push((rule.clone(), listener));
        }
        let mut udp_sockets = Vec::with_capacity(udp.len());
        for (index, rule) in udp.iter().enumerate() {
            let socket = UdpSocket::bind(rule.listen)
                .await
                .with_context(|| format!("bind udp_forward[{index}] listener"));
            let socket = if guarded {
                socket.context(GuardedListenerStartupError)?
            } else {
                socket?
            };
            udp_sockets.push((rule.clone(), socket));
        }
        let metrics = match metrics_listen {
            Some(listen) => Some(
                TcpListener::bind(listen)
                    .await
                    .context("bind metrics listener")?,
            ),
            None => None,
        };
        Ok(Self {
            tcp: tcp_listeners,
            udp: udp_sockets,
            metrics,
            tcp_usage: None,
            state,
            bans,
        })
    }

    pub fn first_addr(&self) -> io::Result<Option<SocketAddr>> {
        self.tcp
            .first()
            .map(|(_, listener)| listener.local_addr())
            .or_else(|| self.udp.first().map(|(_, socket)| socket.local_addr()))
            .transpose()
    }

    pub fn metrics_addr(&self) -> io::Result<Option<SocketAddr>> {
        self.metrics
            .as_ref()
            .map(TcpListener::local_addr)
            .transpose()
    }

    pub fn startup_listener_counts(&self) -> StartupListenerCounts {
        StartupListenerCounts {
            tcp: self.tcp.len(),
            udp: self.udp.len(),
        }
    }

    /// Exposes one shared TCP gauge to management if TCP listeners are bound.
    pub fn observe_tcp(&mut self) -> Option<TcpRelayUsage> {
        if self.tcp.is_empty() {
            return None;
        }
        Some(
            self.tcp_usage
                .get_or_insert_with(TcpRelayUsage::default)
                .clone(),
        )
    }

    pub fn firewall_ports(&self) -> io::Result<Vec<fg_net::fwopen::Port>> {
        let tcp = self
            .tcp
            .iter()
            .filter(|(rule, _)| rule.auto_firewall)
            .map(|(_, socket)| {
                socket.local_addr().map(|addr| {
                    fg_net::fwopen::for_bound(
                        fg_net::fwopen::Proto::Tcp,
                        addr,
                        socket2::SockRef::from(socket).only_v6().unwrap_or(true),
                    )
                })
            });
        let udp = self
            .udp
            .iter()
            .filter(|(rule, _)| rule.auto_firewall)
            .map(|(_, socket)| {
                socket.local_addr().map(|addr| {
                    fg_net::fwopen::for_bound(
                        fg_net::fwopen::Proto::Udp,
                        addr,
                        socket2::SockRef::from(socket).only_v6().unwrap_or(true),
                    )
                })
            });
        let mut ports = Vec::new();
        for bound in tcp.chain(udp) {
            ports.extend(bound?);
        }
        Ok(ports)
    }
}

impl Module for L4 {
    const ID: &'static str = "portforward";

    async fn run(self, mut drain: watch::Receiver<bool>) -> Result<()> {
        let mut forwarding = JoinSet::new();
        let mut series = Vec::new();
        let mut counters = |protocol, listen| {
            self.metrics.as_ref().map(|_| {
                let stats = Arc::new(ForwardStats::default());
                series.push(Series {
                    protocol,
                    listen,
                    stats: stats.clone(),
                });
                stats
            })
        };
        let tcp_count = self.tcp.len();
        let state = self.state;
        let bans = self.bans;
        let permits = move |generation: &Generation, slot: usize, ip| {
            generation.forward_sources[slot].permits(ip)
                && bans
                    .as_ref()
                    .is_none_or(|table| !table.is_banned(ip, table.now()))
        };
        for (index, (rule, socket)) in self.udp.into_iter().enumerate() {
            let slot = tcp_count + index;
            let permits = permits.clone();
            let state = state.clone();
            let targets_for = {
                let permits = permits.clone();
                let state = state.clone();
                move |ip| {
                    let generation = state.load();
                    permits(&generation, slot, ip).then(|| generation.udp_targets[index].clone())
                }
            };
            let listen = socket.local_addr()?;
            let stats = counters("udp", listen);
            tracing::info!(%listen, "UDP forward ready");
            forwarding.spawn(rule.serve(
                socket,
                drain.clone(),
                stats,
                move |ip| permits(&state.load(), slot, ip),
                targets_for,
            ));
        }
        for (index, (rule, listener)) in self.tcp.into_iter().enumerate() {
            let permits = permits.clone();
            let state = state.clone();
            let listen = listener.local_addr()?;
            let stats = counters("tcp", listen);
            tracing::info!(%listen, "TCP forward ready");
            forwarding.spawn(rule.serve(
                listener,
                drain.clone(),
                stats,
                self.tcp_usage.clone(),
                move |ip| {
                    let generation = state.load();
                    permits(&generation, index, ip).then(|| generation.tcp_targets[index].clone())
                },
            ));
        }
        let metrics = self
            .metrics
            .map(|listener| forwarding.spawn(forward_metrics::serve(listener, series)));
        loop {
            tokio::select! {
                biased;
                _ = drain.changed() => break,
                Some(result) = forwarding.join_next(), if !forwarding.is_empty() => {
                    if let Err(error) = result {
                        tracing::warn!(%error, "forwarding task failed");
                    }
                }
            }
        }
        if let Some(metrics) = metrics {
            metrics.abort();
        }
        while forwarding.join_next().await.is_some() {}
        Ok(())
    }
}

pub mod portforward;
pub mod shared;
