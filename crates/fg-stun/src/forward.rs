//! Bounded UDP sessions over a STUN channel's existing socket.

use std::{
    collections::{HashMap, hash_map::Entry},
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use fg_net::source_rule::{RawSourceRule, SourceRule};
use tokio::{net::UdpSocket, sync::mpsc, task::JoinSet};
use tokio_util::sync::CancellationToken;

use crate::{Rule, model::limits, runtime::Runtime, stun::message, validate::parse_host_port};

pub(crate) const TOTAL_SESSIONS: usize = 256;
const RULE_SESSIONS: usize = 128;
const DEFAULT_SESSIONS: usize = 32;
const MAX_DATAGRAM: usize = 65_535;

pub(crate) struct Forward {
    targets: Arc<[SocketAddr]>,
    sources: SourceRule,
    max_sessions: usize,
    idle: Duration,
}

pub(crate) fn target(value: &str, port: u16) -> Option<SocketAddr> {
    let (host, port) = parse_host_port(value, port)?;
    let ip: IpAddr = host.parse().ok()?;
    let ip = ip.to_canonical();
    (!ip.is_unspecified()
        && !ip.is_multicast()
        && !matches!(ip, IpAddr::V4(ip) if ip.is_broadcast()))
    .then_some(SocketAddr::new(ip, port))
}

impl Forward {
    pub(crate) fn from_rule(rule: &Rule, local: SocketAddr) -> Option<Self> {
        if rule.disable_forward || rule.target_addresses.is_empty() {
            return None;
        }
        let targets = rule
            .target_addresses
            .iter()
            .map(|value| target(value, rule.target_port))
            .collect::<Option<Vec<_>>>()?;
        if targets.iter().any(|target| {
            target.port() == local.port()
                && (local.ip().is_unspecified() || target.ip() == local.ip().to_canonical())
        }) {
            return None;
        }
        let sources = if rule.access.enable {
            SourceRule::compile(RawSourceRule {
                allow: (!rule.access.whitelist.is_empty()).then(|| rule.access.whitelist.clone()),
                deny: rule.access.blacklist.clone(),
            })
            .ok()?
        } else {
            SourceRule::default()
        };
        Some(Self {
            targets: targets.into(),
            sources,
            max_sessions: match rule.max_connections {
                0 => DEFAULT_SESSIONS,
                value => (value as usize).min(RULE_SESSIONS),
            },
            idle: Duration::from_secs(u64::from(rule.udp_session_timeout.clamp(1, 3600))),
        })
    }

    pub(crate) async fn run(
        self,
        socket: Arc<UdpSocket>,
        servers: &[SocketAddr],
        runtime: Arc<Runtime>,
        key: &str,
        control: mpsc::Sender<(Vec<u8>, SocketAddr)>,
        stop: &CancellationToken,
    ) {
        let mut tasks = JoinSet::new();
        let mut sessions = HashMap::<SocketAddr, (tokio::task::Id, mpsc::Sender<Vec<u8>>)>::new();
        let mut buffer = vec![0; MAX_DATAGRAM];
        loop {
            tokio::select! {
                biased;
                _ = stop.cancelled() => break,
                Some(result) = tasks.join_next_with_id(), if !tasks.is_empty() => {
                    match result {
                        Ok((_, peer)) => { sessions.remove(&peer); }
                        Err(error) => sessions.retain(|_, (id, _)| *id != error.id()),
                    }
                }
                received = socket.recv_from(&mut buffer) => {
                    let Ok((size, peer)) = received else { break };
                    let data = &buffer[..size];
                    if message::is_message(data) {
                        if size <= limits::MAX_MESSAGE_SIZE
                            && (servers.contains(&peer) || runtime.mapped_endpoint(key) == Some(peer))
                            && let Ok(slot) = control.try_reserve()
                        {
                            slot.send((data.to_vec(), peer));
                        }
                        continue;
                    }
                    if servers.contains(&peer) || !self.sources.permits(peer.ip())
                        || runtime.mapped_endpoint(key).is_none()
                    {
                        continue;
                    }
                    let can_start = sessions.len() < self.max_sessions;
                    let (_, queue) = match sessions.entry(peer) {
                        Entry::Occupied(entry) => entry.into_mut(),
                        Entry::Vacant(entry) if can_start => {
                            let Ok(budget) = runtime.udp_sessions.clone().try_acquire_owned() else { continue };
                            let (queue, packets) = mpsc::channel(2);
                            let socket = socket.clone();
                            let targets = self.targets.clone();
                            let idle = self.idle;
                            let runtime = runtime.clone();
                            let key = key.to_owned();
                            let task = tasks.spawn(async move {
                                let _budget = budget;
                                let _ = relay(&socket, peer, packets, &targets, idle, &runtime, &key).await;
                                peer
                            });
                            entry.insert((task.id(), queue))
                        }
                        Entry::Vacant(_) => continue,
                    };
                    if let Ok(slot) = queue.try_reserve() {
                        slot.send(data.to_vec());
                    }
                }
            }
        }
        tasks.shutdown().await;
    }
}

async fn relay(
    socket: &UdpSocket,
    peer: SocketAddr,
    mut packets: mpsc::Receiver<Vec<u8>>,
    targets: &[SocketAddr],
    idle: Duration,
    runtime: &Runtime,
    key: &str,
) -> std::io::Result<()> {
    let Some(first) = packets.recv().await else {
        return Ok(());
    };
    let upstream = 'targets: {
        for &target in targets {
            let bind = if target.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            if let Ok(candidate) = UdpSocket::bind(bind).await
                && candidate.connect(target).await.is_ok()
                && candidate.send(&first).await.is_ok()
            {
                break 'targets candidate;
            }
        }
        return Ok(());
    };
    runtime.record_connection(key);
    let mut reply = vec![0; MAX_DATAGRAM];
    loop {
        let keep = tokio::time::timeout(idle, async {
            tokio::select! {
                packet = packets.recv() => {
                    let Some(packet) = packet else { return Ok(false) };
                    upstream.send(&packet).await?;
                }
                result = upstream.recv(&mut reply) => {
                    let len = result?;
                    if runtime.mapped_endpoint(key).is_none() {
                        return Ok(false);
                    }
                    socket.send_to(&reply[..len], peer).await?;
                }
            }
            Ok::<_, std::io::Error>(true)
        })
        .await;
        match keep {
            Ok(Ok(true)) => {}
            Ok(Err(error)) => return Err(error),
            _ => return Ok(()),
        }
    }
}
