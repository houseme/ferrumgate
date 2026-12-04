//! The production lifecycle for scoped diagnostics.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Instant,
};

use anyhow::{Result, ensure};
use fg_config::{ConfigStore, Loaded};
use fg_core::settings::Settings as HostSettings;
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::Record,
};
use tokio::{net::UdpSocket, sync::watch, time::timeout};
use tokio_util::sync::{CancellationToken, DropGuard};

use crate::{
    CONFIG_NAME, Caps, FileConfig, JobError, JobRegistry, JobView, RecordKind,
    dns_lookup::{query_message, query_name, record_line},
    jobs::{JobFut, JobHandle},
    model::{LoopbackFamily, limits},
    ping,
    validate::{self, DenyEntry, ServerSpec},
};

const MAX_DNS_DATAGRAM: usize = 4096;

/// Prepared diagnostics module. Dropping the owner stops its managed jobs.
pub struct DnsDiagnostics {
    service: Arc<DnsService>,
    _owner: DropGuard,
}

/// Shared management operations for DNS and opt-in loopback diagnostics.
pub struct DnsService {
    resolver: Option<SocketAddr>,
    loopback_ping: bool,
    local_interfaces: bool,
    deny: Vec<DenyEntry>,
    registry: Arc<JobRegistry>,
    settings: watch::Receiver<Arc<HostSettings>>,
    stopping: CancellationToken,
}

/// Rejected managed diagnostic job admission.
pub enum DiagnosticStartError {
    Invalid,
    Denied,
    Restricted,
    Busy,
    Stopped,
    Unavailable,
}

impl DnsDiagnostics {
    /// Activates only for an existing nettools.json with a configured diagnostic.
    pub fn configured(
        store: &ConfigStore,
        settings: watch::Receiver<Arc<HostSettings>>,
    ) -> Result<Option<Self>> {
        let Loaded::Found(config) = store.load::<FileConfig>(CONFIG_NAME)? else {
            return Ok(None);
        };
        ensure!(
            config.settings.deny_list.len() <= limits::DENY_LIST_MAX
                && config
                    .settings
                    .deny_list
                    .iter()
                    .all(|entry| entry.trim().len() <= limits::TARGET_MAX_CHARS)
                && validate::validate(&config).is_empty(),
            "invalid nettools settings"
        );
        let config = validate::normalize(config);
        let resolver = match config.settings.dns_server.as_deref() {
            Some(server) => match validate::parse_server(server) {
                Ok(ServerSpec::Udp(addr)) => Some(addr),
                _ => anyhow::bail!("nettools settings.dnsServer requires a numeric UDP resolver"),
            },
            None if config.settings.loopback_ping || config.settings.local_interfaces => None,
            None => anyhow::bail!("nettools settings.dnsServer requires a numeric UDP resolver"),
        };
        if let Some(resolver) = resolver {
            ensure!(
                resolver.port() != 0
                    && !resolver.ip().is_unspecified()
                    && !resolver.ip().is_multicast()
                    && resolver.ip() != IpAddr::V4(Ipv4Addr::BROADCAST),
                "nettools settings.dnsServer requires a usable unicast address"
            );
        }
        let caps = Caps::from_settings(&config.settings);
        let stopping = CancellationToken::new();
        let service = Arc::new(DnsService {
            resolver,
            loopback_ping: config.settings.loopback_ping,
            local_interfaces: config.settings.local_interfaces,
            deny: validate::parse_deny_list(&config.settings.deny_list),
            registry: Arc::new(JobRegistry::new(caps)),
            settings,
            stopping: stopping.clone(),
        });
        Ok(Some(Self {
            service,
            _owner: stopping.drop_guard(),
        }))
    }

    /// Returns the management handle.
    pub fn service(&self) -> Arc<DnsService> {
        Arc::clone(&self.service)
    }
}

impl fg_core::module::Module for DnsDiagnostics {
    const ID: &'static str = "nettools";

    async fn run(self, mut drain: watch::Receiver<bool>) -> Result<()> {
        let _ = drain.wait_for(|draining| *draining).await;
        self.service.stopping.cancel();
        self.service.registry.cancel_all();
        Ok(())
    }
}

impl DnsService {
    /// Starts one DNS query at the configured resolver, subject to live egress policy.
    pub fn start(&self, name: &str, kind: RecordKind) -> Result<JobView, DiagnosticStartError> {
        self.check_admission()?;
        let resolver = self.resolver.ok_or(DiagnosticStartError::Unavailable)?;
        let name_text = name.trim();
        let mut name = query_name(name_text, kind).map_err(|_| DiagnosticStartError::Invalid)?;
        name.set_fqdn(true);
        let addresses = [resolver.ip(), name_text.parse().unwrap_or(resolver.ip())];
        if validate::deny_reason(name_text, &addresses, &self.deny).is_some() {
            return Err(DiagnosticStartError::Denied);
        }

        let question = Query::query(name, kind.record_type());
        self.start_job(
            "dns",
            &format!("dns {name_text} {}", kind.label()),
            move |handle| {
                Box::pin(async move {
                    let started = Instant::now();
                    let replies = timeout(limits::DNS_TIMEOUT, exchange(resolver, question))
                        .await
                        .map_err(|_| JobError::Message("DNS query timed out".into()))??;
                    handle.line(format!(
                        "DNS {} {:.1} ms",
                        kind.label(),
                        started.elapsed().as_secs_f64() * 1000.0
                    ));
                    for line in replies.iter().filter_map(record_line) {
                        handle.line(line);
                    }
                    handle.line(format!("{} records", replies.len()));
                    Ok(())
                })
            },
        )
    }

    /// Starts one unprivileged echo to the built-in loopback address of the requested family.
    pub fn start_loopback_ping(
        &self,
        family: LoopbackFamily,
    ) -> Result<JobView, DiagnosticStartError> {
        self.check_admission()?;
        if !self.loopback_ping {
            return Err(DiagnosticStartError::Unavailable);
        }
        let target = match family {
            LoopbackFamily::Ipv4 => IpAddr::V4(Ipv4Addr::LOCALHOST),
            LoopbackFamily::Ipv6 => IpAddr::V6(Ipv6Addr::LOCALHOST),
        };
        if validate::deny_reason(&target.to_string(), &[target], &self.deny).is_some() {
            return Err(DiagnosticStartError::Denied);
        }
        self.start_job("ping", &format!("ping {target}"), move |handle| {
            Box::pin(async move {
                let elapsed = ping::ping_loopback_once(target, limits::PING_TIMEOUT)
                    .await
                    .map_err(|error| JobError::Message(format!("loopback ping failed: {error}")))?;
                handle.line(format!("{target} {:.3} ms", elapsed.as_secs_f64() * 1000.0));
                Ok(())
            })
        })
    }

    /// Whether this instance has a DNS resolver configured.
    pub fn resolver_configured(&self) -> bool {
        self.resolver.is_some()
    }

    /// Whether this instance permits a fixed loopback echo.
    pub fn loopback_ping_enabled(&self) -> bool {
        self.loopback_ping
    }

    /// Whether this instance publishes the local interface inventory route.
    pub fn local_interfaces_enabled(&self) -> bool {
        self.local_interfaces
    }

    fn check_admission(&self) -> Result<(), DiagnosticStartError> {
        if self.stopping.is_cancelled() || self.settings.has_changed().is_err() {
            return Err(DiagnosticStartError::Stopped);
        }
        if self.settings.borrow().restrict_outbound {
            return Err(DiagnosticStartError::Restricted);
        }
        Ok(())
    }

    fn start_job(
        &self,
        kind: &str,
        name: &str,
        run: impl FnOnce(JobHandle) -> JobFut + Send + 'static,
    ) -> Result<JobView, DiagnosticStartError> {
        let mut settings = self.settings.clone();
        let stopping = self.stopping.clone();
        let id = self
            .registry
            .spawn(kind, name, move |handle| {
                Box::pin(async move {
                    let token = handle.token().clone();
                    tokio::select! {
                        biased;
                        _ = stopping.cancelled() => {
                            token.cancel();
                            Ok(())
                        }
                        _ = settings.wait_for(|snapshot| snapshot.restrict_outbound) => {
                            token.cancel();
                            Ok(())
                        }
                        result = run(handle) => result,
                    }
                })
            })
            .map_err(|_| DiagnosticStartError::Busy)?;
        self.registry.get(&id).ok_or(DiagnosticStartError::Stopped)
    }

    /// Returns recent diagnostic jobs.
    pub fn list(&self) -> Vec<JobView> {
        self.registry.list()
    }

    /// Reads one diagnostic job.
    pub fn get(&self, id: &str) -> Option<JobView> {
        self.registry.get(id)
    }

    /// Cancels a running job or dismisses a finished one.
    pub fn cancel(&self, id: &str) -> bool {
        self.registry.cancel(id)
    }

    /// Reports the limits enforced by this instance.
    pub fn caps(&self) -> Caps {
        self.registry.caps()
    }
}

async fn exchange(resolver: SocketAddr, question: Query) -> Result<Vec<Record>, String> {
    let bind_address = if resolver.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind_address)
        .await
        .map_err(|_| "could not open DNS socket")?;
    socket
        .connect(resolver)
        .await
        .map_err(|_| "could not select configured DNS resolver")?;
    let mut random = [0; 2];
    getrandom::fill(&mut random).map_err(|_| "could not generate DNS query ID")?;
    let id = u16::from_ne_bytes(random);
    let wire = query_message(id, question.clone())
        .to_vec()
        .map_err(|_| "could not encode DNS query")?;
    socket
        .send(&wire)
        .await
        .map_err(|_| "could not send DNS query")?;
    let mut buffer = [0; MAX_DNS_DATAGRAM + 1];
    let count = socket
        .recv(&mut buffer)
        .await
        .map_err(|_| "could not receive DNS reply")?;
    if count > MAX_DNS_DATAGRAM {
        return Err("DNS reply exceeded packet limit".into());
    }
    let reply = Message::from_vec(&buffer[..count]).map_err(|_| "invalid DNS reply")?;
    if reply.metadata.id != id
        || reply.metadata.message_type != MessageType::Response
        || reply.metadata.op_code != OpCode::Query
        || reply.metadata.truncation
        || reply.queries.as_slice() != [question]
    {
        return Err("DNS reply did not match the query or was truncated".into());
    }
    match reply.metadata.response_code {
        ResponseCode::NoError => Ok(reply.answers),
        ResponseCode::NXDomain => Ok(Vec::new()),
        code => Err(format!("DNS resolver returned {code}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::JobStatus;
    use std::time::Duration;

    #[test]
    fn loopback_ping_requires_opt_in_and_observes_live_policy() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        let (settings, watch) = watch::channel(Arc::new(HostSettings::default()));
        store.save(
            CONFIG_NAME,
            &serde_json::json!({"settings": {"dnsServer": "127.0.0.1:53"}}),
        )?;
        let module = DnsDiagnostics::configured(&store, watch.clone())?.expect("configured DNS");
        assert!(matches!(
            module.service().start_loopback_ping(LoopbackFamily::Ipv6),
            Err(DiagnosticStartError::Unavailable)
        ));
        drop(module);

        store.save(
            CONFIG_NAME,
            &serde_json::json!({
                "settings": {"loopbackPing": true, "denyList": ["127.0.0.0/8", "::1/128"]}
            }),
        )?;
        let module = DnsDiagnostics::configured(&store, watch)?.expect("configured loopback test");
        let service = module.service();
        assert!(matches!(
            service.start("fixture.example.test", RecordKind::A),
            Err(DiagnosticStartError::Unavailable)
        ));
        assert!(matches!(
            service.start_loopback_ping(LoopbackFamily::Ipv4),
            Err(DiagnosticStartError::Denied)
        ));
        assert!(matches!(
            service.start_loopback_ping(LoopbackFamily::Ipv6),
            Err(DiagnosticStartError::Denied)
        ));
        settings.send_modify(|snapshot| Arc::make_mut(snapshot).restrict_outbound = true);
        assert!(matches!(
            service.start_loopback_ping(LoopbackFamily::Ipv6),
            Err(DiagnosticStartError::Restricted)
        ));
        drop(module);
        assert!(matches!(
            service.start_loopback_ping(LoopbackFamily::Ipv6),
            Err(DiagnosticStartError::Stopped)
        ));
        Ok(())
    }

    #[tokio::test]
    async fn pending_query_cancels_when_outbound_policy_tightens() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        let resolver = UdpSocket::bind("127.0.0.1:0").await?;
        store.save(
            CONFIG_NAME,
            &serde_json::json!({"settings": {"dnsServer": resolver.local_addr()?.to_string()}}),
        )?;
        let (settings, watch) = watch::channel(Arc::new(HostSettings::default()));
        let module = DnsDiagnostics::configured(&store, watch)?.expect("configured DNS module");
        let service = module.service();
        let job = service
            .start("fixture.example.test", RecordKind::A)
            .ok()
            .expect("allowed query");
        let mut packet = [0; 512];
        timeout(Duration::from_secs(2), resolver.recv(&mut packet)).await??;
        settings.send_modify(|snapshot| Arc::make_mut(snapshot).restrict_outbound = true);

        timeout(Duration::from_secs(2), async {
            loop {
                if let Some(view) = service.get(&job.id)
                    && view.status != JobStatus::Running
                {
                    assert_eq!(view.status, JobStatus::Cancelled);
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await?;
        assert!(matches!(
            service.start("fixture.example.test", RecordKind::A),
            Err(DiagnosticStartError::Restricted)
        ));
        drop(module);
        assert!(matches!(
            service.start("fixture.example.test", RecordKind::A),
            Err(DiagnosticStartError::Stopped)
        ));
        Ok(())
    }
}
