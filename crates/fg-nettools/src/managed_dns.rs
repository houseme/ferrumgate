//! The production DNS-only diagnostics lifecycle and query limits.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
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
    model::limits,
    validate::{self, DenyEntry, ServerSpec},
};

const MAX_DNS_DATAGRAM: usize = 4096;

/// Prepared diagnostics module. Dropping the owner stops its managed jobs.
pub struct DnsDiagnostics {
    service: Arc<DnsService>,
    _owner: DropGuard,
}

/// Shared management operations for single-server DNS diagnostics.
pub struct DnsService {
    resolver: SocketAddr,
    deny: Vec<DenyEntry>,
    registry: Arc<JobRegistry>,
    settings: watch::Receiver<Arc<HostSettings>>,
    stopping: CancellationToken,
}

/// Rejected DNS job admission.
pub enum DnsStartError {
    Invalid,
    Denied,
    Restricted,
    Busy,
    Stopped,
}

impl DnsDiagnostics {
    /// Activates only for an existing nettools.json with a configured UDP resolver.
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
        let resolver = match config
            .settings
            .dns_server
            .as_deref()
            .map(validate::parse_server)
        {
            Some(Ok(ServerSpec::Udp(addr))) => addr,
            _ => anyhow::bail!("nettools settings.dnsServer requires a numeric UDP resolver"),
        };
        ensure!(
            resolver.port() != 0
                && !resolver.ip().is_unspecified()
                && !resolver.ip().is_multicast()
                && resolver.ip() != IpAddr::V4(Ipv4Addr::BROADCAST),
            "nettools settings.dnsServer requires a usable unicast address"
        );
        let caps = Caps::from_settings(&config.settings);
        let stopping = CancellationToken::new();
        let service = Arc::new(DnsService {
            resolver,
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
    pub fn start(&self, name: &str, kind: RecordKind) -> Result<JobView, DnsStartError> {
        if self.stopping.is_cancelled() || self.settings.has_changed().is_err() {
            return Err(DnsStartError::Stopped);
        }
        if self.settings.borrow().restrict_outbound {
            return Err(DnsStartError::Restricted);
        }
        let name_text = name.trim();
        let mut name = query_name(name_text, kind).map_err(|_| DnsStartError::Invalid)?;
        name.set_fqdn(true);
        let addresses = [
            self.resolver.ip(),
            name_text.parse().unwrap_or(self.resolver.ip()),
        ];
        if validate::deny_reason(name_text, &addresses, &self.deny).is_some() {
            return Err(DnsStartError::Denied);
        }

        let resolver = self.resolver;
        let mut settings = self.settings.clone();
        let stopping = self.stopping.clone();
        let question = Query::query(name, kind.record_type());
        let id = self
            .registry
            .spawn("dns", &format!("dns {name_text} {}", kind.label()), move |handle| {
                Box::pin(async move {
                    let started = Instant::now();
                    let replies = tokio::select! {
                        biased;
                        _ = stopping.cancelled() => {
                            handle.token().cancel();
                            return Ok(());
                        }
                        _ = settings.wait_for(|snapshot| snapshot.restrict_outbound) => {
                            handle.token().cancel();
                            return Ok(());
                        }
                        result = timeout(limits::DNS_TIMEOUT, exchange(resolver, question)) => {
                            result.map_err(|_| JobError::Message("DNS query timed out".into()))??
                        }
                    };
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
            })
            .map_err(|_| DnsStartError::Busy)?;
        self.registry.get(&id).ok_or(DnsStartError::Stopped)
    }

    /// Returns recent DNS jobs.
    pub fn list(&self) -> Vec<JobView> {
        self.registry.list()
    }

    /// Reads one DNS job.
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
                if let Some(view) = service.get(&job.id) {
                    if view.status != JobStatus::Running {
                        assert_eq!(view.status, JobStatus::Cancelled);
                        break;
                    }
                }
                tokio::task::yield_now().await;
            }
        })
        .await?;
        assert!(matches!(
            service.start("fixture.example.test", RecordKind::A),
            Err(DnsStartError::Restricted)
        ));
        drop(module);
        assert!(matches!(
            service.start("fixture.example.test", RecordKind::A),
            Err(DnsStartError::Stopped)
        ));
        Ok(())
    }
}
