//! Pure-Rust minimal MQTT 3.1.1 client over TLS for Bemfa Cloud voice control.
//!
//! Connects to `bemfa.com:9503` using `bemfa.uid` as the MQTT `client_id`
//! (no username/password), verifies the server TLS certificate against
//! `webpki-roots`, sends PINGREQ at half keep-alive (30s) with 1.5× (90s)
//! liveness deadline, reconnects with 5s..=300s exponential backoff, ignores
//! post-subscribe replayed messages during `replay_grace`, debounces commands
//! per device for 10s, maps `"on"` -> wake and `"off"` -> shutdown, and
//! publishes the resulting state back to the topic.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

use crate::magic::BoxFuture;
use crate::model::{BemfaStatus, FileConfig, limits};

/// Minimal MQTT 3.1.1 packet codec (zero unsafe, bounded remaining length).
pub mod mqtt {
    use super::*;

    /// Maximum accepted incoming MQTT packet payload (64 KiB).
    pub const MAX_PACKET_LEN: usize = 64 * 1024;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Packet {
        Connect {
            client_id: String,
            keep_alive: u16,
            clean_session: bool,
        },
        ConnAck {
            session_present: bool,
            return_code: u8,
        },
        Publish {
            dup: bool,
            qos: u8,
            retain: bool,
            topic: String,
            packet_id: Option<u16>,
            payload: Vec<u8>,
        },
        PubAck {
            packet_id: u16,
        },
        Subscribe {
            packet_id: u16,
            topics: Vec<(String, u8)>,
        },
        SubAck {
            packet_id: u16,
            return_codes: Vec<u8>,
        },
        PingReq,
        PingResp,
        Disconnect,
    }

    pub fn encode_remaining_len(mut len: usize, out: &mut Vec<u8>) -> io::Result<()> {
        if len > 268_435_455 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "MQTT remaining length overflow",
            ));
        }
        loop {
            let mut byte = (len % 128) as u8;
            len /= 128;
            if len > 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if len == 0 {
                break;
            }
        }
        Ok(())
    }

    fn push_str(buf: &mut Vec<u8>, s: &str) -> io::Result<()> {
        let bytes = s.as_bytes();
        let len: u16 = bytes
            .len()
            .try_into()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "MQTT string too long"))?;
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(bytes);
        Ok(())
    }

    fn read_str(data: &[u8], cursor: &mut usize) -> io::Result<String> {
        if *cursor + 2 > data.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated MQTT string length",
            ));
        }
        let len = u16::from_be_bytes([data[*cursor], data[*cursor + 1]]) as usize;
        *cursor += 2;
        if *cursor + len > data.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated MQTT string body",
            ));
        }
        let s = std::str::from_utf8(&data[*cursor..*cursor + len])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("invalid UTF-8: {e}")))?
            .to_string();
        *cursor += len;
        Ok(s)
    }

    /// Encode a single MQTT 3.1.1 packet into bytes.
    pub fn encode_packet(packet: &Packet) -> io::Result<Vec<u8>> {
        let mut body = Vec::new();
        let header_byte: u8 = match packet {
            Packet::Connect {
                client_id,
                keep_alive,
                clean_session,
            } => {
                // Protocol Name "MQTT", Protocol Level 4 (3.1.1)
                push_str(&mut body, "MQTT")?;
                body.push(0x04);
                let flags = if *clean_session { 0x02 } else { 0x00 };
                body.push(flags);
                body.extend_from_slice(&keep_alive.to_be_bytes());
                push_str(&mut body, client_id)?;
                0x10
            }
            Packet::ConnAck {
                session_present,
                return_code,
            } => {
                body.push(u8::from(*session_present));
                body.push(*return_code);
                0x20
            }
            Packet::Publish {
                dup,
                qos,
                retain,
                topic,
                packet_id,
                payload,
            } => {
                if *qos > 1 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "only QoS 0 and 1 are supported",
                    ));
                }
                push_str(&mut body, topic)?;
                if *qos > 0 {
                    let pid = packet_id.ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "packet_id required for QoS > 0",
                        )
                    })?;
                    body.extend_from_slice(&pid.to_be_bytes());
                }
                body.extend_from_slice(payload);
                0x30 | (u8::from(*dup) << 3) | ((*qos & 0x03) << 1) | u8::from(*retain)
            }
            Packet::PubAck { packet_id } => {
                body.extend_from_slice(&packet_id.to_be_bytes());
                0x40
            }
            Packet::Subscribe { packet_id, topics } => {
                body.extend_from_slice(&packet_id.to_be_bytes());
                for (topic, qos) in topics {
                    push_str(&mut body, topic)?;
                    body.push(*qos & 0x03);
                }
                0x82
            }
            Packet::SubAck {
                packet_id,
                return_codes,
            } => {
                body.extend_from_slice(&packet_id.to_be_bytes());
                body.extend_from_slice(return_codes);
                0x90
            }
            Packet::PingReq => 0xC0,
            Packet::PingResp => 0xD0,
            Packet::Disconnect => 0xE0,
        };

        let mut out = Vec::with_capacity(1 + 4 + body.len());
        out.push(header_byte);
        encode_remaining_len(body.len(), &mut out)?;
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Write an MQTT 3.1.1 packet and flush the stream.
    pub async fn write_packet<W: AsyncWrite + Unpin>(
        writer: &mut W,
        packet: &Packet,
    ) -> io::Result<()> {
        let bytes = encode_packet(packet)?;
        writer.write_all(&bytes).await?;
        writer.flush().await
    }

    /// Read and decode a single MQTT 3.1.1 packet from `reader`.
    pub async fn read_packet<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Packet> {
        let header = reader.read_u8().await?;
        let mut multiplier: usize = 1;
        let mut remaining_len: usize = 0;
        let mut count = 0usize;

        loop {
            let encoded = reader.read_u8().await?;
            remaining_len = remaining_len
                .checked_add(((encoded & 0x7F) as usize).saturating_mul(multiplier))
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "MQTT remaining length overflow")
                })?;
            if remaining_len > MAX_PACKET_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("MQTT packet exceeds maximum size of {MAX_PACKET_LEN} bytes"),
                ));
            }
            if (encoded & 0x80) == 0 {
                break;
            }
            count += 1;
            if count >= 4 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "malformed MQTT remaining length",
                ));
            }
            multiplier *= 128;
        }

        let mut buf = vec![0u8; remaining_len];
        if remaining_len > 0 {
            reader.read_exact(&mut buf).await?;
        }

        let pkt_type = header >> 4;
        let flags = header & 0x0F;

        match pkt_type {
            1 => {
                // CONNECT (useful for in-process fake broker tests)
                let mut cur = 0;
                let proto = read_str(&buf, &mut cur)?;
                if proto != "MQTT" {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected protocol name: {proto}"),
                    ));
                }
                if cur + 4 > buf.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated CONNECT header",
                    ));
                }
                let level = buf[cur];
                let connect_flags = buf[cur + 1];
                let keep_alive = u16::from_be_bytes([buf[cur + 2], buf[cur + 3]]);
                cur += 4;
                if level != 4 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unsupported MQTT protocol level: {level}"),
                    ));
                }
                let client_id = read_str(&buf, &mut cur)?;
                Ok(Packet::Connect {
                    client_id,
                    keep_alive,
                    clean_session: (connect_flags & 0x02) != 0,
                })
            }
            2 => {
                if buf.len() != 2 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid CONNACK length",
                    ));
                }
                Ok(Packet::ConnAck {
                    session_present: (buf[0] & 0x01) != 0,
                    return_code: buf[1],
                })
            }
            3 => {
                let dup = (flags & 0x08) != 0;
                let qos = (flags & 0x06) >> 1;
                let retain = (flags & 0x01) != 0;
                let mut cur = 0;
                let topic = read_str(&buf, &mut cur)?;
                let packet_id = if qos > 0 {
                    if cur + 2 > buf.len() {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated PUBLISH packet_id",
                        ));
                    }
                    let pid = u16::from_be_bytes([buf[cur], buf[cur + 1]]);
                    cur += 2;
                    Some(pid)
                } else {
                    None
                };
                let payload = buf[cur..].to_vec();
                Ok(Packet::Publish {
                    dup,
                    qos,
                    retain,
                    topic,
                    packet_id,
                    payload,
                })
            }
            4 => {
                if buf.len() != 2 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid PUBACK length",
                    ));
                }
                Ok(Packet::PubAck {
                    packet_id: u16::from_be_bytes([buf[0], buf[1]]),
                })
            }
            8 => {
                if buf.len() < 2 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated SUBSCRIBE",
                    ));
                }
                let packet_id = u16::from_be_bytes([buf[0], buf[1]]);
                let mut cur = 2;
                let mut topics = Vec::new();
                while cur < buf.len() {
                    let topic = read_str(&buf, &mut cur)?;
                    if cur >= buf.len() {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "missing SUBSCRIBE QoS byte",
                        ));
                    }
                    let qos = buf[cur];
                    cur += 1;
                    topics.push((topic, qos));
                }
                Ok(Packet::Subscribe { packet_id, topics })
            }
            9 => {
                if buf.len() < 2 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated SUBACK",
                    ));
                }
                let packet_id = u16::from_be_bytes([buf[0], buf[1]]);
                let return_codes = buf[2..].to_vec();
                Ok(Packet::SubAck {
                    packet_id,
                    return_codes,
                })
            }
            12 => Ok(Packet::PingReq),
            13 => Ok(Packet::PingResp),
            14 => Ok(Packet::Disconnect),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported MQTT packet type: {other}"),
            )),
        }
    }
}

/// Command decoded from a Bemfa topic message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BemfaAction {
    Wake,
    Shutdown,
}

impl BemfaAction {
    pub const fn state_payload(self) -> &'static [u8] {
        match self {
            Self::Wake => b"on",
            Self::Shutdown => b"off",
        }
    }
}

/// Callback invoked when Bemfa receives a valid `"on"` or `"off"` message for a device.
pub trait BemfaCommandHandler: Send + Sync {
    fn handle(&self, device_key: String, action: BemfaAction) -> BoxFuture<'static, Result<()>>;
}

/// Runtime timing & endpoint configuration for the Bemfa MQTT client.
#[derive(Debug, Clone)]
pub struct BemfaClientConfig {
    pub host: String,
    pub port: u16,
    pub keepalive: Duration,
    pub connect_timeout: Duration,
    pub reconnect_min: Duration,
    pub reconnect_max: Duration,
    pub debounce: Duration,
    pub replay_grace: Duration,
}

impl Default for BemfaClientConfig {
    fn default() -> Self {
        Self {
            host: limits::BEMFA_HOST.to_string(),
            port: limits::BEMFA_PORT,
            keepalive: limits::BEMFA_KEEPALIVE,
            connect_timeout: Duration::from_secs(15),
            reconnect_min: limits::BEMFA_RECONNECT_MIN,
            reconnect_max: limits::BEMFA_RECONNECT_MAX,
            debounce: limits::BEMFA_DEBOUNCE,
            replay_grace: limits::BEMFA_REPLAY_GRACE,
        }
    }
}

/// Compute the next exponential reconnect backoff (5s -> 10s -> ... -> 300s).
pub fn next_reconnect_backoff(current: Duration, min: Duration, max: Duration) -> Duration {
    if current < min {
        return min;
    }
    let doubled = current.saturating_mul(2);
    if doubled > max { max } else { doubled }
}

/// Build the default TLS client config verifying server certificates against `webpki-roots`.
pub fn build_default_tls_config() -> Result<Arc<rustls::ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("configure TLS protocol versions")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Perform a TLS client handshake over any async stream and verify the server certificate.
pub async fn handshake_tls_stream<S>(
    host: &str,
    stream: S,
    tls_config: Arc<rustls::ClientConfig>,
    connect_timeout: Duration,
) -> Result<tokio_rustls::client::TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|e| anyhow!("invalid TLS server name '{host}': {e}"))?;
    let connector = TlsConnector::from(tls_config);
    let tls = tokio::time::timeout(connect_timeout, connector.connect(server_name, stream))
        .await
        .context("TLS handshake timeout")?
        .context("TLS handshake failed")?;
    Ok(tls)
}

/// Connect over TCP + TLS to `(host, port)` and verify the server certificate.
pub async fn connect_tls(
    host: &str,
    port: u16,
    tls_config: Arc<rustls::ClientConfig>,
    connect_timeout: Duration,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let tcp = tokio::time::timeout(connect_timeout, TcpStream::connect((host, port)))
        .await
        .context("TCP connect timeout")?
        .context("TCP connect failed")?;
    handshake_tls_stream(host, tcp, tls_config, connect_timeout).await
}

/// Run a single MQTT 3.1.1 session over any async stream (TLS or in-memory `duplex`).
pub async fn run_session<S>(
    mut stream: S,
    uid: &str,
    topic_to_device: BTreeMap<String, String>,
    handler: Arc<dyn BemfaCommandHandler>,
    config: &BemfaClientConfig,
    status: Option<Arc<RwLock<BemfaStatus>>>,
    cancel: CancellationToken,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let keep_alive_secs = config.keepalive.as_secs().clamp(1, u16::MAX as u64) as u16;

    // 1. Send CONNECT with `uid` as client_id, no username/password.
    mqtt::write_packet(
        &mut stream,
        &mqtt::Packet::Connect {
            client_id: uid.to_string(),
            keep_alive: keep_alive_secs,
            clean_session: true,
        },
    )
    .await
    .context("write MQTT CONNECT")?;

    // 2. Expect CONNACK.
    let connack = tokio::time::timeout(config.connect_timeout, mqtt::read_packet(&mut stream))
        .await
        .context("timed out waiting for MQTT CONNACK")?
        .context("read MQTT CONNACK")?;

    match connack {
        mqtt::Packet::ConnAck { return_code: 0, .. } => {}
        mqtt::Packet::ConnAck { return_code, .. } => {
            return Err(anyhow!(
                "MQTT broker rejected connection (CONNACK code {return_code})"
            ));
        }
        other => {
            return Err(anyhow!(
                "expected MQTT CONNACK, received unexpected packet: {other:?}"
            ));
        }
    }

    // 3. Subscribe to all configured device topics.
    let subscribed_topics: Vec<String> = topic_to_device.keys().cloned().collect();
    if !subscribed_topics.is_empty() {
        let sub_list: Vec<(String, u8)> =
            subscribed_topics.iter().map(|t| (t.clone(), 1)).collect();
        mqtt::write_packet(
            &mut stream,
            &mqtt::Packet::Subscribe {
                packet_id: 1,
                topics: sub_list,
            },
        )
        .await
        .context("write MQTT SUBSCRIBE")?;

        let suback = tokio::time::timeout(config.connect_timeout, mqtt::read_packet(&mut stream))
            .await
            .context("timed out waiting for MQTT SUBACK")?
            .context("read MQTT SUBACK")?;

        match suback {
            mqtt::Packet::SubAck {
                packet_id: 1,
                return_codes,
            } => {
                if return_codes.contains(&0x80) {
                    return Err(anyhow!("MQTT broker rejected one or more subscriptions"));
                }
            }
            other => {
                return Err(anyhow!(
                    "expected MQTT SUBACK, received unexpected packet: {other:?}"
                ));
            }
        }
    }

    let subscribed_at = Instant::now();
    if let Some(ref st) = status
        && let Ok(mut guard) = st.write()
    {
        guard.connected = true;
        guard.last_error = None;
        guard.subscribed_topics = subscribed_topics.clone();
    }

    // Keep-alive: ping at 0.5× keepalive; disconnect if silent for 1.5× keepalive.
    let ping_interval = (config.keepalive / 2).max(Duration::from_millis(50));
    let dead_after = config
        .keepalive
        .saturating_add(config.keepalive / 2)
        .max(Duration::from_millis(150));

    let mut last_rx = Instant::now();
    let mut next_ping = Instant::now() + ping_interval;
    let mut last_triggered: HashMap<String, Instant> = HashMap::new();

    loop {
        let dead_deadline = last_rx + dead_after;
        let ping_sleep = tokio::time::sleep_until(next_ping);
        let dead_sleep = tokio::time::sleep_until(dead_deadline);
        tokio::pin!(ping_sleep);
        tokio::pin!(dead_sleep);

        tokio::select! {
            _ = cancel.cancelled() => {
                let _ = mqtt::write_packet(&mut stream, &mqtt::Packet::Disconnect).await;
                return Ok(());
            }
            _ = &mut dead_sleep => {
                return Err(anyhow!("Bemfa MQTT keepalive timeout (no data received)"));
            }
            _ = &mut ping_sleep => {
                mqtt::write_packet(&mut stream, &mqtt::Packet::PingReq)
                    .await
                    .context("write MQTT PINGREQ")?;
                next_ping = Instant::now() + ping_interval;
            }
            pkt_res = mqtt::read_packet(&mut stream) => {
                let pkt = pkt_res.context("read MQTT packet")?;
                last_rx = Instant::now();
                next_ping = Instant::now() + ping_interval;

                match pkt {
                    mqtt::Packet::PingResp => {}
                    mqtt::Packet::PingReq => {
                        mqtt::write_packet(&mut stream, &mqtt::Packet::PingResp)
                            .await
                            .context("write MQTT PINGRESP")?;
                    }
                    mqtt::Packet::Disconnect => {
                        return Err(anyhow!("MQTT broker closed connection"));
                    }
                    mqtt::Packet::Publish {
                        qos,
                        topic,
                        packet_id,
                        payload,
                        ..
                    } => {
                        if qos == 1
                            && let Some(pid) = packet_id {
                                mqtt::write_packet(&mut stream, &mqtt::Packet::PubAck { packet_id: pid })
                                    .await
                                    .context("write MQTT PUBACK")?;
                            }

                        // Ignore broker-replayed / retained messages during post-subscribe grace.
                        if subscribed_at.elapsed() < config.replay_grace {
                            tracing::debug!(topic = %topic, "ignoring Bemfa message within replay grace window");
                            continue;
                        }

                        let Some(device_key) = topic_to_device.get(&topic).cloned() else {
                            continue;
                        };

                        let cmd = String::from_utf8_lossy(&payload).trim().to_ascii_lowercase();
                        let action = match cmd.as_str() {
                            "on" => BemfaAction::Wake,
                            "off" => BemfaAction::Shutdown,
                            _ => continue,
                        };

                        let now = Instant::now();
                        if let Some(&prev) = last_triggered.get(&device_key)
                            && now.duration_since(prev) < config.debounce {
                                tracing::debug!(
                                    device = %device_key,
                                    topic = %topic,
                                    "debounced duplicate Bemfa command"
                                );
                                continue;
                            }
                        last_triggered.insert(device_key.clone(), now);

                        match handler.handle(device_key.clone(), action).await {
                            Ok(()) => {
                                // Publish resulting state back to Bemfa.
                                mqtt::write_packet(
                                    &mut stream,
                                    &mqtt::Packet::Publish {
                                        dup: false,
                                        qos: 0,
                                        retain: false,
                                        topic: topic.clone(),
                                        packet_id: None,
                                        payload: action.state_payload().to_vec(),
                                    },
                                )
                                .await
                                .context("publish Bemfa state update")?;
                            }
                            Err(err) => {
                                tracing::warn!(
                                    device = %device_key,
                                    topic = %topic,
                                    error = %err,
                                    "Bemfa command execution failed"
                                );
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

/// Background runner managing Bemfa MQTT lifecycle, config reloads, and backoff reconnects.
pub struct BemfaRunner {
    config: BemfaClientConfig,
    tls_config: Arc<rustls::ClientConfig>,
    status: Arc<RwLock<BemfaStatus>>,
}

impl BemfaRunner {
    pub fn new(config: BemfaClientConfig) -> Result<Self> {
        let tls_config = build_default_tls_config()?;
        Ok(Self::with_tls_config(config, tls_config))
    }

    pub fn with_tls_config(
        config: BemfaClientConfig,
        tls_config: Arc<rustls::ClientConfig>,
    ) -> Self {
        Self {
            config,
            tls_config,
            status: Arc::new(RwLock::new(BemfaStatus::default())),
        }
    }

    pub fn with_status_handle(mut self, status: Arc<RwLock<BemfaStatus>>) -> Self {
        self.status = status;
        self
    }

    pub fn status_handle(&self) -> Arc<RwLock<BemfaStatus>> {
        Arc::clone(&self.status)
    }

    pub fn status(&self) -> BemfaStatus {
        self.status.read().map(|g| g.clone()).unwrap_or_default()
    }

    /// Run until `drain` becomes `true`, reconnecting automatically on failures and
    /// restarting cleanly whenever `cfg_rx` publishes a new `FileConfig`.
    pub async fn run(
        self,
        mut cfg_rx: watch::Receiver<FileConfig>,
        handler: Arc<dyn BemfaCommandHandler>,
        mut drain: watch::Receiver<bool>,
    ) {
        let mut backoff = self.config.reconnect_min;

        loop {
            if *drain.borrow() {
                self.set_disconnected(false, None);
                return;
            }

            let cfg = cfg_rx.borrow_and_update().clone();
            let active = cfg.settings.enable
                && cfg.settings.bemfa.enable
                && !cfg.settings.bemfa.uid.trim().is_empty();

            if !active {
                self.set_disconnected(false, None);
                backoff = self.config.reconnect_min;
                tokio::select! {
                    changed = cfg_rx.changed() => {
                        if changed.is_err() {
                            return;
                        }
                    }
                    changed = drain.changed() => {
                        if changed.is_err() || *drain.borrow() {
                            return;
                        }
                    }
                }
                continue;
            }

            let topics = extract_topic_map(&cfg);
            let uid = cfg.settings.bemfa.uid.clone();

            {
                if let Ok(mut guard) = self.status.write() {
                    guard.enabled = true;
                    guard.connected = false;
                    guard.subscribed_topics = topics.keys().cloned().collect();
                }
            }

            let session_cancel = CancellationToken::new();
            let session_cancel_clone = session_cancel.clone();
            let tls_cfg = Arc::clone(&self.tls_config);
            let client_cfg = self.config.clone();
            let status_handle = Arc::clone(&self.status);
            let handler_clone = Arc::clone(&handler);

            let session_fut = async move {
                let stream = connect_tls(
                    &client_cfg.host,
                    client_cfg.port,
                    tls_cfg,
                    client_cfg.connect_timeout,
                )
                .await?;
                run_session(
                    stream,
                    &uid,
                    topics,
                    handler_clone,
                    &client_cfg,
                    Some(status_handle),
                    session_cancel_clone,
                )
                .await
            };
            tokio::pin!(session_fut);

            let mut reload_requested = false;
            let session_res: Result<()> = loop {
                tokio::select! {
                    res = &mut session_fut => break res,
                    changed = cfg_rx.changed() => {
                        if changed.is_err() {
                            session_cancel.cancel();
                            let _ = session_fut.await;
                            return;
                        }
                        reload_requested = true;
                        session_cancel.cancel();
                        break session_fut.await;
                    }
                    changed = drain.changed() => {
                        if changed.is_err() || *drain.borrow() {
                            session_cancel.cancel();
                            let _ = session_fut.await;
                            self.set_disconnected(false, None);
                            return;
                        }
                    }
                }
            };

            if reload_requested {
                self.set_disconnected(true, None);
                backoff = self.config.reconnect_min;
                continue;
            }

            match session_res {
                Ok(()) => {
                    self.set_disconnected(true, None);
                    backoff = self.config.reconnect_min;
                }
                Err(err) => {
                    // Never log the Bemfa UID!
                    let msg = err.to_string();
                    tracing::warn!(error = %msg, backoff_secs = backoff.as_secs(), "Bemfa MQTT disconnected");
                    self.set_disconnected(true, Some(msg));

                    let sleep = tokio::time::sleep(backoff);
                    tokio::pin!(sleep);
                    tokio::select! {
                        _ = &mut sleep => {
                            backoff = next_reconnect_backoff(
                                backoff,
                                self.config.reconnect_min,
                                self.config.reconnect_max,
                            );
                        }
                        changed = cfg_rx.changed() => {
                            if changed.is_err() {
                                return;
                            }
                            backoff = self.config.reconnect_min;
                        }
                        changed = drain.changed() => {
                            if changed.is_err() || *drain.borrow() {
                                return;
                            }
                        }
                    }
                }
            }
        }
    }

    fn set_disconnected(&self, enabled: bool, err: Option<String>) {
        if let Ok(mut guard) = self.status.write() {
            guard.enabled = enabled;
            guard.connected = false;
            guard.last_error = err;
            if !enabled {
                guard.subscribed_topics.clear();
            }
        }
    }
}

/// Extract `bemfaTopic -> device.key` mapping from `FileConfig`.
pub fn extract_topic_map(cfg: &FileConfig) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for dev in &cfg.devices {
        let topic = dev.bemfa_topic.trim();
        if !topic.is_empty() && !dev.key.is_empty() {
            map.insert(topic.to_string(), dev.key.clone());
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct RecordingHandler {
        events: Mutex<Vec<(String, BemfaAction)>>,
    }

    impl BemfaCommandHandler for RecordingHandler {
        fn handle(
            &self,
            device_key: String,
            action: BemfaAction,
        ) -> BoxFuture<'static, Result<()>> {
            self.events.lock().unwrap().push((device_key, action));
            Box::pin(async { Ok(()) })
        }
    }

    #[test]
    fn bemfa_reconnect_backoff_5s_to_5min() {
        let min = limits::BEMFA_RECONNECT_MIN;
        let max = limits::BEMFA_RECONNECT_MAX;
        assert_eq!(min, Duration::from_secs(5));
        assert_eq!(max, Duration::from_secs(300));

        let mut d = min;
        let expected = [10, 20, 40, 80, 160, 300, 300];
        for secs in expected {
            d = next_reconnect_backoff(d, min, max);
            assert_eq!(d, Duration::from_secs(secs));
        }
    }

    #[tokio::test]
    async fn bemfa_packet_roundtrip() {
        let (mut a, mut b) = tokio::io::duplex(4096);
        let packets = vec![
            mqtt::Packet::Connect {
                client_id: "uid-secret-123".into(),
                keep_alive: 60,
                clean_session: true,
            },
            mqtt::Packet::ConnAck {
                session_present: false,
                return_code: 0,
            },
            mqtt::Packet::Subscribe {
                packet_id: 1,
                topics: vec![("pc001".into(), 0), ("nas006".into(), 0)],
            },
            mqtt::Packet::SubAck {
                packet_id: 1,
                return_codes: vec![0, 0],
            },
            mqtt::Packet::Publish {
                dup: false,
                qos: 0,
                retain: false,
                topic: "pc001".into(),
                packet_id: None,
                payload: b"on".to_vec(),
            },
            mqtt::Packet::PingReq,
            mqtt::Packet::PingResp,
            mqtt::Packet::Disconnect,
        ];

        for pkt in packets {
            mqtt::write_packet(&mut a, &pkt).await.unwrap();
            let decoded = mqtt::read_packet(&mut b).await.unwrap();
            assert_eq!(decoded, pkt);
        }
    }

    #[tokio::test]
    async fn bemfa_debounce_10s_and_replay_grace() {
        let (client_io, mut broker_io) = tokio::io::duplex(8192);
        let handler = Arc::new(RecordingHandler {
            events: Mutex::new(Vec::new()),
        });
        let cancel = CancellationToken::new();

        let cfg = BemfaClientConfig {
            keepalive: Duration::from_secs(10),
            connect_timeout: Duration::from_secs(2),
            debounce: Duration::from_millis(250),
            replay_grace: Duration::from_millis(80),
            ..Default::default()
        };

        let mut topics = BTreeMap::new();
        topics.insert("pc001".into(), "dev-1".into());

        let h_clone = Arc::clone(&handler);
        let c_clone = cancel.clone();
        let client_task = tokio::spawn(async move {
            run_session(
                client_io,
                "my-uid-001",
                topics,
                h_clone,
                &cfg,
                None,
                c_clone,
            )
            .await
        });

        // Fake broker handshake.
        let connect = mqtt::read_packet(&mut broker_io).await.unwrap();
        assert_eq!(
            connect,
            mqtt::Packet::Connect {
                client_id: "my-uid-001".into(),
                keep_alive: 10,
                clean_session: true,
            }
        );
        mqtt::write_packet(
            &mut broker_io,
            &mqtt::Packet::ConnAck {
                session_present: false,
                return_code: 0,
            },
        )
        .await
        .unwrap();

        let sub = mqtt::read_packet(&mut broker_io).await.unwrap();
        assert!(matches!(sub, mqtt::Packet::Subscribe { packet_id: 1, .. }));
        mqtt::write_packet(
            &mut broker_io,
            &mqtt::Packet::SubAck {
                packet_id: 1,
                return_codes: vec![0],
            },
        )
        .await
        .unwrap();

        // 1) Retained/replayed message right after subscribe must be ignored.
        mqtt::write_packet(
            &mut broker_io,
            &mqtt::Packet::Publish {
                dup: false,
                qos: 0,
                retain: true,
                topic: "pc001".into(),
                packet_id: None,
                payload: b"off".to_vec(),
            },
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(handler.events.lock().unwrap().is_empty());

        // 2) After replay grace, first "on" triggers wake and publishes "on" back.
        mqtt::write_packet(
            &mut broker_io,
            &mqtt::Packet::Publish {
                dup: false,
                qos: 0,
                retain: false,
                topic: "pc001".into(),
                packet_id: None,
                payload: b"on".to_vec(),
            },
        )
        .await
        .unwrap();

        let state_pub = mqtt::read_packet(&mut broker_io).await.unwrap();
        assert_eq!(
            state_pub,
            mqtt::Packet::Publish {
                dup: false,
                qos: 0,
                retain: false,
                topic: "pc001".into(),
                packet_id: None,
                payload: b"on".to_vec(),
            }
        );

        // 3) Immediate second command within debounce window must be ignored.
        mqtt::write_packet(
            &mut broker_io,
            &mqtt::Packet::Publish {
                dup: false,
                qos: 0,
                retain: false,
                topic: "pc001".into(),
                packet_id: None,
                payload: b"off".to_vec(),
            },
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(handler.events.lock().unwrap().len(), 1);

        // 4) After debounce expires, "off" triggers shutdown and publishes "off".
        tokio::time::sleep(Duration::from_millis(230)).await;
        mqtt::write_packet(
            &mut broker_io,
            &mqtt::Packet::Publish {
                dup: false,
                qos: 0,
                retain: false,
                topic: "pc001".into(),
                packet_id: None,
                payload: b"off".to_vec(),
            },
        )
        .await
        .unwrap();

        let off_pub = mqtt::read_packet(&mut broker_io).await.unwrap();
        assert_eq!(
            off_pub,
            mqtt::Packet::Publish {
                dup: false,
                qos: 0,
                retain: false,
                topic: "pc001".into(),
                packet_id: None,
                payload: b"off".to_vec(),
            }
        );

        let events = handler.events.lock().unwrap().clone();
        assert_eq!(
            events,
            vec![
                ("dev-1".into(), BemfaAction::Wake),
                ("dev-1".into(), BemfaAction::Shutdown),
            ]
        );

        cancel.cancel();
        client_task.await.unwrap().unwrap();
    }
}
