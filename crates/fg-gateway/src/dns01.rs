use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hickory_resolver::{
    TokioResolver,
    config::{NameServerConfig, ResolverConfig},
    net::{DnsError, NetError, runtime::TokioRuntimeProvider},
    proto::{
        op::ResponseCode,
        rr::{RData, RecordType},
    },
};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Method, Request, StatusCode, Uri,
    body::Bytes,
    header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue},
    http::uri::Scheme,
};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tokio::time::{sleep, timeout};

use crate::{
    acme::{persist_private, read_saved, unix_now},
    config::{canonical_host, read_file, valid_authority},
};

const JOURNAL_FILE: &str = "dns-cleanup.json";
const DEFAULT_API: &str = "https://api.cloudflare.com/client/v4";
const API_TIMEOUT: Duration = Duration::from_secs(10);
const CLEANUP_PAGE_SIZE: usize = 100;
const CLEANUP_MAX_PAGES: usize = 10;

mod tencent;

#[derive(Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum ProviderKind {
    #[default]
    Cloudflare,
    TencentCloud,
    /// WP-32 通用 DNS：经 fg-dns 注册表按名称构造（36 适配项），凭据
    /// 来自条目的 credentials 对象（id/secret/…extra）。
    Generic {
        name: String,
    },
}

impl ProviderKind {
    fn is_cloudflare(&self) -> bool {
        matches!(self, Self::Cloudflare)
    }

    fn valid_id(&self, id: &str) -> bool {
        match self {
            Self::Cloudflare => valid_id(id),
            Self::TencentCloud => tencent::id(id).is_ok(),
            // Generic record ids are the provider's own; accept any
            // non-empty value (the journal round-trips it).
            Self::Generic { .. } => !id.is_empty(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[derive(serde::Serialize)]
pub struct RawDns01 {
    #[serde(default, skip_serializing_if = "ProviderKind::is_cloudflare")]
    provider: ProviderKind,
    zone: Option<String>,
    zone_id: Option<String>,
    token_file: PathBuf,
    resolver: SocketAddr,
    api_base: Option<String>,
    api_ca_file: Option<PathBuf>,
    propagation_timeout_secs: Option<u32>,
    follow_cname: Option<bool>,
}

impl RawDns01 {
    pub(crate) fn from_directory(params: &Map<String, Value>) -> Result<Self> {
        use crate::certs::validate::optional_string;

        let string = |field| {
            optional_string(params, field)
                .map(|value| (!value.is_empty()).then(|| value.to_owned()))
        };
        let provider = match optional_string(params, "provider")? {
            "cloudflare" => ProviderKind::Cloudflare,
            "tencentcloud" => ProviderKind::TencentCloud,
            // WP-32 通用 DNS：任何 fg-dns 注册表中的名称都可用，凭据
            // 走 tokenFile 指向的 JSON（id/secret/extra）。
            name if fg_dns::registry().iter().any(|(meta, _)| meta.name == name) => {
                ProviderKind::Generic {
                    name: name.to_owned(),
                }
            }
            other => {
                anyhow::bail!(
                    "directory DNS-01 provider {other:?} is neither built-in nor in the fg-dns registry"
                )
            }
        };
        // Cloudflare/TencentCloud keep the tokenFile=plain-token shape;
        // generic providers use the JSON credentials file.
        let generic = matches!(provider, ProviderKind::Generic { .. });
        if !generic {
            ensure!(
                params.get("credentials").is_none_or(|value| value.is_null()
                    || value.as_object().is_some_and(|fields| fields.is_empty())),
                "directory DNS-01 requires tokenFile for credentials"
            );
        }
        for field in ["skipPropagationCheck", "disableAuthoritativeCheck"] {
            ensure!(
                params
                    .get(field)
                    .is_none_or(|value| value.as_bool() == Some(false)),
                "directory DNS-01 does not support {field}"
            );
        }
        let resolvers = params
            .get("resolvers")
            .and_then(Value::as_array)
            .filter(|resolvers| resolvers.len() == 1)
            .context("directory DNS-01 requires one resolver address in resolvers")?;
        let resolver = resolvers[0]
            .as_str()
            .context("resolver must be an IP socket address")?
            .parse()
            .context("resolver must be an IP socket address")?;
        let propagation_timeout_secs = params
            .get("propagationTimeout")
            .map(|value| {
                value
                    .as_u64()
                    .and_then(|seconds| u32::try_from(seconds).ok())
                    .context("propagationTimeout must be an unsigned 32-bit number of seconds")
            })
            .transpose()?;
        let follow_cname = params
            .get("disableCname")
            .map(|value| {
                value
                    .as_bool()
                    .map(|disabled| !disabled)
                    .context("disableCname must be a boolean")
            })
            .transpose()?;
        Ok(Self {
            provider,
            zone: string("zone")?,
            zone_id: string("zoneId")?,
            token_file: PathBuf::from(
                string("tokenFile")?.context("directory DNS-01 requires tokenFile")?,
            ),
            resolver,
            api_base: string("apiBase")?,
            api_ca_file: string("apiCaFile")?.map(PathBuf::from),
            propagation_timeout_secs,
            follow_cname,
        })
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Dns01 {
    provider: ProviderKind,
    zone: Option<Zone>,
    api_base: String,
    api_ca_file: Option<PathBuf>,
    pub token_file: PathBuf,
    resolver: SocketAddr,
    propagation_timeout: Duration,
    follow_cname: bool,
    /// WP-32 签发网络: `network` 为 tcp4/tcp6 时，提供商接口与 TXT
    /// 生效检查只走对应地址族（None = 自动）。
    pub family: Option<OutboundFamily>,
}

/// WP-32 签发网络: the outbound address family (`network` = tcp4/tcp6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OutboundFamily {
    V4,
    V6,
}

impl OutboundFamily {
    /// The local bind address that pins outbound connections to the
    /// family (`0.0.0.0` / `[::]`).
    pub fn local_address(self) -> std::net::IpAddr {
        match self {
            Self::V4 => std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            Self::V6 => std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
        }
    }

    pub fn from_network(network: &str) -> Option<Self> {
        match network {
            "tcp4" => Some(Self::V4),
            "tcp6" => Some(Self::V6),
            _ => None,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Zone {
    name: String,
    id: String,
}

#[derive(Serialize, Deserialize)]
struct Journal {
    #[serde(default, skip_serializing_if = "ProviderKind::is_cloudflare")]
    provider: ProviderKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    zone_id: Option<String>,
    api_base: String,
    records: Vec<Pending>,
}

#[derive(Serialize, Deserialize)]
struct Pending {
    name: String,
    content: String,
    comment: String,
    record_id: Option<String>,
    #[serde(default)]
    zone: Option<Zone>,
    created_at: i64,
}

#[derive(Deserialize)]
struct Envelope<T> {
    success: bool,
    result: Option<T>,
    result_info: Option<Value>,
}

#[derive(Deserialize)]
struct PageInfo {
    page: usize,
    per_page: usize,
    count: usize,
    total_count: usize,
}

#[derive(Deserialize)]
struct DeletedRecord {
    id: String,
}

#[derive(Deserialize)]
struct DnsRecord {
    id: String,
    #[serde(rename = "type")]
    kind: String,
    name: String,
    content: String,
    comment: Option<String>,
}

struct Cloudflare {
    client: HttpsClient,
    authorization: HeaderValue,
    api_base: String,
}

type HttpsClient = Client<HttpsConnector<HttpConnector>, Full<Bytes>>;

enum Provider {
    Cloudflare(Cloudflare),
    TencentCloud(tencent::TencentCloud),
    /// fg-dns registry provider (36 adapters). Cleanup rides the next
    /// issuance's upsert of the same `_acme-challenge` name — the stale
    /// token value never breaks a later validation.
    Generic {
        provider: Box<dyn fg_dns::DnsProvider>,
    },
}

impl Provider {
    async fn create(&self, zone: &Zone, record: &Pending) -> Result<String> {
        match self {
            Self::Cloudflare(client) => Ok(client.create(zone, record).await?.id),
            Self::TencentCloud(client) => client.create(zone, record).await,
            Self::Generic { provider, .. } => {
                let rec = generic_record(zone, record);
                match provider.upsert(&rec).await {
                    Ok(_) => Ok(rec.sub.clone()),
                    Err(error) => Err(anyhow::anyhow!(error.to_string())),
                }
            }
        }
    }

    async fn retire(&self, zone: &Zone, record: &Pending) -> Result<()> {
        match self {
            Self::Cloudflare(client) => client.retire(zone, record).await,
            Self::TencentCloud(client) => client.retire(zone, record).await,
            Self::Generic { provider } => {
                // Cleanup rides the next issuance's upsert of the same
                // `_acme-challenge` name; the stale token value never
                // breaks a later validation.
                let rec = generic_record(zone, record);
                provider
                    .upsert(&rec)
                    .await
                    .map(|_| ())
                    .map_err(|error| anyhow::anyhow!(error.to_string()))
            }
        }
    }
}

/// Shapes a DNS-01 TXT record for the fg-dns provider surface.
fn generic_record(zone: &Zone, record: &Pending) -> fg_dns::Record {
    fg_dns::Record {
        zone: zone.name.clone(),
        sub: record
            .name
            .strip_suffix(&format!(".{}", zone.name))
            .map(str::to_owned)
            .unwrap_or_else(|| record.name.clone()),
        typ: fg_dns::RecordType::TXT,
        value: record.content.clone(),
        ttl: 0,
        line: String::new(),
        remark: "ferrumgate-acme".to_owned(),
    }
}

pub(crate) struct OrderDns<'a> {
    provider: Provider,
    resolver: TokioResolver,
    journal: Journal,
    config: &'a Dns01,
    state_dir: &'a Path,
    lock: &'a Arc<std::fs::File>,
}

impl Dns01 {
    pub async fn compile(
        raw: RawDns01,
        dir: &Path,
        domains: &[String],
        family: Option<OutboundFamily>,
    ) -> Result<Self> {
        let follow_cname = raw.follow_cname.unwrap_or(true);
        let zone = match (raw.zone, raw.zone_id) {
            (None, None) if raw.provider.is_cloudflare() => None,
            (Some(name), Some(id)) => {
                let name = canonical_host(&name)
                    .filter(|name| name.contains('.') && name.parse::<IpAddr>().is_err())
                    .context("DNS-01 zone must be a DNS name")?
                    .into_owned();
                let id = if raw.provider.is_cloudflare() {
                    ensure!(
                        valid_id(&id),
                        "DNS-01 zone_id must be a 32-character Cloudflare ID"
                    );
                    id.to_ascii_lowercase()
                } else {
                    tencent::id(&id)
                        .context("DNS-01 zoneId must be a positive DNSPod domain ID")?
                        .to_string()
                };
                ensure!(
                    follow_cname
                        || domains.iter().all(|domain| {
                            in_zone(domain.strip_prefix("*.").unwrap_or(domain), &name)
                        }),
                    "DNS-01 domains must be within the configured zone"
                );
                Some(Zone { name, id })
            }
            _ if raw.provider.is_cloudflare() => {
                anyhow::bail!("provide both DNS-01 zone and zone_id, or omit both for discovery")
            }
            _ => anyhow::bail!("DNSPod DNS-01 requires an explicit zone and zoneId"),
        };
        ensure!(
            !raw.resolver.ip().is_unspecified() && raw.resolver.port() != 0,
            "DNS-01 resolver must be a DNS server address with a nonzero port"
        );
        ensure!(
            !raw.token_file.as_os_str().is_empty(),
            "DNS-01 token_file is required"
        );
        let propagation_timeout = raw.propagation_timeout_secs.unwrap_or(120);
        ensure!(
            (1..=240).contains(&propagation_timeout),
            "DNS-01 propagation_timeout_secs must be in 1..=240"
        );

        let api_base = raw.api_base.unwrap_or_else(|| match &raw.provider {
            ProviderKind::Cloudflare => DEFAULT_API.into(),
            ProviderKind::TencentCloud => tencent::DEFAULT_API.into(),
            // The fg-dns provider owns its endpoint; an explicit api_base
            // is not needed.
            ProviderKind::Generic { .. } => String::new(),
        });
        let uri: Uri = api_base.parse().context("invalid DNS provider API URL")?;
        ensure!(
            uri.scheme() == Some(&Scheme::HTTPS)
                && uri.authority().is_some_and(valid_authority)
                && uri.query().is_none()
                && !api_base.contains('#'),
            "DNS provider API base must be an HTTPS URL"
        );
        if !raw.provider.is_cloudflare() {
            ensure!(uri.path() == "/", "DNSPod API URL must have a root path");
        }
        // 签发网络与 TXT 生效检查的 DNS 服务器必须同族：tcp4 不能查
        // IPv6 服务器，tcp6 不能查 IPv4 服务器（连接直接失败）。
        if let Some(family) = family {
            ensure!(
                family == OutboundFamily::V6 || raw.resolver.is_ipv4(),
                "network=tcp4 requires an IPv4 DNS resolver"
            );
            ensure!(
                family == OutboundFamily::V4 || raw.resolver.is_ipv6(),
                "network=tcp6 requires an IPv6 DNS resolver"
            );
        }
        let mut cfg = Self {
            provider: raw.provider,
            zone,
            api_base: api_base.trim_end_matches('/').to_owned(),
            api_ca_file: raw.api_ca_file.map(|path| dir.join(path)),
            token_file: dir.join(raw.token_file),
            resolver: raw.resolver,
            family,
            propagation_timeout: Duration::from_secs(u64::from(propagation_timeout)),
            follow_cname,
        };
        match &cfg.provider {
            ProviderKind::Cloudflare => drop(cfg.authorization().await?),
            ProviderKind::TencentCloud => drop(tencent::read_credentials(&cfg.token_file).await?),
            // Generic providers validate through the registry construct
            // (fg_dns::new) at parse time; nothing to probe here.
            ProviderKind::Generic { .. } => {}
        }
        cfg.token_file = tokio::fs::canonicalize(cfg.token_file)
            .await
            .context("resolve DNS provider token file")?;
        cfg.roots().await?;
        Ok(cfg)
    }

    pub async fn order<'a>(
        &'a self,
        state_dir: &'a Path,
        lock: &'a Arc<std::fs::File>,
    ) -> Result<OrderDns<'a>> {
        let mut server = NameServerConfig::udp_and_tcp(self.resolver.ip());
        for connection in &mut server.connections {
            connection.port = self.resolver.port();
        }
        let mut builder = TokioResolver::builder_with_config(
            ResolverConfig::from_name_servers(vec![server]),
            TokioRuntimeProvider::default(),
        );
        builder.options_mut().cache_size = 0;
        let resolver = builder.build()?;
        Ok(OrderDns {
            provider: self.client().await?,
            resolver,
            journal: Journal {
                provider: self.provider.clone(),
                zone_id: None,
                api_base: self.api_base.clone(),
                records: Vec::new(),
            },
            config: self,
            state_dir,
            lock,
        })
    }

    pub async fn cleanup(&self, state_dir: &Path, lock: &Arc<std::fs::File>) -> Result<()> {
        let Some(bytes) = read_saved(&state_dir.join(JOURNAL_FILE)).await? else {
            return Ok(());
        };
        let mut journal: Journal =
            serde_json::from_slice(&bytes).context("read DNS-01 cleanup journal")?;
        if journal.records.is_empty() {
            return Ok(());
        }
        ensure!(
            journal.provider == self.provider && journal.api_base == self.api_base,
            "DNS-01 cleanup journal belongs to another zone or API"
        );
        let client = self.client().await?;
        while let Some(record) = journal.records.last() {
            let zone = self.record_zone(&journal, record)?;
            ensure!(
                valid_owner(&record.name)
                    && in_zone(&record.name, &zone.name)
                    && record
                        .comment
                        .strip_prefix("ferrumgate-")
                        .is_some_and(|tag| tag.len() == 22 && safe_piece(tag)),
                "invalid record in DNS-01 cleanup journal"
            );
            client.retire(zone, record).await?;
            journal.records.pop();
            persist_private(state_dir, JOURNAL_FILE, lock, serde_json::to_vec(&journal)?).await?;
        }
        Ok(())
    }

    fn record_zone<'a>(&'a self, journal: &Journal, record: &'a Pending) -> Result<&'a Zone> {
        if let Some(zone) = &record.zone {
            ensure!(
                self.provider.valid_id(&zone.id)
                    && valid_owner(&zone.name)
                    && self
                        .zone
                        .as_ref()
                        .is_none_or(|configured| configured == zone),
                "DNS-01 cleanup record belongs to another zone"
            );
            return Ok(zone);
        }
        ensure!(
            self.provider.is_cloudflare(),
            "DNSPod cleanup records require their original explicit zone"
        );
        self.zone
            .as_ref()
            .filter(|zone| journal.zone_id.as_deref() == Some(zone.id.as_str()))
            .context("legacy DNS-01 cleanup journal needs its original explicit zone")
    }

    async fn roots(&self) -> Result<rustls::RootCertStore> {
        let mut roots =
            rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(path) = &self.api_ca_file {
            use rustls::pki_types::{CertificateDer, pem::PemObject};
            let pem = read_file(path).await.context("read DNS provider CA file")?;
            roots.add(
                CertificateDer::from_pem_slice(&pem)
                    .context("parse DNS provider CA certificate")?,
            )?;
        }
        Ok(roots)
    }

    async fn authorization(&self) -> Result<HeaderValue> {
        let bytes = read_saved(&self.token_file)
            .await
            .context("read private DNS provider token file")?
            .context("missing DNS provider token file")?;
        let token = std::str::from_utf8(&bytes)
            .context("DNS provider token must be UTF-8")?
            .trim();
        ensure!(
            (1..=1024).contains(&token.len()) && token.bytes().all(|b| b.is_ascii_graphic()),
            "invalid DNS provider token"
        );
        let mut value = HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|_| anyhow::anyhow!("invalid DNS provider authorization"))?;
        value.set_sensitive(true);
        Ok(value)
    }

    /// WP-32 通用 DNS 凭据：tokenFile 指向的 JSON 文件
    /// `{"id": …, "secret": …, "extra": {…}}`（extra 键值对透传给适配器）。
    async fn generic_credentials(&self) -> Result<fg_dns::Credentials> {
        let bytes = tokio::fs::read(&self.token_file)
            .await
            .context("missing DNS provider credentials file")?;
        let value: serde_json::Value =
            serde_json::from_slice(&bytes).context("DNS provider credentials must be JSON")?;
        let mut extra = std::collections::BTreeMap::new();
        if let Some(fields) = value["extra"].as_object() {
            for (key, field) in fields {
                if let Some(text) = field.as_str() {
                    extra.insert(key.clone(), text.to_owned());
                }
            }
        }
        Ok(fg_dns::Credentials {
            id: value["id"].as_str().unwrap_or_default().to_owned(),
            secret: value["secret"].as_str().unwrap_or_default().to_owned(),
            extra,
        })
    }

    async fn client(&self) -> Result<Provider> {
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(self.roots().await?)
        .with_no_client_auth();
        // 签发网络: tcp4/tcp6 把提供商 API 的出站连接钉在对应地址族。
        let mut connector = hyper_util::client::legacy::connect::HttpConnector::new();
        // build() 默认放开 https；手工构造的连接器要显式放开。
        connector.enforce_http(false);
        if let Some(family) = self.family {
            connector.set_local_address(Some(family.local_address()));
        }
        let https = HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_or_http()
            .enable_http1()
            .wrap_connector(connector);
        let client = Client::builder(TokioExecutor::new())
            .retry_canceled_requests(false)
            .build(https);
        match &self.provider {
            ProviderKind::Cloudflare => Ok(Provider::Cloudflare(Cloudflare {
                client,
                authorization: self.authorization().await?,
                api_base: self.api_base.clone(),
            })),
            ProviderKind::TencentCloud => Ok(Provider::TencentCloud(
                tencent::TencentCloud::new(client, &self.api_base, &self.token_file).await?,
            )),
            ProviderKind::Generic { name } => {
                let creds = self.generic_credentials().await?;
                let outbound = Arc::new(match self.family {
                    Some(family) => fg_dns::OutboundHttp::with_family(
                        Duration::from_secs(30),
                        family == OutboundFamily::V6,
                    )?,
                    None => fg_dns::OutboundHttp::with_timeout(Duration::from_secs(30))?,
                });
                let provider = fg_dns::new(name, creds, outbound)
                    .map_err(|error| anyhow::anyhow!(error.to_string()))?;
                Ok(Provider::Generic { provider })
            }
        }
    }
}

impl OrderDns<'_> {
    pub async fn provision(&mut self, domain: &str, content: String) -> Result<()> {
        let domain = domain.strip_prefix("*.").unwrap_or(domain);
        let source = format!("_acme-challenge.{domain}");
        ensure!(valid_owner(&source), "invalid DNS-01 challenge owner");
        let name = if self.config.follow_cname {
            delegated_owner(&self.resolver, &source).await?
        } else {
            source.clone()
        };
        let zone = match &self.config.zone {
            Some(zone) => zone.clone(),
            None => {
                let name = authority_zone(&self.resolver, &name).await?;
                let Provider::Cloudflare(client) = &self.provider else {
                    anyhow::bail!("DNSPod DNS-01 requires an explicit zone");
                };
                client.find_zone(&name).await?
            }
        };
        ensure!(
            in_zone(&name, &zone.name),
            "DNS-01 challenge name is outside the zone"
        );
        if let Provider::TencentCloud(client) = &self.provider {
            client.check_zone(&zone).await?;
        }
        let mut random = [0; 16];
        SystemRandom::new()
            .fill(&mut random)
            .map_err(|_| anyhow::anyhow!("generate DNS-01 record tag"))?;
        let comment = format!("ferrumgate-{}", URL_SAFE_NO_PAD.encode(random));
        self.journal.records.push(Pending {
            name,
            content,
            comment,
            record_id: None,
            zone: Some(zone.clone()),
            created_at: unix_now(),
        });
        self.save().await?;
        let record = self
            .journal
            .records
            .last_mut()
            .expect("created journal record");
        let id = self.provider.create(&zone, record).await?;
        record.record_id = Some(id);
        self.save().await?;
        let record = self.journal.records.last().expect("saved journal record");
        let fqdn = format!("{source}.");
        timeout(self.config.propagation_timeout, async {
            loop {
                if let Ok(reply) = self.resolver.txt_lookup(fqdn.as_str()).await
                    && reply
                        .answers()
                        .iter()
                        .filter(|answer| {
                            answer
                                .name
                                .to_ascii()
                                .trim_end_matches('.')
                                .eq_ignore_ascii_case(&record.name)
                        })
                        .any(|answer| match &answer.data {
                            RData::TXT(value) => value
                                .txt_data
                                .iter()
                                .flat_map(|part| part.iter().copied())
                                .eq(record.content.bytes()),
                            _ => false,
                        })
                {
                    break;
                }
                sleep(Duration::from_secs(2)).await;
            }
        })
        .await
        .context("wait for DNS-01 TXT propagation")?;
        Ok(())
    }

    async fn save(&self) -> Result<()> {
        persist_private(
            self.state_dir,
            JOURNAL_FILE,
            self.lock,
            serde_json::to_vec(&self.journal)?,
        )
        .await
    }
}

impl Cloudflare {
    async fn find_zone(&self, name: &str) -> Result<Zone> {
        let uri = format!("/zones?name={name}&status=active&per_page=50");
        let zones: Vec<ProviderZone> = self
            .request(Method::GET, &uri, Vec::new(), false)
            .await?
            .and_then(|reply| reply.result)
            .context("missing Cloudflare zone list")?;
        ensure!(
            zones.len() < 50,
            "Cloudflare zone results may be incomplete"
        );
        let mut zones = zones
            .into_iter()
            .filter(|zone| zone.name.eq_ignore_ascii_case(name) && zone.status == "active");
        let found = zones
            .next()
            .context("authoritative DNS zone is unavailable in Cloudflare")?;
        ensure!(
            zones.next().is_none(),
            "Cloudflare returned multiple active zones with the same name"
        );
        ensure!(
            valid_id(&found.id),
            "Cloudflare returned an invalid zone ID"
        );
        Ok(Zone {
            name: name.to_owned(),
            id: found.id.to_ascii_lowercase(),
        })
    }

    async fn create(&self, zone: &Zone, record: &Pending) -> Result<DnsRecord> {
        let body = serde_json::to_vec(&serde_json::json!({
            "type": "TXT",
            "name": record.name,
            "content": record.content,
            "ttl": 120,
            "comment": record.comment,
        }))?;
        let response: DnsRecord = self
            .request(Method::POST, &zone.records_path(), body, false)
            .await?
            .and_then(|reply| reply.result)
            .context("missing DNS provider record")?;
        ensure!(
            valid_id(&response.id) && same_record(&response, record),
            "DNS provider returned an unexpected record"
        );
        Ok(response)
    }

    async fn retire(&self, zone: &Zone, record: &Pending) -> Result<()> {
        if let Some(id) = &record.record_id {
            ensure!(valid_id(id), "invalid DNS record ID in cleanup journal");
            return self.remove_if_owned(zone, id, record).await;
        }
        let ids = self.recover_owned_ids(zone, record).await?;
        if ids.is_empty() {
            return confirm_absence(record);
        }
        for id in ids {
            self.remove_if_owned(zone, &id, record).await?;
        }
        Ok(())
    }

    async fn recover_owned_ids(&self, zone: &Zone, record: &Pending) -> Result<Vec<String>> {
        let endpoint = zone.records_path();
        let mut owned_ids = Vec::new();
        let mut seen_ids = HashSet::new();
        let mut pagination = None;
        for page in 1..=CLEANUP_MAX_PAGES {
            let query = format!(
                "{endpoint}?type=TXT&name.exact={}&comment.exact={}&per_page={CLEANUP_PAGE_SIZE}&page={page}",
                record.name, record.comment
            );
            let reply: Envelope<Vec<DnsRecord>> = self
                .request(Method::GET, &query, Vec::new(), false)
                .await?
                .context("missing DNS provider record list")?;
            let rows = reply.result.context("missing DNS provider records")?;
            let page_info = reply
                .result_info
                .map(serde_json::from_value::<PageInfo>)
                .transpose()
                .map_err(|_| anyhow::anyhow!("invalid DNS provider record pagination"))?;
            let last = match page_info {
                Some(info) => {
                    ensure!(
                        info.page == page
                            && (1..=CLEANUP_PAGE_SIZE).contains(&info.per_page)
                            && info.total_count <= CLEANUP_MAX_PAGES * info.per_page
                            && pagination
                                .is_none_or(|initial| initial == (info.per_page, info.total_count)),
                        "DNS provider record pagination changed or exceeds the cleanup limit"
                    );
                    pagination = Some((info.per_page, info.total_count));
                    let remaining = info.total_count.saturating_sub(seen_ids.len());
                    ensure!(
                        info.count == rows.len() && rows.len() == remaining.min(info.per_page),
                        "DNS provider record list was incomplete"
                    );
                    rows.len() == remaining
                }
                None => {
                    // Legacy single-page replies lack pagination metadata.
                    ensure!(
                        page == 1 && rows.len() < CLEANUP_PAGE_SIZE,
                        "DNS provider record list was incomplete"
                    );
                    true
                }
            };
            for row in rows {
                ensure!(
                    valid_id(&row.id) && seen_ids.insert(row.id.to_ascii_lowercase()),
                    "DNS provider returned an invalid or duplicate record ID"
                );
                if same_record(&row, record) {
                    owned_ids.push(row.id);
                }
            }
            if last {
                return Ok(owned_ids);
            }
        }
        anyhow::bail!("DNS provider record list exceeds the cleanup limit")
    }

    async fn remove_if_owned(&self, zone: &Zone, id: &str, record: &Pending) -> Result<()> {
        let uri = format!("{}/{id}", zone.records_path());
        let Some(current) = self
            .request::<DnsRecord>(Method::GET, &uri, Vec::new(), true)
            .await?
        else {
            return confirm_absence(record);
        };
        let current = current
            .result
            .context("missing DNS provider record read-back")?;
        ensure!(current.id == id, "DNS provider returned another record ID");
        if same_record(&current, record)
            && let Some(reply) = self
                .request::<DeletedRecord>(Method::DELETE, &uri, Vec::new(), true)
                .await?
        {
            ensure!(
                reply.result.is_some_and(|deleted| deleted.id == id),
                "DNS provider did not confirm deleting the selected record"
            );
        }
        Ok(())
    }

    async fn request<T: for<'a> Deserialize<'a>>(
        &self,
        method: Method,
        path: &str,
        body: Vec<u8>,
        allow_missing: bool,
    ) -> Result<Option<Envelope<T>>> {
        let request = Request::builder()
            .method(method)
            .uri(format!("{}{path}", self.api_base))
            .header(AUTHORIZATION, self.authorization.clone())
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(body)))?;
        timeout(API_TIMEOUT, async {
            let response = self
                .client
                .request(request)
                .await
                .context("DNS provider HTTPS request failed")?;
            let status = response.status();
            if allow_missing && status == StatusCode::NOT_FOUND {
                return Ok(None);
            }
            ensure!(status.is_success(), "DNS provider returned HTTP {status}");
            let bytes = Limited::new(response.into_body(), 64 * 1024)
                .collect()
                .await
                .map_err(|_| anyhow::anyhow!("invalid DNS provider response body"))?
                .to_bytes();
            let response: Envelope<T> = serde_json::from_slice(&bytes)
                .map_err(|_| anyhow::anyhow!("invalid DNS provider response"))?;
            ensure!(
                response.success,
                "DNS provider reported an unsuccessful operation"
            );
            Ok(Some(response))
        })
        .await
        .context("DNS provider request timed out")?
    }
}

fn confirm_absence(record: &Pending) -> Result<()> {
    ensure!(
        unix_now().saturating_sub(record.created_at) >= 60,
        "awaiting read-back of a DNS record with an uncertain creation outcome"
    );
    Ok(())
}

#[derive(Deserialize)]
struct ProviderZone {
    id: String,
    name: String,
    status: String,
}

impl Zone {
    fn records_path(&self) -> String {
        format!("/zones/{}/dns_records", self.id)
    }
}

async fn authority_zone(resolver: &TokioResolver, owner: &str) -> Result<String> {
    let mut candidate = owner;
    loop {
        let name = format!("{candidate}.");
        let soa = match resolver.lookup(name.as_str(), RecordType::SOA).await {
            Ok(answer) => answer
                .answers()
                .iter()
                .chain(answer.authorities())
                .filter(|record| matches!(record.data, RData::SOA(_)))
                .map(|record| record.name.to_ascii())
                .max_by_key(|name| name.len()),
            Err(error) if dns_absence(&error) => {
                error.into_soa().map(|record| record.name.to_ascii())
            }
            Err(error) => return Err(error).context("look up DNS-01 authoritative zone"),
        };
        if let Some(soa) = soa {
            let zone = canonical_host(&soa)
                .filter(|zone| in_zone(owner, zone) && valid_owner(zone))
                .context("DNS SOA does not cover the challenge name")?;
            return Ok(zone.into_owned());
        }
        candidate = candidate
            .split_once('.')
            .map(|(_, suffix)| suffix)
            .filter(|suffix| suffix.contains('.'))
            .context("cannot discover authoritative DNS-01 zone; configure zone and zone_id")?;
    }
}

async fn delegated_owner(resolver: &TokioResolver, source: &str) -> Result<String> {
    let mut owner = source.to_owned();
    let mut visited = HashSet::from([owner.clone()]);
    for depth in 0..=8 {
        let Some(target) = cname(resolver, &owner).await? else {
            return Ok(owner);
        };
        if depth == 0 {
            let (_, parent) = owner.split_once('.').expect("challenge owner has a parent");
            let mut random = [0; 4];
            SystemRandom::new()
                .fill(&mut random)
                .map_err(|_| anyhow::anyhow!("generate CNAME probe label"))?;
            let sibling = format!(
                "fgate-{}.{parent}",
                random
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
            );
            if cname(resolver, &sibling).await?.as_deref() == Some(target.as_str()) {
                return Ok(owner);
            }
        }
        ensure!(
            depth < 8 && visited.insert(target.clone()),
            "DNS-01 CNAME chain is cyclic or too long"
        );
        owner = target;
    }
    unreachable!("CNAME chain limit")
}

async fn cname(resolver: &TokioResolver, owner: &str) -> Result<Option<String>> {
    let fqdn = format!("{owner}.");
    let answer = match resolver.lookup(fqdn.as_str(), RecordType::CNAME).await {
        Ok(answer) => answer,
        Err(error) if dns_absence(&error) => return Ok(None),
        Err(error) => return Err(error).context("lookup DNS-01 CNAME"),
    };
    let mut names = answer.answers().iter().filter_map(|record| {
        if let RData::CNAME(name) = &record.data
            && record
                .name
                .to_ascii()
                .trim_end_matches('.')
                .eq_ignore_ascii_case(owner)
        {
            return Some(name.0.to_ascii().trim_end_matches('.').to_ascii_lowercase());
        }
        None
    });
    let Some(target) = names.next() else {
        return Ok(None);
    };
    ensure!(
        names.next().is_none() && valid_owner(&target),
        "invalid DNS-01 CNAME target"
    );
    Ok(Some(target))
}

fn dns_absence(error: &NetError) -> bool {
    matches!(error, NetError::Dns(DnsError::NoRecordsFound(result))
        if matches!(result.response_code, ResponseCode::NoError | ResponseCode::NXDomain))
}

fn valid_owner(name: &str) -> bool {
    name.len() <= 253
        && name.contains('.')
        && safe_piece(name)
        && name.split('.').all(|label| (1..=63).contains(&label.len()))
}

fn same_record(entry: &DnsRecord, pending: &Pending) -> bool {
    let content = entry
        .content
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .unwrap_or(&entry.content);
    entry.kind == "TXT"
        && entry
            .name
            .trim_end_matches('.')
            .eq_ignore_ascii_case(&pending.name)
        && content == pending.content
        && entry.comment.as_deref() == Some(pending.comment.as_str())
}

fn in_zone(name: &str, zone: &str) -> bool {
    name == zone
        || name
            .strip_suffix(zone)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn safe_piece(input: &str) -> bool {
    input
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

pub(crate) async fn validate_journal(config: Option<&Dns01>, state_dir: &Path) -> Result<()> {
    let Some(bytes) = read_saved(&state_dir.join(JOURNAL_FILE)).await? else {
        return Ok(());
    };
    let journal: Journal = serde_json::from_slice(&bytes).context("read DNS-01 cleanup journal")?;
    if journal.records.is_empty() {
        return Ok(());
    }
    let config = config.context("pending DNS-01 records require the original API settings")?;
    ensure!(
        config.provider == journal.provider && config.api_base == journal.api_base,
        "pending DNS-01 records require the original API settings"
    );
    for record in &journal.records {
        config.record_zone(&journal, record)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// WP-32 签发网络: the TXT check's DNS server must share the
    /// pinned family — a mismatch is refused at compile time.
    #[tokio::test]
    async fn network_family_requires_a_matching_resolver() {
        let dir = std::env::temp_dir().join(format!("fgdns-family-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        std::fs::write(dir.join("token"), b"cf-token").expect("token file");
        // 凭据必须是私有文件（0600）。
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.join("token"), std::fs::Permissions::from_mode(0o600))
                .expect("token permissions");
        }
        let raw = || RawDns01 {
            provider: ProviderKind::Cloudflare,
            zone: None,
            zone_id: None,
            token_file: PathBuf::from("token"),
            resolver: "[2001:db8::53]:53".parse().expect("resolver"),
            api_base: None,
            api_ca_file: None,
            propagation_timeout_secs: None,
            follow_cname: None,
        };
        let error = match Dns01::compile(raw(), &dir, &[], Some(OutboundFamily::V4)).await {
            Err(error) => error,
            Ok(_) => panic!("tcp4 must refuse an IPv6 resolver"),
        };
        assert!(
            error.to_string().contains("IPv4 DNS resolver"),
            "unexpected error: {error}"
        );
        // The matching family compiles.
        Dns01::compile(raw(), &dir, &[], Some(OutboundFamily::V6))
            .await
            .expect("tcp6 accepts an IPv6 resolver");
        // Without a family any resolver passes.
        Dns01::compile(raw(), &dir, &[], None)
            .await
            .expect("automatic accepts any resolver");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn network_values_map_to_families() {
        assert_eq!(
            OutboundFamily::from_network("tcp4"),
            Some(OutboundFamily::V4)
        );
        assert_eq!(
            OutboundFamily::from_network("tcp6"),
            Some(OutboundFamily::V6)
        );
        assert_eq!(OutboundFamily::from_network("auto"), None);
        assert_eq!(OutboundFamily::from_network("tcp5"), None);
    }
}
