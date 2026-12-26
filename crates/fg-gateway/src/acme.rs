use std::{
    collections::HashMap,
    convert::Infallible,
    io::Write,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, OnceLock, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ::aws_lc_rs::digest::{SHA256, digest};
use anyhow::{Context, Result, ensure};
use arc_swap::ArcSwapOption;
use base64::{
    Engine,
    engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD},
};
use http_body_util::Full;
use hyper::{
    Method, Request, Response, StatusCode, Uri, Version,
    body::Bytes,
    header::{CACHE_CONTROL, CONTENT_TYPE, HOST, HeaderValue},
    http::uri::{Authority, Scheme},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, AuthorizedIdentifier, ChallengeStatus,
    ChallengeType, ExternalAccountKey, Identifier, NewAccount, NewOrder, Order, OrderStatus,
    RetryPolicy,
};
use rcgen::{
    CertificateParams, DistinguishedName, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384,
    PublicKeyData,
};
use rustls::{
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::ResolvesServerCertUsingSni,
    sign::CertifiedKey,
};
use serde::{Deserialize, Serialize};
use tokio::{
    net::TcpListener,
    task::JoinSet,
    time::{sleep, timeout},
};
use x509_parser::{
    oid_registry::{OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY, OID_NIST_EC_P384},
    prelude::{FromDer, X509Certificate},
};

use crate::{
    cert_deploy::DeployTarget,
    config::{canonical_host, read_file, valid_authority},
    dns01::{Dns01, RawDns01},
    tls,
};

const CHALLENGE_PATH: &str = "/.well-known/acme-challenge/";
const STAGING_DIRECTORY: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";
const ACCOUNT_FILE: &str = "account.json";
const HTTP_ORDER_FILE: &str = "http-order.json";
const DNS_ORDER_FILE: &str = "dns-order.json";
const ORDER_WAIT: Duration = Duration::from_secs(120);
pub(crate) const MAX_DEPLOY_TARGETS: usize = 16;
const IDENTITY_FILE: &str = "identity.pem";
const PROFILE_MARKER: &str = "# ferrumgate-acme-profile=";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[derive(serde::Serialize)]
pub struct RawAcme {
    domains: Vec<String>,
    email: String,
    #[serde(default)]
    accept_terms: bool,
    state_dir: PathBuf,
    directory: Option<String>,
    ca_file: Option<PathBuf>,
    challenge_listen: Option<SocketAddr>,
    renew_before_hours: Option<u32>,
    profile: Option<String>,
    eab: Option<ExternalBinding>,
    dns01: Option<RawDns01>,
    /// WP-32 签发网络: `tcp4`/`tcp6` pins the CA and DNS-provider
    /// outbound connections (and the TXT checks) to one family.
    #[serde(default)]
    network: Option<String>,
    #[serde(default)]
    deploy: Vec<DeployTarget>,
}

pub struct MigrationState {
    pub directory: PathBuf,
    pub identity: Option<MigratedIdentity>,
}

pub struct MigratedIdentity {
    pub cert_pem: String,
    pub key_pem: String,
    pub issued_profile: String,
}

impl RawAcme {
    pub fn migration_trust_file(&self) -> Option<&Path> {
        self.ca_file.as_deref()
    }

    /// Preserve the local destination layout as disabled directory targets.
    pub fn migration_deploy_targets(
        &self,
        config_dir: &Path,
    ) -> Result<Vec<crate::certs::model::Deploy>> {
        ensure!(
            self.deploy.len() <= MAX_DEPLOY_TARGETS,
            "ACME supports up to {MAX_DEPLOY_TARGETS} deployment targets"
        );
        self.deploy
            .iter()
            .enumerate()
            .map(|(index, target)| {
                target
                    .migration_draft(config_dir, format!("legacy-local-{}", index + 1))
                    .with_context(|| format!("acme.deploy[{index}]"))
            })
            .collect()
    }

    /// Reads just the installed certificate identity from the legacy state.
    /// Migration does not load the ACME account, pending DNS state or credentials.
    pub fn migration_state(&self, config_dir: &Path) -> Result<Option<MigrationState>> {
        use std::{
            fs::OpenOptions,
            io::{ErrorKind, Read as _},
        };

        ensure!(
            !self.state_dir.as_os_str().is_empty(),
            "legacy ACME state directory is required"
        );
        let directory = config_dir.join(&self.state_dir);
        let metadata = match std::fs::symlink_metadata(&directory) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error).context("inspect legacy ACME state directory"),
        };
        ensure!(
            metadata.is_dir(),
            "legacy ACME state must be a real directory"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            ensure!(
                metadata.permissions().mode() & 0o077 == 0,
                "legacy ACME state directory must be private"
            );
        }
        let directory = directory
            .canonicalize()
            .context("resolve legacy ACME state directory")?;
        let path = directory.join(IDENTITY_FILE);
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) => ensure!(
                metadata.is_file(),
                "legacy ACME identity must be a regular file"
            ),
            Err(error) if error.kind() == ErrorKind::NotFound => {
                return Ok(Some(MigrationState {
                    directory,
                    identity: None,
                }));
            }
            Err(error) => return Err(error).context("inspect legacy ACME identity"),
        }
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = options.open(path).context("open legacy ACME identity")?;
        let metadata = file
            .metadata()
            .context("inspect open legacy ACME identity")?;
        ensure!(
            metadata.is_file(),
            "legacy ACME identity must be a regular file"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            ensure!(
                metadata.permissions().mode() & 0o077 == 0,
                "legacy ACME identity must be private"
            );
        }
        const LIMIT: u64 = 1024 * 1024;
        let mut bytes = Vec::new();
        file.take(LIMIT + 1)
            .read_to_end(&mut bytes)
            .context("read legacy ACME identity")?;
        ensure!(
            bytes.len() as u64 <= LIMIT,
            "legacy ACME identity exceeds 1 MiB"
        );
        let domains = normalized_domains(self)?;
        // Keep parser details out of migration diagnostics. They describe a private bundle.
        validate_identity(&bytes, &domains).map_err(|_| {
            anyhow::anyhow!(
                "legacy ACME identity is invalid or does not cover the configured identifiers"
            )
        })?;
        let mut cert_pem = String::new();
        let mut key_pem = None;
        let sections = pem::parse_many(&bytes)
            .map_err(|_| anyhow::anyhow!("invalid legacy ACME PEM bundle"))?;
        for item in sections {
            match item.tag() {
                "CERTIFICATE" => cert_pem.push_str(&pem::encode(&item)),
                "PRIVATE KEY" | "EC PRIVATE KEY" | "RSA PRIVATE KEY" => {
                    ensure!(
                        key_pem.is_none(),
                        "legacy ACME identity contains multiple private keys"
                    );
                    key_pem = Some(pem::encode(&item));
                }
                _ => {}
            }
        }
        // The directory index covers every SAN in an entry. A legacy
        // identity selected only for a subset cannot be migrated equally.
        let info = crate::certs::info::CertInfo::parse(&cert_pem)
            .map_err(|_| anyhow::anyhow!("invalid legacy ACME certificate chain"))?;
        let mut names: Vec<_> = info
            .dns_names
            .iter()
            .map(|name| name.trim_end_matches('.').to_ascii_lowercase())
            .chain(info.ip_addresses.into_iter().map(|ip| match ip {
                IpAddr::V4(ip) => ip.to_string(),
                IpAddr::V6(ip) => format!("[{ip}]"),
            }))
            .collect();
        names.sort_unstable();
        names.dedup();
        ensure!(
            names == domains,
            "legacy ACME identity contains identifiers outside the configured selection"
        );
        let issued_profile = stored_profile(&bytes).unwrap_or_default();
        ensure!(
            issued_profile.is_empty() || valid_profile(issued_profile),
            "invalid legacy ACME identity profile"
        );
        Ok(Some(MigrationState {
            directory,
            identity: Some(MigratedIdentity {
                cert_pem,
                key_pem: key_pem.context("legacy ACME identity does not contain a private key")?,
                issued_profile: issued_profile.to_owned(),
            }),
        }))
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(serde::Serialize)]
pub struct ExternalBinding {
    key_id: String,
    hmac_key_file: PathBuf,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct AcmeConfig {
    pub domains: Vec<String>,
    pub challenge_listen: Option<SocketAddr>,
    pub state_dir: PathBuf,
    email: String,
    directory: String,
    pub ca_file: Option<PathBuf>,
    renew_before_hours: u32,
    profile: Option<String>,
    leaf_key: LeafKey,
    eab: Option<ExternalBinding>,
    dns01: Option<Dns01>,
    deploy: Vec<DeployTarget>,
    directory_entry: Option<DirectoryEntry>,
    pub challenge_ipv6_only: bool,
    /// WP-32 签发网络: the outbound address family (None = 自动).
    pub outbound_family: Option<crate::dns01::OutboundFamily>,
}

#[derive(Clone, PartialEq, Eq)]
struct DirectoryEntry {
    config_dir: PathBuf,
    key: String,
    enabled_at_start: bool,
    params: serde_json::Map<String, serde_json::Value>,
    deploys: serde_json::Value,
}

impl DirectoryEntry {
    fn matches(&self, cert: &crate::certs::model::Cert) -> bool {
        cert.key == self.key
            && cert.enable
            && cert.source == crate::certs::model::CertSource::Acme
            && cert.acme == self.params
    }

    fn matches_deployments(&self, cert: &crate::certs::model::Cert) -> bool {
        self.matches(cert)
            && serde_json::to_value(&cert.deploys).is_ok_and(|deploys| deploys == self.deploys)
    }
}

#[derive(Default)]
pub(crate) struct Managed {
    pub certificate: ArcSwapOption<ManagedCertificate>,
    pub identity_changed: tokio::sync::Notify,
    /// WP-32 立即续期: the renew endpoint wakes the issuer loop so the
    /// next wait ends at once (schedule and backoff are ignored).
    pub renew_requested: tokio::sync::Notify,
    directory_registration: OnceLock<DirectoryRegistration>,
    local_deployment: ArcSwapOption<LocalDeploymentObservation>,
    #[cfg(unix)]
    deployment_changed: tokio::sync::Notify,
    #[cfg(unix)]
    deployment_requested: tokio::sync::Notify,
    #[cfg(unix)]
    pending_deployment: std::sync::Mutex<Option<std::sync::Weak<ManagedCertificate>>>,
    challenges: RwLock<HashMap<String, (String, Bytes)>>,
}

struct DirectoryRegistration {
    entry: DirectoryEntry,
    can_order: bool,
    local_targets: usize,
}

struct LocalDeploymentObservation {
    identity: std::sync::Weak<ManagedCertificate>,
    verified: usize,
    #[cfg(unix)]
    target_results: Vec<LocalTargetResult>,
    checked_at_unix: i64,
}

#[cfg(unix)]
#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum LocalTargetResult {
    Verified,
    RetryPending,
    Unavailable,
}

#[derive(Serialize)]
#[serde(
    tag = "state",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub(crate) enum LocalDeploymentStatus {
    Unavailable {
        targets: usize,
    },
    ConfigurationChanged {
        targets: usize,
    },
    Pending {
        targets: usize,
    },
    Checked {
        targets: usize,
        verified: usize,
        /// Results in the saved order of enabled local targets.
        #[cfg(unix)]
        target_results: Vec<LocalTargetResult>,
        checked_at_unix: i64,
        fingerprint: String,
    },
}

pub(crate) struct ManagedCertificate {
    pub key: Arc<CertifiedKey>,
    pub starts: i64,
    pub expires: i64,
    pub directory: Option<Arc<crate::certs::provider::LoadedCert>>,
    pub issued_profile: Option<String>,
    leaf_key: Option<LeafKey>,
}

impl Managed {
    pub(crate) fn request_local_deployment(
        &self,
        cert: &crate::certs::model::Cert,
        fingerprint: &str,
    ) -> Result<(), crate::certs::LocalDeploymentRequestError> {
        use crate::certs::LocalDeploymentRequestError as Error;

        #[cfg(not(unix))]
        {
            let _ = (cert, fingerprint);
            Err(Error::Unavailable)
        }
        #[cfg(unix)]
        {
            let registration = self
                .directory_registration
                .get()
                .filter(|registration| registration.entry.key == cert.key)
                .ok_or(Error::Unavailable)?;
            if !registration.entry.matches_deployments(cert) {
                return Err(Error::ConfigurationChanged);
            }
            if registration.local_targets == 0 {
                return Err(Error::Unavailable);
            }
            let mut pending = self
                .pending_deployment
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let installed = self
                .certificate
                .load_full()
                .ok_or(Error::PendingObservation)?;
            let Some(certificate) = &installed.directory else {
                return Err(Error::PendingObservation);
            };
            if certificate.info.fingerprint != fingerprint {
                return Err(Error::StaleFingerprint);
            }
            let identity = Arc::downgrade(&installed);
            if !self
                .local_deployment
                .load()
                .as_ref()
                .is_some_and(|observation| observation.identity.ptr_eq(&identity))
            {
                return Err(Error::PendingObservation);
            }
            if !pending
                .as_ref()
                .is_some_and(|queued| queued.ptr_eq(&identity))
            {
                *pending = Some(identity);
                self.deployment_requested.notify_one();
            }
            Ok(())
        }
    }

    /// WP-32 立即续期: wakes the issuer loop; the pending wait (the
    /// schedule or the failure backoff) ends immediately.
    pub fn request_renew(&self) {
        self.renew_requested.notify_one();
    }

    pub fn register_directory(&self, config: &AcmeConfig, prepared: bool) {
        if let Some(entry) = &config.directory_entry {
            let _ = self.directory_registration.set(DirectoryRegistration {
                entry: entry.clone(),
                can_order: prepared && config.can_order(),
                local_targets: if prepared && cfg!(unix) {
                    config.deploy.len()
                } else {
                    0
                },
            });
        }
    }

    pub fn directory_status(
        &self,
        cert: &crate::certs::model::Cert,
    ) -> (bool, Option<Arc<ManagedCertificate>>) {
        match self.directory_registration.get() {
            Some(registration) if registration.entry.matches(cert) => {
                (registration.can_order, self.certificate.load_full())
            }
            _ => (false, None),
        }
    }

    pub fn local_deployment_status(
        &self,
        cert: &crate::certs::model::Cert,
        targets: usize,
        installed: Option<&Arc<ManagedCertificate>>,
    ) -> LocalDeploymentStatus {
        let Some(registration) = self
            .directory_registration
            .get()
            .filter(|registration| registration.entry.key == cert.key)
        else {
            return LocalDeploymentStatus::Unavailable { targets };
        };
        if !registration.entry.matches_deployments(cert) {
            return LocalDeploymentStatus::ConfigurationChanged { targets };
        }
        if registration.local_targets != targets {
            return LocalDeploymentStatus::Unavailable { targets };
        }
        let observation = self.local_deployment.load();
        if let Some(installed) = installed
            && let Some(observation) = observation.as_ref()
            && observation.identity.ptr_eq(&Arc::downgrade(installed))
            && let Some(certificate) = &installed.directory
        {
            return LocalDeploymentStatus::Checked {
                targets,
                verified: observation.verified,
                #[cfg(unix)]
                target_results: observation.target_results.clone(),
                checked_at_unix: observation.checked_at_unix,
                fingerprint: certificate.info.fingerprint.clone(),
            };
        }
        LocalDeploymentStatus::Pending { targets }
    }
}

#[derive(Serialize, Deserialize)]
struct StoredAccount {
    directory: String,
    email: String,
    credentials: AccountCredentials,
}

#[derive(Serialize, Deserialize)]
struct StoredOrder {
    directory: String,
    account: String,
    key_thumbprint: String,
    domains: Vec<String>,
    profile: Option<String>,
    #[serde(default, skip_serializing_if = "LeafKey::is_p256")]
    leaf_key: LeafKey,
    url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dns_configuration: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    dns_validation_started: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    finalization: Option<StoredFinalization>,
}

#[derive(Serialize, Deserialize)]
struct StoredFinalization {
    csr: String,
    private_key: String,
}

impl StoredFinalization {
    fn prepare(domains: &[String], leaf_key: LeafKey) -> Result<Self> {
        let names: Vec<_> = domains
            .iter()
            .map(|name| tls::ip_literal(name).map_or_else(|| name.clone(), |ip| ip.to_string()))
            .collect();
        let mut params = CertificateParams::new(names)?;
        params.distinguished_name = DistinguishedName::new();
        let private_key = KeyPair::generate_for(leaf_key.algorithm())?;
        let csr = params.serialize_request(&private_key)?;
        Ok(Self {
            csr: URL_SAFE_NO_PAD.encode(csr.der()),
            private_key: private_key.serialize_pem(),
        })
    }

    fn csr_der(&self, leaf_key: LeafKey) -> Result<Vec<u8>> {
        ensure!(
            self.csr.len() <= 16 * 1024 && self.private_key.len() <= 4096,
            "saved ACME finalization material exceeds its size limit"
        );
        let der = URL_SAFE_NO_PAD
            .decode(&self.csr)
            .context("read saved ACME signing request")?;
        let key = KeyPair::from_pem(&self.private_key)
            .map_err(|_| anyhow::anyhow!("invalid saved ACME private key"))?;
        ensure!(
            key.algorithm() == leaf_key.algorithm(),
            "saved ACME private key does not match the configured algorithm"
        );
        let (remaining, request) =
            x509_parser::certification_request::X509CertificationRequest::from_der(&der)
                .map_err(|_| anyhow::anyhow!("invalid saved ACME signing request"))?;
        ensure!(
            remaining.is_empty()
                && request.certification_request_info.subject_pki.raw
                    == key.subject_public_key_info(),
            "saved ACME signing request does not match its private key"
        );
        Ok(der)
    }

    fn matches_identity(&self, identity: &ManagedCertificate) -> bool {
        KeyPair::from_pem(&self.private_key).is_ok_and(|key| {
            identity
                .key
                .key
                .public_key()
                .is_some_and(|public_key| public_key.as_ref() == key.subject_public_key_info())
        })
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
enum LeafKey {
    #[default]
    P256,
    P384,
}

impl LeafKey {
    fn is_p256(&self) -> bool {
        *self == Self::P256
    }

    fn algorithm(self) -> &'static rcgen::SignatureAlgorithm {
        match self {
            Self::P256 => &PKCS_ECDSA_P256_SHA256,
            Self::P384 => &PKCS_ECDSA_P384_SHA384,
        }
    }

    fn from_certificate(leaf: &X509Certificate<'_>) -> Option<Self> {
        let algorithm = &leaf.public_key().algorithm;
        if algorithm.algorithm != OID_KEY_TYPE_EC_PUBLIC_KEY {
            return None;
        }
        let curve = algorithm.parameters.as_ref()?.as_oid().ok()?;
        if curve == OID_EC_P256 {
            Some(Self::P256)
        } else if curve == OID_NIST_EC_P384 {
            Some(Self::P384)
        } else {
            None
        }
    }
}

struct OrderChallenges<'a>(&'a Managed);

impl Drop for OrderChallenges<'_> {
    fn drop(&mut self) {
        self.0
            .challenges
            .write()
            .expect("ACME challenge lock")
            .clear();
    }
}

fn normalized_domains(raw: &RawAcme) -> Result<Vec<String>> {
    ensure!(
        (1..=20).contains(&raw.domains.len()),
        "ACME supports 1..=20 identifiers"
    );
    let mut domains = Vec::with_capacity(raw.domains.len());
    for name in &raw.domains {
        let wildcard = name.strip_prefix("*.");
        ensure!(
            wildcard.is_none() || raw.dns01.is_some(),
            "ACME wildcard requires DNS-01"
        );
        let host = canonical_host(wildcard.unwrap_or(name))
            .context("ACME needs a DNS name or an IP address")?;
        if let Some(ip) = tls::ip_literal(&host) {
            ensure!(
                wildcard.is_none() && raw.dns01.is_none(),
                "ACME IP addresses require HTTP-01"
            );
            ensure!(
                !ip.is_unspecified()
                    && !ip.is_multicast()
                    && ip != IpAddr::V4(std::net::Ipv4Addr::BROADCAST),
                "invalid ACME IP address"
            );
            ensure!(
                ip.to_canonical() == ip,
                "ACME IP addresses must not use mapped IPv6 notation"
            );
            ensure!(
                raw.profile.as_deref() == Some("shortlived"),
                "ACME IP addresses require profile = shortlived"
            );
        } else {
            ensure!(host.contains('.'), "invalid ACME DNS name");
        }
        domains.push(if wildcard.is_some() {
            format!("*.{host}")
        } else {
            host.into_owned()
        });
    }
    domains.sort_unstable();
    ensure!(
        domains.windows(2).all(|names| names[0] != names[1]),
        "duplicate ACME domain"
    );
    Ok(domains)
}

pub(crate) fn valid_profile(profile: &str) -> bool {
    (1..=64).contains(&profile.len())
        && profile
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

pub(crate) fn valid_account_email(email: &str) -> bool {
    email.is_ascii()
        && !email.bytes().any(|byte| {
            byte.is_ascii_whitespace() || byte.is_ascii_control() || matches!(byte, b'?' | b'#')
        })
        && email.split_once('@').is_some_and(|(name, domain)| {
            !name.is_empty() && !domain.is_empty() && !domain.contains('@')
        })
}

pub(crate) fn valid_eab_key_id(key_id: &str) -> bool {
    (1..=256).contains(&key_id.len()) && key_id.bytes().all(|byte| byte.is_ascii_graphic())
}

fn directory_eab(
    params: &serde_json::Map<String, serde_json::Value>,
) -> Result<Option<ExternalAccountKey>> {
    use crate::certs::validate::optional_string;

    let key_id = optional_string(params, "eabKid")?;
    let encoded = optional_string(params, "eabHmac")?;
    if key_id.is_empty() && encoded.is_empty() {
        return Ok(None);
    }
    ensure!(valid_eab_key_id(key_id), "invalid ACME eabKid");
    ensure!(
        !encoded.is_empty(),
        "eabKid requires eabHmac for directory issuance"
    );
    let key = decode_eab_key(encoded.trim()).context("invalid ACME eabHmac")?;
    Ok(Some(ExternalAccountKey::new(key_id.to_owned(), &key)))
}

impl AcmeConfig {
    /// Only an explicit terms acknowledgment activates a directory issuer.
    pub async fn from_directory(
        config: &crate::certs::model::FileConfig,
        dir: &Path,
    ) -> Result<Option<Self>> {
        use serde_json::Value;

        let mut candidates = config
            .certs
            .iter()
            .filter(|cert| crate::certs::validate::directory_acme_opt_in(cert));
        let Some(cert) = candidates.next() else {
            return Ok(None);
        };
        ensure!(
            candidates.next().is_none(),
            "only one directory ACME issuer can be active"
        );
        let string = |field| {
            cert.acme
                .get(field)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        };
        let leaf_key = match cert.acme.get("keyType") {
            None | Some(Value::Null) => LeafKey::P256,
            Some(Value::String(key)) if key == "P256" => LeafKey::P256,
            Some(Value::String(key)) if key == "P384" => LeafKey::P384,
            _ => anyhow::bail!("directory ACME keyType must be P256 or P384"),
        };
        let directory = match (string("directoryUrl"), string("ca").unwrap_or("")) {
            (Some(url), _) => Some(url.to_owned()),
            (None, "letsencrypt") => Some("https://acme-v02.api.letsencrypt.org/directory".into()),
            (None, "" | "letsencrypt-staging") => None,
            _ => anyhow::bail!("directory ACME issuer requires directoryUrl"),
        };
        directory_eab(&cert.acme)?;
        let domains = serde_json::from_value(
            cert.acme
                .get("domains")
                .cloned()
                .context("ACME requires domains")?,
        )
        .context("invalid ACME domains")?;
        let state_dir =
            PathBuf::from(string("stateDir").context("ACME requires a private stateDir")?);
        let is_http = string("challenge") == Some("http");
        // WP-32 签发网络: the same `network` value also pins the
        // outbound connections (compile validates the spelling).
        let network = string("network").map(str::to_owned);
        let ipv6_only = is_http && network.as_deref() == Some("tcp6");
        let (challenge_listen, dns01) = if is_http {
            let port = cert.acme.get("httpPort").map_or(Ok(80), |value| {
                value
                    .as_u64()
                    .and_then(|port| u16::try_from(port).ok())
                    .filter(|&port| port > 0)
                    .context("httpPort must be a TCP port in 1..=65535")
            })?;
            let address = if ipv6_only {
                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            } else {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            };
            (Some(SocketAddr::new(address, port)), None)
        } else {
            ensure!(
                cert.acme.get("httpPort").is_none(),
                "httpPort is only for HTTP-01"
            );
            (None, Some(RawDns01::from_directory(&cert.acme)?))
        };
        let profile = string("profile").map(str::to_owned);
        let lead = if profile.as_deref() == Some("shortlived") {
            config.settings.short_lived_renew_hours
        } else {
            config.settings.renew_before_days.clamp(1, 30) * 24
        };
        let mut compiled = Self::compile(
            RawAcme {
                domains,
                email: string("email")
                    .unwrap_or(&config.settings.default_email)
                    .to_owned(),
                accept_terms: true,
                state_dir,
                directory,
                ca_file: string("caFile").map(PathBuf::from),
                challenge_listen,
                renew_before_hours: Some(lead),
                profile,
                eab: None,
                dns01,
                network,
                deploy: Vec::new(),
            },
            dir,
        )
        .await?;
        ensure!(
            compiled.state_dir != dir && compiled.state_dir.starts_with(dir),
            "ACME stateDir must be inside the configuration directory"
        );
        compiled.directory_entry = Some(DirectoryEntry {
            config_dir: dir.to_owned(),
            key: cert.key.clone(),
            enabled_at_start: config.settings.enable,
            params: cert.acme.clone(),
            deploys: serde_json::to_value(&cert.deploys)?,
        });
        if !config.settings.enable {
            compiled.challenge_listen = None;
        }
        compiled.challenge_ipv6_only = ipv6_only;
        compiled.leaf_key = leaf_key;
        Ok(Some(compiled))
    }

    pub fn add_directory_targets(&mut self, targets: Vec<(&str, DeployTarget)>) -> usize {
        let Some(entry) = &self.directory_entry else {
            return targets.len();
        };
        let total = targets.len();
        self.deploy = targets
            .into_iter()
            .filter_map(|(key, target)| (entry.key == key).then_some(target))
            .collect();
        total - self.deploy.len()
    }

    pub fn can_order(&self) -> bool {
        self.directory_entry
            .as_ref()
            .is_none_or(|entry| entry.enabled_at_start)
    }

    async fn issuance_enabled(&self) -> bool {
        let Some(entry) = &self.directory_entry else {
            return true;
        };
        crate::dir_config::acme_outbound_permitted(&entry.config_dir).await
            && crate::certs::read_config(&entry.config_dir)
                .await
                .is_ok_and(|config| {
                    config.settings.enable && config.certs.iter().any(|cert| entry.matches(cert))
                })
    }

    pub async fn compile(raw: RawAcme, dir: &Path) -> Result<Self> {
        ensure!(raw.accept_terms, "ACME requires accept_terms = true");
        ensure!(
            valid_account_email(&raw.email),
            "ACME email must be a valid mail address"
        );
        let domains = normalized_domains(&raw)?;
        let directory = raw
            .directory
            .unwrap_or_else(|| STAGING_DIRECTORY.to_owned());
        let uri: Uri = directory
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid ACME directory URL"))?;
        ensure!(
            uri.scheme() == Some(&Scheme::HTTPS)
                && uri.authority().is_some_and(valid_authority)
                && !directory.contains('#'),
            "ACME directory requires a valid HTTPS URL"
        );
        let default_lead = if raw.profile.as_deref() == Some("shortlived") {
            24
        } else {
            720
        };
        let renew_before_hours = raw.renew_before_hours.unwrap_or(default_lead);
        if let Some(profile) = &raw.profile {
            ensure!(valid_profile(profile), "invalid ACME profile name");
        }
        ensure!(
            (1..=720).contains(&renew_before_hours),
            "ACME renew_before_hours must be in 1..=720"
        );
        ensure!(
            !raw.state_dir.as_os_str().is_empty(),
            "ACME state directory is required"
        );
        let state_dir = dir.join(raw.state_dir);
        let state_info = tokio::fs::symlink_metadata(&state_dir)
            .await
            .context("read ACME state directory")?;
        ensure!(
            state_info.is_dir(),
            "ACME state directory must be a real directory"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            ensure!(
                state_info.permissions().mode() & 0o077 == 0,
                "ACME state directory must be private (mode 0700)"
            );
        }
        let state_dir = tokio::fs::canonicalize(state_dir)
            .await
            .context("resolve ACME state directory")?;
        let ca_file = raw.ca_file.map(|file| dir.join(file));
        if let Some(file) = &ca_file {
            let bytes = read_file(file).await.context("read ACME CA file")?;
            CertificateDer::from_pem_slice(&bytes).context("parse ACME CA certificate")?;
        }
        let eab = if let Some(mut eab) = raw.eab {
            ensure!(valid_eab_key_id(&eab.key_id), "invalid ACME EAB key ID");
            ensure!(
                !eab.hmac_key_file.as_os_str().is_empty(),
                "ACME EAB HMAC key file is required"
            );
            eab.hmac_key_file = dir.join(eab.hmac_key_file);
            eab.key().await?;
            eab.hmac_key_file = tokio::fs::canonicalize(eab.hmac_key_file)
                .await
                .context("resolve EAB secret file")?;
            Some(eab)
        } else {
            None
        };
        // WP-32 签发网络: `network` must be tcp4/tcp6 when set.
        let outbound_family = match raw.network.as_deref() {
            None | Some("") | Some("auto") => None,
            Some(network) => Some(
                crate::dns01::OutboundFamily::from_network(network).ok_or_else(|| {
                    anyhow::anyhow!("network must be tcp4 or tcp6, got {network:?}")
                })?,
            ),
        };
        let (challenge_listen, dns01) = if let Some(raw_dns) = raw.dns01 {
            ensure!(
                raw.challenge_listen.is_none(),
                "challenge_listen is only for HTTP-01"
            );
            (
                None,
                Some(
                    Dns01::compile(raw_dns, dir, &domains, outbound_family).await?,
                ),
            )
        } else {
            (
                Some(
                    raw.challenge_listen
                        .unwrap_or(SocketAddr::from(([0, 0, 0, 0], 80))),
                ),
                None,
            )
        };
        crate::dns01::validate_journal(dns01.as_ref(), &state_dir).await?;
        ensure!(
            raw.deploy.len() <= MAX_DEPLOY_TARGETS,
            "ACME supports up to {MAX_DEPLOY_TARGETS} deployment targets"
        );
        let mut deploy = Vec::<DeployTarget>::with_capacity(raw.deploy.len());
        for target in raw.deploy {
            let target = target.compile(dir, &state_dir).await?;
            ensure!(
                deploy
                    .iter()
                    .all(|old| !old.directory.starts_with(&target.directory)
                        && !target.directory.starts_with(&old.directory)),
                "ACME deployment directories must be separate"
            );
            deploy.push(target);
        }
        Ok(Self {
            domains,
            challenge_listen,
            dns01,
            state_dir,
            email: raw.email,
            directory,
            ca_file,
            renew_before_hours,
            profile: raw.profile,
            leaf_key: LeafKey::P256,
            eab,
            deploy,
            directory_entry: None,
            challenge_ipv6_only: false,
            outbound_family,
        })
    }

    pub fn protected_paths(&self) -> impl Iterator<Item = &PathBuf> {
        std::iter::once(&self.state_dir)
            .chain(self.eab.iter().map(|eab| &eab.hmac_key_file))
            .chain(self.dns01.iter().map(|dns| &dns.token_file))
            .chain(self.deploy.iter().map(|target| &target.directory))
    }

    pub async fn restore(&self, managed: &Managed) -> Result<(std::fs::File, i64)> {
        let lock_path = self.state_dir.join("lock");
        let lock = tokio::task::spawn_blocking(move || {
            let mut opts = std::fs::OpenOptions::new();
            opts.read(true).write(true).create(true).truncate(false);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
            }
            let lock = opts.open(lock_path).context("open ACME state lock")?;
            lock.try_lock().context("ACME state directory is in use")?;
            Ok::<_, anyhow::Error>(lock)
        })
        .await??;

        let path = self.state_dir.join(IDENTITY_FILE);
        let renew_at = match read_saved(&path).await? {
            Some(bytes) => match self.parse_identity(&bytes) {
                Ok((key, renew_at)) => {
                    let matches_leaf_key =
                        self.directory_entry.is_none() || key.leaf_key == Some(self.leaf_key);
                    managed.certificate.store(Some(Arc::new(key)));
                    if self.directory_entry.is_some() {
                        managed.identity_changed.notify_one();
                    }
                    if matches_leaf_key && stored_profile(&bytes) == self.profile.as_deref() {
                        renew_at
                    } else {
                        0
                    }
                }
                Err(error) => {
                    tracing::warn!(%error, "stored ACME identity rejected");
                    0
                }
            },
            None => 0,
        };
        Ok((lock, renew_at))
    }

    pub async fn run(self, managed: Arc<Managed>, lock: Arc<std::fs::File>, mut renew_at: i64) {
        let mut delay = Duration::from_secs(30);
        loop {
            let remaining = renew_at.saturating_sub(unix_now());
            if (remaining <= 0 || self.dns01.is_some()) && !self.issuance_enabled().await {
                wait_or_renew(&managed, Duration::from_secs(30)).await;
                continue;
            }
            if !self.cleanup_dns(&lock).await {
                wait_or_renew(&managed, delay).await;
                delay = (delay * 2).min(Duration::from_secs(3600));
                continue;
            }
            let remaining = renew_at.saturating_sub(unix_now());
            if remaining > 0 {
                wait_or_renew(&managed, Duration::from_secs((remaining as u64).min(3600))).await;
                continue;
            }
            let issue = timeout(Duration::from_secs(360), self.issue(&managed, &lock));
            let result = if self.dns01.is_some() && self.directory_entry.is_some() {
                tokio::select! {
                    biased;
                    () = async {
                        while self.issuance_enabled().await {
                            sleep(Duration::from_secs(1)).await;
                        }
                    } => {
                        tracing::info!("ACME DNS-01 issuance paused by configuration");
                        continue;
                    }
                    result = issue => result,
                }
            } else {
                issue.await
            };
            match result {
                Ok(Ok(next)) => {
                    renew_at = next.max(unix_now().saturating_add(60));
                    delay = Duration::from_secs(30);
                    tracing::info!(domains = self.domains.len(), "ACME certificate installed");
                    continue;
                }
                Ok(Err(error)) => tracing::warn!(%error, "ACME issuance failed"),
                Err(_) => tracing::warn!("ACME issuance deadline elapsed"),
            }
            self.cleanup_dns(&lock).await;
            wait_or_renew(&managed, delay).await;
            delay = (delay * 2).min(Duration::from_secs(3600));
        }
    }

    #[cfg(unix)]
    pub async fn run_deployments(self, managed: Arc<Managed>, lock: Arc<std::fs::File>) {
        if self.deploy.is_empty() {
            return;
        }
        let mut requested = None;
        loop {
            if let Err(error) = self
                .reconcile_deployments(&managed, &lock, requested.as_ref())
                .await
            {
                tracing::warn!(%error, "ACME certificate deployment will retry");
            }
            requested = tokio::select! {
                _ = managed.deployment_changed.notified() => None,
                _ = sleep(Duration::from_secs(3600)) => None,
                _ = managed.deployment_requested.notified() => managed
                    .pending_deployment
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take(),
            };
        }
    }

    #[cfg(unix)]
    async fn reconcile_deployments(
        &self,
        managed: &Managed,
        lock: &Arc<std::fs::File>,
        requested: Option<&std::sync::Weak<ManagedCertificate>>,
    ) -> Result<()> {
        if let Some(entry) = &self.directory_entry
            && !crate::certs::read_config(&entry.config_dir)
                .await
                .is_ok_and(|config| {
                    config
                        .certs
                        .iter()
                        .any(|cert| entry.matches_deployments(cert))
                })
        {
            return Ok(());
        }
        let Some(installed) = managed.certificate.load_full() else {
            return Ok(());
        };
        if requested.is_some_and(|expected| !expected.ptr_eq(&Arc::downgrade(&installed))) {
            return Ok(());
        }
        let result = self.deploy_identity(&installed, lock).await;
        if self.directory_entry.is_some() {
            let target_results = match &result {
                Ok(Some(results)) => results.clone(),
                Ok(None) => return Ok(()),
                Err(_) => vec![LocalTargetResult::Unavailable; self.deploy.len()],
            };
            let verified = target_results
                .iter()
                .filter(|result| matches!(result, LocalTargetResult::Verified))
                .count();
            managed
                .local_deployment
                .store(Some(Arc::new(LocalDeploymentObservation {
                    identity: Arc::downgrade(&installed),
                    verified,
                    target_results,
                    checked_at_unix: unix_now(),
                })));
        }
        result.map(|_| ())
    }

    #[cfg(unix)]
    async fn deploy_identity(
        &self,
        installed: &ManagedCertificate,
        lock: &Arc<std::fs::File>,
    ) -> Result<Option<Vec<LocalTargetResult>>> {
        let bundle = read_saved(&self.state_dir.join(IDENTITY_FILE))
            .await?
            .context("missing installed ACME identity")?;
        let (candidate, _) = self.parse_identity(&bundle)?;
        // A newer issuance can become durable while the worker is reading.
        if candidate.key.cert != installed.key.cert {
            return Ok(None);
        }
        let material = crate::cert_deploy::Materials::from_bundle(&bundle)?;
        let targets = self.deploy.clone();
        let state_dir = self.state_dir.clone();
        let lock = lock.clone();
        tokio::task::spawn_blocking(move || {
            let _lock = lock;
            let mut results = Vec::with_capacity(targets.len());
            for (index, target) in targets.iter().enumerate() {
                let result = match target.deploy(&material, &state_dir) {
                    Ok(changed) => {
                        if changed {
                            tracing::info!(target = index, "ACME certificate deployed");
                        }
                        LocalTargetResult::Verified
                    }
                    Err(error) => {
                        tracing::warn!(target = index, %error, "ACME certificate deployment will retry");
                        LocalTargetResult::RetryPending
                    }
                };
                results.push(result);
            }
            Some(results)
        }).await.context("ACME deployment worker")
    }

    async fn cleanup_dns(&self, lock: &Arc<std::fs::File>) -> bool {
        let Some(dns) = &self.dns01 else { return true };
        if !self.issuance_enabled().await {
            return false;
        }
        match timeout(Duration::from_secs(60), dns.cleanup(&self.state_dir, lock)).await {
            Ok(Ok(())) => true,
            Ok(Err(error)) => {
                tracing::warn!(%error, "ACME DNS cleanup will retry");
                false
            }
            Err(_) => {
                tracing::warn!("ACME DNS cleanup deadline elapsed");
                false
            }
        }
    }

    async fn account(&self, lock: &Arc<std::fs::File>) -> Result<Account> {
        let builder = match (&self.outbound_family, &self.ca_file) {
            // 签发网络: the family-pinned client loads the custom root
            // itself (builder_with_http replaces the default client).
            (Some(family), root) => Account::builder_with_http(Box::new(
                FamilyClient::new(root.as_deref(), *family)?,
            )),
            (None, Some(root)) => Account::builder_with_root(root)?,
            (None, None) => Account::builder()?,
        };
        if let Some(bytes) = read_saved(&self.state_dir.join(ACCOUNT_FILE)).await? {
            let account: StoredAccount =
                serde_json::from_slice(&bytes).context("read saved ACME account")?;
            ensure!(
                account.directory == self.directory && account.email == self.email,
                "saved ACME account belongs to another directory or email; select a separate state directory"
            );
            return Ok(builder.from_credentials(account.credentials).await?);
        }
        let external = if let Some(eab) = &self.eab {
            Some(eab.key().await?)
        } else if let Some(entry) = &self.directory_entry {
            directory_eab(&entry.params)?
        } else {
            None
        };
        let contact = format!("mailto:{}", self.email);
        let created = builder
            .create(
                &NewAccount {
                    contact: &[&contact],
                    terms_of_service_agreed: true,
                    only_return_existing: false,
                },
                self.directory.clone(),
                external.as_ref(),
            )
            .await;
        let (account, credentials) = if external.is_some() {
            // CA error details can repeat the submitted key identifier.
            created.map_err(|_| anyhow::anyhow!("ACME external account registration failed"))?
        } else {
            created?
        };
        persist_private(
            &self.state_dir,
            ACCOUNT_FILE,
            lock,
            serde_json::to_vec(&StoredAccount {
                directory: self.directory.clone(),
                email: self.email.clone(),
                credentials,
            })?,
        )
        .await?;
        Ok(account)
    }

    async fn resume_order(
        &self,
        account: &Account,
        managed: &Managed,
        file: &'static str,
        dns_configuration: Option<&str>,
    ) -> Result<Option<(Order, StoredOrder)>> {
        let Some(bytes) = read_saved(&self.state_dir.join(file)).await? else {
            return Ok(None);
        };
        let saved: Option<StoredOrder> = match serde_json::from_slice(&bytes) {
            Ok(saved) => saved,
            Err(_) => {
                tracing::warn!("stored ACME order could not be decoded");
                return Ok(None);
            }
        };
        let Some(saved) = saved else { return Ok(None) };
        if saved.directory != self.directory
            || saved.account != account.id()
            || saved.key_thumbprint != account.key_thumbprint()
            || saved.domains != self.domains
            || saved.profile != self.profile
            || saved.leaf_key != self.leaf_key
            || saved.dns_configuration.as_deref() != dns_configuration
            || !same_order_origin(&self.directory, &saved.url)
        {
            return Ok(None);
        }
        if let Some(finalization) = &saved.finalization
            && (finalization.csr_der(self.leaf_key).is_err()
                || managed
                    .certificate
                    .load()
                    .as_ref()
                    .is_some_and(|identity| finalization.matches_identity(identity)))
        {
            return Ok(None);
        }
        let mut order = match account.order(saved.url.clone()).await {
            Ok(order) => order,
            Err(instant_acme::Error::Api(instant_acme::Problem {
                status: Some(404 | 410),
                ..
            })) => return Ok(None),
            Err(_) => anyhow::bail!("could not load saved ACME order"),
        };
        let state = order.state();
        if state.error.is_some() {
            return Ok(None);
        }
        let finalizing = saved.finalization.is_some();
        let validated = match state.status {
            OrderStatus::Ready => true,
            OrderStatus::Processing | OrderStatus::Valid if finalizing => true,
            OrderStatus::Pending if !finalizing && !saved.dns_validation_started => false,
            _ => return Ok(None),
        };
        if (dns_configuration.is_some() || finalizing)
            && (state.certificate.as_deref().is_some_and(|url| {
                state.status != OrderStatus::Valid || !same_order_origin(&self.directory, url)
            }) || !same_order_origin(&self.directory, &state.finalize)
                || state
                    .authorizations
                    .iter()
                    .any(|authorization| !same_order_origin(&self.directory, &authorization.url)))
        {
            return Ok(None);
        }
        ensure!(
            state.authorizations.len() == self.domains.len(),
            "saved ACME order identifiers do not match the configuration"
        );
        let mut expected: std::collections::HashSet<_> =
            self.domains.iter().map(String::as_str).collect();
        let mut authorizations = order.authorizations();
        let mut reusable = true;
        while let Some(authorization) = authorizations.next().await {
            let authorization = authorization?;
            let name = order_identifier(&authorization.identifier())?;
            ensure!(
                expected.remove(name.as_str()),
                "saved ACME order identifiers do not match the configuration"
            );
            if authorization.status == AuthorizationStatus::Valid {
                continue;
            }
            reusable &= !validated
                && (dns_configuration.is_none()
                    || (authorization.status == AuthorizationStatus::Pending
                        && authorization.challenges.iter().any(|challenge| {
                            challenge.r#type == ChallengeType::Dns01
                                && challenge.status == ChallengeStatus::Pending
                        })));
        }
        ensure!(
            expected.is_empty(),
            "saved ACME order identifiers do not match the configuration"
        );
        Ok(reusable.then_some((order, saved)))
    }

    async fn issue(&self, managed: &Managed, lock: &Arc<std::fs::File>) -> Result<i64> {
        let account = self.account(lock).await?;
        ensure!(
            self.issuance_enabled().await,
            "ACME configuration changed before ordering"
        );
        let mut dns = match &self.dns01 {
            Some(dns) => Some(dns.order(&self.state_dir, lock).await?),
            None => None,
        };
        let names: Vec<_> = self
            .domains
            .iter()
            .map(|name| match tls::ip_literal(name) {
                Some(ip) => Identifier::Ip(ip),
                None => Identifier::Dns(name.clone()),
            })
            .collect();
        let request = NewOrder::new(&names);
        let request = if let Some(profile) = &self.profile {
            request.profile(profile)
        } else {
            request
        };
        let (checkpoint, dns_configuration) = match (&self.directory_entry, &dns) {
            (Some(entry), Some(_)) => {
                let configuration = serde_json::to_vec(&(&entry.key, &entry.params))?;
                let binding = URL_SAFE_NO_PAD.encode(digest(&SHA256, &configuration));
                (Some(DNS_ORDER_FILE), Some(binding))
            }
            (Some(_), None) => (Some(HTTP_ORDER_FILE), None),
            (None, _) => (None, None),
        };
        let saved = match checkpoint {
            Some(file) => {
                self.resume_order(&account, managed, file, dns_configuration.as_deref())
                    .await?
            }
            None => None,
        };
        let resumed = saved.is_some();
        let (mut order, mut stored) = match saved {
            Some((order, stored)) => (order, Some(stored)),
            None => (account.new_order(&request).await?, None),
        };
        if let Some(profile) = &self.profile {
            ensure!(
                order.state().profile.as_deref() == Some(profile.as_str()),
                "ACME order did not confirm the configured profile"
            );
        }
        if let Some(file) = checkpoint
            && !resumed
            && matches!(
                order.state().status,
                OrderStatus::Pending | OrderStatus::Ready
            )
            && same_order_origin(&self.directory, order.url())
        {
            let state = StoredOrder {
                directory: self.directory.clone(),
                account: account.id().to_owned(),
                key_thumbprint: account.key_thumbprint().to_owned(),
                domains: self.domains.clone(),
                profile: self.profile.clone(),
                leaf_key: self.leaf_key,
                url: order.url().to_owned(),
                dns_configuration,
                dns_validation_started: false,
                finalization: None,
            };
            persist_private(&self.state_dir, file, lock, serde_json::to_vec(&state)?).await?;
            stored = Some(state);
        }
        let resumed_ready = resumed && order.state().status == OrderStatus::Ready;
        let resumed_finalization = stored
            .as_ref()
            .is_some_and(|saved| saved.finalization.is_some());
        if resumed && checkpoint == Some(DNS_ORDER_FILE) {
            if resumed_finalization {
                tracing::info!("ACME DNS-01 finalization resumed");
            } else if resumed_ready {
                tracing::info!("ACME DNS-01 ready order resumed");
            } else {
                tracing::info!("ACME DNS-01 order resumed");
            }
        }
        let challenges = OrderChallenges(managed);
        let mut authorizations = order.authorizations();
        while let Some(auth) = authorizations.next().await {
            let mut auth = auth?;
            match auth.status {
                AuthorizationStatus::Valid => continue,
                AuthorizationStatus::Pending => {}
                _ => anyhow::bail!("ACME authorization is not pending or valid"),
            }
            let mut challenge = auth
                .challenge(if dns.is_some() {
                    ChallengeType::Dns01
                } else {
                    ChallengeType::Http01
                })
                .context("ACME server did not offer the configured challenge type")?;
            let authorized = order_identifier(challenge.identifier())?;
            ensure!(
                self.domains.contains(&authorized) && valid_token(&challenge.token),
                "unexpected ACME challenge host or token"
            );
            if let Some(dns) = dns.as_mut() {
                ensure!(
                    self.issuance_enabled().await,
                    "ACME configuration changed before publishing DNS-01 validation"
                );
                dns.provision(&authorized, challenge.key_authorization().dns_value())
                    .await?;
                ensure!(
                    self.issuance_enabled().await,
                    "ACME configuration changed before submitting DNS-01 validation"
                );
                // Restart cleanup may remove the TXT while the CA is still validating.
                // After notification, only an order with completed authorization is reusable.
                if let Some(saved) = &mut stored
                    && !saved.dns_validation_started
                {
                    saved.dns_validation_started = true;
                    persist_private(
                        &self.state_dir,
                        DNS_ORDER_FILE,
                        lock,
                        serde_json::to_vec(saved)?,
                    )
                    .await?;
                    ensure!(
                        self.issuance_enabled().await,
                        "ACME configuration changed before submitting DNS-01 validation"
                    );
                }
            } else {
                challenges
                    .0
                    .challenges
                    .write()
                    .expect("ACME challenge lock")
                    .insert(
                        challenge.token.clone(),
                        (
                            authorized,
                            Bytes::copy_from_slice(
                                challenge.key_authorization().as_str().as_bytes(),
                            ),
                        ),
                    );
            }
            if !resumed || challenge.status == ChallengeStatus::Pending {
                challenge.set_ready().await?;
            }
        }
        if resumed && checkpoint == Some(HTTP_ORDER_FILE) {
            if resumed_finalization {
                tracing::info!("ACME HTTP-01 finalization resumed");
            } else {
                tracing::info!("ACME HTTP-01 order resumed");
            }
        }
        let policy = RetryPolicy::new().timeout(ORDER_WAIT);
        if !resumed_ready && !resumed_finalization {
            ensure!(
                order.poll_ready(&policy).await? == OrderStatus::Ready,
                "ACME order could not become ready"
            );
        }
        drop(challenges);
        ensure!(
            self.issuance_enabled().await,
            "ACME configuration changed before finalization"
        );
        // Custom HTTP-01 CAs may use a separate finalization origin. Continue
        // issuing through them without a resumable CSR checkpoint.
        let finalization_file = checkpoint.filter(|file| {
            *file == DNS_ORDER_FILE || same_order_origin(&self.directory, &order.state().finalize)
        });
        let (key, chain) = if let (Some(saved), Some(file)) = (stored.as_mut(), finalization_file) {
            if saved.finalization.is_none() {
                saved.finalization =
                    Some(StoredFinalization::prepare(&self.domains, self.leaf_key)?);
                persist_private(&self.state_dir, file, lock, serde_json::to_vec(saved)?).await?;
            }
            let material = saved
                .finalization
                .take()
                .context("missing ACME finalization material")?;
            let csr = material.csr_der(self.leaf_key)?;
            ensure!(
                self.issuance_enabled().await,
                "ACME configuration changed before finalization"
            );
            if order.state().status == OrderStatus::Ready {
                ensure!(
                    same_order_origin(&self.directory, &order.state().finalize),
                    "unexpected ACME finalization URL"
                );
                order.finalize_csr(&csr).await?;
            }
            let chain = if resumed_finalization || file == DNS_ORDER_FILE {
                self.poll_saved_certificate(&mut order).await?
            } else {
                order.poll_certificate(&policy).await?
            };
            (material.private_key, chain)
        } else {
            if let Some(file) = checkpoint {
                // A CSR submission can reach the CA even if its reply is lost.
                // Retire a checkpoint that cannot preserve its CSR on this CA.
                persist_private(&self.state_dir, file, lock, b"null".to_vec()).await?;
                ensure!(
                    self.issuance_enabled().await,
                    "ACME configuration changed before finalization"
                );
            }
            let material = StoredFinalization::prepare(&self.domains, self.leaf_key)?;
            order
                .finalize_csr(&material.csr_der(self.leaf_key)?)
                .await?;
            (material.private_key, order.poll_certificate(&policy).await?)
        };
        let bundle = match self.profile.as_deref() {
            Some(profile) => format!("{PROFILE_MARKER}{profile}\n{}\n{key}", chain.trim_end()),
            None => format!("{}\n{key}", chain.trim_end()),
        };
        let (certificate, renew_at) = self.parse_identity(bundle.as_bytes())?;
        ensure!(
            self.issuance_enabled().await,
            "ACME configuration changed before installing the certificate"
        );
        persist_private(&self.state_dir, IDENTITY_FILE, lock, bundle.into_bytes()).await?;
        managed.certificate.store(Some(Arc::new(certificate)));
        if self.directory_entry.is_some() {
            managed.identity_changed.notify_one();
        }
        #[cfg(unix)]
        managed.deployment_changed.notify_one();
        // A crash or failed tombstone can leave a checkpoint for the installed
        // identity. The next issuance skips it by its public key.
        if let Some(file) = finalization_file.filter(|_| stored.is_some())
            && persist_private(&self.state_dir, file, lock, b"null".to_vec())
                .await
                .is_err()
        {
            tracing::warn!("could not clear installed ACME order checkpoint");
        }
        Ok(renew_at)
    }

    async fn poll_saved_certificate(&self, order: &mut Order) -> Result<String> {
        timeout(ORDER_WAIT, async {
            let mut delay = Duration::from_millis(250);
            loop {
                let state = order.state();
                ensure!(state.error.is_none(), "ACME finalization failed");
                match state.status {
                    OrderStatus::Valid => {
                        ensure!(
                            state
                                .certificate
                                .as_deref()
                                .is_some_and(|url| same_order_origin(&self.directory, url)),
                            "unexpected ACME certificate URL"
                        );
                        return order
                            .certificate()
                            .await?
                            .context("missing ACME certificate");
                    }
                    OrderStatus::Ready | OrderStatus::Processing => {}
                    _ => anyhow::bail!("ACME order could not finish finalization"),
                }
                sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(5));
                order.refresh().await?;
            }
        })
        .await
        .context("ACME finalization deadline elapsed")?
    }

    fn parse_identity(&self, bytes: &[u8]) -> Result<(ManagedCertificate, i64)> {
        let mut certificate = validate_identity(bytes, &self.domains)?;
        if let Some(entry) = &self.directory_entry {
            let bundle = std::str::from_utf8(bytes)?;
            let loaded = crate::certs::provider::LoadedCert::parse(&entry.key, bundle, bundle)?;
            let mut names: std::collections::BTreeSet<_> = loaded
                .info
                .dns_names
                .iter()
                .map(|name| match name.strip_prefix("*.") {
                    Some(suffix) => canonical_host(suffix).map(|suffix| format!("*.{suffix}")),
                    None => canonical_host(name).map(|name| name.into_owned()),
                })
                .collect::<Option<_>>()
                .context("directory ACME certificate contains an invalid DNS SAN")?;
            names.extend(loaded.info.ip_addresses.iter().map(|ip| match ip {
                IpAddr::V4(ip) => ip.to_string(),
                IpAddr::V6(ip) => format!("[{ip}]"),
            }));
            ensure!(
                names.len() == self.domains.len()
                    && self.domains.iter().all(|name| names.contains(name)),
                "directory ACME certificate SANs must match configured identifiers"
            );
            certificate.key = loaded.tls.clone();
            certificate.directory = Some(Arc::new(loaded));
            certificate.issued_profile = stored_profile(bytes).map(str::to_owned);
        }
        let lead = i64::from(self.renew_before_hours) * 3600;
        let renew_at =
            certificate.expires - lead.min((certificate.expires - certificate.starts) / 3);
        Ok((certificate, renew_at))
    }
}

fn order_identifier(identifier: &AuthorizedIdentifier<'_>) -> Result<String> {
    Ok(match identifier.identifier {
        Identifier::Ip(ip) if !identifier.wildcard => match ip {
            IpAddr::V4(ip) => ip.to_string(),
            IpAddr::V6(ip) => format!("[{ip}]"),
        },
        Identifier::Dns(name) if tls::ip_literal(name).is_none() => identifier.to_string(),
        _ => anyhow::bail!("unexpected ACME identifier type"),
    })
}

fn same_order_origin(directory: &str, url: &str) -> bool {
    if url.contains('#') {
        return false;
    }
    let (Ok(directory), Ok(order)) = (directory.parse::<Uri>(), url.parse::<Uri>()) else {
        return false;
    };
    order.scheme() == Some(&Scheme::HTTPS)
        && order.authority().is_some_and(|authority| {
            valid_authority(authority)
                && directory.authority().is_some_and(|ca| {
                    ca.host().eq_ignore_ascii_case(authority.host())
                        && ca.port_u16().unwrap_or(443) == authority.port_u16().unwrap_or(443)
                })
        })
}

fn validate_identity(bytes: &[u8], domains: &[String]) -> Result<ManagedCertificate> {
    let chain =
        CertificateDer::pem_slice_iter(bytes).collect::<std::result::Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_slice(bytes)?;
    let key = CertifiedKey::from_der(chain, key, &aws_lc_rs::default_provider())?;
    key.keys_match()?;
    let mut verifier = ResolvesServerCertUsingSni::new();
    for domain in domains {
        if let Some(ip) = tls::ip_literal(domain) {
            tls::verify_ip(&key, ip).context("ACME certificate does not cover a configured IP")?;
        } else if domain.starts_with("*.") {
            tls::verify_wildcard(&key, domain)
                .context("ACME certificate does not cover a configured wildcard")?;
        } else {
            verifier
                .add(domain, key.clone())
                .context("ACME certificate does not cover a configured domain")?;
        }
    }
    let (_, leaf) = X509Certificate::from_der(key.end_entity_cert()?.as_ref())
        .map_err(|_| anyhow::anyhow!("invalid ACME leaf certificate"))?;
    let starts = leaf.validity().not_before.timestamp();
    let expires = leaf.validity().not_after.timestamp();
    let leaf_key = LeafKey::from_certificate(&leaf);
    let now = unix_now();
    ensure!(
        starts <= now && expires > now,
        "ACME certificate is outside its validity period"
    );
    Ok(ManagedCertificate {
        key: Arc::new(key),
        starts,
        expires,
        directory: None,
        issued_profile: None,
        leaf_key,
    })
}

pub(crate) async fn persist_private(
    state_dir: &Path,
    name: &'static str,
    lock: &Arc<std::fs::File>,
    bytes: Vec<u8>,
) -> Result<()> {
    let dir = state_dir.to_owned();
    let lock = lock.clone();
    tokio::task::spawn_blocking(move || {
        let _lock = lock;
        let mut file = tempfile::NamedTempFile::new_in(&dir)?;
        file.write_all(&bytes)?;
        file.as_file().sync_all()?;
        file.persist(dir.join(name))?;
        #[cfg(unix)]
        std::fs::File::open(&dir)?.sync_all()?;
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    Ok(())
}

impl ExternalBinding {
    async fn key(&self) -> Result<ExternalAccountKey> {
        let bytes = read_saved(&self.hmac_key_file)
            .await
            .context("read ACME EAB HMAC key file")?
            .context("missing ACME EAB HMAC key file")?;
        let encoded = std::str::from_utf8(&bytes)
            .context("ACME EAB key must be base64url")?
            .trim();
        let key = decode_eab_key(encoded)?;
        Ok(ExternalAccountKey::new(self.key_id.clone(), &key))
    }
}

pub(crate) fn decode_eab_key(encoded: &str) -> Result<Vec<u8>> {
    ensure!(
        !encoded.is_empty() && encoded.len() <= 4096,
        "invalid ACME EAB HMAC key length"
    );
    let key = URL_SAFE_NO_PAD
        .decode(encoded)
        .or_else(|_| URL_SAFE.decode(encoded))
        .map_err(|_| anyhow::anyhow!("invalid ACME EAB base64url key"))?;
    ensure!(
        key.len() >= 32,
        "ACME EAB HS256 key needs at least 32 bytes"
    );
    Ok(key)
}

pub(crate) async fn read_saved(path: &Path) -> Result<Option<Vec<u8>>> {
    match tokio::fs::symlink_metadata(path).await {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
        Ok(info) => {
            ensure!(info.is_file(), "ACME state must be a regular file");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                ensure!(
                    info.permissions().mode() & 0o077 == 0,
                    "ACME state files must be private"
                );
            }
            read_file(path).await.map(Some)
        }
    }
}

/// WP-32 签发网络: the CA outbound client pinned to one address family
/// — binding the local socket (0.0.0.0 / [::]) forces every connect
/// attempt onto that family, IPv6 or IPv4.
struct FamilyClient {
    client: hyper_util::client::legacy::Client<
        hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
        instant_acme::BodyWrapper<hyper::body::Bytes>,
    >,
}

impl FamilyClient {
    fn new(
        root: Option<&Path>,
        family: crate::dns01::OutboundFamily,
    ) -> Result<Self> {
        let mut connector = hyper_util::client::legacy::connect::HttpConnector::new();
        // build() 默认放开 https；手工构造的连接器要显式放开。
        connector.enforce_http(false);
        connector.set_local_address(Some(family.local_address()));
        let mut roots = rustls::RootCertStore::empty();
        match root {
            Some(path) => {
                use rustls::pki_types::{CertificateDer, pem::PemObject};
                let pem = std::fs::read(path).context("read ACME CA file")?;
                let der = CertificateDer::from_pem_slice(&pem)
                    .context("parse ACME CA certificate")?;
                roots.add(der).context("trust the ACME CA certificate")?;
            }
            None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
        }
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let https = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_or_http()
            .enable_http1()
            .wrap_connector(connector);
        let client = hyper_util::client::legacy::Client::builder(
            hyper_util::rt::TokioExecutor::new(),
        )
        .retry_canceled_requests(false)
        .build(https);
        Ok(Self { client })
    }
}

impl instant_acme::HttpClient for FamilyClient {
    fn request(
        &self,
        request: hyper::http::Request<instant_acme::BodyWrapper<hyper::body::Bytes>>,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = std::result::Result<
                        instant_acme::BytesResponse,
                        instant_acme::Error,
                    >,
                > + Send,
        >,
    > {
        let client = self.client.clone();
        Box::pin(async move {
            let response = client
                .request(request)
                .await
                .map_err(|error| instant_acme::Error::Other(Box::new(error)))?;
            Ok(instant_acme::BytesResponse::from(response))
        })
    }
}

/// WP-32 立即续期: the issuer loop's wait — ends early when the renew
/// endpoint wakes it (a stored permit survives between waits).
pub(crate) async fn wait_or_renew(managed: &Managed, duration: Duration) {
    let notified = managed.renew_requested.notified();
    tokio::select! {
        () = tokio::time::sleep(duration) => {}
        () = notified => {}
    }
}

pub(crate) fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn stored_profile(bytes: &[u8]) -> Option<&str> {
    let line = bytes.split(|byte| *byte == b'\n').next()?;
    std::str::from_utf8(line.strip_prefix(PROFILE_MARKER.as_bytes())?).ok()
}

fn valid_token(token: &str) -> bool {
    (1..=128).contains(&token.len())
        && token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

pub(crate) async fn serve_challenges(listener: TcpListener, managed: Arc<Managed>) {
    let mut connections = JoinSet::new();
    let mut http = http1::Builder::new();
    http.timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(5))
        .keep_alive(false);
    loop {
        tokio::select! {
            _ = connections.join_next(), if !connections.is_empty() => {},
            socket = listener.accept(), if connections.len() < 64 => {
                let Ok((socket, _)) = socket else {
                    sleep(Duration::from_millis(50)).await;
                    continue;
                };
                let managed = managed.clone();
                let http = http.clone();
                connections.spawn(async move {
                    let service = service_fn(|request| std::future::ready(Ok::<_, Infallible>(challenge_response(&managed, &request))));
                    let _ = timeout(Duration::from_secs(5), http.serve_connection(TokioIo::new(socket), service)).await;
                });
            }
        }
    }
}

fn challenge_response<B>(managed: &Managed, request: &Request<B>) -> Response<Full<Bytes>> {
    let value = (|| {
        if request.method() != Method::GET
            || request.version() != Version::HTTP_11
            || request.uri().authority().is_some()
            || request.uri().scheme().is_some()
            || request.uri().query().is_some()
        {
            return None;
        }
        let token = request
            .uri()
            .path()
            .strip_prefix(CHALLENGE_PATH)
            .filter(|token| valid_token(token))?;
        let mut fields = request.headers().get_all(HOST).iter();
        let host: Authority = fields.next()?.to_str().ok()?.parse().ok()?;
        if fields.next().is_some() || !valid_authority(&host) {
            return None;
        }
        let host = canonical_host(host.host())?;
        let challenges = managed.challenges.read().expect("ACME challenge lock");
        challenges
            .get(token)
            .filter(|(domain, _)| domain == host.as_ref())
            .map(|(_, value)| value.clone())
    })();
    let mut response = Response::builder().header(CACHE_CONTROL, "no-store");
    if let Some(value) = value {
        response = response.header(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        response
            .body(Full::new(value))
            .expect("ACME challenge response")
    } else {
        response
            .status(StatusCode::NOT_FOUND)
            .body(Full::default())
            .expect("ACME challenge response")
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn renew_request_ends_the_wait_immediately() {
        let managed = std::sync::Arc::new(Managed::default());
        // A stored permit (request first, wait after) ends an hour-long
        // wait at once.
        managed.request_renew();
        let start = std::time::Instant::now();
        wait_or_renew(&managed, Duration::from_secs(3600)).await;
        assert!(start.elapsed() < Duration::from_secs(1));
        // Without a request the wait runs its full (short) duration.
        let managed = std::sync::Arc::new(Managed::default());
        let start = std::time::Instant::now();
        wait_or_renew(&managed, Duration::from_millis(50)).await;
        assert!(start.elapsed() >= Duration::from_millis(45));
    }
    use super::*;

    #[test]
    fn saved_acme_request_requires_its_matching_key_and_algorithm() -> Result<()> {
        let domains = ["*.example.test".to_owned()];
        let mut material = StoredFinalization::prepare(&domains, LeafKey::P256)?;
        material.csr_der(LeafKey::P256)?;
        assert!(material.csr_der(LeafKey::P384).is_err());
        material.private_key = StoredFinalization::prepare(&domains, LeafKey::P256)?.private_key;
        assert!(material.csr_der(LeafKey::P256).is_err());
        Ok(())
    }

    #[test]
    fn saved_http_order_must_use_the_ca_https_origin() {
        let directory = "https://ca.example.test/directory";
        assert!(same_order_origin(
            directory,
            "https://CA.example.test:443/orders/1"
        ));
        for invalid in [
            "http://ca.example.test/orders/1",
            "https://ca.example.test:8443/orders/1",
            "https://different.example.test/orders/1",
            "https://other@ca.example.test/orders/1",
            "https://ca.example.test/orders/1#fragment",
            "/orders/1",
        ] {
            assert!(!same_order_origin(directory, invalid), "{invalid}");
        }
    }

    #[test]
    fn challenge_matches_the_exact_host_and_token_and_is_removed() {
        let managed = Managed::default();
        let guard = OrderChallenges(&managed);
        managed.challenges.write().unwrap().insert(
            "token-01".into(),
            ("app.test".into(), Bytes::from_static(b"proof")),
        );
        let check = |host: &str, path: &str| {
            let req = Request::builder()
                .uri(path)
                .header(HOST, host)
                .body(())
                .unwrap();
            challenge_response(&managed, &req).status()
        };
        assert_eq!(
            check("APP.TEST:80", "/.well-known/acme-challenge/token-01"),
            StatusCode::OK
        );
        assert_eq!(
            check("other.test", "/.well-known/acme-challenge/token-01"),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            check("app.test", "/.well-known/acme-challenge/token-01?query"),
            StatusCode::NOT_FOUND
        );
        drop(guard);
        assert_eq!(
            check("app.test", "/.well-known/acme-challenge/token-01"),
            StatusCode::NOT_FOUND
        );
    }
}
