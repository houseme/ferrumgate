//! WP-31 certificate entry model and sources: the `ssl.json` data model,
//! normalization/validation, certificate info parsing, the SNI index and
//! the `CertProvider` surface for the web service and admin HTTPS.
//! This file also carries the module runtime (steps 6/7/9): the
//! [`SslState`] that loads `ssl.json`, the renewal scheduler and the
//! summary/metrics surface. Routes, real WP-32 issuance and deploy
//! wiring follow in later batches.
#![allow(dead_code)]

pub(crate) mod deploy;
pub mod index;
pub mod info;
pub(crate) mod legacy;
pub mod model;
pub mod provider;
pub mod routes;
pub mod source;
pub mod validate;

pub(crate) use legacy::Certificates;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

use anyhow::Context as _;
use arc_swap::ArcSwap;

use crate::certs::index::CertIndex;
use crate::certs::info::CertInfo;
use crate::certs::model::{Cert, CertSource, FileConfig, Settings};
use crate::certs::provider::{LoadedCert, Provider};
use crate::certs::validate::normalize;

/// `Settings` snapshots are handed out by [`SslState::settings`] and the
/// scheduler, but the serde model does not derive `Clone`. A local
/// manual impl keeps the model file untouched.
impl Clone for Settings {
    fn clone(&self) -> Self {
        Self {
            enable: self.enable,
            renew_before_days: self.renew_before_days,
            short_lived_renew_hours: self.short_lived_renew_hours,
            default_email: self.default_email.clone(),
        }
    }
}

/// The `ssl.json` file name under the config directory.
const SSL_CONFIG_FILE: &str = "ssl.json";

/// Renewal thresholds are day/hour based (§3.3 续期调度).
const DAY: Duration = Duration::from_secs(60 * 60 * 24);
const HOUR: Duration = Duration::from_secs(60 * 60);

/// Upstream `shortLivedLife`: certificates with a total lifetime under
/// ten days renew on the short-lived hourly schedule.
const SHORT_LIVED_LIFE: Duration = Duration::from_secs(10 * 60 * 60 * 24);
/// The ACME profile name that marks an entry short-lived.
const SHORT_LIVED_PROFILE: &str = "shortlived";

const SECONDS_PER_DAY: f64 = 86_400.0;

/// Per-entry failure records: entry key → (latest error text, when it
/// happened). Scheduler backoff reads the timestamp.
type Failures = BTreeMap<String, (String, Instant)>;

#[derive(Default)]
struct ActiveFileSources {
    // Preserve configuration order, including ties against stored certificates.
    order: Vec<String>,
    entries: Vec<Cert>,
}

impl ActiveFileSources {
    fn from_config(config: &FileConfig) -> Self {
        let entries: Vec<_> = config
            .certs
            .iter()
            .filter(|cert| cert.enable)
            .filter(|cert| matches!(cert.source, CertSource::File | CertSource::FnOS))
            .map(|cert| Cert {
                key: cert.key.clone(),
                source: cert.source,
                cert_file: cert.cert_file.clone(),
                key_file: cert.key_file.clone(),
                fnos_domain: cert.fnos_domain.clone(),
                ..Cert::default()
            })
            .collect();
        let order = if entries.is_empty() {
            Vec::new()
        } else {
            config
                .certs
                .iter()
                .filter(|cert| cert.enable)
                .map(|cert| cert.key.clone())
                .collect()
        };
        Self { order, entries }
    }
}

/// Reads and normalizes `config_dir/ssl.json`. A missing file is the
/// default config (自动续签开启、没有证书); a file that exists but cannot
/// be read or parsed — or fails normalization — is an error: upstream
/// semantics have the whole module initialization (process start) fail
/// on a broken `ssl.json`.
pub(crate) async fn read_config(config_dir: &Path) -> anyhow::Result<FileConfig> {
    let path = config_dir.join(SSL_CONFIG_FILE);
    let bytes = match tokio::fs::read(&path).await {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(FileConfig::default());
        }
        Err(error) => {
            return Err(anyhow::Error::new(error).context(format!("读取 {} 失败", path.display())));
        }
    };
    let mut config: FileConfig =
        serde_json::from_slice(&bytes).with_context(|| format!("解析 {} 失败", path.display()))?;
    normalize(&mut config).map_err(|error| {
        anyhow::Error::new(error).context(format!("{} 校验失败", path.display()))
    })?;
    Ok(config)
}

/// Loads enabled entries, recording individual failures without blocking
/// other entries.
async fn collect_config(
    config_dir: &Path,
    config: &FileConfig,
) -> (Vec<Arc<LoadedCert>>, Failures) {
    let mut loaded = Vec::new();
    let mut failures = Failures::default();
    for cert in config.certs.iter().filter(|cert| cert.enable) {
        match crate::certs::source::load_entry(cert, config_dir).await {
            Ok(Some(loaded_cert)) => loaded.push(loaded_cert),
            Ok(None) => {}
            Err(error) => {
                failures.insert(cert.key.clone(), (error, Instant::now()));
            }
        }
    }
    (loaded, failures)
}

/// The certificate module runtime state: the published SNI index, the
/// current settings, per-entry failure records and a mirror of the
/// loaded set (so summary/metrics classify entries without reaching
/// into the provider).
pub struct SslState {
    provider: Arc<Provider>,
    settings: RwLock<Settings>,
    /// Entry key → (latest error text, when it happened).
    failures: Mutex<Failures>,
    /// Mirror of what is currently published in the provider.
    loaded: Mutex<Vec<Arc<LoadedCert>>>,
    file_sources: ArcSwap<ActiveFileSources>,
    managed: Option<Arc<crate::acme::Managed>>,
}

/// Why a certificate deployment recheck could not be scheduled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalDeploymentRequestError {
    /// No local deployment is active for the selected entry.
    Unavailable,
    /// The saved entry no longer matches the running deployment.
    ConfigurationChanged,
    /// The current certificate has not been observed by the deployment worker.
    PendingObservation,
    /// The request refers to a previous certificate identity.
    StaleFingerprint,
}

/// Loads `config_dir/ssl.json` and builds the initial certificate
/// state. A present-but-broken `ssl.json` fails module initialization;
/// a failing single entry only excludes itself from the index.
pub async fn load(config_dir: &Path) -> Result<SslState, anyhow::Error> {
    Ok(load_config(config_dir, read_config(config_dir).await?, None).await)
}

/// Builds certificate state from the same snapshot used by directory preflight.
pub(crate) async fn load_config(
    config_dir: &Path,
    config: FileConfig,
    managed: Option<Arc<crate::acme::Managed>>,
) -> SslState {
    let (loaded, failures) = collect_config(config_dir, &config).await;
    let file_sources = ActiveFileSources::from_config(&config);
    let provider = Provider::empty();
    provider.publish(CertIndex::build(loaded.iter().cloned()));
    let state = SslState {
        provider: Arc::new(provider),
        settings: RwLock::new(config.settings),
        failures: Mutex::new(failures),
        loaded: Mutex::new(loaded),
        file_sources: ArcSwap::from_pointee(file_sources),
        managed,
    };
    state.refresh_acme();
    state
}

impl SslState {
    pub(crate) fn request_local_deployment(
        &self,
        cert: &Cert,
        fingerprint: &str,
    ) -> Result<(), LocalDeploymentRequestError> {
        self.managed
            .as_ref()
            .ok_or(LocalDeploymentRequestError::Unavailable)?
            .request_local_deployment(cert, fingerprint)
    }

    /// WP-32 立即续期: drops the entry's failure record (the backoff
    /// window ends) and wakes the issuer loop.
    pub(crate) fn request_renew(&self, key: &str) -> bool {
        self.failures
            .lock()
            .expect("failures 锁")
            .remove(key);
        match self.managed.as_ref() {
            Some(managed) => {
                managed.request_renew();
                true
            }
            None => false,
        }
    }

    pub(crate) fn acme_status(
        &self,
        cert: &Cert,
    ) -> (bool, Option<Arc<crate::acme::ManagedCertificate>>) {
        self.managed
            .as_ref()
            .map_or((false, None), |managed| managed.directory_status(cert))
    }

    /// The certificate surface shared with TLS acceptors.
    pub fn provider(&self) -> Arc<Provider> {
        Arc::clone(&self.provider)
    }

    /// Returns DNS and IP SANs on currently valid, loaded leaf certificates.
    pub fn valid_domain_names(&self, now: SystemTime) -> Vec<String> {
        let mut names = BTreeSet::new();
        for cert in self.loaded.lock().expect("loaded 锁").iter() {
            if cert.info.not_before.is_some_and(|start| start <= now)
                && cert.not_after.is_some_and(|end| now < end)
            {
                names.extend(cert.info.dns_names.iter().cloned());
                names.extend(cert.info.ip_addresses.iter().map(ToString::to_string));
            }
        }
        names.into_iter().collect()
    }

    /// Snapshot of the current settings.
    pub fn settings(&self) -> Settings {
        self.settings.read().expect("settings 锁").clone()
    }

    /// Re-runs the load logic against `config_dir` and swaps the results
    /// into the running state: settings, failure records and — the part
    /// TLS acceptors observe — a freshly published provider index with a
    /// bumped version. A broken `ssl.json` leaves the state untouched.
    pub async fn reload(&self, config_dir: &Path) {
        let config = match read_config(config_dir).await {
            Ok(config) => config,
            Err(error) => {
                tracing::warn!(%error, "ssl 重载失败，沿用现有证书索引");
                return;
            }
        };
        let (loaded, failures) = collect_config(config_dir, &config).await;
        self.file_sources
            .store(Arc::new(ActiveFileSources::from_config(&config)));
        *self.settings.write().expect("settings 锁") = config.settings;
        *self.failures.lock().expect("failures 锁") = failures;
        self.publish(loaded);
    }

    /// Replaces the published index (bumping the provider version) and
    /// the summary/metrics mirror, keeping both in step.
    fn publish(&self, mut loaded: Vec<Arc<LoadedCert>>) {
        let mut active = self.loaded.lock().expect("loaded 锁");
        self.overlay_acme(&mut loaded);
        self.provider
            .publish(CertIndex::build(loaded.iter().cloned()));
        *active = loaded;
    }

    fn overlay_acme(&self, loaded: &mut Vec<Arc<LoadedCert>>) -> bool {
        let Some(certificate) = self
            .managed
            .as_ref()
            .and_then(|managed| managed.certificate.load_full())
            .and_then(|certificate| certificate.directory.clone())
        else {
            return false;
        };
        if let Some(active) = loaded
            .iter_mut()
            .find(|item| item.entry == certificate.entry)
        {
            if Arc::ptr_eq(active, &certificate) {
                return false;
            }
            *active = certificate;
        } else {
            loaded.push(certificate);
        }
        true
    }

    pub(crate) fn refresh_acme(&self) {
        if self.managed.is_none() {
            return;
        }
        let mut loaded = self.loaded.lock().expect("loaded 锁");
        if self.overlay_acme(&mut loaded) {
            self.provider
                .publish(CertIndex::build(loaded.iter().cloned()));
        }
    }

    /// Classifies the published certificates (§3.3 展示与观测):
    /// expiring within the settings' `renew_before_days` window (kept
    /// disjoint from expired), already expired, and failing entries.
    pub fn summary(&self, settings: &Settings, now: SystemTime) -> CertSummary {
        let loaded = self.loaded.lock().expect("loaded 锁");
        let window = DAY * settings.renew_before_days;
        let mut expiring = 0;
        let mut expired = 0;
        for cert in loaded.iter() {
            let Some(not_after) = cert.not_after else {
                continue;
            };
            if not_after < now {
                expired += 1;
            } else if not_after
                .duration_since(now)
                .is_ok_and(|remaining| remaining < window)
            {
                expiring += 1;
            }
        }
        let failing = self.failures.lock().expect("failures 锁").len();
        CertSummary {
            expiring,
            expired,
            failing,
        }
    }

    /// Prometheus-style sample pairs (§3.3 展示与观测): per certificate
    /// the whole days remaining (floor, negative once expired) and the
    /// expiry timestamp. Certificates without a known expiry are skipped.
    pub fn metrics(&self, now: SystemTime) -> Vec<(String, f64)> {
        let loaded = self.loaded.lock().expect("loaded 锁");
        let mut samples = Vec::with_capacity(loaded.len() * 2);
        for cert in loaded.iter() {
            let Some(not_after) = cert.not_after else {
                continue;
            };
            let label = &*cert.entry;
            let remaining = match not_after.duration_since(now) {
                Ok(remaining) => remaining.as_secs_f64(),
                Err(error) => -error.duration().as_secs_f64(),
            };
            samples.push((
                format!("ferrumgate_cert_days_remaining{{cert=\"{label}\"}}"),
                (remaining / SECONDS_PER_DAY).floor(),
            ));
            let expires_at = not_after
                .duration_since(SystemTime::UNIX_EPOCH)
                .map_or(0.0, |since| since.as_secs_f64());
            samples.push((
                format!("ferrumgate_cert_expiry_timestamp_seconds{{cert=\"{label}\"}}"),
                expires_at,
            ));
        }
        samples
    }

    async fn refresh_active_files(&self, config_dir: &Path, now: SystemTime) {
        let sources = self.file_sources.load_full();
        if sources.entries.is_empty() {
            return;
        }
        let mut loaded: HashMap<_, _> = self
            .loaded
            .lock()
            .expect("loaded 锁")
            .iter()
            .map(|cert| (cert.entry.clone(), Arc::clone(cert)))
            .collect();
        let mut changed = false;
        for source in &sources.entries {
            let result = crate::certs::source::load_entry(source, config_dir).await;
            let error = match result {
                Ok(Some(candidate)) => {
                    if candidate.info.not_before.is_none_or(|start| start > now)
                        || candidate.not_after.is_none_or(|end| now >= end)
                    {
                        Some("文件证书不在有效期内".to_string())
                    } else {
                        // Loading already checked that the key matches the leaf.
                        if loaded
                            .get(source.key.as_str())
                            .is_none_or(|current| current.chain != candidate.chain)
                        {
                            loaded.insert(candidate.entry.clone(), candidate);
                            changed = true;
                        }
                        None
                    }
                }
                Ok(None) => Some("文件来源没有可用证书".to_string()),
                Err(error) => Some(error),
            };
            let mut failures = self.failures.lock().expect("failures 锁");
            if let Some(error) = error {
                failures.insert(source.key.clone(), (error, Instant::now()));
            } else {
                failures.remove(&source.key);
            }
        }
        if changed {
            self.publish(
                sources
                    .order
                    .iter()
                    .filter_map(|key| loaded.remove(key.as_str()))
                    .collect(),
            );
        }
    }

    /// One scheduler round: re-read `ssl.json` (settings, entry set,
    /// stored content), check every enabled ACME entry with
    /// [`needs_renewal`], re-read every other source, then republish the
    /// index wholesale (§3.3 证书索引的发布). Entries that failed less
    /// than `backoff` ago keep the previous certificate and failure
    /// record; a failing load keeps the last good certificate in the
    /// index. Failing entries never block the others.
    async fn tick(&self, config_dir: &Path, backoff: Duration) {
        let config = match read_config(config_dir).await {
            Ok(config) => config,
            Err(error) => {
                // ssl.json 读不了/解析不了：维持现状，下一轮再试。
                tracing::warn!(%error, "ssl 调度轮跳过：配置不可用");
                return;
            }
        };
        // 设置随时跟随文件，阈值变化即刻生效。
        let settings = config.settings.clone();
        *self.settings.write().expect("settings 锁") = settings.clone();
        if !settings.enable {
            // Refresh the already active paths without adopting staged edits.
            self.refresh_active_files(config_dir, SystemTime::now())
                .await;
            return;
        }
        let now_instant = Instant::now();
        let now = SystemTime::now();
        let previous: HashMap<String, Arc<LoadedCert>> = self
            .loaded
            .lock()
            .expect("loaded 锁")
            .iter()
            .map(|cert| (cert.entry.to_string(), Arc::clone(cert)))
            .collect();
        let outstanding = self.failures.lock().expect("failures 锁").clone();
        let mut loaded = Vec::new();
        let mut failures = Failures::default();
        for cert in config.certs.iter().filter(|cert| cert.enable) {
            if let (_, Some(active)) = self.acme_status(cert)
                && let Some(certificate) = &active.directory
            {
                loaded.push(certificate.clone());
                continue;
            }
            // 退避期内跳过：沿用上一份证书与失败记录，interval 后再查。
            if cert.source == CertSource::Acme
                && outstanding
                    .get(&cert.key)
                    .is_some_and(|&(_, at)| now_instant.duration_since(at) < backoff)
            {
                if let Some(kept) = previous.get(&cert.key) {
                    loaded.push(Arc::clone(kept));
                }
                if let Some(recorded) = outstanding.get(&cert.key) {
                    failures.insert(cert.key.clone(), recorded.clone());
                }
                continue;
            }
            match crate::certs::source::load_entry(cert, config_dir).await {
                Ok(Some(loaded_cert)) => {
                    if cert.source == CertSource::Acme
                        && let Some(reason) =
                            renewal_reason(cert, Some(&loaded_cert.info), &settings, now)
                    {
                        failures
                            .insert(cert.key.clone(), (reason.message().to_owned(), now_instant));
                    }
                    loaded.push(loaded_cert);
                }
                Ok(None) => {
                    // 尚无可加载内容（未签发 / 文件暂缺 / 飞牛已删除）：
                    // 保留上一份证书照常服务；ACME 条目视为待签发。
                    if let Some(kept) = previous.get(&cert.key) {
                        loaded.push(Arc::clone(kept));
                    }
                    if cert.source == CertSource::Acme {
                        failures.insert(
                            cert.key.clone(),
                            (RenewalReason::NotIssued.message().to_owned(), now_instant),
                        );
                    }
                }
                Err(error) => {
                    // 加载失败：保留上一份好证书，记录最近错误。
                    if let Some(kept) = previous.get(&cert.key) {
                        loaded.push(Arc::clone(kept));
                    }
                    failures.insert(cert.key.clone(), (error, now_instant));
                }
            }
        }
        *self.failures.lock().expect("failures 锁") = failures;
        self.file_sources
            .store(Arc::new(ActiveFileSources::from_config(&config)));
        self.publish(loaded);
    }
}

/// The renewal scheduler (§3.3 续期调度): first pass after `first`, then
/// one round per `interval` (upstream defaults 30 s / 30 min). Issuance
/// itself lands with WP-32; until then rounds only record failures and
/// re-read file-backed sources. Cancellation-safe: a dropped task stops
/// between `tokio::time::sleep` points. Shutdown wiring joins a later
/// batch (不接收关闭句柄).
/// Renewal scheduler: first pass after `first`, then every `interval`;
/// entries that failed wait `backoff`. `current` hands the scheduler the
/// live [`SslState`] each round so a config reload (new generation)
/// keeps being maintained without restarting the task.
pub async fn run_scheduler(
    current: impl Fn() -> Arc<SslState> + Send + Sync + 'static,
    config_dir: PathBuf,
    first: Duration,
    interval: Duration,
    backoff: Duration,
) {
    tokio::time::sleep(first).await;
    loop {
        current().tick(&config_dir, backoff).await;
        tokio::time::sleep(interval).await;
    }
}

/// WP-32 立即续期: why a renew request was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenewRequestError {
    /// The directory issuer is not registered or not prepared.
    IssuerUnavailable,
    /// No issuer is configured at all (managed plane absent).
    NotConfigured,
}

/// WP-32 立即续期: the live issuance state at request time.
#[derive(Debug, Clone)]
pub struct RenewReport {
    pub issued_profile: Option<String>,
    pub not_after: Option<SystemTime>,
}

/// Certificate collection health at a glance (§3.3 展示与观测).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CertSummary {
    /// Within `renew_before_days` of expiry, not yet expired.
    pub expiring: usize,
    /// Past `not_after`.
    pub expired: usize,
    /// Entries with a recorded load/issuance failure.
    pub failing: usize,
}

/// Renewal decision (upstream `needsRenewal`): an entry without a
/// parsable certificate matching its configured domains/profile needs
/// (re)issuance; short-lived certificates renew within
/// `short_lived_renew_hours`, the rest within `renew_before_days`.
pub fn needs_renewal(cert: &Cert, settings: &Settings, now: SystemTime) -> bool {
    renewal_reason(
        cert,
        CertInfo::parse(&cert.cert_pem).ok().as_ref(),
        settings,
        now,
    )
    .is_some()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
enum RenewalReason {
    NotIssued,
    InvalidCertificate,
    IdentifiersChanged,
    ProfileChanged,
    InvalidValidity,
    NotYetValid,
    Expired,
    ExpiresSoon,
}

impl RenewalReason {
    fn message(self) -> &'static str {
        match self {
            Self::NotIssued => "尚未签发证书",
            Self::InvalidCertificate => "证书无法解析",
            Self::IdentifiersChanged => "证书标识与配置不一致",
            Self::ProfileChanged => "签发时的 profile 与当前配置不一致",
            Self::InvalidValidity => "证书有效期无效",
            Self::NotYetValid => "证书尚未生效",
            Self::Expired => "证书已过期",
            Self::ExpiresSoon => "证书已进入续签窗口",
        }
    }
}

/// Assess the saved material against its requested identifiers, profile and
/// renewal policy. Callers that already parsed the leaf can reuse it.
fn renewal_reason(
    cert: &Cert,
    info: Option<&CertInfo>,
    settings: &Settings,
    now: SystemTime,
) -> Option<RenewalReason> {
    if cert.cert_pem.trim().is_empty() {
        return Some(RenewalReason::NotIssued);
    }
    renewal_reason_for(cert, info, &cert.issued_profile, settings, now)
}

fn renewal_reason_for(
    cert: &Cert,
    info: Option<&CertInfo>,
    issued_profile: &str,
    settings: &Settings,
    now: SystemTime,
) -> Option<RenewalReason> {
    let Some(info) = info else {
        return Some(RenewalReason::InvalidCertificate);
    };
    let actual = certificate_identifiers(info);
    if actual.is_none() || actual != configured_identifiers(cert) {
        return Some(RenewalReason::IdentifiersChanged);
    }
    if issued_profile != configured_profile(cert) {
        return Some(RenewalReason::ProfileChanged);
    }
    let (Some(start), Some(end)) = (info.not_before, info.not_after) else {
        return Some(RenewalReason::InvalidValidity);
    };
    if start >= end {
        return Some(RenewalReason::InvalidValidity);
    }
    if now < start {
        return Some(RenewalReason::NotYetValid);
    }
    if now >= end {
        return Some(RenewalReason::Expired);
    }
    let remaining = end.duration_since(now).unwrap_or_default();
    let threshold = if short_lived(cert, info) {
        HOUR * settings.short_lived_renew_hours
    } else {
        DAY * settings.renew_before_days
    };
    (remaining < threshold).then_some(RenewalReason::ExpiresSoon)
}

/// Short-lived per upstream `isShortLived`: the entry was issued with
/// the `shortlived` profile, or the certificate's total lifetime is
/// under ten days. `now` is carried for signature symmetry with
/// [`needs_renewal`]; the lifetime check only reads the certificate's
/// own validity.
pub fn is_short_lived(cert: &Cert, _now: SystemTime) -> bool {
    cert.issued_profile == SHORT_LIVED_PROFILE
        || CertInfo::parse(&cert.cert_pem).is_ok_and(|info| short_lived(cert, &info))
}

fn short_lived(cert: &Cert, info: &CertInfo) -> bool {
    cert.issued_profile == SHORT_LIVED_PROFILE
        || info
            .not_before
            .zip(info.not_after)
            .is_some_and(|(start, end)| {
                end.duration_since(start)
                    .is_ok_and(|lifetime| lifetime < SHORT_LIVED_LIFE)
            })
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum RenewalIdentifier {
    Dns(String),
    Ip(IpAddr),
}

fn renewal_identifier(value: &str) -> Option<RenewalIdentifier> {
    let wildcard = value.strip_prefix("*.");
    let host = crate::config::canonical_host(wildcard.unwrap_or(value))?;
    if let Some(ip) = crate::tls::ip_literal(&host) {
        return (wildcard.is_none() && ip == ip.to_canonical())
            .then_some(RenewalIdentifier::Ip(ip));
    }
    Some(RenewalIdentifier::Dns(if wildcard.is_some() {
        format!("*.{host}")
    } else {
        host.into_owned()
    }))
}

fn certificate_identifiers(info: &CertInfo) -> Option<BTreeSet<RenewalIdentifier>> {
    let mut identifiers = BTreeSet::new();
    for name in &info.dns_names {
        // An IP address encoded as a DNS SAN cannot authenticate an IP.
        let dns @ RenewalIdentifier::Dns(_) = renewal_identifier(name)? else {
            return None;
        };
        identifiers.insert(dns);
    }
    identifiers.extend(info.ip_addresses.iter().copied().map(RenewalIdentifier::Ip));
    Some(identifiers)
}

fn configured_identifiers(cert: &Cert) -> Option<BTreeSet<RenewalIdentifier>> {
    match cert.acme.get("domains") {
        Some(value) => value
            .as_array()?
            .iter()
            .map(|name| renewal_identifier(name.as_str()?))
            .collect(),
        None => Some(BTreeSet::new()),
    }
}

/// The `acme.profile` string (missing → empty), matching the empty
/// `issued_profile` of entries never issued.
fn configured_profile(cert: &Cert) -> &str {
    cert.acme
        .get("profile")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::certs::provider::CertificateSource as _;

    /// 与 info.rs 测试同一把 rcgen 证书（P-256 自签名，有效期
    /// 2026-01-01..2027-01-01；DNS SAN example.com、*.example.com、
    /// api.example.com，另有 IP SAN）。
    const LEAF_CERT: &str = concat!(
        "-----BEGIN CERTIFICATE-----\n",
        "MIIBuDCCAV6gAwIBAgIUKWPssCtDhk0af/SNCDoOC+yKA0MwCgYIKoZIzj0EAwIw\n",
        "LzEYMBYGA1UEAwwPRmVycnVtZ2F0ZSBUZXN0MRMwEQYDVQQKDApGZXJydW1nYXRl\n",
        "MB4XDTI2MDEwMTAwMDAwMFoXDTI3MDEwMTAwMDAwMFowLzEYMBYGA1UEAwwPRmVy\n",
        "cnVtZ2F0ZSBUZXN0MRMwEQYDVQQKDApGZXJydW1nYXRlMFkwEwYHKoZIzj0CAQYI\n",
        "KoZIzj0DAQcDQgAEZDHpKn6g7Iq0ZWQ4SdgR9VRrlTu4UrPzLb/6odKh4wFA0FO7\n",
        "0eEVoXGUE/vHpyrCmHnvxuF8o0nObqODd3HCB6NYMFYwVAYDVR0RBE0wS4ILZXhh\n",
        "bXBsZS5jb22CDSouZXhhbXBsZS5jb22CD2FwaS5leGFtcGxlLmNvbYcEfwAAAYcQ\n",
        "AAAAAAAAAAAAAAAAAAAAAYcEwKgBCjAKBggqhkjOPQQDAgNIADBFAiB6CQiFvFIN\n",
        "yyavz02N2eggngsf9EuVssIWGDQkTLQZvAIhAIG+MRRcdGdO5+5ROYK5LdkIDHwn\n",
        "MdqKKm63LI10WlT3\n",
        "-----END CERTIFICATE-----\n",
    );

    /// openssl 生成的 5 天有效期自签名证书（P-256，CN=short.example.com，
    /// 无 SAN）——总有效期不足 10 天的短期证书样本。
    const SHORT_LIVED_CERT: &str = concat!(
        "-----BEGIN CERTIFICATE-----\n",
        "MIIBWDCB/6ADAgECAgEBMAoGCCqGSM49BAMCMBwxGjAYBgNVBAMMEXNob3J0LmV4\n",
        "YW1wbGUuY29tMB4XDTI2MTEyNzE2MTI1MVoXDTI2MTIwMjE2MTI1MVowHDEaMBgG\n",
        "A1UEAwwRc2hvcnQuZXhhbXBsZS5jb20wWTATBgcqhkjOPQIBBggqhkjOPQMBBwNC\n",
        "AARjuDgM5DHT+jgPvxMkHw5yViV/HsjIXsO4oIT4JjY4SbC5uSbjqntUC6oTCXHU\n",
        "Ds27E5eI462Ugyc9rSUatbaNozIwMDAdBgNVHQ4EFgQU1ia72Pa1QE98FmrOZqLb\n",
        "hCKttacwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNIADBFAiBxszHspAIN\n",
        "lal1ljxSaXzBnA2szSEsm3QEGuO1ehykcQIhAPlTFU8wCTJFn1s+wMF7aZqDqDlX\n",
        "sx0Qkfko+O5ghxOg\n",
        "-----END CERTIFICATE-----\n",
    );

    fn default_settings() -> Settings {
        Settings {
            enable: true,
            renew_before_days: 30,
            short_lived_renew_hours: 24,
            default_email: String::new(),
        }
    }

    fn acme_cert(cert_pem: &str) -> Cert {
        Cert {
            key: "entry".to_string(),
            remark: "entry".to_string(),
            enable: true,
            source: CertSource::Acme,
            cert_pem: cert_pem.to_string(),
            ..Cert::default()
        }
    }

    /// A LEAF_CERT entry whose domains and profile match the certificate,
    /// i.e. one that only the time thresholds can flag.
    fn matched_cert(issued_profile: &str, acme_profile: Option<&str>) -> Cert {
        let mut cert = acme_cert(LEAF_CERT);
        cert.issued_profile = issued_profile.to_string();
        cert.acme.insert(
            "domains".to_string(),
            serde_json::json!([
                "example.com",
                "*.example.com",
                "api.example.com",
                "127.0.0.1",
                "::1",
                "192.168.1.10"
            ]),
        );
        if let Some(profile) = acme_profile {
            cert.acme
                .insert("profile".to_string(), serde_json::json!(profile));
        }
        cert
    }

    fn expiry_of(cert_pem: &str) -> SystemTime {
        CertInfo::parse(cert_pem)
            .expect("样本证书可解析")
            .not_after
            .expect("样本证书有到期时间")
    }

    #[test]
    fn needs_renewal_reasons() {
        let settings = default_settings();
        let end = expiry_of(LEAF_CERT);

        // 未签发：没有证书内容 → 续签。
        assert!(needs_renewal(&acme_cert(""), &settings, end));
        // 解析失败 → 续签。
        assert!(needs_renewal(
            &acme_cert("definitely not a pem"),
            &settings,
            end
        ));

        // 基线：域名与 profile 一致、剩余 60 天 → 不续签。
        assert!(!needs_renewal(
            &matched_cert("", None),
            &settings,
            end - 60 * DAY
        ));

        // 域名变化 → 续签。
        let mut renamed = matched_cert("", None);
        renamed
            .acme
            .insert("domains".to_string(), serde_json::json!(["example.com"]));
        assert!(needs_renewal(&renamed, &settings, end - 60 * DAY));
        // 集合相等时忽略顺序与大小写 → 不续签。
        let mut recased = matched_cert("", None);
        recased.acme.insert(
            "domains".to_string(),
            serde_json::json!([
                "192.168.1.10",
                "*.EXAMPLE.com",
                "api.EXAMPLE.com",
                "EXAMPLE.COM.",
                "[0:0:0:0:0:0:0:1]",
                "127.0.0.1"
            ]),
        );
        assert!(!needs_renewal(&recased, &settings, end - 60 * DAY));

        // profile 变化 → 续签；一致 → 不续签。
        assert!(needs_renewal(
            &matched_cert("default", None),
            &settings,
            end - 60 * DAY
        ));
        assert!(!needs_renewal(
            &matched_cert("default", Some("default")),
            &settings,
            end - 60 * DAY
        ));

        // 普通按天：剩余 31 天不续，29 天续；阈值随设置；已过期必续。
        let plain = matched_cert("", None);
        assert!(!needs_renewal(&plain, &settings, end - 31 * DAY));
        assert!(needs_renewal(&plain, &settings, end - 29 * DAY));
        let mut wider = settings.clone();
        wider.renew_before_days = 32;
        assert!(needs_renewal(&plain, &wider, end - 31 * DAY));
        assert!(needs_renewal(&plain, &settings, end + DAY));

        // 短期按小时：总有效期 5 天 < 10 天 → 按小时阈值。
        let short = acme_cert(SHORT_LIVED_CERT);
        let short_end = expiry_of(SHORT_LIVED_CERT);
        assert!(!needs_renewal(&short, &settings, short_end - 30 * HOUR));
        assert!(needs_renewal(&short, &settings, short_end - 2 * HOUR));
        let mut longer = settings.clone();
        longer.short_lived_renew_hours = 48;
        assert!(needs_renewal(&short, &longer, short_end - 30 * HOUR));

        // profile 声明的短期：长证书 + shortlived → 同样按小时阈值。
        let declared = matched_cert("shortlived", Some("shortlived"));
        assert!(!needs_renewal(&declared, &settings, end - 40 * DAY));
        assert!(needs_renewal(&declared, &settings, end - 23 * HOUR));
    }

    #[test]
    fn is_short_lived_by_profile_or_life() {
        let now = SystemTime::now();
        let mut long = acme_cert(LEAF_CERT);
        assert!(!is_short_lived(&long, now), "一年有效期不是短期证书");
        long.issued_profile = "shortlived".to_string();
        assert!(is_short_lived(&long, now), "profile 声明即短期");
        assert!(
            is_short_lived(&acme_cert(SHORT_LIVED_CERT), now),
            "总有效期 5 天不足 10 天"
        );
    }

    #[tokio::test]
    async fn schedule_first_then_interval_then_backoff() {
        let dir = tempfile::tempdir().expect("临时目录");
        std::fs::write(
            dir.path().join("ssl.json"),
            r#"{"settings":{"enable":true},"certs":[{"key":"renew-me","remark":"renew-me","enable":true,"source":"acme"}]}"#,
        )
        .expect("写 ssl.json");
        let state = Arc::new(load(dir.path()).await.expect("初始加载"));
        let mut version = state.provider().subscribe();
        // load 已发布一次（空）索引。
        assert_eq!(*version.borrow_and_update(), 1);
        assert!(
            state.failures.lock().expect("failures 锁").is_empty(),
            "加载阶段 Ok(None) 不记失败"
        );

        tokio::spawn(run_scheduler(
            {
                let state = Arc::clone(&state);
                move || Arc::clone(&state)
            },
            dir.path().to_path_buf(),
            Duration::from_millis(10),
            Duration::from_millis(20),
            Duration::from_millis(50),
        ));
        tokio::time::sleep(Duration::from_millis(100)).await;

        let failures = state.failures.lock().expect("failures 锁");
        let (reason, _) = failures
            .get("renew-me")
            .expect("未签发的 ACME 条目应记入 failures");
        assert_eq!(reason, "尚未签发证书");
        drop(failures);
        assert!(
            *version.borrow() >= 2,
            "每个调度轮都重建索引并递增版本（首查至少一轮）"
        );
    }

    #[tokio::test]
    async fn renewal_disabled_keeps_existing_certs() {
        let dir = tempfile::tempdir().expect("临时目录");
        std::fs::write(
            dir.path().join("ssl.json"),
            r#"{"settings":{"enable":false},"certs":[{"key":"parked","remark":"parked","enable":true,"source":"acme"}]}"#,
        )
        .expect("写 ssl.json");
        let state = Arc::new(load(dir.path()).await.expect("初始加载"));
        // 预置一张在服务的证书：关闭续签后它必须原样保留。
        let mut fixture = LoadedCert::fixture(
            vec!["parked.example.com".to_string()],
            Vec::new(),
            Some(SystemTime::now() + 60 * DAY),
        );
        fixture.entry = "parked".into();
        state.publish(vec![Arc::new(fixture)]);
        let mut version = state.provider().subscribe();
        assert_eq!(*version.borrow_and_update(), 2);

        tokio::spawn(run_scheduler(
            {
                let state = Arc::clone(&state);
                move || Arc::clone(&state)
            },
            dir.path().to_path_buf(),
            Duration::from_millis(10),
            Duration::from_millis(20),
            Duration::from_millis(50),
        ));
        tokio::time::sleep(Duration::from_millis(100)).await;

        assert!(
            state.failures.lock().expect("failures 锁").is_empty(),
            "关闭续签的调度轮不产生失败记录"
        );
        assert_eq!(*version.borrow(), 2, "调度轮直接跳过，不发布新索引");
        assert!(
            state.provider().has_certificate("parked.example.com"),
            "已有证书照常服务"
        );
    }

    #[tokio::test]
    async fn file_refresh_retains_identity_and_version_on_failed_or_unchanged_reads() {
        let directory = tempfile::tempdir().unwrap();
        let (chain, key) = include_str!("fixture_key.pem")
            .split_once("-----BEGIN PRIVATE KEY-----")
            .unwrap();
        let key = format!("-----BEGIN PRIVATE KEY-----{key}");
        let chain_path = directory.path().join("leaf.pem");
        let key_path = directory.path().join("leaf.key");
        std::fs::write(&chain_path, chain).unwrap();
        std::fs::write(&key_path, &key).unwrap();
        std::fs::write(
            directory.path().join("ssl.json"),
            br#"{"settings":{"enable":false},"certs":[{"key":"active","remark":"active","source":"file","enable":true,"certFile":"leaf.pem","keyFile":"leaf.key"}]}"#,
        )
        .unwrap();
        let state = load(directory.path()).await.unwrap();
        let provider = state.provider();
        let version = provider.subscribe();
        let now = expiry_of(chain) - DAY;
        let original = provider.select(Some("example.com"), None).unwrap();

        let mut oversized = chain.as_bytes().to_vec();
        oversized.resize(1024 * 1024 + 1, b' ');
        for invalid in [Vec::new(), b"not a certificate".to_vec(), oversized] {
            std::fs::write(&chain_path, invalid).unwrap();
            state.refresh_active_files(directory.path(), now).await;
            assert!(Arc::ptr_eq(
                &provider.select(Some("example.com"), None).unwrap(),
                &original,
            ));
            assert_eq!(*version.borrow(), 1);
            assert!(state.failures.lock().unwrap().contains_key("active"));
        }
        std::fs::write(&chain_path, chain).unwrap();
        state.refresh_active_files(directory.path(), now).await;
        assert_eq!(*version.borrow(), 1);
        assert!(state.failures.lock().unwrap().is_empty());
        assert!(Arc::ptr_eq(
            &provider.select(Some("example.com"), None).unwrap(),
            &original,
        ));
    }

    #[test]
    fn metrics_and_selfcheck() {
        let now = SystemTime::now();
        let state = SslState {
            managed: None,
            provider: Arc::new(Provider::empty()),
            settings: RwLock::new(default_settings()),
            failures: Mutex::new(Failures::from([(
                "broken".to_string(),
                ("签发失败".to_string(), Instant::now()),
            )])),
            loaded: Mutex::new(Vec::new()),
            file_sources: ArcSwap::from_pointee(ActiveFileSources::default()),
        };
        let entry = |name: &str, not_after: SystemTime| {
            let mut fixture = LoadedCert::fixture(
                vec![format!("{name}.example.com")],
                Vec::new(),
                Some(not_after),
            );
            fixture.entry = name.into();
            Arc::new(fixture)
        };
        state.publish(vec![
            entry("ok", now + 60 * DAY),
            entry("soon", now + 10 * DAY),
            entry("past", now - DAY),
        ]);

        // 摘要：30 天阈值内即将到期 1 张、已过期 1 张、失败 1 个条目。
        let summary = state.summary(&state.settings(), now);
        assert_eq!(
            summary,
            CertSummary {
                expiring: 1,
                expired: 1,
                failing: 1,
            }
        );

        // 指标：两个键齐全；天数向下取整且可为负。
        let metrics = state.metrics(now);
        let by_name: BTreeMap<&str, f64> = metrics
            .iter()
            .map(|(name, value)| (name.as_str(), *value))
            .collect();
        assert_eq!(by_name["ferrumgate_cert_days_remaining{cert=\"ok\"}"], 60.0);
        assert_eq!(
            by_name["ferrumgate_cert_days_remaining{cert=\"soon\"}"],
            10.0
        );
        assert_eq!(
            by_name["ferrumgate_cert_days_remaining{cert=\"past\"}"],
            -1.0
        );
        assert_eq!(
            by_name["ferrumgate_cert_expiry_timestamp_seconds{cert=\"ok\"}"],
            (now + 60 * DAY)
                .duration_since(SystemTime::UNIX_EPOCH)
                .expect("unix 时间")
                .as_secs_f64()
        );
        assert_eq!(
            by_name["ferrumgate_cert_expiry_timestamp_seconds{cert=\"past\"}"],
            (now - DAY)
                .duration_since(SystemTime::UNIX_EPOCH)
                .expect("unix 时间")
                .as_secs_f64()
        );
    }

    #[tokio::test]
    async fn load_defaults_when_ssl_json_missing() {
        let dir = tempfile::tempdir().expect("临时目录");
        let state = load(dir.path()).await.expect("缺文件按默认配置加载");
        let settings = state.settings();
        assert!(settings.enable);
        assert_eq!(settings.renew_before_days, 30);
        assert_eq!(settings.short_lived_renew_hours, 24);
        assert_eq!(*state.provider().subscribe().borrow(), 1);
        assert!(!state.provider().has_certificate("anything.example.com"));
    }

    #[tokio::test]
    async fn load_fails_when_ssl_json_unparseable() {
        let dir = tempfile::tempdir().expect("临时目录");
        std::fs::write(dir.path().join("ssl.json"), "{ broken").expect("写坏文件");
        assert!(
            load(dir.path()).await.is_err(),
            "读出但解析失败必须让整个模块初始化失败"
        );
    }
}
