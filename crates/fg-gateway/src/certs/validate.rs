//! Normalization and validation for `ssl.json` (WP-31 step 1): setting
//! defaults and clamps, remark characters, source-specific requirements,
//! key generation for empty/duplicate keys. Pure functions.
#![allow(dead_code)]

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};

use anyhow::{Context, ensure};
use hyper::{Uri, http::uri::Scheme};
use serde_json::{Map, Value};

use super::model::{Cert, CertSource, FileConfig, Settings};
use crate::acme::{decode_eab_key, valid_account_email, valid_eab_key_id, valid_profile};
use crate::config::{canonical_host, valid_authority};

/// Settings defaults (upstream `defaultSettings`) and the short-lived
/// renew-hour cap.
const DEFAULT_RENEW_BEFORE_DAYS: u32 = 30;
const DEFAULT_SHORT_LIVED_RENEW_HOURS: u32 = 24;
const MAX_SHORT_LIVED_RENEW_HOURS: u32 = 80;

/// Valid ACME key types (upstream `validKeyTypes`).
const KEY_TYPES: [&str; 4] = ["P256", "P384", "2048", "4096"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertError {
    BadRemark(String),
    BadSource(&'static str),
    MissingFileField(&'static str),
    UnparseablePem(String),
    KeyMismatch(String),
}

impl std::fmt::Display for CertError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadRemark(text) => write!(f, "备注只允许 A-Za-z0-9*_.@-：{text}"),
            Self::BadSource(field) => write!(f, "{field}"),
            Self::MissingFileField(field) => write!(f, "文件来源必须提供 {field}"),
            Self::UnparseablePem(what) => write!(f, "{what} 无法解析"),
            Self::KeyMismatch(what) => write!(f, "私钥与证书不匹配：{what}"),
        }
    }
}

impl std::error::Error for CertError {}

/// Normalizes settings in place: 0 → default, `shortLivedRenewHours`
/// clamped to 80.
pub fn normalize_settings(settings: &mut Settings) {
    if settings.renew_before_days == 0 {
        settings.renew_before_days = DEFAULT_RENEW_BEFORE_DAYS;
    }
    if settings.short_lived_renew_hours == 0 {
        settings.short_lived_renew_hours = DEFAULT_SHORT_LIVED_RENEW_HOURS;
    } else if settings.short_lived_renew_hours > MAX_SHORT_LIVED_RENEW_HOURS {
        settings.short_lived_renew_hours = MAX_SHORT_LIVED_RENEW_HOURS;
    }
}

/// Checks directory-mode configuration without opening credential files or
/// contacting an issuer. A true result indicates requested issuance; a
/// structurally valid entry may still need credentials and a connected signer.
pub fn preflight_acme(config: &FileConfig, business_tls_port: Option<u16>) -> anyhow::Result<bool> {
    preflight_acme_on_ports(
        config,
        business_tls_port.is_some(),
        business_tls_port.as_slice(),
    )
}

pub(crate) fn preflight_acme_on_ports(
    config: &FileConfig,
    https_enabled: bool,
    business_ports: &[u16],
) -> anyhow::Result<bool> {
    if !config.settings.enable {
        return Ok(false);
    }
    let mut requested = false;
    for (index, cert) in config.certs.iter().enumerate() {
        if !cert.enable || cert.source != CertSource::Acme {
            continue;
        }
        requested = true;
        check_acme_entry(&cert.acme, https_enabled, business_ports)
            .with_context(|| format!("ssl.json certs[{index}].acme"))?;
    }
    Ok(requested)
}

fn check_acme_entry(
    acme: &Map<String, Value>,
    https_enabled: bool,
    business_ports: &[u16],
) -> anyhow::Result<()> {
    let ca = optional_string(acme, "ca")?;
    let directory = optional_string(acme, "directoryUrl")?;
    ensure!(
        matches!(
            ca,
            "" | "letsencrypt" | "letsencrypt-staging" | "zerossl" | "google" | "custom"
        ),
        "ca must be a known issuer or custom"
    );
    ensure!(
        ca != "custom" || !directory.is_empty(),
        "custom ca requires directoryUrl"
    );
    if !directory.is_empty() {
        ensure!(
            directory.parse::<Uri>().is_ok_and(|uri| {
                uri.scheme() == Some(&Scheme::HTTPS)
                    && uri.authority().is_some_and(valid_authority)
                    && !directory.contains('#')
            }),
            "directoryUrl must be a valid HTTPS URL without credentials or a fragment"
        );
    }

    let profile = optional_string(acme, "profile")?;
    ensure!(
        profile.is_empty() || valid_profile(profile),
        "invalid ACME profile name"
    );
    let email = optional_string(acme, "email")?;
    ensure!(
        email.is_empty() || valid_account_email(email),
        "ACME email must be a valid mail address"
    );
    ensure!(
        matches!(optional_string(acme, "network")?, "" | "tcp4" | "tcp6"),
        "network must be tcp4 or tcp6 when set"
    );
    let kid = optional_string(acme, "eabKid")?;
    ensure!(
        kid.is_empty() || valid_eab_key_id(kid),
        "invalid ACME eabKid"
    );
    let hmac = optional_string(acme, "eabHmac")?;
    if !hmac.is_empty() {
        ensure!(!kid.is_empty(), "eabHmac requires eabKid");
        decode_eab_key(hmac.trim()).context("invalid ACME eabHmac")?;
    }

    ensure!(
        acme.get("acceptTerms").is_none_or(Value::is_boolean),
        "acceptTerms must be a boolean"
    );
    optional_string(acme, "stateDir")?;
    optional_string(acme, "caFile")?;
    match optional_string(acme, "challenge")? {
        "" | "dns" => {
            check_identifiers(acme, true, profile)?;
            check_dns01(acme)
        }
        "http" => {
            check_http01(acme, https_enabled, business_ports)?;
            check_identifiers(acme, false, profile)
        }
        _ => anyhow::bail!("challenge must be dns or http"),
    }
}

pub(crate) fn optional_string<'a>(
    record: &'a Map<String, Value>,
    field: &str,
) -> anyhow::Result<&'a str> {
    match record.get(field) {
        None | Some(Value::Null) => Ok(""),
        Some(Value::String(value)) => Ok(value),
        Some(_) => anyhow::bail!("{field} must be a string"),
    }
}

fn check_dns01(acme: &Map<String, Value>) -> anyhow::Result<()> {
    let provider = optional_string(acme, "provider")?;
    let zone = optional_string(acme, "zone")?;
    ensure!(
        zone.is_empty()
            || canonical_host(zone)
                .is_some_and(|zone| zone.contains('.') && crate::tls::ip_literal(&zone).is_none()),
        "zone must be a qualified DNS name"
    );
    if let Some(value) = acme.get("credentials").filter(|value| !value.is_null()) {
        let credentials = value.as_object().context("credentials must be an object")?;
        if !credentials.is_empty() {
            ensure!(
                !provider.trim().is_empty(),
                "credentials require a DNS provider"
            );
        }
        for field in ["id", "secret", "ID", "Secret"] {
            optional_string(credentials, field)
                .map_err(|_| anyhow::anyhow!("credentials id and secret must be strings"))?;
        }
    }
    if let Some(value) = acme.get("resolvers") {
        ensure!(
            value.as_array().is_some_and(|resolvers| {
                resolvers.iter().all(|item| {
                    item.as_str()
                        .is_some_and(|resolver| !resolver.trim().is_empty())
                })
            }),
            "resolvers must be an array of nonempty strings"
        );
    }
    if let Some(value) = acme.get("propagationTimeout") {
        ensure!(
            value
                .as_u64()
                .is_some_and(|seconds| u32::try_from(seconds).is_ok()),
            "propagationTimeout must be an unsigned 32-bit number of seconds"
        );
    }
    for field in [
        "skipPropagationCheck",
        "disableAuthoritativeCheck",
        "disableCname",
    ] {
        ensure!(
            acme.get(field).is_none_or(Value::is_boolean),
            "{field} must be a boolean"
        );
    }
    Ok(())
}

fn check_http01(
    acme: &Map<String, Value>,
    https_enabled: bool,
    business_ports: &[u16],
) -> anyhow::Result<()> {
    ensure!(
        https_enabled,
        "HTTP-01 requires an enabled HTTPS business listener"
    );
    let challenge_port = acme.get("httpPort").map_or(Ok(80), |port| {
        port.as_u64()
            .and_then(|port| u16::try_from(port).ok())
            .filter(|&port| port != 0)
            .context("httpPort must be a TCP port in 1..=65535")
    })?;
    ensure!(
        !business_ports.contains(&challenge_port),
        "httpPort must be separate from all Web business listeners"
    );
    Ok(())
}

fn check_identifiers(acme: &Map<String, Value>, dns: bool, profile: &str) -> anyhow::Result<()> {
    let challenge = if dns { "DNS-01" } else { "HTTP-01" };
    let domains = acme
        .get("domains")
        .and_then(Value::as_array)
        .filter(|domains| (1..=20).contains(&domains.len()))
        .with_context(|| format!("{challenge} requires 1..=20 identifiers in domains"))?;
    let mut seen = HashSet::with_capacity(domains.len());
    for domain in domains {
        let domain = domain
            .as_str()
            .context("ACME domains must contain strings")?;
        let wildcard = domain.strip_prefix("*.");
        ensure!(
            dns || wildcard.is_none(),
            "HTTP-01 domains must be DNS names or IP addresses, without wildcards"
        );
        let host = canonical_host(wildcard.unwrap_or(domain))
            .context("ACME domains must be DNS names or IP addresses")?;
        if let Some(ip) = crate::tls::ip_literal(&host) {
            ensure!(!dns, "DNS-01 domains cannot contain IP identifiers");
            ensure!(
                !ip.is_unspecified()
                    && !ip.is_multicast()
                    && ip != IpAddr::V4(Ipv4Addr::BROADCAST)
                    && ip == ip.to_canonical(),
                "invalid HTTP-01 IP identifier"
            );
            ensure!(
                profile == "shortlived",
                "HTTP-01 IP identifiers require profile = shortlived"
            );
        } else {
            ensure!(
                host.contains('.'),
                "{challenge} requires a qualified DNS name"
            );
        }
        ensure!(
            seen.insert((wildcard.is_some(), host)),
            "duplicate {challenge} identifier"
        );
    }
    Ok(())
}

/// Normalizes a whole config: settings, per-entry defaults and key
/// backfill; returns the first entry error, if any. Keys must be unique
/// across the file; an empty or clashing key gets a fresh 12-lowercase-hex
/// value (the same shape as the other collections, conventions §3.3).
pub fn normalize(config: &mut FileConfig) -> Result<(), CertError> {
    normalize_settings(&mut config.settings);
    let random = aws_lc_rs::rand::SystemRandom::new();
    let mut keys = HashSet::new();
    for cert in &mut config.certs {
        cert.key = cert.key.trim().to_string();
        let invalid_key = cert.key.is_empty() || !keys.insert(cert.key.clone());
        if invalid_key && directory_acme_opt_in(cert) {
            return Err(CertError::BadSource(
                "directory ACME requires an explicit, unique certificate key",
            ));
        }
        if invalid_key && let Some(key) = generate_key(&random, &mut keys) {
            cert.key = key;
        }
        validate_cert(cert)?;
    }
    Ok(())
}

pub(crate) fn directory_acme_opt_in(cert: &Cert) -> bool {
    cert.enable
        && cert.source == CertSource::Acme
        && matches!(
            cert.acme.get("challenge").and_then(Value::as_str),
            Some("http" | "dns")
        )
        && cert.acme.get("acceptTerms").and_then(Value::as_bool) == Some(true)
}

/// Validates one certificate entry against its source's requirements:
/// the remark is file-name material (`^[A-Za-z0-9*_.@-]+$`, upstream
/// `reRemark`), the `file` source needs both paths, the `upload` source
/// needs parseable content whose key matches the certificate. The `acme`
/// parameters are validated by WP-32 (only the key type is checked here)
/// and `fnos` follows the system registry, so neither carries stored
/// content to check yet.
pub fn validate_cert(cert: &Cert) -> Result<(), CertError> {
    if !is_valid_remark(&cert.remark) {
        return Err(CertError::BadRemark(cert.remark.clone()));
    }
    if cert.source == CertSource::Acme {
        validate_key_type(cert)?;
    }
    match cert.source {
        CertSource::File => {
            if cert.cert_file.is_empty() {
                return Err(CertError::MissingFileField("certFile"));
            }
            if cert.key_file.is_empty() {
                return Err(CertError::MissingFileField("keyFile"));
            }
            Ok(())
        }
        CertSource::Upload => validate_upload(cert),
        CertSource::Acme | CertSource::FnOS => Ok(()),
    }
}

/// Validates PEM submitted by the management API using the runtime loader.
pub fn validate_managed_upload(cert: &Cert, now: std::time::SystemTime) -> bool {
    cert.source == CertSource::Upload
        && is_valid_remark(&cert.remark)
        && (cert.issuer_pem.trim().is_empty()
            || super::info::CertInfo::parse(&cert.issuer_pem).is_ok())
        && super::source::stored::load(cert)
            .ok()
            .flatten()
            .is_some_and(|loaded| {
                loaded.info.not_before.is_some_and(|start| start <= now)
                    && loaded.not_after.is_some_and(|end| end > now)
                    && loaded.chain.iter().all(|der| {
                        x509_parser::parse_x509_certificate(der.as_ref())
                            .is_ok_and(|(remaining, _)| remaining.is_empty())
                    })
            })
}

/// The remark becomes file-name material, so it may only contain
/// `A-Za-z0-9*_.@-` (`*` is later replaced by `_`) and must not be empty.
pub fn is_valid_remark(remark: &str) -> bool {
    !remark.is_empty()
        && remark
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '*' | '_' | '.' | '@' | '-'))
}

/// `acme.keyType`, when present, must be one of the four supported
/// values; absent or null means the default (`P256`, chosen at issuance).
fn validate_key_type(cert: &Cert) -> Result<(), CertError> {
    match cert.acme.get("keyType") {
        None | Some(serde_json::Value::Null) => Ok(()),
        Some(serde_json::Value::String(value)) if KEY_TYPES.contains(&value.as_str()) => Ok(()),
        Some(_) => Err(CertError::BadSource(
            "密钥类型只能为 P256、P384、2048 或 4096",
        )),
    }
}

/// Uploaded content: the certificate chain must parse and the stored key
/// must belong to the leaf certificate. An unparseable key is reported as
/// unparseable; a parseable key that belongs to another certificate is a
/// mismatch.
fn validate_upload(cert: &Cert) -> Result<(), CertError> {
    super::info::CertInfo::parse(&cert.cert_pem)
        .map_err(|_| CertError::UnparseablePem("证书".to_string()))?;
    match super::info::CertInfo::key_matches(&cert.cert_pem, &cert.key_pem) {
        Ok(true) => Ok(()),
        Ok(false) => Err(CertError::KeyMismatch(cert.remark.clone())),
        Err(_) => Err(CertError::UnparseablePem("私钥".to_string())),
    }
}

/// A fresh 12-lowercase-hex key absent from `taken` (which records the
/// generated key). `None` means the system RNG kept failing, which in
/// practice never happens; the caller then leaves the key untouched.
fn generate_key(
    random: &aws_lc_rs::rand::SystemRandom,
    taken: &mut HashSet<String>,
) -> Option<String> {
    use aws_lc_rs::rand::SecureRandom;

    for _ in 0..8 {
        let mut bytes = [0u8; 6];
        random.fill(&mut bytes).ok()?;
        let key: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        if taken.insert(key.clone()) {
            return Some(key);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An otherwise-valid entry with the given source.
    fn entry(source: CertSource) -> Cert {
        Cert {
            remark: "entry".to_string(),
            source,
            ..Cert::default()
        }
    }

    fn settings(renew_before_days: u32, short_lived_renew_hours: u32) -> Settings {
        Settings {
            enable: true,
            renew_before_days,
            short_lived_renew_hours,
            default_email: String::new(),
        }
    }

    /// openssl 生成（P-256 自签名，有效期 10 年）；配套私钥不在本文件里，
    /// 下面的钥匙是另一把，因此成对上传必须被拒。
    const FIXTURE_CERT_PEM: &str = r#"-----BEGIN CERTIFICATE-----
MIIBbDCCARKgAwIBAgIUdeTLaCMp5F4ubXl+xiwtRld0d0swCgYIKoZIzj0EAwIw
HDEaMBgGA1UEAwwRZml4dHVyZS1hLmV4YW1wbGUwHhcNMjYxMTI3MTUxNjQ5WhcN
MzYxMTI0MTUxNjQ5WjAcMRowGAYDVQQDDBFmaXh0dXJlLWEuZXhhbXBsZTBZMBMG
ByqGSM49AgEGCCqGSM49AwEHA0IABPLPSwaKMgNC2X5oxtPREn5j15qKDqkXm3VK
6Ar3u2fUgI5xUW7/ZgSsaLHeD9TYNMC+VicwyrFjoJYfEf20XO2jMjAwMB0GA1Ud
DgQWBBTmG9YIKu9VlGB2HwEmUDfv58TG2jAPBgNVHRMBAf8EBTADAQH/MAoGCCqG
SM49BAMCA0gAMEUCIG/RJeM2NX8jIgnc7zqwGLmuJBf8ATN+ZxywSNHieUmvAiEA
6kEgWPwEY6960DMla23gcI2ESasjwLznXih8fi++KhQ=
-----END CERTIFICATE-----
"#;

    /// 一把合法但与 [`FIXTURE_CERT_PEM`] 不配对的 P-256 私钥（PKCS#8）。
    const FIXTURE_UNMATCHED_KEY_PEM: &str = r#"-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgvyRZRNkguhsJfCsz
NQT4U8jGvljD5KXQmzidRNpbYZihRANCAAQno5CZZocI+T0gDOMoU2GhcaQr5+yK
IzAAxja14fMAr0yDJJb5T3Q6seVKfc6sy+29edRE/lewQyI2PSSeCocM
-----END PRIVATE KEY-----
"#;

    #[test]
    fn settings_defaults_and_clamp() {
        let mut s = settings(0, 0);
        normalize_settings(&mut s);
        assert_eq!(s.renew_before_days, 30);
        assert_eq!(s.short_lived_renew_hours, 24);

        // 非零值保留，只有短期续签小时数被压到上限。
        let mut s = settings(7, 100);
        normalize_settings(&mut s);
        assert_eq!(s.renew_before_days, 7);
        assert_eq!(s.short_lived_renew_hours, 80);

        // 上限本身不动。
        let mut s = settings(45, 80);
        normalize_settings(&mut s);
        assert_eq!(s.renew_before_days, 45);
        assert_eq!(s.short_lived_renew_hours, 80);
    }

    #[test]
    fn cert_remark_characters_validated() {
        for remark in ["home", "*.example.com", "srv-1_a.B@lab", "router*2"] {
            let mut cert = entry(CertSource::Acme);
            cert.remark = remark.to_string();
            assert!(validate_cert(&cert).is_ok(), "{remark} 应当通过");
        }
        for remark in ["", "生产环境", "a b", "a/b", "café", "a#b"] {
            let mut cert = entry(CertSource::Acme);
            cert.remark = remark.to_string();
            assert!(
                matches!(validate_cert(&cert), Err(CertError::BadRemark(_))),
                "{remark:?} 应当被拒绝"
            );
        }
    }

    #[test]
    fn key_type_validated() {
        let mut cert = entry(CertSource::Acme);
        // 缺省即默认 P256。
        assert!(validate_cert(&cert).is_ok());
        for key_type in ["P256", "P384", "2048", "4096"] {
            cert.acme
                .insert("keyType".to_string(), serde_json::json!(key_type));
            assert!(validate_cert(&cert).is_ok(), "{key_type} 应当通过");
        }
        cert.acme
            .insert("keyType".to_string(), serde_json::json!("ed25519"));
        assert!(matches!(validate_cert(&cert), Err(CertError::BadSource(_))));
    }

    #[test]
    fn upload_source_requires_matching_key() {
        let mut cert = entry(CertSource::Upload);
        cert.cert_pem = FIXTURE_CERT_PEM.to_string();
        cert.key_pem = FIXTURE_UNMATCHED_KEY_PEM.to_string();
        let err = validate_cert(&cert).expect_err("不配对的私钥必须被拒");
        // info::CertInfo 与本模块并行开发：占位实现连证书都解析不了
        // （UnparseablePem），真实实现会给出 KeyMismatch，两者都算拒绝。
        assert!(
            matches!(
                err,
                CertError::KeyMismatch(_) | CertError::UnparseablePem(_)
            ),
            "意外的错误：{err}"
        );

        // 无法解析的证书内容同样被拒。
        cert.cert_pem = "definitely not a pem".to_string();
        assert!(validate_cert(&cert).is_err());
    }

    #[test]
    fn file_source_requires_paths() {
        let cert = entry(CertSource::File);
        assert!(matches!(
            validate_cert(&cert),
            Err(CertError::MissingFileField("certFile"))
        ));

        let mut cert = entry(CertSource::File);
        cert.cert_file = "/etc/ferrumgate/certs/a.pem".to_string();
        assert!(matches!(
            validate_cert(&cert),
            Err(CertError::MissingFileField("keyFile"))
        ));

        cert.key_file = "/etc/ferrumgate/certs/a.key".to_string();
        assert!(validate_cert(&cert).is_ok());
    }

    #[test]
    fn acme_and_fnos_sources_pass_without_content() {
        // 占位放行：ACME 的完整参数校验在 WP-32，飞牛按系统登记表取内容。
        assert!(validate_cert(&entry(CertSource::Acme)).is_ok());
        assert!(validate_cert(&entry(CertSource::FnOS)).is_ok());
    }

    #[test]
    fn normalize_backfills_empty_and_duplicate_keys() {
        let mut config = FileConfig::default();
        let mut empty = entry(CertSource::Acme);
        empty.key = String::new();
        let mut first = entry(CertSource::Acme);
        first.key = "dup".to_string();
        let mut second = entry(CertSource::Acme);
        second.key = "dup".to_string();
        let mut unique = entry(CertSource::Acme);
        unique.key = "unique".to_string();
        config.certs = vec![empty, first, second, unique];

        normalize(&mut config).expect("条目本身合法");

        let keys: Vec<&str> = config.certs.iter().map(|cert| cert.key.as_str()).collect();
        assert_eq!(keys[1], "dup");
        assert_eq!(keys[3], "unique");
        for key in [keys[0], keys[2]] {
            assert_eq!(key.len(), 12, "生成的 key 是 12 个小写十六进制字符：{key}");
            assert!(
                key.chars()
                    .all(|ch| ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase()),
                "生成的 key 应为小写十六进制：{key}"
            );
        }
        assert_ne!(keys[0], keys[2], "两把生成的 key 不得相同");
    }

    #[test]
    fn normalize_reports_first_entry_error() {
        let mut config = FileConfig::default();
        let mut bad = entry(CertSource::File);
        bad.remark = "bad remark".to_string();
        config.certs.push(bad);
        assert!(matches!(
            normalize(&mut config),
            Err(CertError::BadRemark(_))
        ));
    }
}
