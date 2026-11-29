//! Nginx Proxy Manager (NPM) JSON export parser and converter (WP-30).
//!
//! Converts NPM `proxy_hosts` and `redirection_hosts` (and reports `dead_hosts`
//! and `streams` as structured warnings) into FerrumGate [`Listener`] and
//! [`Site`] configurations with zero filesystem or network I/O.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Deserializer, Serialize};

use crate::config::{canonical_host, valid_authority};
use crate::web::domains::normalize_pattern;
use crate::web::model::{Listener, Site};
use crate::web::proxy::headers::parse_edit;
use crate::web::upstream::parse_target;

use super::nginx::{
    ConvertOptions, ImportError, ImportedLocation, ImportedSiteExtras, ListenerPlan,
    NginxImportReport, SiteKind, SitePlan, cert_domains_cover, merge_advanced_directives,
    report_locations,
};

/// Maximum accepted NPM JSON export payload size (1 MiB).
pub const MAX_IMPORT_BYTES: usize = 1024 * 1024;

/// Maximum total hosts (`proxy_hosts + redirection_hosts`) accepted in a single
/// NPM import.
pub const MAX_IMPORT_SITES: usize = 500;

/// Type alias matching [`NginxImportReport`] for NPM preview/apply responses.
pub type NpmImportReport = NginxImportReport;

// ---------------------------------------------------------------------------
// Flexible serde helpers for SQLite / API NPM JSON exports
// ---------------------------------------------------------------------------

fn de_bool_or_int<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum BoolOrInt {
        Bool(bool),
        Int(i64),
        Str(String),
        Null,
    }
    match BoolOrInt::deserialize(deserializer)? {
        BoolOrInt::Bool(b) => Ok(b),
        BoolOrInt::Int(n) => Ok(n != 0),
        BoolOrInt::Str(s) => {
            let trimmed = s.trim();
            Ok(trimmed.eq_ignore_ascii_case("true") || trimmed == "1")
        }
        BoolOrInt::Null => Ok(false),
    }
}

fn de_bool_true_default<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum BoolOrInt {
        Bool(bool),
        Int(i64),
        Str(String),
        Null,
    }
    match BoolOrInt::deserialize(deserializer)? {
        BoolOrInt::Bool(b) => Ok(b),
        BoolOrInt::Int(n) => Ok(n != 0),
        BoolOrInt::Str(s) => {
            let trimmed = s.trim();
            Ok(trimmed.eq_ignore_ascii_case("true") || trimmed == "1")
        }
        BoolOrInt::Null => Ok(true),
    }
}

fn default_true() -> bool {
    true
}

fn default_http_scheme() -> String {
    "http".to_owned()
}

fn default_auto_scheme() -> String {
    "auto".to_owned()
}

fn default_redirect_code() -> u16 {
    301
}

fn de_opt_u64<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum RawId {
        Uint(u64),
        Int(i64),
        Str(String),
        Bool(bool),
        Null,
    }
    match Option::<RawId>::deserialize(deserializer)? {
        None | Some(RawId::Null) | Some(RawId::Bool(false)) => Ok(None),
        Some(RawId::Bool(true)) => Err(serde::de::Error::custom("invalid NPM reference ID")),
        Some(RawId::Uint(0)) => Ok(None),
        Some(RawId::Uint(n)) => Ok(Some(n)),
        Some(RawId::Int(n)) => u64::try_from(n)
            .map(|value| (value != 0).then_some(value))
            .map_err(|_| serde::de::Error::custom("invalid NPM reference ID")),
        Some(RawId::Str(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() || trimmed == "0" || trimmed.eq_ignore_ascii_case("none") {
                Ok(None)
            } else {
                trimmed
                    .parse::<u64>()
                    .map(|value| (value != 0).then_some(value))
                    .map_err(|_| serde::de::Error::custom("invalid NPM reference ID"))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// NPM Export Schema
// ---------------------------------------------------------------------------

/// Top-level Nginx Proxy Manager JSON export payload.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NpmExport {
    #[serde(alias = "proxyHosts")]
    pub proxy_hosts: Vec<NpmProxyHost>,
    #[serde(alias = "redirectionHosts")]
    pub redirection_hosts: Vec<NpmRedirectionHost>,
    #[serde(alias = "deadHosts")]
    pub dead_hosts: Vec<serde_json::Value>,
    pub streams: Vec<serde_json::Value>,
    #[serde(alias = "accessLists")]
    pub access_lists: Vec<NpmAccessList>,
    pub certificates: Vec<NpmCertificate>,
}

/// One NPM Proxy Host entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NpmProxyHost {
    #[serde(deserialize_with = "de_opt_u64")]
    pub id: Option<u64>,
    #[serde(alias = "domainNames")]
    pub domain_names: Vec<String>,
    #[serde(alias = "forwardScheme", default = "default_http_scheme")]
    pub forward_scheme: String,
    #[serde(alias = "forwardHost")]
    pub forward_host: String,
    #[serde(alias = "forwardPort")]
    pub forward_port: u16,
    #[serde(alias = "certificateId", deserialize_with = "de_opt_u64")]
    pub certificate_id: Option<u64>,
    #[serde(alias = "sslForced", deserialize_with = "de_bool_or_int")]
    pub ssl_forced: bool,
    #[serde(alias = "cachingEnabled", deserialize_with = "de_bool_or_int")]
    pub caching_enabled: bool,
    #[serde(alias = "blockExploits", deserialize_with = "de_bool_or_int")]
    pub block_exploits: bool,
    #[serde(
        alias = "allowWebsocketUpgrade",
        default = "default_true",
        deserialize_with = "de_bool_true_default"
    )]
    pub allow_websocket_upgrade: bool,
    #[serde(alias = "accessListId", deserialize_with = "de_opt_u64")]
    pub access_list_id: Option<u64>,
    #[serde(alias = "advancedConfig")]
    pub advanced_config: String,
    #[serde(default = "default_true", deserialize_with = "de_bool_true_default")]
    pub enabled: bool,
    #[serde(alias = "http2Support", deserialize_with = "de_bool_or_int")]
    pub http2_support: bool,
    #[serde(alias = "hstsEnabled", deserialize_with = "de_bool_or_int")]
    pub hsts_enabled: bool,
    #[serde(alias = "hstsSubdomains", deserialize_with = "de_bool_or_int")]
    pub hsts_subdomains: bool,
    pub locations: Vec<NpmLocation>,
}

impl Default for NpmProxyHost {
    fn default() -> Self {
        Self {
            id: None,
            domain_names: Vec::new(),
            forward_scheme: default_http_scheme(),
            forward_host: String::new(),
            forward_port: 0,
            certificate_id: None,
            ssl_forced: false,
            caching_enabled: false,
            block_exploits: false,
            allow_websocket_upgrade: true,
            access_list_id: None,
            advanced_config: String::new(),
            enabled: true,
            http2_support: false,
            hsts_enabled: false,
            hsts_subdomains: false,
            locations: Vec::new(),
        }
    }
}

/// Custom path location inside an NPM [`NpmProxyHost`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NpmLocation {
    pub path: String,
    #[serde(alias = "forwardScheme", default = "default_http_scheme")]
    pub forward_scheme: String,
    #[serde(alias = "forwardHost")]
    pub forward_host: String,
    #[serde(alias = "forwardPort")]
    pub forward_port: u16,
    #[serde(alias = "advancedConfig")]
    pub advanced_config: String,
}

impl Default for NpmLocation {
    fn default() -> Self {
        Self {
            path: String::new(),
            forward_scheme: default_http_scheme(),
            forward_host: String::new(),
            forward_port: 0,
            advanced_config: String::new(),
        }
    }
}

/// One NPM Redirection Host entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NpmRedirectionHost {
    #[serde(deserialize_with = "de_opt_u64")]
    pub id: Option<u64>,
    #[serde(alias = "domainNames")]
    pub domain_names: Vec<String>,
    #[serde(alias = "forwardHttpCode", default = "default_redirect_code")]
    pub forward_http_code: u16,
    #[serde(
        alias = "preservePath",
        default = "default_true",
        deserialize_with = "de_bool_true_default"
    )]
    pub preserve_path: bool,
    #[serde(alias = "forwardScheme", default = "default_auto_scheme")]
    pub forward_scheme: String,
    #[serde(alias = "forwardDomainName")]
    pub forward_domain_name: String,
    #[serde(alias = "certificateId", deserialize_with = "de_opt_u64")]
    pub certificate_id: Option<u64>,
    #[serde(alias = "sslForced", deserialize_with = "de_bool_or_int")]
    pub ssl_forced: bool,
    #[serde(alias = "hstsEnabled", deserialize_with = "de_bool_or_int")]
    pub hsts_enabled: bool,
    #[serde(alias = "hstsSubdomains", deserialize_with = "de_bool_or_int")]
    pub hsts_subdomains: bool,
    #[serde(alias = "http2Support", deserialize_with = "de_bool_or_int")]
    pub http2_support: bool,
    #[serde(alias = "blockExploits", deserialize_with = "de_bool_or_int")]
    pub block_exploits: bool,
    #[serde(alias = "advancedConfig")]
    pub advanced_config: String,
    #[serde(default = "default_true", deserialize_with = "de_bool_true_default")]
    pub enabled: bool,
}

impl Default for NpmRedirectionHost {
    fn default() -> Self {
        Self {
            id: None,
            domain_names: Vec::new(),
            forward_http_code: default_redirect_code(),
            preserve_path: true,
            forward_scheme: default_auto_scheme(),
            forward_domain_name: String::new(),
            certificate_id: None,
            ssl_forced: false,
            hsts_enabled: false,
            hsts_subdomains: false,
            http2_support: false,
            block_exploits: false,
            advanced_config: String::new(),
            enabled: true,
        }
    }
}

/// Optional NPM Access List definition included in full exports.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NpmAccessList {
    #[serde(deserialize_with = "de_opt_u64")]
    pub id: Option<u64>,
    pub name: String,
    #[serde(alias = "satisfyAny", deserialize_with = "de_bool_or_int")]
    pub satisfy_any: bool,
    #[serde(alias = "passAuth", deserialize_with = "de_bool_or_int")]
    pub pass_auth: bool,
    pub clients: Vec<NpmAccessClient>,
    pub items: Vec<NpmAccessUser>,
}

/// IP/CIDR allow or deny entry inside an [`NpmAccessList`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NpmAccessClient {
    pub address: String,
    pub directive: String,
}

/// Basic-auth user entry inside an [`NpmAccessList`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NpmAccessUser {
    pub username: String,
}

/// Optional NPM Certificate metadata entry included in full exports.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NpmCertificate {
    #[serde(deserialize_with = "de_opt_u64")]
    pub id: Option<u64>,
    #[serde(alias = "niceName")]
    pub nice_name: String,
    #[serde(alias = "domainNames")]
    pub domain_names: Vec<String>,
    pub provider: String,
}

/// Ready-to-plan site draft produced by [`convert_npm`].
#[derive(Clone, Debug, PartialEq)]
pub struct NpmSiteDraft {
    pub site: Site,
    pub extras: ImportedSiteExtras,
    /// When `true`, `site.enable` must remain `false` even if the caller asked
    /// to import with `enable = true` (e.g., non-empty `advanced_config` or
    /// host disabled in NPM).
    pub force_disabled: bool,
    /// Hint indicating NPM `block_exploits` was active on this host.
    pub waf_recommended: bool,
    /// Reasons the current gateway cannot safely preserve the source behavior.
    pub(crate) manual_migration: Option<&'static str>,
}

/// Full NPM conversion result pairing the user-facing report with drafts.
#[derive(Clone, Debug, PartialEq)]
pub struct NpmImportPlan {
    pub report: NpmImportReport,
    pub drafts: Vec<(usize, NpmSiteDraft)>,
}

// ---------------------------------------------------------------------------
// Parsing & Conversion
// ---------------------------------------------------------------------------

/// Parses a raw NPM JSON export string, enforcing [`MAX_IMPORT_BYTES`] (1 MiB)
/// and [`MAX_IMPORT_SITES`] (500).
pub fn parse_npm(json_text: &str) -> Result<NpmExport, ImportError> {
    if json_text.len() > MAX_IMPORT_BYTES {
        return Err(ImportError::TooLarge {
            size: json_text.len(),
            limit: MAX_IMPORT_BYTES,
        });
    }
    let trimmed = json_text.trim();
    if trimmed.is_empty() {
        return Err(ImportError::InvalidInput(
            "empty NPM export JSON".to_owned(),
        ));
    }

    let export: NpmExport = if trimmed.starts_with('[') {
        let proxy_hosts: Vec<NpmProxyHost> = serde_json::from_str(trimmed)
            .map_err(|_| ImportError::InvalidInput("invalid NPM JSON array".to_owned()))?;
        NpmExport {
            proxy_hosts,
            ..NpmExport::default()
        }
    } else {
        serde_json::from_str(trimmed)
            .map_err(|_| ImportError::InvalidInput("invalid NPM JSON object".to_owned()))?
    };

    let total_hosts = export
        .proxy_hosts
        .len()
        .saturating_add(export.redirection_hosts.len());
    if total_hosts > MAX_IMPORT_SITES {
        return Err(ImportError::InvalidInput(format!(
            "NPM export contains {total_hosts} hosts, exceeding maximum of {MAX_IMPORT_SITES}"
        )));
    }

    Ok(export)
}

/// Pure function converting a parsed [`NpmExport`] into an [`NpmImportPlan`].
pub fn convert_npm(
    export: &NpmExport,
    existing: &[Listener],
    known_certs: &[String],
    opts: &ConvertOptions,
) -> Result<NpmImportPlan, ImportError> {
    let total_hosts = export
        .proxy_hosts
        .len()
        .saturating_add(export.redirection_hosts.len());
    if total_hosts > MAX_IMPORT_SITES {
        return Err(ImportError::InvalidInput(format!(
            "NPM export contains {total_hosts} hosts, exceeding maximum of {MAX_IMPORT_SITES}"
        )));
    }

    let mut global_warnings = Vec::new();
    if !export.dead_hosts.is_empty() {
        global_warnings.push(format!(
            "found {} NPM dead_host(s) (404 hosts): not imported automatically; configure error pages or fixed-text sites if needed",
            export.dead_hosts.len()
        ));
    }
    if !export.streams.is_empty() {
        global_warnings.push(format!(
            "found {} NPM L4 stream(s): TCP/UDP streams cannot be imported as Web services; use port forwarding instead",
            export.streams.len()
        ));
    }

    let access_map: HashMap<u64, &NpmAccessList> = export
        .access_lists
        .iter()
        .filter_map(|al| al.id.map(|id| (id, al)))
        .collect();
    let mut listener_plans: Vec<ListenerPlan> = Vec::new();
    let mut drafts: Vec<(usize, NpmSiteDraft)> = Vec::new();
    let mut imported_count = 0usize;
    let mut skipped_count = 0usize;

    let ensure_listener = |listener_plans: &mut Vec<ListenerPlan>, tls: bool, http2_hint: bool| {
        let port = if tls { 443 } else { 80 };
        if let Some(idx) = listener_plans.iter().position(|plan| plan.tls == tls) {
            if tls && http2_hint {
                listener_plans[idx].http2 = true;
            }
            return idx;
        }
        let matched = existing.iter().find(|l| {
            let ip = if l.listen_ip.trim().is_empty() {
                "0.0.0.0"
            } else {
                l.listen_ip.trim()
            };
            l.port == port && l.tls == tls && ip == "0.0.0.0"
        });
        let idx = listener_plans.len();
        listener_plans.push(ListenerPlan {
            port,
            tls,
            listen_ip: "0.0.0.0".to_owned(),
            plain_http: false,
            http2: if tls { http2_hint } else { false },
            http3: false,
            proxy_protocol: false,
            existing: matched.map(|l| l.name.clone()),
            existing_key: matched.map(|l| l.key.clone()),
            sites: Vec::new(),
        });
        idx
    };

    for (idx, host) in export.proxy_hosts.iter().enumerate() {
        let is_tls = host.certificate_id.is_some();
        let l_idx = ensure_listener(&mut listener_plans, is_tls, host.http2_support);
        let source = match host.id {
            Some(id) => format!("npm:proxy_host:{id}"),
            None => format!("npm:proxy_host:#{}", idx + 1),
        };
        let (plan, draft) =
            convert_proxy_host(host, &source, is_tls, &access_map, known_certs, opts);
        listener_plans[l_idx].sites.push(plan);
        if let Some(d) = draft {
            imported_count += 1;
            drafts.push((l_idx, d));
        } else {
            skipped_count += 1;
        }
    }

    for (idx, host) in export.redirection_hosts.iter().enumerate() {
        let is_tls = host.certificate_id.is_some();
        let l_idx = ensure_listener(&mut listener_plans, is_tls, host.http2_support);
        let source = match host.id {
            Some(id) => format!("npm:redirection_host:{id}"),
            None => format!("npm:redirection_host:#{}", idx + 1),
        };
        let (plan, draft) = convert_redirection_host(host, &source, is_tls, known_certs, opts);
        listener_plans[l_idx].sites.push(plan);
        if let Some(d) = draft {
            imported_count += 1;
            drafts.push((l_idx, d));
        } else {
            skipped_count += 1;
        }
    }

    Ok(NpmImportPlan {
        report: NpmImportReport {
            listeners: listener_plans,
            warnings: global_warnings,
            sites: imported_count,
            skipped: skipped_count,
            applied: false,
        },
        drafts,
    })
}

fn collect_npm_domains(raw_domains: &[String], warnings: &mut Vec<String>) -> Vec<String> {
    let mut domains = Vec::new();
    let mut seen = HashSet::new();
    for raw in raw_domains {
        let norm = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if norm.is_empty() {
            continue;
        }
        if norm != "*" && normalize_pattern(&norm).is_ok() {
            if seen.insert(norm.clone()) {
                domains.push(norm);
            }
        } else if !warnings
            .iter()
            .any(|message| message == "invalid domain skipped")
        {
            warnings.push("invalid domain skipped".to_owned());
        }
    }
    domains
}

fn format_forward_target(
    scheme_raw: &str,
    host_raw: &str,
    port_raw: u16,
) -> Result<String, &'static str> {
    let scheme = scheme_raw.trim().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err("unsupported forward_scheme (expected http or https)");
    }
    let host = canonical_host(host_raw.trim()).ok_or("invalid forward_host")?;
    let port = if port_raw == 0 {
        if scheme == "https" { 443 } else { 80 }
    } else {
        port_raw
    };
    let candidate = format!("{scheme}://{host}:{port}");
    parse_target(&candidate).map_err(|_| "invalid upstream target")?;
    Ok(candidate)
}

fn cert_metadata_for_host(
    cert_id: Option<u64>,
    domains: &[String],
    known_certs: &[String],
) -> (Vec<String>, Vec<String>) {
    let mut cert_files = Vec::new();
    let mut cert_missing = Vec::new();
    let Some(id) = cert_id else {
        return (cert_files, cert_missing);
    };
    cert_files.push(format!("npm-cert-{id}"));
    for domain in domains {
        if !cert_domains_cover(known_certs, domain) {
            cert_missing.push(domain.clone());
        }
    }
    (cert_files, cert_missing)
}

fn convert_proxy_host(
    host: &NpmProxyHost,
    source: &str,
    is_tls: bool,
    access_map: &HashMap<u64, &NpmAccessList>,
    known_certs: &[String],
    opts: &ConvertOptions,
) -> (SitePlan, Option<NpmSiteDraft>) {
    let mut warnings = Vec::new();
    let domains = collect_npm_domains(&host.domain_names, &mut warnings);
    if domains.is_empty() {
        return (
            SitePlan {
                name: "(unnamed)".to_owned(),
                domains: Vec::new(),
                kind: SiteKind::Proxy,
                summary: String::new(),
                source: source.to_owned(),
                default: false,
                skipped: Some("no valid domain_names found".to_owned()),
                warnings,
                ignored: Vec::new(),
                cert_missing: Vec::new(),
                cert_files: Vec::new(),
                locations: Vec::new(),
            },
            None,
        );
    }

    let name = domains[0].clone();
    let (cert_files, cert_missing) =
        cert_metadata_for_host(host.certificate_id, &domains, known_certs);

    let target =
        match format_forward_target(&host.forward_scheme, &host.forward_host, host.forward_port) {
            Ok(t) => t,
            Err(reason) => {
                return (
                    SitePlan {
                        name,
                        domains,
                        kind: SiteKind::Proxy,
                        summary: String::new(),
                        source: source.to_owned(),
                        default: false,
                        skipped: Some(reason.to_owned()),
                        warnings,
                        ignored: Vec::new(),
                        cert_missing,
                        cert_files,
                        locations: Vec::new(),
                    },
                    None,
                );
            }
        };

    let has_advanced = !host.advanced_config.trim().is_empty();
    let manual_migration = if host.access_list_id.is_some() {
        Some("NPM access lists require manual migration")
    } else if has_advanced {
        Some("NPM advanced configuration requires manual migration")
    } else if !host.locations.is_empty() {
        Some("NPM custom locations require manual migration")
    } else if opts.enable && host.enabled && !cert_missing.is_empty() {
        Some("add certificate coverage before enabling this NPM host")
    } else {
        None
    };
    let force_disabled = !host.enabled || manual_migration.is_some();

    let mut site = Site {
        name: name.clone(),
        enable: opts.enable && !force_disabled,
        domains: domains.clone(),
        site_type: "proxy".to_owned(),
        targets: vec![target.clone()],
        forwarded_headers: true,
        ..Site::default()
    };
    let mut extras = ImportedSiteExtras::default();

    // SSL / HSTS / HTTP2 switches
    if !is_tls && host.ssl_forced {
        warnings.push(
            "ssl_forced was set without a certificate_id; host placed on plain HTTP listener"
                .to_owned(),
        );
    } else if is_tls && host.ssl_forced {
        warnings.push(
            "NPM 'Force SSL' enabled: configure HTTP-to-HTTPS redirect on port 80 if needed"
                .to_owned(),
        );
    }

    if is_tls && host.hsts_enabled {
        let hsts_val = if host.hsts_subdomains {
            "Strict-Transport-Security: max-age=63072000; includeSubDomains; preload"
        } else {
            "Strict-Transport-Security: max-age=63072000"
        };
        if parse_edit(hsts_val).is_ok() {
            site.response_headers.push(hsts_val.to_owned());
        }
    }

    // Block Common Exploits -> WAF recommendation
    let waf_recommended = host.block_exploits;
    if host.block_exploits {
        warnings.push(
            "NPM 'Block Common Exploits' enabled: enable FerrumGate WAF on this site for equivalent protection"
                .to_owned(),
        );
    }

    // Caching
    if host.caching_enabled {
        warnings.push(
            "NPM 'Cache Assets' enabled: configure FerrumGate response caching if needed"
                .to_owned(),
        );
    }

    // WebSocket upgrade
    if !host.allow_websocket_upgrade {
        warnings.push(
            "NPM WebSocket upgrade was off; FerrumGate allows WebSocket upgrades by default"
                .to_owned(),
        );
    }

    // Access list mapping
    if let Some(al_id) = host.access_list_id {
        if let Some(al) = access_map.get(&al_id) {
            if !al.items.is_empty() {
                site.basic_auth = true;
                warnings.push(format!(
                    "NPM Access List has {} basic-auth user(s): configure user credentials manually before enabling",
                    al.items.len()
                ));
            }
            if al.satisfy_any {
                warnings.push(
                    "NPM Access List uses satisfy_any; review combined IP and auth rules"
                        .to_owned(),
                );
            }
        } else {
            warnings.push(format!(
                "NPM access_list_id={al_id} not present in export; configure site access rules manually"
            ));
        }
    }

    // Custom locations
    for loc in &host.locations {
        let path = loc.path.trim();
        if path.is_empty() {
            warnings.push("skipped NPM custom location with empty path".to_owned());
            continue;
        }
        match format_forward_target(&loc.forward_scheme, &loc.forward_host, loc.forward_port) {
            Ok(loc_target) => {
                let mut loc_site = Site::default();
                let mut loc_extras = ImportedSiteExtras::default();
                if !loc.advanced_config.trim().is_empty() {
                    warnings.push(
                        "NPM custom location has advanced_config; review directives manually"
                            .to_owned(),
                    );
                    if merge_advanced_directives(
                        &loc.advanced_config,
                        &mut loc_site,
                        &mut loc_extras,
                        &mut Vec::new(),
                        &mut Vec::new(),
                    )
                    .is_err()
                    {
                        warnings.push("location advanced_config could not be parsed".to_owned());
                    }
                }
                extras.locations.push(ImportedLocation {
                    prefix: path.to_owned(),
                    strip_prefix: false,
                    targets: vec![loc_target],
                    lb_policy: String::new(),
                    request_headers: loc_site.request_headers,
                    response_headers: loc_site.response_headers,
                    use_target_host: loc_site.use_target_host,
                    insecure_skip_verify: loc_site.insecure_skip_verify,
                });
            }
            Err(error) => {
                warnings.push(format!("custom location skipped: {error}"));
            }
        }
    }
    if !extras.locations.is_empty() {
        warnings.push(format!(
            "NPM host defines {} custom location(s); verify path-prefix routing",
            extras.locations.len()
        ));
    }

    // Host-level advanced_config -> warning & skip enable!
    if has_advanced {
        warnings.push(
            "NPM advanced_config is non-empty: review raw nginx directives before importing"
                .to_owned(),
        );
        if merge_advanced_directives(
            &host.advanced_config,
            &mut site,
            &mut extras,
            &mut Vec::new(),
            &mut Vec::new(),
        )
        .is_err()
        {
            warnings.push("NPM advanced_config could not be parsed automatically".to_owned());
        }
        site.enable = false;
    }

    let summary = if extras.locations.is_empty() {
        format!("proxy -> {target}")
    } else {
        format!(
            "proxy -> {target} (+{} location(s))",
            extras.locations.len()
        )
    };

    let report_locs = report_locations(&extras.locations);

    let plan = SitePlan {
        name,
        domains,
        kind: SiteKind::Proxy,
        summary,
        source: source.to_owned(),
        default: false,
        skipped: None,
        warnings,
        ignored: Vec::new(),
        cert_missing,
        cert_files,
        locations: report_locs,
    };

    (
        plan,
        Some(NpmSiteDraft {
            site,
            extras,
            force_disabled,
            waf_recommended,
            manual_migration,
        }),
    )
}

fn convert_redirection_host(
    host: &NpmRedirectionHost,
    source: &str,
    is_tls: bool,
    known_certs: &[String],
    opts: &ConvertOptions,
) -> (SitePlan, Option<NpmSiteDraft>) {
    let mut warnings = Vec::new();
    let domains = collect_npm_domains(&host.domain_names, &mut warnings);
    if domains.is_empty() {
        return (
            SitePlan {
                name: "(unnamed)".to_owned(),
                domains: Vec::new(),
                kind: SiteKind::Redirect,
                summary: String::new(),
                source: source.to_owned(),
                default: false,
                skipped: Some("no valid domain_names found".to_owned()),
                warnings,
                ignored: Vec::new(),
                cert_missing: Vec::new(),
                cert_files: Vec::new(),
                locations: Vec::new(),
            },
            None,
        );
    }

    let name = domains[0].clone();
    let (cert_files, cert_missing) =
        cert_metadata_for_host(host.certificate_id, &domains, known_certs);

    let raw_target_domain = host.forward_domain_name.trim();
    if raw_target_domain.is_empty() {
        return (
            SitePlan {
                name,
                domains,
                kind: SiteKind::Redirect,
                summary: String::new(),
                source: source.to_owned(),
                default: false,
                skipped: Some("forward_domain_name cannot be empty".to_owned()),
                warnings,
                ignored: Vec::new(),
                cert_missing,
                cert_files,
                locations: Vec::new(),
            },
            None,
        );
    }

    let (explicit_scheme, stripped_domain) =
        if let Some(rest) = raw_target_domain.strip_prefix("https://") {
            (Some("https"), rest)
        } else if let Some(rest) = raw_target_domain.strip_prefix("http://") {
            (Some("http"), rest)
        } else {
            (None, raw_target_domain)
        };

    let scheme = match explicit_scheme {
        Some(s) => s,
        None => match host.forward_scheme.trim().to_ascii_lowercase().as_str() {
            "http" => "http",
            "https" => "https",
            "" | "auto" | "$scheme" => {
                if is_tls {
                    "https"
                } else {
                    "http"
                }
            }
            _ => {
                warnings.push("unrecognized forward_scheme; defaulting to https".to_owned());
                "https"
            }
        },
    };

    let redirect_to = format!("{scheme}://{stripped_domain}");
    if !redirect_to.parse::<hyper::Uri>().is_ok_and(|uri| {
        matches!(uri.scheme_str(), Some("http" | "https"))
            && uri.authority().is_some_and(valid_authority)
    }) {
        return (
            SitePlan {
                name,
                domains,
                kind: SiteKind::Redirect,
                summary: String::new(),
                source: source.to_owned(),
                default: false,
                skipped: Some("invalid redirect target".to_owned()),
                warnings,
                ignored: Vec::new(),
                cert_missing,
                cert_files,
                locations: Vec::new(),
            },
            None,
        );
    }

    let code = if matches!(host.forward_http_code, 301 | 302 | 307 | 308) {
        host.forward_http_code
    } else {
        if host.forward_http_code != 0 {
            warnings.push(format!(
                "unsupported forward_http_code {} replaced with 301",
                host.forward_http_code
            ));
        }
        301
    };

    let has_advanced = !host.advanced_config.trim().is_empty();
    let manual_migration = if has_advanced {
        Some("NPM advanced configuration requires manual migration")
    } else if opts.enable && host.enabled && !cert_missing.is_empty() {
        Some("add certificate coverage before enabling this NPM host")
    } else {
        None
    };
    let force_disabled = !host.enabled || manual_migration.is_some();

    let mut site = Site {
        name: name.clone(),
        enable: opts.enable && !force_disabled,
        domains: domains.clone(),
        site_type: "redirect".to_owned(),
        redirect_to,
        redirect_code: code,
        keep_path: host.preserve_path,
        ..Site::default()
    };
    let mut extras = ImportedSiteExtras::default();

    let waf_recommended = host.block_exploits;
    if host.ssl_forced || host.hsts_enabled {
        warnings.push(
            "NPM redirect transport settings require manual TLS or HSTS configuration".to_owned(),
        );
    }
    if host.block_exploits {
        warnings.push(
            "NPM 'Block Common Exploits' enabled on redirection host: WAF applies to proxied traffic"
                .to_owned(),
        );
    }

    if has_advanced {
        warnings.push(
            "NPM advanced_config is non-empty: review directives before importing redirection"
                .to_owned(),
        );
        if merge_advanced_directives(
            &host.advanced_config,
            &mut site,
            &mut extras,
            &mut Vec::new(),
            &mut Vec::new(),
        )
        .is_err()
        {
            warnings.push("NPM advanced_config could not be parsed automatically".to_owned());
        }
        site.enable = false;
    }

    let summary = format!("redirect {code}");
    let plan = SitePlan {
        name,
        domains,
        kind: SiteKind::Redirect,
        summary,
        source: source.to_owned(),
        default: false,
        skipped: None,
        warnings,
        ignored: Vec::new(),
        cert_missing,
        cert_files,
        locations: Vec::new(),
    };

    (
        plan,
        Some(NpmSiteDraft {
            site,
            extras,
            force_disabled,
            waf_recommended,
            manual_migration,
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn npm_proxy_and_redirect_conversion_with_advanced_config_safety() {
        let sample = r#"{
            "proxy_hosts": [
                {
                    "id": 1,
                    "domain_names": ["App.Example.com", "www.example.com"],
                    "forward_scheme": "http",
                    "forward_host": "10.0.0.15",
                    "forward_port": 3000,
                    "certificate_id": 7,
                    "ssl_forced": 1,
                    "hsts_enabled": true,
                    "hsts_subdomains": true,
                    "http2_support": true,
                    "block_exploits": true,
                    "caching_enabled": true,
                    "allow_websocket_upgrade": true,
                    "locations": [
                        {
                            "path": "/api",
                            "forward_scheme": "http",
                            "forward_host": "10.0.0.16",
                            "forward_port": 4000
                        }
                    ],
                    "advanced_config": "proxy_set_header X-Custom \"npm\";"
                }
            ],
            "redirection_hosts": [
                {
                    "id": 2,
                    "domain_names": ["old.example.com"],
                    "forward_http_code": 301,
                    "preserve_path": true,
                    "forward_scheme": "https",
                    "forward_domain_name": "app.example.com",
                    "certificate_id": 0
                }
            ],
            "dead_hosts": [{"id": 9}],
            "streams": [{"id": 3}]
        }"#;

        let export = parse_npm(sample).expect("parse npm");
        let plan = convert_npm(
            &export,
            &[],
            &["*.example.com".to_owned()],
            &ConvertOptions { enable: true },
        )
        .expect("convert npm");

        assert_eq!(plan.report.sites, 2);
        assert_eq!(plan.report.skipped, 0);
        assert_eq!(plan.report.warnings.len(), 2); // dead_hosts + streams
        assert_eq!(plan.drafts.len(), 2);

        // Proxy host had non-empty advanced_config -> force_disabled must keep site.enable == false!
        let (_, proxy_draft) = &plan.drafts[0];
        assert!(proxy_draft.force_disabled);
        assert!(!proxy_draft.site.enable);
        assert!(proxy_draft.waf_recommended);
        assert_eq!(proxy_draft.site.targets, vec!["http://10.0.0.15:3000"]);
        assert!(
            proxy_draft
                .site
                .response_headers
                .iter()
                .any(|h| h.starts_with("Strict-Transport-Security:"))
        );
        assert!(
            proxy_draft
                .site
                .request_headers
                .iter()
                .any(|h| h == "X-Custom: npm")
        );
        assert_eq!(proxy_draft.extras.locations.len(), 1);
        assert_eq!(proxy_draft.extras.locations[0].prefix, "/api");

        // Certificate check: `www.example.com` covered by `*.example.com`, apex `app.example.com` is too!
        let tls_site_plan = &plan.report.listeners[0].sites[0];
        assert!(tls_site_plan.cert_missing.is_empty());

        // Redirection host had empty advanced_config -> enabled since opts.enable == true
        let (_, redir_draft) = &plan.drafts[1];
        assert!(!redir_draft.force_disabled);
        assert!(redir_draft.site.enable);
        assert_eq!(redir_draft.site.site_type, "redirect");
        assert_eq!(redir_draft.site.redirect_code, 301);
        assert!(redir_draft.site.keep_path);
        assert_eq!(redir_draft.site.redirect_to, "https://app.example.com");
    }

    #[test]
    fn npm_rejects_oversized_payload_and_site_count() {
        let huge = " ".repeat(MAX_IMPORT_BYTES + 1);
        assert!(matches!(
            parse_npm(&huge),
            Err(ImportError::TooLarge { .. })
        ));

        let mut hosts = Vec::new();
        for i in 0..=MAX_IMPORT_SITES {
            hosts.push(NpmProxyHost {
                domain_names: vec![format!("h{i}.example.com")],
                forward_host: "127.0.0.1".to_owned(),
                forward_port: 8080,
                ..NpmProxyHost::default()
            });
        }
        let export = NpmExport {
            proxy_hosts: hosts,
            ..NpmExport::default()
        };
        assert!(matches!(
            convert_npm(&export, &[], &[], &ConvertOptions::default()),
            Err(ImportError::InvalidInput(_))
        ));
    }
}
