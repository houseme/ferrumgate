//! WP-20 step 5: bridges the webservice model (`web::model`) onto the
//! legacy serving pipeline. The pipeline in `proxy.rs` serves from
//! `config::Routes`, whose handlers (`ProxyRoute`, `SiteResponse`) are
//! normally produced by `config::load` from the TOML schema. This module
//! synthesizes those raw schema values (`RawBackend`, `RawHealthCheck`,
//! `RawResponse`) from a `Site` — exactly what the serde loader would
//! build from TOML — and calls the existing `compile` functions, so
//! validation, behavior and error paths stay identical to the legacy
//! configuration path.

use std::{collections::HashMap, io::Read, path::Path, sync::Arc};

use anyhow::{Context, ensure};
use cap_std::{
    ambient_authority,
    fs::{Dir, OpenOptions},
};
use rustls::{ClientConfig, RootCertStore, pki_types::CertificateDer};
use serde_json::{Map, Value, json};

use std::time::Duration;

use fg_net::source_rule::{RawSourceRule, SourceRule};

use crate::{
    backend::{BackendPool, RawBackend},
    config::{PanelRoute, ProxyLocation, ProxyRoute, Route, RouteAction, Routes},
    domains::normalize as legacy_normalize,
    health::{HealthCheck, RawHealthCheck},
    site::{RawResponse, SiteResponse},
    source_policy::{RawSourcePolicy, SourcePolicy},
    static_files::RawStatic,
    web::{
        identity,
        model::{Listener, Site},
        obs::ObsHub,
        proxy::{
            cors::Cors,
            headers::{self, HeaderEdit},
            rewrite::{Rewrite, RewriteError},
        },
        site::location,
        upstream::{Policy, parse_target, target::parse_location_target},
    },
};

/// A site compiled for the legacy serving pipeline: either a reverse
/// proxy route or one of the direct response sites (redirect, static,
/// text or navigation panel).
pub(crate) type CompiledSiteHandler = RouteAction;

/// Compiles one webservice model site into the handler shape the legacy
/// pipeline consumes:
///
/// - `proxy`: `targets` become HTTP backends (weight 1, no backups) in a
///   `BackendPool`; health fields go through `HealthCheck::compile`
///   (`health_mode` `""` disables the check, `http`/`tcp` map to the
///   legacy modes; zero numeric health fields fall back to the legacy
///   defaults).
/// - `redirect`: `SiteResponse::Redirect` from `redirect_to` and
///   `redirect_code` (0 = legacy default 302).
/// - `text`: `SiteResponse::Text` from `text_body` and
///   `text_content_type` (empty = legacy default `text/plain;
///   charset=utf-8`).
/// - `static`: `SiteResponse::Static` rooted at `root`.
/// - `panel`: render the named panel after site access and authentication.
/// - `close`: abort the exchange without sending response headers.
///
/// The compile of static sites touches the filesystem (canonicalizing
/// and opening the root), so — like `SiteResponse::compile` itself —
/// this function is async. Unknown `site_type` values are rejected.
pub async fn compile_site_handler(
    site: &Site,
    upstream_tls: Option<Arc<ClientConfig>>,
) -> Result<CompiledSiteHandler, Vec<String>> {
    let label = site_label(site);
    if site.site_type != "proxy" && !site.locations.is_empty() {
        return Err(vec![format!(
            "site {label}: locations are only supported on proxy sites"
        )]);
    }
    site.validate_compression()
        .map_err(|error| vec![format!("site {label}: compression: {error}")])?;
    site.validate_static_options()
        .map_err(|(field, error)| vec![format!("site {label}: {field}: {error}")])?;
    let upstream_tls_name = site
        .upstream_tls_name()
        .map_err(|error| vec![format!("site {label}: {error}")])?;
    match site.site_type.as_str() {
        "proxy" => compile_proxy_site(site, &label, upstream_tls_name, upstream_tls),
        "redirect" => {
            if site.redirect_to.contains('{') {
                return SiteResponse::redirect_template(
                    &site.redirect_to,
                    site.redirect_code,
                    site.keep_path,
                )
                .map(CompiledSiteHandler::Response)
                .map_err(|error| vec![format!("site {label}: {error:#}")]);
            }
            let response = RawResponse::Redirect {
                target: site.redirect_to.clone(),
                status: (site.redirect_code != 0).then_some(site.redirect_code),
                keep_path: site.keep_path,
            };
            compile_response(response, &label).await
        }
        "text" => {
            let response = RawResponse::Text {
                body: site.text_body.clone(),
                status: (site.text_status_code != 0).then_some(site.text_status_code),
                content_type: (!site.text_content_type.is_empty())
                    .then_some(site.text_content_type.clone()),
            };
            compile_response(response, &label).await
        }
        "static" => {
            let raw = RawStatic::from_directory_site(
                &site.root,
                site.clean_urls,
                &site.not_found_page,
                site.compression.is_some_and(|config| config.enabled),
            );
            compile_response(RawResponse::Static(raw), &label).await
        }
        "panel" => {
            let key = site.panel.trim();
            if !super::panel::is_valid_key(key) {
                return Err(vec![format!("site {label}: panel requires a valid key")]);
            }
            let source = SourcePolicy::compile(RawSourcePolicy {
                allow: (!site.access_allow.is_empty()).then(|| site.access_allow.clone()),
                deny: site.access_deny.clone(),
            })
            .map_err(|error| vec![format!("site {label}: {error:#}")])?;
            let mut errors = Vec::new();
            let options = compile_wp23_options(site, &label, &mut errors);
            if !errors.is_empty() {
                return Err(errors);
            }
            Ok(CompiledSiteHandler::Panel(Box::new(PanelRoute {
                key: key.to_owned(),
                options,
                source,
            })))
        }
        "close" => Ok(CompiledSiteHandler::Close),
        other => Err(vec![format!(
            "site {label}: unknown site_type {other:?} (expected proxy, redirect, static, text, panel or close)"
        )]),
    }
}

const MAX_CA_BYTES: u64 = 64 * 1024;
const MAX_CA_CERTIFICATES: usize = 16;

/// WP-23 站点独立 TLS (insecureSkipVerify): a client config whose
/// server-certificate check accepts everything — the backend identity
/// is the site operator's responsibility.
fn skip_verify_tls() -> ClientConfig {
    use rustls::client::danger::{
        HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
    };
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::SignatureScheme;

    #[derive(Debug)]
    struct AcceptAnyServerCert;

    impl ServerCertVerifier for AcceptAnyServerCert {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("protocol versions")
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert))
    .with_no_client_auth()
}

fn read_upstream_tls(dir: &Path, file: &str) -> anyhow::Result<ClientConfig> {
    let root = Dir::open_ambient_dir(dir, ambient_authority())?;
    let expected = root.symlink_metadata(file)?;
    ensure!(expected.is_file(), "CA must be a regular file");
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use cap_std::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let opened = root.open_with(file, &opts)?;
    let metadata = opened.metadata()?;
    ensure!(metadata.is_file(), "CA must be a regular file");
    #[cfg(unix)]
    {
        use cap_std::fs::MetadataExt;
        ensure!(
            (expected.dev(), expected.ino()) == (metadata.dev(), metadata.ino()),
            "CA file changed while opening"
        );
    }
    #[cfg(windows)]
    {
        use cap_std::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        ensure!(
            metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
            "CA must be a regular file"
        );
    }
    ensure!(metadata.len() <= MAX_CA_BYTES, "CA file exceeds 64 KiB");
    let mut bytes = Vec::new();
    opened.take(MAX_CA_BYTES + 1).read_to_end(&mut bytes)?;
    ensure!(
        root.symlink_metadata(file)?.is_file(),
        "CA must be a regular file"
    );
    ensure!(bytes.len() as u64 <= MAX_CA_BYTES, "CA file exceeds 64 KiB");
    let certs = pem::parse_many(bytes).context("invalid CA PEM")?;
    ensure!(
        (1..=MAX_CA_CERTIFICATES).contains(&certs.len()),
        "CA file must have 1 to 16 PEM certificates"
    );
    let mut roots = RootCertStore::empty();
    for cert in certs {
        ensure!(
            cert.tag() == "CERTIFICATE",
            "CA file must contain only certificates"
        );
        roots
            .add(CertificateDer::from(cert.into_contents()))
            .context("invalid upstream CA certificate")?;
    }
    Ok(
        ClientConfig::builder_with_provider(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth(),
    )
}

/// Compiles the WP-23 per-site options (identity headers, rewrites,
/// header edits, CORS, response header deadline) from the model. Every
/// problem lands in `errors` with the site label; when that list ends up
/// non-empty the caller aborts the site.
fn compile_wp23_options(
    site: &Site,
    label: &str,
    errors: &mut Vec<String>,
) -> crate::config::SiteProxyOptions {
    let identity = match identity::compile(&site.identity_headers) {
        Ok(headers) => headers,
        Err(error) => {
            errors.push(format!("site {label}: identityHeaders: {error}"));
            Vec::new()
        }
    };
    let rewrites = site
        .rewrites
        .iter()
        .enumerate()
        .filter_map(|(index, rule)| {
            let redirect = rule
                .redirect
                .then_some(if rule.code == 0 { 302 } else { rule.code });
            match Rewrite::compile(&rule.pattern, &rule.to, redirect) {
                Ok(rewrite) => Some(rewrite),
                Err(RewriteError::BadRegex(_)) => {
                    errors.push(format!(
                        "site {label}: rewrites[{index}].pattern is not a valid regex"
                    ));
                    None
                }
                Err(RewriteError::BadTarget(_)) => {
                    errors.push(format!(
                        "site {label}: rewrites[{index}].to must start with '/' for internal rewrites"
                    ));
                    None
                }
                Err(RewriteError::BadCode(code)) => {
                    errors.push(format!(
                        "site {label}: rewrites[{index}].code must be 301/302/307/308 (got {code})"
                    ));
                    None
                }
            }
        })
        .collect();
    let mut header_edits = |lines: &[String], field: &str| -> Vec<HeaderEdit> {
        match headers::parse_edits(lines) {
            Ok(edits) => edits,
            Err(error) => {
                errors.push(format!("site {label}: {field}: {error}"));
                Vec::new()
            }
        }
    };
    let request_headers = header_edits(&site.request_headers, "requestHeaders");
    let response_headers = header_edits(&site.response_headers, "responseHeaders");
    let cors = (!site.cors.allow_origins.is_empty()).then(|| Cors {
        allow_origins: site.cors.allow_origins.clone(),
        allow_methods: site.cors.allow_methods.clone(),
        allow_headers: site.cors.allow_headers.clone(),
        allow_credentials: site.cors.allow_credentials,
        max_age_secs: site.cors.max_age_secs,
    });
    let mut checked_timeout = |timeout: Result<Option<Duration>, &'static str>| {
        timeout.unwrap_or_else(|error| {
            errors.push(format!("site {label}: {error}"));
            None
        })
    };
    let connect_timeout = checked_timeout(site.connect_timeout());
    let response_header_timeout = checked_timeout(site.response_header_timeout());
    let upstream_read_idle = checked_timeout(site.upstream_read_idle_timeout());
    let client_read_idle = if site.client_idle_read_secs <= 3_600 {
        (site.client_idle_read_secs != 0)
            .then(|| Duration::from_secs(u64::from(site.client_idle_read_secs)))
    } else {
        errors.push(format!(
            "site {label}: clientIdleReadSecs must be in 0..=3600"
        ));
        None
    };
    // WP-24 site authentication (§3.4): basic auth needs at least one
    // user; web auth needs one user or an enabled shared-user pool.
    if site.basic_auth && site.users.is_empty() {
        errors.push(format!("site {label}: basicAuth 需要至少一个用户（users）"));
    }
    if site.web_auth && site.users.is_empty() && !site.shared_users && site.oauth_users.is_empty() {
        errors.push(format!(
            "site {label}: webAuth 需要至少一个用户（users）、开启共享用户（sharedUsers）或第三方登录允许列表（oauthUsers）"
        ));
    }
    crate::config::SiteProxyOptions {
        #[cfg(feature = "waf")]
        waf: site.waf.trim().to_owned(),
        use_target_host: site.use_target_host,
        forwarded_headers: site.forwarded_headers,
        connect_timeout,
        upstream_tls_name: None,
        upstream_tls: None,
        disable_keep_alives: site.disable_keep_alives,
        cache: site.cache.clone(),
        upstream_clients: None,
        response_header_timeout,
        upstream_read_idle,
        client_read_idle,
        identity,
        rewrites,
        request_headers,
        response_headers,
        cors,
        // Dial-failure retry only makes sense with somewhere to go; a
        // lone backend never retries (same bound as MAX_ATTEMPTS).
        retry: site.targets.len() > 1,
        // WP-24 authentication. The cookie name binds the session to
        // the listener/site pair; the listener key is not threaded
        // through the compile bridge yet, so "main" stands in for it
        // (the session payload itself stays host-bound, and a later
        // batch passes the real listener key through).
        basic_auth: site.basic_auth,
        web_auth: site.web_auth,
        site_users: site.users.clone().into(),
        shared_users: site.shared_users,
        admin_pass: site.admin_pass,
        share_links: site
            .share_links
            .iter()
            .map(|link| crate::web::access::share_link::ShareLink {
                key: link.key.clone(),
                token: link.token.clone(),
                expires_at: link.expires_at,
                max_uses: link.max_uses,
                path_prefix: link.path_prefix.clone(),
            })
            .collect(),
        share_cookie_name: crate::web::auth::session::cookie_name("share", &site.key),
        login_branding: site.login_branding.clone().map(Arc::new),
        cookie_name: crate::web::auth::session::cookie_name("main", &site.key),
        oauth_users: site.oauth_users.clone(),
        login_style: site.login_style.clone(),
        forward_auth: compile_forward_auth(site, label, errors),
        trust_auth_users: site.trust_auth_users,
        send_proxy_protocol: site.send_proxy_protocol,
        auth_optional: site.auth_optional,
        trust_backend_auth: site.trust_backend_auth,
        pass_auth_cookies: site.pass_auth_cookies,
        // WP-26 access: the country filter compiles from the site's
        // countryMode/countries; the IP-list keys and path rules wire in
        // when the site model gains the ipLists/rules sections.
        access: Some(crate::web::access::AccessDecision {
            // WP-26: the knock rule key; the grants table lives on the
            // proxy (attached with the ban table for directory sites).
            knock: (!site.knock_rule.is_empty()).then(|| site.knock_rule.clone()),
            source_rule: None,
            deny_mode: crate::web::access::DenyMode::Forbid403,
            deny_entries: Vec::new(),
            whitelist: false,
            list_entries: Vec::new(),
            country_mode: match site.country_mode.as_str() {
                "allow" => Some(crate::web::access::CountryMode::Allow),
                "deny" => Some(crate::web::access::CountryMode::Deny),
                _ => None,
            },
            countries: site.countries.clone(),
        }),
        path_rules: Vec::new(),
    }
}

/// Compiles the forward-auth section (WP-25): visitor-supplied identity
/// headers are validated against the known set, and forward auth cannot
/// combine with basic or web auth (§3.3).
fn compile_forward_auth(
    site: &Site,
    label: &str,
    errors: &mut Vec<String>,
) -> Option<crate::web::auth::forward_auth::ForwardAuth> {
    let Some(raw) = &site.forward_auth else {
        return None;
    };
    let url = raw.url.trim().to_owned();
    if url.is_empty() {
        errors.push(format!(
            "site {label}: forwardAuth.url 必须是 http(s) 绝对地址"
        ));
        return None;
    }
    let mut copy_headers = Vec::new();
    for header in &raw.copy_headers {
        match hyper::header::HeaderName::from_bytes(header.trim().as_bytes()) {
            Ok(name) => copy_headers.push(name),
            Err(_) => {
                errors.push(format!(
                    "site {label}: forwardAuth.copyHeaders 含非法头名 {header:?}"
                ));
            }
        }
    }
    if copy_headers.is_empty() {
        copy_headers = crate::web::auth::forward_auth::DEFAULT_COPY_HEADERS
            .iter()
            .filter_map(|name| hyper::header::HeaderName::from_bytes(name.as_bytes()).ok())
            .collect();
    }
    let login_url = raw.login_url.trim().to_owned();
    let auth = crate::web::auth::forward_auth::ForwardAuth::new(
        url,
        (!login_url.is_empty()).then_some(login_url),
        raw.login_from_location,
        copy_headers,
    );
    for problem in auth.validate() {
        errors.push(format!("site {label}: forwardAuth: {problem}"));
    }
    if site.basic_auth || site.web_auth {
        errors.push(format!(
            "site {label}: forwardAuth 不能与 basicAuth 或 webAuth 同时使用"
        ));
    }
    Some(auth)
}

/// Converts a Listener's sites into a legacy-compatible Routes structure
/// that the existing proxy pipeline can serve from. Disabled sites are
/// skipped. Each enabled site is compiled once per domain (the legacy
/// `Route` values are not `Clone`, and per-host pools mirror the TOML
/// schema where every `[[routes]]` entry compiles its own backend pool).
/// A site without domains is the listener's default fallback in the
/// webservice model; the legacy table expresses that as the catch-all
/// wildcard host `*`. Every problem is collected and returned as a
/// non-empty error list.
#[cfg(test)]
pub async fn compile_routes(listener: &Listener) -> Result<Routes, Vec<String>> {
    compile_routes_with_state(listener, Path::new(""), None, None, None).await
}

pub(crate) async fn compile_routes_with_state(
    listener: &Listener,
    dir: &Path,
    observations: Option<Arc<ObsHub>>,
    previous_limits: Option<&crate::config::SiteLimiters>,
    cookie_namespace: Option<&str>,
) -> Result<Routes, Vec<String>> {
    let mut errors = Vec::new();
    let mut by_host: HashMap<String, Vec<Route>> = HashMap::new();
    let mut wildcards: Vec<String> = Vec::new();
    let catch_all = "*".to_owned();
    let mut default_error_page = None;
    let mut found_default = false;
    let mut rate_limits = None::<crate::config::SiteLimiters>;
    let mut log_sites = std::collections::HashSet::new();

    for (index, site) in listener.sites.iter().enumerate() {
        let default = !found_default
            && (site.domains.is_empty() || site.domains.iter().any(|domain| domain.trim() == "*"));
        if !site.enable && !default {
            continue;
        }
        let label = site_label(site);
        let error_page = match site
            .error_page
            .as_ref()
            .map(|page| page.compile())
            .transpose()
        {
            Ok(page) => page.map(Arc::new),
            Err(error) => {
                errors.push(format!("site {label}: errorPage: {error}"));
                continue;
            }
        };
        if default {
            found_default = true;
            default_error_page = error_page.clone();
        }
        if !site.enable {
            continue;
        }
        let upstream_tls = match site.upstream_ca_file() {
            Ok(None) => None,
            Ok(Some(file)) => {
                let dir = dir.to_owned();
                let file = file.to_owned();
                match tokio::task::spawn_blocking(move || read_upstream_tls(&dir, &file)).await {
                    Ok(Ok(client)) => Some(Arc::new(client)),
                    Ok(Err(error)) => {
                        errors.push(format!("site {label}: upstreamCaFile: {error}"));
                        continue;
                    }
                    Err(_) => {
                        errors.push(format!("site {label}: upstreamCaFile: file read failed"));
                        continue;
                    }
                }
            }
            Err(reason) => {
                errors.push(format!("site {label}: upstreamCaFile: {reason}"));
                continue;
            }
        };
        // WP-23 站点独立 TLS: insecureSkipVerify accepts any backend
        // certificate (the plan's dangerous switch).
        let upstream_tls = match upstream_tls {
            None if site.insecure_skip_verify => {
                Some(Arc::new(skip_verify_tls()))
            }
            other => other,
        };
        let access_log = if site.access_log {
            let Some(log) = super::obs::access_log::ResponseLog::compile(&listener.key, &site.key)
                .filter(|_| log_sites.insert(site.key.as_str()))
            else {
                errors.push(format!(
                    "sites[{index}].accessLog requires a unique site key and listener/site keys of 1–64 ASCII letters, digits, dots, underscores or hyphens"
                ));
                continue;
            };
            Some(Arc::new(log))
        } else {
            None
        };
        let limit = match site
            .rate_limit
            .as_ref()
            .map(super::rate_limit::RateLimitConfig::request_limit)
            .transpose()
        {
            Ok(limit) => limit.flatten(),
            Err(error) => {
                errors.push(format!("site {label}: rateLimit: {error}"));
                continue;
            }
        };
        let limiter = if let Some(limit) = limit {
            let identity = (!listener.key.is_empty() && !site.key.is_empty())
                .then(|| (listener.key.clone(), site.key.clone()));
            let previous = previous_limits
                .zip(identity.as_ref())
                .and_then(|(limits, key)| limits.get(key))
                .filter(|(previous, _)| *previous == limit)
                .map(|(_, limiter)| limiter.clone());
            let limiter =
                previous.unwrap_or_else(|| super::rate_limit::Limiter::new(limit.clone()));
            if let Some(identity) = identity
                && rate_limits
                    .get_or_insert_with(HashMap::new)
                    .insert(identity, (limit, limiter.clone()))
                    .is_some()
            {
                errors.push(format!("site {label}: duplicate rate-limited site key"));
                continue;
            }
            Some(limiter)
        } else {
            None
        };
        let observation = observations
            .as_ref()
            .and_then(|hub| hub.site(&listener.key, &site.key));
        let mut domains: Vec<&String> = site.domains.iter().collect();
        if site.domains.is_empty() {
            domains.push(&catch_all);
        }
        let mut fixed_text_gzip = None;
        let cookie = cookie_namespace
            .filter(|_| site.web_auth)
            .map(|namespace| super::auth::session::cookie_name(namespace, &site.key));
        for domain in domains {
            let Some(host) = legacy_normalize(domain) else {
                errors.push(format!("site {label}: invalid domain {domain:?}"));
                continue;
            };
            if by_host
                .get(&host)
                .is_some_and(|routes| routes.iter().any(|route| route.prefix == "/"))
            {
                errors.push(format!(
                    "site {label}: duplicate domain {domain:?} in listener {:?}",
                    listener.key
                ));
                continue;
            }
            if host.contains('*') && !by_host.contains_key(&host) {
                wildcards.push(host.clone());
            }
            let mut action = match compile_site_handler(site, upstream_tls.clone()).await {
                Ok(action) => action,
                Err(site_errors) => {
                    errors.extend(
                        site_errors
                            .into_iter()
                            .map(|error| format!("{domain}: {error}")),
                    );
                    continue;
                }
            };
            if let Some(cookie) = &cookie {
                match &mut action {
                    RouteAction::Proxy(route) => route.options.cookie_name.clone_from(cookie),
                    RouteAction::Panel(route) => route.options.cookie_name.clone_from(cookie),
                    RouteAction::Response(_) | RouteAction::Close => {}
                }
            }
            if site.compression.is_some_and(|config| config.enabled)
                && let RouteAction::Response(SiteResponse::Text {
                    status,
                    content_type,
                    body,
                    gzip,
                }) = &mut action
            {
                gzip.clone_from(fixed_text_gzip.get_or_insert_with(|| {
                    super::compress::prepare_fixed_text(*status, content_type, body)
                }));
            }
            by_host.entry(host).or_default().push(Route {
                prefix: "/".to_owned(),
                action,
                error_page: error_page.clone(),
                observation: observation.clone(),
                limiter: limiter.clone(),
                access_log: access_log.clone(),
            });
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    for routes in by_host.values_mut() {
        routes.sort_unstable_by_key(|route| std::cmp::Reverse(route.prefix.len()));
    }
    wildcards.sort_by_key(|pattern| std::cmp::Reverse(pattern.len()));
    Ok(Routes {
        by_host,
        wildcards,
        panels: None,
        default_error_page,
        observations,
        rate_limits,
        access_logs: !log_sites.is_empty(),
    })
}

/// Builds the proxy handler: one primary backend per target (the
/// webservice model has no weights or backups) plus the optional health
/// check. Backend-pool and health errors are collected together.
fn compile_proxy_site(
    site: &Site,
    label: &str,
    upstream_tls_name: Option<rustls::pki_types::DnsName<'static>>,
    upstream_tls: Option<Arc<ClientConfig>>,
) -> Result<CompiledSiteHandler, Vec<String>> {
    let mut errors = Vec::new();
    if site.targets.is_empty() {
        errors.push(format!(
            "site {label}: a proxy site requires at least one target"
        ));
    }
    let mut backends = Vec::with_capacity(site.targets.len());
    for (index, target) in site.targets.iter().enumerate() {
        match raw_backend(target) {
            Ok(backend) => backends.push(backend),
            Err(error) => {
                errors.push(format!(
                    "site {label}: targets[{index}] {target:?}: {error}"
                ));
            }
        }
    }
    let health = match site.health_mode.as_str() {
        "" => None,
        "http" | "tcp" => match raw_health(site) {
            Ok(check) => Some(check),
            Err(error) => {
                errors.push(format!("site {label}: health: {error}"));
                None
            }
        },
        other => {
            errors.push(format!(
                "site {label}: unknown health_mode {other:?} (expected \"\", \"http\" or \"tcp\")"
            ));
            None
        }
    };
    if !errors.is_empty() {
        return Err(errors);
    }
    let pool = match BackendPool::compile(
        None,
        backends,
        site.upstream_h2c,
        // An unknown policy is a validate-time error (`web::validate`);
        // the bridge stays lenient and keeps the default rotation.
        Policy::parse(&site.lb_policy).unwrap_or_default(),
    ) {
        Ok(pool) => Some(pool),
        Err(error) => {
            errors.push(format!("site {label}: {error:#}"));
            None
        }
    };
    let health = match health.map(HealthCheck::compile) {
        Some(Ok(check)) => Some(check),
        Some(Err(error)) => {
            errors.push(format!("site {label}: health: {error:#}"));
            None
        }
        None => None,
    };
    if !errors.is_empty() {
        return Err(errors);
    }
    let mut options = compile_wp23_options(site, label, &mut errors);
    if !errors.is_empty() {
        return Err(errors);
    }
    options.upstream_tls_name = upstream_tls_name;
    options.upstream_tls = upstream_tls;
    if !site.access_allow.is_empty() || !site.access_deny.is_empty() {
        let source_rule = SourceRule::compile(RawSourceRule {
            allow: (!site.access_allow.is_empty()).then(|| site.access_allow.clone()),
            deny: site.access_deny.clone(),
        })
        .map_err(|error| vec![format!("site {label}: accessAllow/accessDeny: {error}")])?;
        options.access = Some(super::access::AccessDecision {
            source_rule: Some(source_rule),
            ..Default::default()
        });
    }
    let locations =
        compile_locations(site).map_err(|error| vec![format!("site {label}: {error}")])?;
    let pool = pool.expect("backend pool compiled");
    if options.upstream_tls.is_some()
        && pool
            .iter()
            .chain(
                locations
                    .iter()
                    .filter_map(|location| location.backends.as_ref())
                    .flat_map(BackendPool::iter),
            )
            .any(|backend| backend.scheme != hyper::http::uri::Scheme::HTTPS)
    {
        return Err(vec![format!(
            "site {label}: upstreamCaFile requires HTTPS targets"
        )]);
    }
    Ok(CompiledSiteHandler::Proxy(ProxyRoute {
        backends: pool,
        locations,
        // The new model has no websocket switch: upgrades are always
        // allowed (WP-23; the legacy `websocket = false` reject semantics
        // was dropped by the migration mapping).
        websocket: true,
        upstream_h2c: site.upstream_h2c,
        gzip: site
            .compression
            .is_some_and(|compression| compression.enabled),
        health,
        options: Box::new(options),
        cache_store: site.cache.enabled.then(|| {
            Arc::new(crate::web::cache::store::ResponseCache::new(&site.cache))
        }),
        site_key: site.key.clone(),
    }))
}

fn compile_locations(site: &Site) -> Result<Box<[ProxyLocation]>, String> {
    location::validate_prefixes(&site.locations)
        .map_err(|(field, reason)| format!("{field}: {reason}"))?;
    let mut locations = Vec::with_capacity(site.locations.len());
    for (index, rule) in site.locations.iter().enumerate() {
        let backends = if rule.targets.is_empty() {
            None
        } else {
            let raw = rule
                .targets
                .iter()
                .enumerate()
                .map(|(target_index, target)| {
                    raw_backend_with_path(target, true).map_err(|_| {
                        format!("locations[{index}].targets[{target_index}]: invalid backend")
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            Some(
                BackendPool::compile(
                    None,
                    raw,
                    site.upstream_h2c,
                    Policy::parse(&site.lb_policy).unwrap_or_default(),
                )
                .map_err(|error| format!("locations[{index}].targets: {error:#}"))?,
            )
        };
        locations.push(ProxyLocation {
            prefix: location::prefix_key(&rule.prefix)
                .expect("validated prefix")
                .to_owned(),
            strip_prefix: rule.strip_prefix,
            backends,
            request_headers: location::request_header_edits(&rule.request_headers)
                .map_err(|error| format!("locations[{index}].requestHeaders: {error}"))?,
        });
    }
    locations.sort_unstable_by_key(|rule| std::cmp::Reverse(rule.prefix.len()));
    Ok(locations.into_boxed_slice())
}

/// Compiles a redirect / static / text site through the legacy
/// `SiteResponse::compile`.
async fn compile_response(
    response: RawResponse,
    label: &str,
) -> Result<CompiledSiteHandler, Vec<String>> {
    SiteResponse::compile(response, Path::new(""), &[])
        .await
        .map(CompiledSiteHandler::Response)
        .map_err(|error| vec![format!("site {label}: {error:#}")])
}

/// Synthesizes the raw backend from one `site.targets` line (WP-23 3b):
/// the line is parsed as a target (`URL [weight=N] [backup]`), a bare
/// `host:port` line without parameters defaults to plain HTTP, and the
/// legacy schema origin is rebuilt from the parsed target (credentials
/// dropped, origin path) together with its weight and backup flag.
fn raw_backend(line: &str) -> Result<RawBackend, String> {
    raw_backend_with_path(line, false)
}

fn raw_backend_with_path(line: &str, allow_path: bool) -> Result<RawBackend, String> {
    let trimmed = line.trim();
    let normalized =
        if trimmed.is_empty() || trimmed.contains("://") || trimmed.contains(char::is_whitespace) {
            trimmed.to_owned()
        } else {
            format!("http://{trimmed}")
        };
    let target = if allow_path {
        parse_location_target(&normalized)
    } else {
        parse_target(&normalized)
    }
    .map_err(|error| error.to_string())?;
    let scheme = target.uri.scheme_str().unwrap_or("http");
    let authority = target
        .uri
        .authority()
        .expect("parse_target validated the authority")
        .as_str();
    // Credentials never reach the legacy pool: its compile rejects
    // user-info authorities.
    let host_port = match authority.rsplit_once('@') {
        Some((_userinfo, rest)) => rest,
        None => authority,
    };
    let backend: RawBackend = serde_json::from_value(json!({
        "upstream": format!("{scheme}://{host_port}/"),
        "weight": target.weight,
        "backup": target.backup,
    }))
    .map_err(|error| error.to_string())?;
    if allow_path {
        let path = location::prefix_key(target.uri.path()).ok_or("invalid backend base path")?;
        return Ok(backend.with_base_path(path));
    }
    Ok(backend)
}

/// A label for error messages: the site key, falling back to its name.
fn site_label(site: &Site) -> String {
    let label = if site.key.is_empty() {
        site.name.as_str()
    } else {
        site.key.as_str()
    };
    if label.is_empty() {
        "<unnamed>".to_owned()
    } else {
        label.to_owned()
    }
}

/// Synthesizes the raw health check from the site's health fields. Zero
/// numeric values mean "legacy default" (the webservice model defaults
/// them to 0), so the fields are omitted and `RawHealthCheck`'s serde
/// defaults apply: 10s interval, 3s timeout, 3 fails, 2 passes.
fn raw_health(site: &Site) -> serde_json::Result<RawHealthCheck> {
    let mut raw = Map::new();
    raw.insert("mode".to_owned(), json!(site.health_mode));
    if !site.health_path.is_empty() {
        raw.insert("path".to_owned(), json!(site.health_path));
    }
    insert_positive(&mut raw, "interval_secs", site.health_interval_secs);
    insert_positive(&mut raw, "timeout_secs", site.health_timeout_secs);
    insert_positive(&mut raw, "fails", site.health_fails);
    insert_positive(&mut raw, "passes", site.health_passes);
    serde_json::from_value(Value::Object(raw))
}

fn insert_positive(map: &mut Map<String, Value>, key: &str, value: u32) {
    if value != 0 {
        map.insert(key.to_owned(), Value::from(value));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request_host(name: &str) -> crate::site::SiteRequestHost<'_> {
        crate::site::SiteRequestHost {
            name,
            port: 80,
            peer: std::net::Ipv4Addr::LOCALHOST.into(),
            wildcard_capture: None,
        }
    }
    use http_body_util::BodyExt;
    use hyper::{
        HeaderMap, Method, StatusCode,
        body::Bytes,
        header::{CONTENT_TYPE, LOCATION},
        http::uri::PathAndQuery,
    };
    use tempfile::tempdir;

    fn site(site_type: &str) -> Site {
        Site {
            site_type: site_type.to_owned(),
            enable: true,
            ..Site::default()
        }
    }

    #[tokio::test]
    async fn compile_proxy_site_with_health() {
        let mut proxy = site("proxy");
        proxy.targets = vec!["127.0.0.1:8080".into(), "127.0.0.1:8081".into()];
        proxy.upstream_h2c = true;
        proxy.health_mode = "http".into();
        proxy.health_path = "/healthz".into();
        proxy.health_interval_secs = 5;
        proxy.health_timeout_secs = 2;
        proxy.health_fails = 2;
        proxy.health_passes = 1;

        let CompiledSiteHandler::Proxy(route) = compile_site_handler(&proxy, None).await.unwrap()
        else {
            panic!("proxy site must compile to a proxy handler");
        };
        assert_eq!(route.backends.len(), 2);
        assert!(route.upstream_h2c);
        // The new model always allows upgrades (WP-23 dropped the switch).
        assert!(route.websocket);
        assert!(route.health.is_some());
        let ports: Vec<_> = route
            .backends
            .iter()
            .map(|backend| backend.authority.port_u16())
            .collect();
        assert_eq!(ports, vec![Some(8080), Some(8081)]);

        // An empty health mode compiles to a proxy without a check.
        let mut plain = site("proxy");
        plain.targets = vec!["127.0.0.1:8080".into()];
        let CompiledSiteHandler::Proxy(route) = compile_site_handler(&plain, None).await.unwrap()
        else {
            panic!("proxy site must compile to a proxy handler");
        };
        assert!(route.health.is_none());
        assert!(!route.upstream_h2c);
        assert_eq!(route.backends.len(), 1);
    }

    #[tokio::test]
    async fn compile_redirect_site() {
        let mut redirect = site("redirect");
        redirect.redirect_to = "https://example.com/landing".into();
        redirect.redirect_code = 301;
        let CompiledSiteHandler::Response(response) =
            compile_site_handler(&redirect, None).await.unwrap()
        else {
            panic!("redirect site must compile to a response handler");
        };
        let SiteResponse::Redirect {
            status, keep_path, ..
        } = &response
        else {
            panic!("expected the redirect variant");
        };
        assert_eq!(*status, StatusCode::MOVED_PERMANENTLY);
        assert!(!keep_path);
        let reply = response
            .serve(
                &Method::GET,
                request_host("old.test"),
                &"/gone/page?q=1".parse::<PathAndQuery>().unwrap(),
                "/",
                &HeaderMap::new(),
            )
            .await
            .unwrap();
        assert_eq!(reply.status(), StatusCode::MOVED_PERMANENTLY);
        assert_eq!(
            reply.headers().get(LOCATION).unwrap(),
            "https://example.com/landing"
        );

        // redirect_code 0 falls back to the legacy default 302.
        let mut plain = site("redirect");
        plain.redirect_to = "https://example.com/".into();
        let CompiledSiteHandler::Response(response) =
            compile_site_handler(&plain, None).await.unwrap()
        else {
            panic!("redirect site must compile to a response handler");
        };
        let reply = response
            .serve(
                &Method::GET,
                request_host("old.test"),
                &"/".parse::<PathAndQuery>().unwrap(),
                "/",
                &HeaderMap::new(),
            )
            .await
            .unwrap();
        assert_eq!(reply.status(), StatusCode::FOUND);
    }

    #[tokio::test]
    async fn compile_text_site() {
        let mut text = site("text");
        text.text_body = "Under maintenance".into();
        text.text_content_type = "text/plain".into();
        let CompiledSiteHandler::Response(response) =
            compile_site_handler(&text, None).await.unwrap()
        else {
            panic!("text site must compile to a response handler");
        };
        let reply = response
            .serve(
                &Method::GET,
                request_host("status.test"),
                &"/".parse::<PathAndQuery>().unwrap(),
                "/",
                &HeaderMap::new(),
            )
            .await
            .unwrap();
        assert_eq!(reply.status(), StatusCode::OK);
        assert_eq!(reply.headers().get(CONTENT_TYPE).unwrap(), "text/plain");
        let body = BodyExt::collect(reply.into_body())
            .await
            .unwrap()
            .to_bytes();
        assert_eq!(body, Bytes::from_static(b"Under maintenance"));
    }

    #[tokio::test]
    async fn compile_static_site() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("index.html"), "<h1>static-ok</h1>").unwrap();
        std::fs::write(dir.path().join("about.html"), "<h1>about</h1>").unwrap();
        std::fs::write(dir.path().join("missing.html"), "<h1>missing</h1>").unwrap();
        let mut static_site = site("static");
        static_site.root = dir.path().to_string_lossy().into_owned();
        static_site.clean_urls = true;
        static_site.not_found_page = "missing.html".to_owned();
        let CompiledSiteHandler::Response(response) =
            compile_site_handler(&static_site, None).await.unwrap()
        else {
            panic!("static site must compile to a response handler");
        };
        for (path, status, expected) in [
            ("/", StatusCode::OK, "<h1>static-ok</h1>"),
            ("/about", StatusCode::OK, "<h1>about</h1>"),
            ("/unknown", StatusCode::NOT_FOUND, "<h1>missing</h1>"),
        ] {
            let reply = response
                .serve(
                    &Method::GET,
                    request_host("docs.test"),
                    &path.parse::<PathAndQuery>().unwrap(),
                    "/",
                    &HeaderMap::new(),
                )
                .await
                .unwrap();
            assert_eq!(reply.status(), status);
            assert_eq!(reply.headers().get(CONTENT_TYPE).unwrap(), "text/html");
            let body = BodyExt::collect(reply.into_body())
                .await
                .unwrap()
                .to_bytes();
            assert_eq!(body, expected);
        }
    }

    #[tokio::test]
    async fn compile_routes_from_listener() {
        let mut api = site("proxy");
        api.domains = vec!["api.example.com".into()];
        api.targets = vec!["127.0.0.1:9001".into()];
        let mut old = site("redirect");
        old.domains = vec!["old.example.com".into(), "*.wild.test".into()];
        old.redirect_to = "https://example.com/".into();
        old.redirect_code = 302;
        let listener = Listener {
            key: "web".into(),
            enable: true,
            sites: vec![api, old],
            ..Listener::default()
        };

        let routes = compile_routes(&listener).await.unwrap();
        let route = routes.find("api.example.com", "/").expect("api route");
        assert!(matches!(route.action, RouteAction::Proxy(_)));
        let route = routes
            .find("old.example.com", "/x")
            .expect("redirect route");
        assert!(matches!(route.action, RouteAction::Response(_)));
        assert!(
            routes.find("sub.wild.test", "/").is_some(),
            "wildcard domain resolves"
        );
        assert!(
            routes.find("unknown.test", "/").is_none(),
            "unmatched host falls through"
        );
    }

    #[tokio::test]
    async fn site_type_validation() {
        let unknown = site("loadbalance");
        let Err(errors) = compile_site_handler(&unknown, None).await else {
            panic!("an unknown site_type must fail to compile");
        };
        assert!(
            errors.iter().any(|error| error.contains("site_type")),
            "unexpected errors: {errors:?}"
        );

        // The listener bridge surfaces the same failure.
        let listener = Listener {
            sites: vec![unknown],
            ..Listener::default()
        };
        let Err(errors) = compile_routes(&listener).await else {
            panic!("a listener with an unknown site_type must fail to compile");
        };
        assert!(
            errors.iter().any(|error| error.contains("site_type")),
            "unexpected errors: {errors:?}"
        );
    }
}
