//! WP-39 step 8 prerequisite: assemble the runtime `Config` from the new
//! configuration directory — `ferrumgate.json` + `webservice.json` +
//! `ssl.json` (+ optional `portforward.json`).
#![allow(dead_code)]

use std::sync::Arc;
use std::{io::ErrorKind, path::Path};

use anyhow::{Context, Result, ensure};
use fg_core::events::EventBus;
use serde::Deserialize;
use tokio::{fs, io::AsyncReadExt};
use url::Url;

use crate::acme::{AcmeConfig, Managed};
use crate::config::{Config, Settings as LegacySettings, WebConfig, WebStartup};
use crate::server::Generation;
use crate::tls::{self, MinimumVersion, ServerTls, Tls};
use crate::web::model::{
    FileConfig as WebFileConfig, Listener, MAX_RESPONSE_HEADER_TIMEOUT_MS, Settings as WebSettings,
};
use crate::web::{
    auth::{Authenticator, shared::AuthUser},
    obs::passive,
    oidc::{
        OidcProvider,
        model::OidcSettings,
        validate::{is_bcrypt_hash, issuer_for_listeners, normalize_and_prepare},
    },
    panel::{PanelStore, validate_panels},
    validate::active_listeners,
};

/// The management settings file (fg-core owns its schema).
type ManagementSettings = fg_core::settings::Settings;

async fn read_json<T: for<'de> Deserialize<'de>>(dir: &Path, name: &str) -> Result<Option<T>> {
    const LIMIT: u64 = 64 * 1024 * 1024;
    let path = dir.join(name);
    match fs::metadata(&path).await {
        Ok(metadata) => ensure!(metadata.is_file(), "{name} 必须是普通文件"),
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("检查 {name} 失败")),
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .await
        .with_context(|| format!("打开 {name} 失败"))?
        .take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .await
        .with_context(|| format!("读取 {name} 失败"))?;
    ensure!(bytes.len() as u64 <= LIMIT, "{name} 超过 64 MiB");
    serde_json::from_slice(&bytes)
        .map(Some)
        .with_context(|| format!("解析 {name} 失败"))
}

/// Assembles the runtime config from a configuration directory. The legacy
/// managed state is not used by the directory certificate provider.
pub type AdminBridgeValidator = std::sync::Arc<dyn Fn(&[&str]) -> Option<String> + Send + Sync>;

pub(crate) async fn load(
    dir: &Path,
    managed: Arc<Managed>,
    previous: Option<&Generation>,
    web_auth_events: Option<&EventBus>,
    admin_bridge: Option<AdminBridgeValidator>,
) -> Result<Config> {
    load_inner(
        dir,
        previous,
        false,
        web_auth_events,
        Some(managed),
        admin_bridge,
    )
    .await
}

pub(crate) async fn check(dir: &Path) -> Result<Config> {
    load_inner(dir, None, true, None, None, None).await
}

pub(crate) async fn acme_outbound_permitted(dir: &Path) -> bool {
    read_json::<ManagementSettings>(dir, "ferrumgate.json")
        .await
        .is_ok_and(|settings| !settings.unwrap_or_default().restrict_outbound)
}

async fn load_inner(
    dir: &Path,
    previous: Option<&Generation>,
    checking: bool,
    web_auth_events: Option<&EventBus>,
    managed: Option<Arc<Managed>>,
    admin_bridge: Option<AdminBridgeValidator>,
) -> Result<Config> {
    ensure!(dir.is_dir(), "配置目录 {} 不存在或不是目录", dir.display());
    // A standalone data-plane process or fgate check does not open a
    // management ConfigStore. Static roots must still exclude this tree.
    let canonical = fs::canonicalize(dir).await.context("解析配置目录失败")?;
    fg_core::fsperm::protect(&canonical);
    let dir = canonical.as_path();
    let management: ManagementSettings =
        read_json(dir, "ferrumgate.json").await?.unwrap_or_default();
    let webservice: WebFileConfig = read_json(dir, "webservice.json").await?.unwrap_or_default();
    ensure!(
        (1..=MAX_RESPONSE_HEADER_TIMEOUT_MS)
            .contains(&webservice.settings.response_header_timeout_ms),
        "webservice.json settings.responseHeaderTimeoutMs must be in 1..={MAX_RESPONSE_HEADER_TIMEOUT_MS}"
    );

    let listeners = active_listeners(webservice.settings.enable, &webservice.listeners)?;
    let oidc = if issuer_for_listeners(&webservice.settings, &webservice.listeners)?.is_some() {
        prepare_oidc(
            &webservice.settings,
            webservice.settings.oidc.as_ref().expect("enabled provider"),
            previous,
        )
        .await?
    } else {
        None
    };
    let default_listener = Listener::default();
    let primary = listeners.first().copied().unwrap_or(&default_listener);
    let legacy_settings = derive_settings(&management, primary, &webservice.settings);

    // The web model owns its certificates in ssl.json (WP-31); the TOML
    // certificate list is gone.
    let ssl_config = crate::certs::read_config(dir)
        .await
        .context("准备证书（ssl.json）失败")?;
    let ports: Vec<_> = listeners
        .iter()
        .filter(|_| webservice.settings.enable)
        .flat_map(|listener| {
            [
                Some(listener.port),
                listener
                    .extra_http_binding()
                    .expect("active listener binding validated")
                    .map(|binding| binding.address.port()),
            ]
            .into_iter()
            .flatten()
        })
        .collect();
    let https = webservice.settings.enable && listeners.iter().any(|listener| listener.tls);
    let issuer = async {
        let requested =
            crate::certs::validate::preflight_acme_on_ports(&ssl_config, https, &ports)?;
        let issuer = AcmeConfig::from_directory(&ssl_config, dir).await?;
        Ok::<_, anyhow::Error>((requested, issuer))
    }
    .await;
    let mut acme = match issuer {
        Ok((true, None)) if checking => {
            eprintln!(
                "Warning: directory ACME issuance is unavailable; configured issuers will not be started"
            );
            None
        }
        Ok((true, None)) => {
            tracing::warn!(
                "directory ACME issuance is unavailable; using certificates already on disk"
            );
            None
        }
        Ok((_, acme)) => acme,
        Err(error) if checking => return Err(error),
        Err(error) => {
            tracing::warn!(error = %error, reason = %error.root_cause(),
                "invalid directory ACME prerequisites; directory issuance is unavailable");
            None
        }
    };
    let static_roots = listeners
        .iter()
        .filter(|_| webservice.settings.enable)
        .flat_map(|listener| &listener.sites)
        .filter(|site| site.enable && site.site_type == "static")
        .map(|site| Path::new(&site.root))
        .collect::<Vec<_>>();
    match crate::certs::deploy::preflight_local(&ssl_config, dir, &static_roots).await {
        Ok(targets) => {
            let unavailable = if let Some(issuer) = &mut acme {
                issuer.add_directory_targets(targets)
            } else {
                targets.len()
            };
            if unavailable != 0 {
                if checking {
                    eprintln!(
                        "Warning: directory local certificate deployment is unavailable for some entries"
                    );
                } else {
                    tracing::warn!(
                        unavailable,
                        "directory local certificate deployment is unavailable for some entries"
                    );
                }
            }
        }
        Err(error) if checking => return Err(error),
        Err(error) => tracing::warn!(
            error = %error,
            reason = %error.root_cause(),
            "invalid directory local certificate deployment target"
        ),
    }
    if let Some(issuer) = &acme {
        for path in issuer.protected_paths() {
            fg_core::fsperm::protect(path);
        }
    }
    let ssl_state =
        crate::certs::load_config(dir, ssl_config, managed.filter(|_| acme.is_some())).await;
    let upstream_ca = (!management.upstream_ca_file.is_empty())
        .then(|| std::path::PathBuf::from(&management.upstream_ca_file));
    let Tls { client, .. } = tls::load(
        dir,
        None,
        Vec::new(),
        upstream_ca.as_deref(),
        std::iter::empty(),
        None,
        Some(ssl_state.provider()),
    )
    .await
    .context("编译 TLS 失败")?;

    let observations = (webservice.settings.enable && webservice.settings.stats_enabled)
        .then(|| passive::prepare_all(&listeners, previous.and_then(Generation::observations)))
        .transpose()?;
    let has_auth = |listener: &Listener| {
        listener
            .sites
            .iter()
            .any(|site| site.enable && (site.web_auth || site.basic_auth))
    };
    let multi_listener = listeners.len() > 1;
    let have_auth = listeners.iter().any(|listener| has_auth(listener));
    let mut generated = [0; 32];
    let settings = &webservice.settings;
    let auth_secret = if have_auth && settings.auth_secret.is_empty() {
        getrandom::fill(&mut generated)
            .map_err(|error| anyhow::anyhow!("生成站点会话签名密钥失败：{error}"))?;
        generated.as_slice()
    } else {
        settings.auth_secret.as_bytes()
    };
    let signing_key = (have_auth && multi_listener)
        .then(|| aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, auth_secret));
    let panels = PanelStore::new(webservice.panels);
    let problems = validate_panels(&panels.snapshot());
    if !problems.is_empty() {
        let reasons = problems
            .iter()
            .map(|problem| format!("{}: {}", problem.field, problem.reason))
            .collect::<Vec<_>>();
        anyhow::bail!("webservice.json 校验失败：{}", reasons.join("；"));
    }
    let panel_links = listeners
        .iter()
        .flat_map(|listener| &listener.sites)
        .any(|site| site.enable && site.site_type == "panel")
        .then(|| Arc::new(panels.with_generation_links(&webservice.listeners)));
    let mut web = Vec::with_capacity(listeners.len());
    for listener in listeners {
        let startup = WebStartup {
            key: listener.key.clone(),
            binding: listener
                .binding()
                .expect("active listener binding validated"),
            extra_http: listener
                .extra_http_binding()
                .expect("active listener binding validated"),
            tls: listener.tls,
            auto_firewall: listener.auto_firewall,
        };
        let minimum = MinimumVersion::parse(&listener.min_tls)
            .map_err(|reason| anyhow::anyhow!("webservice.json listener minTls: {reason}"))?;
        let server = listener
            .tls
            .then(|| ServerTls::directory(minimum, ssl_state.provider()))
            .transpose()
            .context("编译 TLS 失败")?;
        // Include the key length so arbitrary directory keys cannot alias the
        // delimiter used by the existing cookie name function.
        let namespace = multi_listener.then(|| format!("{}:{}", listener.key.len(), listener.key));
        let mut routes = crate::web::bridge::compile_routes_with_state(
            listener,
            dir,
            observations.clone(),
            previous
                .and_then(|previous| previous.web_routes(&startup))
                .and_then(|routes| routes.rate_limits.as_ref()),
            namespace.as_deref(),
        )
        .await
        .map_err(|errors| anyhow::anyhow!("webservice.json 校验失败：{}", errors.join("；")))?;
        routes.panels.clone_from(&panel_links);
        // WP-25 第三方登录: provider compilation validates at load.
        let oauth_providers = oauth_providers(&webservice.settings)?;
        let authenticator = has_auth(listener).then(|| {
            let tag = signing_key
                .as_ref()
                .map(|key| aws_lc_rs::hmac::sign(key, listener.key.as_bytes()));
            let secret = tag.as_ref().map_or(auth_secret, AsRef::as_ref);
            let users = auth_users(settings);
            // WP-25: the passkey RP derives from the first SSO domain
            // (sites under it share the parent-domain RP) or the
            // listener's own host.
            let passkeys = (settings.passkey_login)
                .then(|| {
                    // RP host: the first SSO domain, else the listener's
                    // first concrete site domain (wildcards stripped).
                    let rp_host = settings.sso_domains.first().cloned().unwrap_or_else(|| {
                        listener
                            .sites
                            .iter()
                            .filter(|site| site.enable)
                            .flat_map(|site| &site.domains)
                            .map(|domain| domain.trim_start_matches("*.").to_owned())
                            .find(|domain| !domain.contains('*'))
                            .unwrap_or_else(|| "localhost".to_owned())
                    });
                    let scheme = if listener.tls { "https" } else { "http" };
                    Url::parse(&format!("{scheme}://{rp_host}/"))
                        .ok()
                        .and_then(|origin| {
                            crate::web::auth::passkey::SharedPasskeys::new(&origin)
                                .map(|manager| {
                                    for user in &settings.auth_users {
                                        if !user.passkeys.is_empty() {
                                            manager.import(&user.name, &user.passkeys);
                                        }
                                    }
                                    std::sync::Arc::new(manager)
                                })
                                .ok()
                        })
                })
                .flatten();
            let inner = match web_auth_events {
                Some(events) => Authenticator::with_events(secret, users, events.clone()),
                None => Authenticator::new(secret, users),
            }
            .with_sso_domains(settings.sso_domains.clone())
            .with_config_dir(dir.to_path_buf())
            .with_self_service(settings.self_service_password)
            // WP-25 第三方登录: the configured providers and the pinned
            // callback base (external origin deployments).
            .with_oauth_providers(oauth_providers.clone())
            .with_oauth_callback_base(&settings.oauth_callback_base);
            // WP-25 adminPass: the management plane validates the
            // gately_admin cookie candidates against live sessions.
            if let Some(bridge) = &admin_bridge {
                inner.attach_admin_bridge(std::sync::Arc::clone(bridge));
            }
            Arc::new(match passkeys {
                Some(manager) => inner.with_passkeys(manager),
                None => inner,
            })
        });
        web.push(WebConfig {
            startup,
            routes,
            tls: Tls {
                server,
                client: client.clone(),
            },
            authenticator,
            plain_http: listener.plain_http.mode(),
            client_write_idle: listener
                .transport_write_idle()
                .map_err(|reason| anyhow::anyhow!("webservice.json listener: {reason}"))?,
            extra_https_port: (listener.tls
                && listener.http_port_mode != crate::web::model::PlainHttpMode::Serve)
                .then_some(listener.access_port),
        });
    }

    let portforward = crate::config::load_portforward_json(dir).await?;
    let (tcp_forward, udp_forward) = portforward.unwrap_or_default();

    Ok(Config {
        disabled_modules: management.disabled_modules.clone(),
        settings: legacy_settings,
        web,
        oidc,
        acme,
        tcp_forward,
        udp_forward,
        certs: Arc::new(ssl_state),
        // WP-26 ipLists: the subscription feeds refresh into the shared
        // registry the server hands every generation.
        ip_list_feeds: webservice
            .settings
            .ip_lists
            .iter()
            .map(|list| fg_net::ip_list_feed::Feed {
                key: list.key.clone(),
                enable: list.enable,
                url: list.url.clone(),
                refresh: std::time::Duration::from_secs(u64::from(list.refresh_hours) * 3600),
            })
            .collect(),
        config_dir: Some(dir.to_path_buf()),
    })
}

/// WP-25 第三方登录: compiles the settings providers; invalid entries
/// are rejected at load (the directory must not serve a broken
/// provider silently).
fn oauth_providers(
    settings: &WebSettings,
) -> anyhow::Result<Vec<crate::web::auth::oauth::OAuthProvider>> {
    use crate::web::auth::oauth::{OAuthProvider, ProviderKind};
    let mut providers = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for entry in &settings.oauth_providers {
        let kind = ProviderKind::parse(&entry.kind).unwrap_or_else(|| {
            panic!(
                "oauth provider {} has an unknown kind {}",
                entry.key, entry.kind
            )
        });
        anyhow::ensure!(
            !entry.key.is_empty()
                && !entry.key.contains(':')
                && entry
                    .key
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
            "oauth provider keys must be [a-zA-Z0-9_-] ({})",
            entry.key
        );
        anyhow::ensure!(
            seen.insert(entry.key.clone()),
            "duplicate oauth provider key {}",
            entry.key
        );
        anyhow::ensure!(
            !entry.client_id.is_empty() && !entry.client_secret.is_empty(),
            "oauth provider {} needs clientId and clientSecret",
            entry.key
        );
        if kind == ProviderKind::Oidc {
            let issuer = entry.issuer.trim_end_matches('/');
            anyhow::ensure!(
                issuer.starts_with("https://"),
                "oauth provider {} (oidc) needs an https issuer",
                entry.key
            );
        }
        providers.push(OAuthProvider {
            key: entry.key.clone(),
            name: if entry.name.is_empty() {
                entry.key.clone()
            } else {
                entry.name.clone()
            },
            kind,
            client_id: entry.client_id.clone(),
            client_secret: entry.client_secret.clone(),
            issuer: entry.issuer.clone(),
        });
    }
    Ok(providers)
}

fn auth_users(settings: &WebSettings) -> Vec<AuthUser> {
    settings
        .auth_users
        .iter()
        .map(|user| AuthUser {
            id: user.id.clone(),
            name: user.name.clone(),
            password: user.password.clone(),
            totp_secret: user.totp_secret.clone(),
            remark: user.remark.clone(),
            email: user.email.clone(),
            display_name: user.display_name.clone(),
            groups: user.groups.clone(),
        })
        .collect()
}

async fn prepare_oidc(
    settings: &WebSettings,
    oidc: &OidcSettings,
    previous: Option<&Generation>,
) -> Result<Option<Arc<OidcProvider>>> {
    ensure!(
        !oidc.signing_key.trim().is_empty()
            && oidc.signing_key.trim() != crate::web::oidc::model::SECRET_MASK
            && settings.auth_secret.len() >= 32,
        "OIDC requires a persisted RSA signing key and a session secret of at least 32 bytes"
    );
    ensure!(
        oidc.clients.len() <= 128 && settings.auth_users.len() <= 4096,
        "OIDC supports at most 128 clients and 4096 shared users"
    );
    ensure!(
        oidc.clients
            .iter()
            .all(|client| client.public || is_bcrypt_hash(&client.secret)),
        "OIDC confidential clients must have stored bcrypt secrets"
    );
    let mut ids = std::collections::HashSet::new();
    let mut names = std::collections::HashSet::new();
    ensure!(
        settings.auth_users.iter().all(|user| {
            !user.id.is_empty()
                && ids.insert(user.id.as_str())
                && !user.name.is_empty()
                && names.insert(user.name.as_str())
                && is_bcrypt_hash(&user.password)
        }),
        "OIDC shared users require unique IDs and names and stored bcrypt passwords"
    );
    let users = auth_users(settings);
    let previous = previous.and_then(|generation| generation.oidc.clone());
    let oidc = oidc.clone();
    let secret = settings.auth_secret.as_bytes().to_vec();
    tokio::task::spawn_blocking(move || {
        let oidc = normalize_and_prepare(&oidc, None).map_err(|_| {
            anyhow::anyhow!("invalid persisted OIDC client or signing configuration")
        })?;
        if let Some(provider) = previous
            && provider.matches_configuration(&oidc, &secret, &users)
        {
            return Ok(Some(provider));
        }
        let provider = OidcProvider::new(oidc, secret, users, Vec::new())
            .context("load persisted OIDC signing key")?;
        Ok(Some(Arc::new(provider)))
    })
    .await
    .context("join OIDC configuration preparation")?
}

/// Derives the legacy server settings the serving pipeline still
/// consumes; the new model fixes the ingress protection values (5s
/// handshake, 30s header timeout) and uses the configured upstream
/// response header timeout. The module switch is migrated from
/// `server.http_enabled`: false keeps the business listener down while
/// forwarding rules and modules still run.
fn derive_settings(
    management: &ManagementSettings,
    listener: &Listener,
    webservice: &WebSettings,
) -> LegacySettings {
    LegacySettings {
        listen: listener
            .binding()
            .expect("listener binding validated")
            .address,
        metrics_listen: None,
        http_enabled: webservice.enable,
        tls: listener.tls,
        tls_handshake_timeout_ms: 5_000,
        max_connections: 1024,
        header_timeout_ms: 30_000,
        connect_timeout_ms: 10_000,
        response_header_timeout_ms: webservice.response_header_timeout_ms,
        // The legacy connection-lifetime guard has no new-model knob; keep
        // the legacy default (0 would expire every connection instantly).
        connection_lifetime_ms: 300_000,
        shutdown_timeout_ms: if management.shutdown_timeout_ms > 0 {
            management.shutdown_timeout_ms as u64
        } else {
            10_000
        },
    }
}
