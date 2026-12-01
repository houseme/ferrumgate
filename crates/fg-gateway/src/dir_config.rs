//! WP-39 step 8 prerequisite: assemble the runtime `Config` from the new
//! configuration directory — `ferrumgate.json` + `webservice.json` +
//! `ssl.json` (+ optional `portforward.json`). v1 serves the first
//! enabled listener (the shape `fgate migrate` produces); extra enabled
//! listeners are rejected until multi-listener serving lands.
#![allow(dead_code)]

use std::sync::Arc;
use std::{io::ErrorKind, path::Path};

use anyhow::{Context, Result, ensure};
use fg_core::events::EventBus;
use serde::Deserialize;
use tokio::{fs, io::AsyncReadExt};

use crate::acme::Managed;
use crate::config::{Config, Settings as LegacySettings};
use crate::web::model::{
    FileConfig as WebFileConfig, Listener, MAX_RESPONSE_HEADER_TIMEOUT_MS, Settings as WebSettings,
};
use crate::web::{
    auth::{Authenticator, shared::AuthUser},
    obs::passive,
    panel::{PanelStore, validate_panels},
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
pub(crate) async fn load(
    dir: &Path,
    _managed: Arc<Managed>,
    previous_routes: Option<&crate::config::Routes>,
    web_auth_events: Option<&EventBus>,
) -> Result<Config> {
    load_inner(dir, previous_routes, false, web_auth_events).await
}

pub(crate) async fn check(dir: &Path) -> Result<Config> {
    load_inner(dir, None, true, None).await
}

async fn load_inner(
    dir: &Path,
    previous_routes: Option<&crate::config::Routes>,
    checking: bool,
    web_auth_events: Option<&EventBus>,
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

    let default_listener = Listener::default();
    let listener = first_enabled_listener(&webservice)?.unwrap_or(&default_listener);
    let legacy_settings = derive_settings(&management, listener, &webservice.settings);
    let minimum = crate::tls::MinimumVersion::parse(&listener.min_tls)
        .map_err(|reason| anyhow::anyhow!("webservice.json listener minTls: {reason}"))?;

    // The web model owns its certificates in ssl.json (WP-31); the TOML
    // certificate list is gone.
    let ssl_config = crate::certs::read_config(dir)
        .await
        .context("准备证书（ssl.json）失败")?;
    let tls_port = (webservice.settings.enable && listener.tls).then_some(listener.port);
    match crate::certs::validate::preflight_acme(&ssl_config, tls_port) {
        Ok(true) if checking => {
            eprintln!(
                "Warning: directory ACME issuance is unavailable; configured issuers will not be started"
            );
        }
        Ok(true) => tracing::warn!(
            "directory ACME issuance is unavailable; using certificates already on disk"
        ),
        Ok(false) => (),
        Err(error) if checking => return Err(error),
        Err(error) => tracing::warn!(
            error = %error,
            reason = %error.root_cause(),
            "invalid directory ACME prerequisites; directory issuance is unavailable"
        ),
    }
    let ssl_state = crate::certs::load_config(dir, ssl_config).await;
    let upstream_ca = (!management.upstream_ca_file.is_empty())
        .then(|| std::path::PathBuf::from(&management.upstream_ca_file));
    let tls = crate::tls::load(
        dir,
        listener.tls.then_some(minimum),
        Vec::new(),
        upstream_ca.as_deref(),
        std::iter::empty(),
        None,
        Some(ssl_state.provider()),
    )
    .await
    .context("编译 TLS 失败")?;

    let observations = (webservice.settings.enable && webservice.settings.stats_enabled)
        .then(|| {
            passive::prepare(
                listener,
                previous_routes.and_then(|routes| routes.observations.as_deref()),
            )
        })
        .transpose()?;
    let mut routes = crate::web::bridge::compile_routes_with_state(
        listener,
        observations,
        previous_routes.and_then(|routes| routes.rate_limits.as_ref()),
    )
    .await
    .map_err(|errors| anyhow::anyhow!("webservice.json 校验失败：{}", errors.join("；")))?;
    let authenticator = if listener
        .sites
        .iter()
        .any(|site| site.enable && (site.web_auth || site.basic_auth))
    {
        let settings = &webservice.settings;
        let mut generated = [0; 32];
        let secret = if settings.auth_secret.is_empty() {
            getrandom::fill(&mut generated)
                .map_err(|error| anyhow::anyhow!("生成站点会话签名密钥失败：{error}"))?;
            generated.as_slice()
        } else {
            settings.auth_secret.as_bytes()
        };
        let users = settings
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
            .collect();
        let authenticator = match web_auth_events {
            Some(events) => Authenticator::with_events(secret, users, events.clone()),
            None => Authenticator::new(secret, users),
        };
        Some(Arc::new(authenticator))
    } else {
        None
    };
    let panels = PanelStore::new(webservice.panels);
    let problems = validate_panels(&panels.snapshot());
    if !problems.is_empty() {
        let reasons = problems
            .iter()
            .map(|problem| format!("{}: {}", problem.field, problem.reason))
            .collect::<Vec<_>>();
        anyhow::bail!("webservice.json 校验失败：{}", reasons.join("；"));
    }
    if routes
        .iter()
        .any(|(_, route)| matches!(route.action, crate::config::RouteAction::Panel(_)))
    {
        routes.panels = Some(Arc::new(
            panels.with_generation_links(&webservice.listeners),
        ));
    }

    let portforward = crate::config::load_portforward_json(dir).await?;
    let (tcp_forward, udp_forward) = portforward.unwrap_or_default();

    Ok(Config {
        disabled_modules: management.disabled_modules.clone(),
        settings: legacy_settings,
        routes,
        tls,
        acme: None,
        tcp_forward,
        udp_forward,
        certs: Arc::new(ssl_state),
        authenticator,
    })
}

fn first_enabled_listener(webservice: &WebFileConfig) -> Result<Option<&Listener>> {
    let mut enabled = webservice
        .listeners
        .iter()
        .filter(|listener| listener.enable);
    let first = enabled.next();
    ensure!(
        first.is_some() || !webservice.settings.enable,
        "webservice.json 没有启用的监听器"
    );
    ensure!(
        enabled.next().is_none(),
        "当前版本只支持一个启用的监听器；其余监听器请先停用"
    );
    Ok(first)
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
        listen: std::net::SocketAddr::new(
            listener
                .listen_ip
                .parse()
                .unwrap_or(std::net::IpAddr::from([0, 0, 0, 0])),
            listener.port,
        ),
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
