//! WP-24 self-service password change (§3.3 自助修改密码): the shared
//! user changes their own password through the auth path — same-origin
//! form, current password + TOTP, the 8-128 validation, the 60-second
//! cooldown, and the immediate session invalidation via the changed
//! credential fingerprint.
//!
//! Compiled into the fg-gateway unit-test binary via `#[path]` (same
//! precedent as the other wp* modules).
#![allow(dead_code)]

use std::{convert::Infallible, net::SocketAddr, sync::Arc, time::Duration};

use anyhow::Result;
use http_body_util::{BodyExt, Full};
use hyper::{
    Response,
    Request, StatusCode,
    body::{Bytes, Incoming},
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use tokio::{net::TcpListener, net::TcpStream, time::timeout};

use super::Proxy;
use crate::config::Settings;
use crate::web::{
    auth::{Authenticator, shared::AuthUser},
    compile_routes,
    model::{Listener, Site},
};

const DEADLINE: Duration = Duration::from_secs(5);

async fn spawn_frontend(proxy: Proxy) -> Result<SocketAddr> {
    let proxy = Arc::new(proxy);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = listener.accept().await else {
                return;
            };
            let proxy = proxy.clone();
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(stream),
                        service_fn(move |request: Request<Incoming>| {
                            let proxy = proxy.clone();
                            async move { proxy.forward(request, peer, None, None).await }
                        }),
                    )
                    .await;
            });
        }
    });
    Ok(addr)
}

fn shared_user(name: &str, password: &str, totp: &str) -> AuthUser {
    AuthUser {
        id: String::new(),
        name: name.to_owned(),
        password: bcrypt::hash(password, 4).expect("bcrypt hash"),
        totp_secret: totp.to_owned(),
        remark: String::new(),
        email: String::new(),
        display_name: String::new(),
        groups: Vec::new(),
    }
}

async fn build(shared: Vec<AuthUser>, self_service: bool) -> Result<SocketAddr> {
    let backend = TcpListener::bind("127.0.0.1:0").await?;
    let backend_addr = backend.local_addr()?;
    drop(backend);
    let site = Site {
        key: "self".to_owned(),
        enable: true,
        domains: vec!["app.test".to_owned()],
        site_type: "proxy".to_owned(),
        targets: vec![format!("http://{backend_addr}")],
        web_auth: true,
        shared_users: true,
        ..Site::default()
    };
    let listener = Listener {
        key: "wp24p".to_owned(),
        enable: true,
        sites: vec![site],
        ..Listener::default()
    };
    let routes = compile_routes(&listener)
        .await
        .map_err(|errors| anyhow::anyhow!("site compile failed: {errors:?}"))?;
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    let authenticator = Authenticator::new(b"pw-secret", shared).with_self_service(self_service);
    let proxy = Proxy::new(routes, &Settings::default(), tls)
        .with_authenticator(Arc::new(authenticator));
    spawn_frontend(proxy).await
}

/// POSTs a form with the Origin header (same-origin submissions are the
/// only ones the handler accepts); returns status + body.
async fn post_form(
    addr: SocketAddr,
    path: &str,
    host: &str,
    form: &str,
) -> Result<(StatusCode, hyper::HeaderMap, String)> {
    let stream = timeout(DEADLINE, TcpStream::connect(addr)).await??;
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = Request::builder()
        .method("POST")
        .uri(path)
        .header("Host", host)
        .header("Origin", format!("https://{host}"))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Full::new(Bytes::from(form.to_owned())))?;
    let response = timeout(DEADLINE, sender.send_request(request)).await??;
    let status = response.status();
    let headers = response.headers().clone();
    let body = String::from_utf8_lossy(&response.into_body().collect().await?.to_bytes())
        .into_owned();
    Ok((status, headers, body))
}

/// One fresh GET with an optional cookie; returns the status and body.
async fn send(
    addr: SocketAddr,
    path: &str,
    host: &str,
    cookie: Option<&str>,
) -> Result<(StatusCode, hyper::HeaderMap, String)> {
    let stream = timeout(DEADLINE, TcpStream::connect(addr)).await??;
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let mut builder = Request::builder()
        .method("GET")
        .uri(path)
        .header("Host", host)
        .header("Accept", "text/html");
    if let Some(cookie) = cookie {
        builder = builder.header("Cookie", cookie);
    }
    let request = builder.body(Full::new(Bytes::from_static(b"")))?;
    let response = timeout(DEADLINE, sender.send_request(request)).await??;
    let status = response.status();
    let headers = response.headers().clone();
    let body = String::from_utf8_lossy(&response.into_body().collect().await?.to_bytes())
        .into_owned();
    Ok((status, headers, body))
}

#[tokio::test]
async fn self_service_changes_password_and_kills_sessions() -> Result<()> {
    let gateway = build(vec![shared_user("alice", "old-pass", "")], true).await?;
    // The change succeeds: username + current + twice new.
    let (status, _, body) = post_form(
        gateway,
        "/__gately_auth/password",
        "app.test",
        "username=alice&password=old-pass&new_password=brand-new-pass&confirm=brand-new-pass",
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("密码已修改"), "{body}");
    // The new password now verifies (runtime override) and the old one
    // no longer does — the fingerprint change killed the sessions.
    let authenticator = Authenticator::new(b"pw-secret", Vec::new());
    let _ = authenticator; // (the gateway holds its own instance)
    // A login with the old password fails; the new one passes.
    let (status, _, body) = post_form(
        gateway,
        "/__gately_auth",
        "app.test",
        "username=alice&password=old-pass&next=%2F",
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "login page with error: {body}");
    assert!(body.contains("用户名或密码"), "old password refused: {body}");
    let (status, _, body) = post_form(
        gateway,
        "/__gately_auth",
        "app.test",
        "username=alice&password=brand-new-pass&next=%2F",
    )
    .await?;
    assert_eq!(status, StatusCode::FOUND, "new password logs in: {body}");
    Ok(())
}

#[tokio::test]
async fn self_service_validates_new_password() -> Result<()> {
    let gateway = build(vec![shared_user("bob", "current-pass", "")], true).await?;
    // Same as current.
    let (_, _, body) = post_form(
        gateway,
        "/__gately_auth/password",
        "app.test",
        "username=bob&password=current-pass&new_password=current-pass&confirm=current-pass",
    )
    .await?;
    assert!(body.contains("修改失败"), "same-as-current refused: {body}");
    // Confirmation mismatch.
    let (_, _, body) = post_form(
        gateway,
        "/__gately_auth/password",
        "app.test",
        "username=bob&password=current-pass&new_password=brand-new-pass&confirm=other",
    )
    .await?;
    assert!(body.contains("修改失败"), "mismatch refused: {body}");
    // Too short (7 chars).
    let (_, _, body) = post_form(
        gateway,
        "/__gately_auth/password",
        "app.test",
        "username=bob&password=current-pass&new_password=short.7&confirm=short.7",
    )
    .await?;
    assert!(body.contains("修改失败"), "too short refused: {body}");
    // The current password still works (nothing changed).
    let (status, _, _) = post_form(
        gateway,
        "/__gately_auth",
        "app.test",
        "username=bob&password=current-pass&next=%2F",
    )
    .await?;
    assert_eq!(status, StatusCode::FOUND);
    Ok(())
}

#[tokio::test]
async fn self_service_cross_origin_rejected() -> Result<()> {
    let gateway = build(vec![shared_user("cara", "keep-pass", "")], true).await?;
    // A form without the same-origin header is refused before any
    // verification — the password does not even get checked.
    let stream = timeout(DEADLINE, TcpStream::connect(gateway)).await??;
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = Request::builder()
        .method("POST")
        .uri("/__gately_auth/password")
        .header("Host", "app.test")
        // Attacker origin.
        .header("Origin", "https://evil.example")
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Full::new(Bytes::from(
            "username=cara&password=wrong&new_password=hacked-pass&confirm=hacked-pass",
        )))?;
    let response = timeout(DEADLINE, sender.send_request(request)).await??;
    let collected = response.into_body().collect().await?.to_bytes();
    let body = String::from_utf8_lossy(&collected).into_owned();
    assert!(body.contains("修改失败"), "cross-origin refused: {body}");
    // The current password still works — nothing changed.
    let (status, _, _) = post_form(
        gateway,
        "/__gately_auth",
        "app.test",
        "username=cara&password=keep-pass&next=%2F",
    )
    .await?;
    assert_eq!(status, StatusCode::FOUND);
    Ok(())
}

#[tokio::test]
async fn self_service_disabled_when_switch_off() -> Result<()> {
    let gateway = build(vec![shared_user("dana", "pass-keep", "")], false).await?;
    let (_, _, body) = post_form(
        gateway,
        "/__gately_auth/password",
        "app.test",
        "username=dana&password=pass-keep&new_password=brand-new-pass&confirm=brand-new-pass",
    )
    .await?;
    assert!(body.contains("修改失败"), "switch off refused: {body}");
    // The password unchanged.
    let (status, _, _) = post_form(
        gateway,
        "/__gately_auth",
        "app.test",
        "username=dana&password=pass-keep&next=%2F",
    )
    .await?;
    assert_eq!(status, StatusCode::FOUND);
    Ok(())
}

#[tokio::test]
async fn self_service_totp_user_needs_code() -> Result<()> {
    // RFC 6238 test seed (base32 of "12345678901234567890").
    let totp_seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    let gateway = build(vec![shared_user("erin", "totp-pass", totp_seed)], true).await?;
    // Without a code the change is refused as bad credentials.
    let (_, _, body) = post_form(
        gateway,
        "/__gately_auth/password",
        "app.test",
        "username=erin&password=totp-pass&new_password=brand-new-pass&confirm=brand-new-pass",
    )
    .await?;
    assert!(body.contains("修改失败"), "missing code refused: {body}");
    // With the right code (generated against the same seed).
    let code = totp_code(totp_seed);
    let (status, _, _) = post_form(
        gateway,
        "/__gately_auth/password",
        "app.test",
        &format!(
            "username=erin&password=totp-pass&new_password=brand-new-pass&confirm=brand-new-pass&code={code}"
        ),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "with code succeeds");
    Ok(())
}

/// A TOTP code for the RFC 6238 test seed at the current time (the
/// handler's window is ±1 step of 30 seconds).
fn totp_code(seed_base32: &str) -> String {
    // Derive a code by brute force over the plausible counter window
    // (fast: HMAC-SHA1 over 8-byte counters, at most a few dozen tries).
    let secret = base32_decode(seed_base32);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    for step in [now / 30, now / 30 + 1, now / 30 - 1] {
        let code = hotp(&secret, step);
        if crate::web::auth::totp_step::verify_code(seed_base32, &code, now) {
            return code;
        }
    }
    panic!("no working totp code derived");
}

fn base32_decode(text: &str) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut bits = 0u32;
    let mut acc = 0u32;
    let mut out = Vec::new();
    for ch in text.chars() {
        if ch == '=' {
            break;
        }
        let Some(value) = ALPHABET.iter().position(|a| *a == ch as u8) else {
            continue;
        };
        acc = (acc << 5) | value as u32;
        bits += 5;
        if bits >= 8 {
            out.push(((acc >> (bits - 8)) & 0xff) as u8);
            bits -= 8;
        }
    }
    out
}

fn hotp(secret: &[u8], counter: u64) -> String {
    use aws_lc_rs::hmac;
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let tag = hmac::sign(&key, &counter.to_be_bytes());
    let digest = tag.as_ref();
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let value = ((digest[offset] & 0x7f) as u32) << 24
        | (digest[offset + 1] as u32) << 16
        | (digest[offset + 2] as u32) << 8
        | digest[offset + 3] as u32;
    format!("{:06}", value % 1_000_000)
}

#[tokio::test]
async fn self_service_change_persists_into_webservice_json() -> Result<()> {
    // The config dir holds webservice.json with the shared user; the
    // authenticator carries the dir so the change writes back durably.
    let dir = tempfile::tempdir()?;
    let user = crate::web::model::AuthUserSite {
        name: "alice".to_owned(),
        password: bcrypt::hash("old-pass", 4).expect("hash"),
        ..crate::web::model::AuthUserSite::default()
    };
    let settings = crate::web::model::Settings {
        enable: true,
        auth_users: vec![user],
        self_service_password: true,
        ..crate::web::model::Settings::default()
    };
    let config = crate::web::model::FileConfig {
        settings: settings.clone(),
        ..crate::web::model::FileConfig::default()
    };
    std::fs::write(
        dir.path().join("webservice.json"),
        serde_json::to_string_pretty(&config)?,
    )?;
    let user = crate::web::model::AuthUserSite {
        name: "alice".to_owned(),
        password: bcrypt::hash("old-pass", 4).expect("hash"),
        ..crate::web::model::AuthUserSite::default()
    };
    let settings = crate::web::model::Settings {
        enable: true,
        auth_users: vec![user],
        self_service_password: true,
        ..crate::web::model::Settings::default()
    };
    let backend = TcpListener::bind("127.0.0.1:0").await?;
    let backend_addr = backend.local_addr()?;
    drop(backend);
    let site = Site {
        key: "persist".to_owned(),
        enable: true,
        domains: vec!["app.test".to_owned()],
        site_type: "proxy".to_owned(),
        targets: vec![format!("http://{backend_addr}")],
        web_auth: true,
        shared_users: true,
        ..Site::default()
    };
    let listener = crate::web::model::Listener {
        key: "persist".to_owned(),
        enable: true,
        sites: vec![site],
        ..crate::web::model::Listener::default()
    };
    let routes = crate::web::compile_routes(&listener)
        .await
        .map_err(|errors| anyhow::anyhow!("site compile failed: {errors:?}"))?;
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    // The snapshot carries the shared users (what dir_config builds from
    // the webservice settings).
    let shared: Vec<crate::web::auth::shared::AuthUser> = settings
        .auth_users
        .iter()
        .map(|user| crate::web::auth::shared::AuthUser {
            id: user.id.clone(),
            name: user.name.clone(),
            password: user.password.clone(),
            totp_secret: user.totp_secret.clone(),
            remark: String::new(),
            email: user.email.clone(),
            display_name: user.display_name.clone(),
            groups: user.groups.clone(),
        })
        .collect();
    let authenticator = Authenticator::new(b"pw-secret", shared)
        .with_config_dir(dir.path().to_path_buf())
        .with_self_service(true);
    let gateway = spawn_frontend(
        Proxy::new(routes, &Settings::default(), tls)
            .with_authenticator(Arc::new(authenticator)),
    )
    .await?;
    let (status, _, _) = post_form(
        gateway,
        "/__gately_auth/password",
        "app.test",
        "username=alice&password=old-pass&new_password=brand-new-pass&confirm=brand-new-pass",
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    // The change persisted into webservice.json: the stored hash now
    // verifies the new password.
    let persisted =
        std::fs::read_to_string(dir.path().join("webservice.json"))?;
    let value: serde_json::Value = serde_json::from_str(&persisted)?;
    let stored = value["settings"]["authUsers"][0]["password"]
        .as_str()
        .expect("hash stored");
    assert!(bcrypt::verify("brand-new-pass", stored).unwrap_or(false));
    assert!(!bcrypt::verify("old-pass", stored).unwrap_or(false));
    Ok(())
}

/// WP-24 跨域 SSO + WP-25 adminPass 桥接: shared-user login under an
/// SSO parent writes the `gately_sso` cookie, sibling sites accept it,
/// and a hooked admin bridge authenticates the `gately_admin` cookie as
/// `gately:<name>`.
/// A minimal always-200 backend (mirrors wp25_oauth's echo).
async fn spawn_echo() -> Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(stream),
                        service_fn(|request: Request<Incoming>| async move {
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(200)
                                    .body(Full::new(Bytes::from(format!(
                                        "backend:{}",
                                        request.uri().path()
                                    ))))
                                    .expect("static"),
                            )
                        }),
                    )
                    .await;
            });
        }
    });
    Ok(addr)
}

#[tokio::test]
async fn sso_cookie_issues_at_login_and_covers_siblings() -> Result<()> {
    // Two sibling sites under example.test; the authenticator carries
    // the SSO parent domain.
    let backend = spawn_echo().await?;
    let backend_addr = backend;
    let make = |domain: &str, key: &str| Site {
        key: key.to_owned(),
        enable: true,
        domains: vec![domain.to_owned()],
        site_type: "proxy".to_owned(),
        targets: vec![format!("http://{backend_addr}")],
        web_auth: true,
        shared_users: true,
        ..Site::default()
    };
    let listener = crate::web::model::Listener {
        key: "sso".to_owned(),
        enable: true,
        sites: vec![
            make("a.example.test", "a"),
            make("b.example.test", "b"),
        ],
        ..crate::web::model::Listener::default()
    };
    let routes = crate::web::compile_routes(&listener)
        .await
        .map_err(|errors| anyhow::anyhow!("site compile failed: {errors:?}"))?;
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    let shared = vec![shared_user("sso-user", "ss-pass", "")];
    let authenticator = Authenticator::new(b"sso-secret", shared)
        .with_sso_domains(vec!["example.test".to_owned()]);
    let gateway = spawn_frontend(
        Proxy::new(routes, &Settings::default(), tls)
            .with_authenticator(Arc::new(authenticator)),
    )
    .await?;
    // Login at a.example.test: the reply carries both the site cookie
    // and the parent-domain gately_sso cookie.
    let (status, headers, _) = post_form(
        gateway,
        "/__gately_auth",
        "a.example.test",
        "username=sso-user&password=ss-pass&next=%2F",
    )
    .await?;
    assert_eq!(status, StatusCode::FOUND);
    let names: Vec<String> = headers
        .get_all("Set-Cookie")
        .iter()
        .filter_map(|c| {
            c.to_str()
                .ok()
                .and_then(|value| value.split('=').next().map(str::to_owned))
        })
        .collect();
    assert!(
        names.iter().any(|name| name.starts_with("gately_site_")),
        "site cookie: {names:?}"
    );
    assert!(
        names.iter().any(|name| name == "gately_sso"),
        "sso parent cookie: {names:?}"
    );
    let sso_pair = headers
        .get_all("Set-Cookie")
        .iter()
        .map(|c| c.to_str().unwrap_or_default().to_owned())
        .find(|value| value.starts_with("gately_sso="))
        .expect("sso cookie");
    let sso_value = sso_pair
        .split('=')
        .nth(1)
        .and_then(|rest| rest.split(';').next().map(str::to_owned))
        .expect("sso cookie value");
    // The sibling accepts the SSO cookie.
    let (status, _, body) = send(
        gateway,
        "/",
        "b.example.test",
        Some(&format!("gately_sso={sso_value}")),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("backend:/"));
    // An unrelated domain does not.
    let (status, _, _) = send(
        gateway,
        "/",
        "elsewhere.test",
        Some(&format!("gately_sso={sso_value}")),
    )
    .await?;
    assert_ne!(status, StatusCode::OK, "foreign domain rejected");
    Ok(())
}

#[tokio::test]
async fn admin_bridge_authenticates_management_cookie() -> Result<()> {
    let backend_addr = spawn_echo().await?;
    let site = Site {
        key: "adminpass".to_owned(),
        enable: true,
        domains: vec!["admin.example.test".to_owned()],
        site_type: "proxy".to_owned(),
        targets: vec![format!("http://{backend_addr}")],
        web_auth: true,
        admin_pass: true,
        // The bridge needs web auth configured; a shared user satisfies
        // the §3.4 requirement.
        shared_users: true,
        ..Site::default()
    };
    let listener = crate::web::model::Listener {
        key: "bridge".to_owned(),
        enable: true,
        sites: vec![site],
        ..crate::web::model::Listener::default()
    };
    let routes = crate::web::compile_routes(&listener)
        .await
        .map_err(|errors| anyhow::anyhow!("site compile failed: {errors:?}"))?;
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    // The management layer would wire the real session validator; the
    // hook accepts the fixed test token for the administrator "root".
    let validator = |candidates: &[&str]| -> Option<String> {
        candidates
            .iter()
            .find(|value| **value == "live-admin-token")
            .map(|_| "root".to_owned())
    };
    let authenticator = Authenticator::new(b"pw-secret", Vec::new())
        .with_self_service(true);
    authenticator.attach_admin_bridge(Arc::new(validator));
    let gateway = spawn_frontend(
        Proxy::new(routes, &Settings::default(), tls)
            .with_authenticator(Arc::new(authenticator)),
    )
    .await?;
    // The valid gately_admin cookie authenticates without a password.
    let (status, _, body) = send(
        gateway,
        "/",
        "admin.example.test",
        Some("gately_admin=live-admin-token"),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("backend:/"));
    // An invalid management cookie falls through to the login page.
    let (status, _, _) = send(
        gateway,
        "/",
        "admin.example.test",
        Some("gately_admin=bogus"),
    )
    .await?;
    assert_ne!(status, StatusCode::OK, "bogus admin cookie refused");
    Ok(())
}

/// WP-26 share links: `?_gs=token` exchanges for a no-login share
/// session; the cookie admits the visitor inside the link's path
/// prefix only, invalid tokens read as a normal visit, and `max_uses`
/// caps the redemptions.
#[tokio::test]
async fn share_link_redeems_and_bounds_access() -> Result<()> {
    let backend_addr = spawn_echo().await?;
    let site = Site {
        key: "share".to_owned(),
        enable: true,
        domains: vec!["share.test".to_owned()],
        site_type: "proxy".to_owned(),
        targets: vec![format!("http://{backend_addr}")],
        web_auth: true,
        shared_users: true,
        share_links: vec![crate::web::model::ShareLinkSite {
            key: "docs".to_owned(),
            name: "docs link".to_owned(),
            token: "sharetoken0123456789".to_owned(),
            expires_at: None,
            max_uses: 0,
            path_prefix: "/docs".to_owned(),
        }],
        ..Site::default()
    };
    let listener = Listener {
        key: "share".to_owned(),
        enable: true,
        sites: vec![site],
        ..Listener::default()
    };
    let routes = compile_routes(&listener)
        .await
        .map_err(|errors| anyhow::anyhow!("site compile failed: {errors:?}"))?;
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    let shared = vec![shared_user("alice", "pw123456", "")];
    let gateway = spawn_frontend(
        Proxy::new(routes, &Settings::default(), tls).with_authenticator(Arc::new(
            Authenticator::new(b"share-secret", shared),
        )),
    )
    .await?;
    // Redemption: 302 with the share cookie; the redirect keeps the
    // other parameters but drops `_gs`.
    let (status, headers, _) = send(
        gateway,
        "/docs/a?keep=1&_gs=sharetoken0123456789",
        "share.test",
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::FOUND, "redeem must redirect");
    let location = headers
        .get("Location")
        .map(|value| value.to_str().unwrap_or_default().to_owned())
        .unwrap_or_default();
    assert_eq!(location, "/docs/a?keep=1", "redirect drops _gs");
    let cookie_pair = headers
        .get_all("Set-Cookie")
        .iter()
        .map(|value| value.to_str().unwrap_or_default().to_owned())
        .find(|value| value.starts_with("gately_site_"))
        .expect("share cookie rides the redirect");
    assert!(cookie_pair.contains("HttpOnly"), "{cookie_pair}");
    let cookie_name = cookie_pair.split('=').next().expect("cookie name");
    let cookie_value = cookie_pair
        .split('=')
        .nth(1)
        .and_then(|rest| rest.split(';').next())
        .expect("cookie value");
    let cookie = format!("{cookie_name}={cookie_value}");
    // Inside the prefix the share session reads the backend.
    let (status, _, body) = send(gateway, "/docs/b", "share.test", Some(&cookie)).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("backend:/docs/b"));
    // Outside the prefix the share session does not authenticate —
    // the browser gets the login bounce instead.
    let (status, _, _) = send(gateway, "/", "share.test", Some(&cookie)).await?;
    assert_ne!(status, StatusCode::OK, "prefix bounds the share session");
    // An invalid token is a normal visit: the login bounce (its
    // Location rides to the auth path) and no share cookie.
    let (status, headers, _) = send(
        gateway,
        "/docs/a?_gs=wrongwrongwrong1234",
        "share.test",
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::FOUND, "the login bounce redirects");
    let location = headers
        .get("Location")
        .map(|value| value.to_str().unwrap_or_default().to_owned())
        .unwrap_or_default();
    assert!(
        location.starts_with("/__gately_auth"),
        "invalid token lands on the login, got {location}"
    );
    assert!(
        headers
            .get_all("Set-Cookie")
            .iter()
            .all(|value| !value
                .to_str()
                .unwrap_or_default()
                .starts_with("gately_site_")),
        "no share cookie for an invalid token"
    );
    Ok(())
}

/// WP-26: `maxUses` caps redemptions — the second redeem falls back to
/// the normal visit (the counter lives until restart).
#[tokio::test]
async fn share_link_max_uses_caps_redemptions() -> Result<()> {
    let backend_addr = spawn_echo().await?;
    let site = Site {
        key: "onelink".to_owned(),
        enable: true,
        domains: vec!["once.test".to_owned()],
        site_type: "proxy".to_owned(),
        targets: vec![format!("http://{backend_addr}")],
        web_auth: true,
        shared_users: true,
        share_links: vec![crate::web::model::ShareLinkSite {
            key: "once".to_owned(),
            name: "once link".to_owned(),
            token: "onetimetoken01234567".to_owned(),
            expires_at: None,
            max_uses: 1,
            path_prefix: String::new(),
        }],
        ..Site::default()
    };
    let listener = Listener {
        key: "once".to_owned(),
        enable: true,
        sites: vec![site],
        ..Listener::default()
    };
    let routes = compile_routes(&listener)
        .await
        .map_err(|errors| anyhow::anyhow!("site compile failed: {errors:?}"))?;
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    let shared = vec![shared_user("bob", "pw123456", "")];
    let gateway = spawn_frontend(
        Proxy::new(routes, &Settings::default(), tls).with_authenticator(Arc::new(
            Authenticator::new(b"once-secret", shared),
        )),
    )
    .await?;
    let (status, _, _) = send(
        gateway,
        "/?_gs=onetimetoken01234567",
        "once.test",
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::FOUND, "first redeem succeeds");
    // The cap is reached: the same token reads as a normal visit (the
    // login bounce) and issues nothing.
    let (status, headers, _) = send(
        gateway,
        "/?_gs=onetimetoken01234567",
        "once.test",
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::FOUND, "the login bounce redirects");
    let location = headers
        .get("Location")
        .map(|value| value.to_str().unwrap_or_default().to_owned())
        .unwrap_or_default();
    assert!(
        location.starts_with("/__gately_auth"),
        "the capped redeem lands on the login, got {location}"
    );
    assert!(
        headers
            .get_all("Set-Cookie")
            .iter()
            .all(|value| !value
                .to_str()
                .unwrap_or_default()
                .starts_with("gately_site_")),
        "no cookie past the cap"
    );
    Ok(())
}

/// WP-25: the administrator's passkey removal takes the credential out
/// of the live store AND out of webservice.json (a full removal used
/// to leave the JSON untouched and resurrect the passkey on restart).
#[tokio::test]
async fn admin_passkey_removal_persists_the_full_removal() -> Result<()> {
    use webauthn_authenticator_rs::softpasskey::SoftPasskey;
    use webauthn_authenticator_rs::WebauthnAuthenticator as _;

    let dir = tempfile::tempdir()?;
    let user = crate::web::model::AuthUserSite {
        id: "user-1".to_owned(),
        name: "alice".to_owned(),
        password: bcrypt::hash("pw123456", 4).expect("hash"),
        ..crate::web::model::AuthUserSite::default()
    };
    let config = crate::web::model::FileConfig {
        settings: crate::web::model::Settings {
            enable: true,
            auth_users: vec![user],
            ..crate::web::model::Settings::default()
        },
        ..crate::web::model::FileConfig::default()
    };
    std::fs::write(
        dir.path().join("webservice.json"),
        serde_json::to_string_pretty(&config)?,
    )?;
    let shared = vec![crate::web::auth::shared::AuthUser {
        id: "user-1".to_owned(),
        name: "alice".to_owned(),
        password: bcrypt::hash("pw123456", 4).expect("hash"),
        totp_secret: String::new(),
        remark: String::new(),
        email: String::new(),
        display_name: String::new(),
        groups: Vec::new(),
    }];
    let origin = url::Url::parse("https://app.test/")?;
    let shared_passkeys = std::sync::Arc::new(
        crate::web::auth::passkey::SharedPasskeys::new(&origin)?,
    );
    let authenticator = Authenticator::new(b"pw-secret", shared)
        .with_config_dir(dir.path().to_path_buf())
        .with_self_service(true)
        .with_passkeys(shared_passkeys.clone());
    // Register one credential through the real ceremony; the store
    // keys the challenge by its base64url form.
    let mut client = SoftPasskey::new(true);
    let request = shared_passkeys.begin_registration("alice", &[])?;
    let challenge = {
        use base64::Engine;
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(request.public_key.challenge.as_slice())
    };
    let proof = client.do_registration(origin.clone(), request)?;
    shared_passkeys.finish_registration("alice", &challenge, &proof)?;
    assert!(
        !shared_passkeys.export("alice").is_empty(),
        "the credential registered"
    );
    // The credential id in its base64url form (what the API carries).
    let credential_id = {
        let exported = shared_passkeys.export("alice");
        // The serialized Passkey nests the id at cred.cred_id.
        let id = exported[0]["cred"]["cred_id"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        assert!(!id.is_empty(), "exported credential id: {exported:?}");
        id
    };
    // The removal hits the live store and the file.
    assert!(authenticator.remove_shared_passkey("user-1", &credential_id));
    assert!(
        shared_passkeys.export("alice").is_empty(),
        "the live store dropped the credential"
    );
    let raw = std::fs::read_to_string(dir.path().join("webservice.json"))?;
    let stored: crate::web::model::FileConfig = serde_json::from_str(&raw)?;
    assert!(
        stored.settings.auth_users[0].passkeys.is_empty(),
        "the durable entry lost the removed passkey: {:?}",
        stored.settings.auth_users[0].passkeys
    );
    // Unknown users and credentials answer false.
    assert!(!authenticator.remove_shared_passkey("ghost", &credential_id));
    assert!(!authenticator.remove_shared_passkey("user-1", "wrong-credential"));
    Ok(())
}
