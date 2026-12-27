//! WP-25 OAuth callback pipeline tests: the full third-party flow
//! against a local mock provider — start redirects with signed state +
//! PKCE, the callback exchanges the code, the allow list decides, and
//! the finish leg at the origin redeems the ticket into a site session.
//!
//! Compiled into the fg-gateway unit-test binary via `#[path]` (same
//! precedent as wp23/wp24/wp25/wp26 test modules).
#![allow(dead_code)]

use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::Result;
use http_body_util::{BodyExt, Full};
use hyper::{
    Request, Response, StatusCode,
    body::{Bytes, Incoming},
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use serde_json::json;
use std::convert::Infallible;
use tokio::{net::TcpListener, net::TcpStream, time::timeout};

use super::Proxy;
use crate::config::Settings;
use crate::web::{
    auth::{
        Authenticator,
        oauth::{OAuthProvider, ProviderKind},
    },
    compile_routes,
    model::{Listener, Site},
};

const DEADLINE: Duration = Duration::from_secs(5);

/// The mock provider: the token endpoint answers a JSON access token,
/// the userinfo endpoint answers the octocat identity.
async fn spawn_provider() -> Result<SocketAddr> {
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
                            let path = request.uri().path();
                            let body = if path.ends_with("/token") {
                                json!({"access_token": "tok-1"}).to_string()
                            } else {
                                // OIDC userinfo: sub is the primary identity.
                                json!({"sub": "octocat", "email": "octo.com"}).to_string()
                            };
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(200)
                                    .header("Content-Type", "application/json")
                                    .body(Full::new(Bytes::from(body)))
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

/// An echo backend reporting its request path.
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

fn provider_at(addr: SocketAddr) -> OAuthProvider {
    // The mock serves both endpoints on one port; the provider kind is
    // OIDC because its endpoints derive from the issuer (github's are
    // hard-coded to github.com, which a local mock cannot impersonate).
    // The allow list still uses the github key: kind and key are
    // independent.
    OAuthProvider {
        key: "github".to_owned(),
        name: "GitHub".to_owned(),
        kind: ProviderKind::Oidc,
        client_id: "cid".to_owned(),
        client_secret: "secret".to_owned(),
        issuer: format!("http://{addr}"),
    }
}

fn site(domain: &str, backend: SocketAddr, allow: Vec<&str>) -> Site {
    Site {
        key: "sso".to_owned(),
        enable: true,
        domains: vec![domain.to_owned()],
        site_type: "proxy".to_owned(),
        targets: vec![format!("http://{backend}")],
        web_auth: true,
        oauth_users: allow.into_iter().map(str::to_owned).collect(),
        ..Site::default()
    }
}

async fn build(sites: Vec<Site>, providers: Vec<OAuthProvider>) -> Result<SocketAddr> {
    let listener = Listener {
        key: "wp25o".to_owned(),
        enable: true,
        sites,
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
    let authenticator =
        Authenticator::new(b"oauth-secret", Vec::new()).with_oauth_providers(providers);
    let proxy =
        Proxy::new(routes, &Settings::default(), tls).with_authenticator(Arc::new(authenticator));
    spawn_frontend(proxy).await
}

/// One fresh request; returns the status, headers and body.
async fn send(
    addr: SocketAddr,
    method: &str,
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
        .method(method)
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
    let body =
        String::from_utf8_lossy(&response.into_body().collect().await?.to_bytes()).into_owned();
    Ok((status, headers, body))
}

#[tokio::test]
async fn oauth_start_redirects_to_provider_with_state_and_pkce() -> Result<()> {
    let provider_addr = spawn_provider().await?;
    let backend = spawn_echo().await?;
    let gateway = build(
        vec![site("app.test", backend, vec!["github:octocat"])],
        vec![provider_at(provider_addr)],
    )
    .await?;
    let (status, headers, _) = send(
        gateway,
        "GET",
        "/__gately_auth/oauth/start?provider=github&origin=https%3A%2F%2Fapp.test&next=%2Fdash",
        "app.test",
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::FOUND);
    let location = headers.get("Location").expect("authorize redirect");
    let location = location.to_str()?;
    assert!(
        location.starts_with(&format!("http://{provider_addr}/authorize?")),
        "oidc issuer-relative authorize: {location}"
    );
    assert!(location.contains("state="), "signed state present");
    assert!(location.contains("code_challenge_method=S256"), "PKCE on");
    // The nonce cookie rides along, scoped to the auth path.
    let cookies: Vec<_> = headers.get_all("Set-Cookie").iter().collect();
    assert!(
        cookies
            .iter()
            .any(|c| c.to_str().unwrap().contains("gately_oauth_nonce=")),
        "nonce cookie set: {cookies:?}"
    );
    Ok(())
}

#[tokio::test]
async fn oauth_callback_exchanges_and_finish_issues_session() -> Result<()> {
    let provider_addr = spawn_provider().await?;
    let backend = spawn_echo().await?;
    let gateway = build(
        vec![site("app.test", backend, vec!["github:octocat"])],
        vec![provider_at(provider_addr)],
    )
    .await?;
    // Start captures the state the callback needs (the redirect target
    // of the provider authorize URL).
    let (_, headers, _) = send(
        gateway,
        "GET",
        "/__gately_auth/oauth/start?provider=github&origin=https%3A%2F%2Fapp.test&next=%2Fdash",
        "app.test",
        None,
    )
    .await?;
    let authorize_url = headers
        .get("Location")
        .expect("authorize")
        .to_str()?
        .to_owned();
    let state = authorize_url
        .split("state=")
        .nth(1)
        .and_then(|rest| rest.split('&').next())
        .expect("state param")
        .to_owned();
    // The callback at the origin: the mock answers the token and user
    // endpoints, the allow list admits octocat, the ticket redirects
    // back to the origin finish leg.
    let (status, headers, body) = send(
        gateway,
        "GET",
        &format!("/__gately_auth/oauth/callback?state={state}&code=good-code"),
        "app.test",
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::FOUND, "callback redirects: {body}");
    let finish = headers
        .get("Location")
        .expect("finish redirect")
        .to_str()?
        .to_owned();
    assert!(
        finish.starts_with("https://app.test/__gately_auth/oauth/finish?ticket="),
        "ticket redirect to the origin: {finish}"
    );
    // The finish leg redeems the ticket and issues the session cookie.
    let finish_path = finish.split("https://app.test").nth(1).expect("path");
    let (status, headers, _) = send(gateway, "GET", finish_path, "app.test", None).await?;
    assert_eq!(status, StatusCode::FOUND);
    let cookies: Vec<_> = headers.get_all("Set-Cookie").iter().collect();
    assert!(
        cookies
            .iter()
            .any(|c| c.to_str().unwrap().contains("gately_site_")),
        "session cookie issued: {cookies:?}"
    );
    // The session value is signed and carries the third-party identity.
    let session_cookie = cookies
        .iter()
        .map(|c| c.to_str().unwrap().to_owned())
        .find(|c| c.contains("gately_site_"))
        .expect("session cookie");
    let value = session_cookie
        .split(';')
        .next()
        .and_then(|pair| pair.split_once('='))
        .map(|(_, value)| value.to_owned())
        .expect("cookie value");
    let session = crate::web::auth::session::verify(
        b"oauth-secret",
        &value,
        "app.test",
        std::time::SystemTime::now(),
    )
    .expect("session verifies");
    assert_eq!(
        session.u, "github:octocat",
        "third-party identity in the session"
    );
    // The authenticated visitor now proxies through.
    let (status, _, body) = send(
        gateway,
        "GET",
        "/",
        "app.test",
        Some(session_cookie.split("; Path=").next().unwrap_or_default()),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("backend:/"));
    Ok(())
}

#[tokio::test]
async fn oauth_callback_rejects_identity_outside_allow_list() -> Result<()> {
    let provider_addr = spawn_provider().await?;
    let backend = spawn_echo().await?;
    // The allow list names a different account; octocat must not pass.
    let gateway = build(
        vec![site("app.test", backend, vec!["github:someoneelse"])],
        vec![provider_at(provider_addr)],
    )
    .await?;
    let (_, headers, _) = send(
        gateway,
        "GET",
        "/__gately_auth/oauth/start?provider=github&origin=https%3A%2F%2Fapp.test&next=%2F",
        "app.test",
        None,
    )
    .await?;
    let authorize_url = headers
        .get("Location")
        .expect("authorize")
        .to_str()?
        .to_owned();
    let state = authorize_url
        .split("state=")
        .nth(1)
        .and_then(|rest| rest.split('&').next())
        .expect("state param")
        .to_owned();
    let (status, _, body) = send(
        gateway,
        "GET",
        &format!("/__gately_auth/oauth/callback?state={state}&code=good-code"),
        "app.test",
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "refusal lands on the login page");
    assert!(body.contains("第三方登录未通过"), "{body}");
    Ok(())
}

#[tokio::test]
async fn oauth_callback_replay_is_rejected() -> Result<()> {
    let provider_addr = spawn_provider().await?;
    let backend = spawn_echo().await?;
    let gateway = build(
        vec![site("app.test", backend, vec!["github:octocat"])],
        vec![provider_at(provider_addr)],
    )
    .await?;
    let (_, headers, _) = send(
        gateway,
        "GET",
        "/__gately_auth/oauth/start?provider=github&origin=https%3A%2F%2Fapp.test&next=%2F",
        "app.test",
        None,
    )
    .await?;
    let authorize_url = headers
        .get("Location")
        .expect("authorize")
        .to_str()?
        .to_owned();
    let state = authorize_url
        .split("state=")
        .nth(1)
        .and_then(|rest| rest.split('&').next())
        .expect("state param")
        .to_owned();
    // The first callback consumes the PKCE entry.
    let _ = send(
        gateway,
        "GET",
        &format!("/__gately_auth/oauth/callback?state={state}&code=good-code"),
        "app.test",
        None,
    )
    .await?;
    // The replayed callback has no verifier entry: refused.
    let (status, _, body) = send(
        gateway,
        "GET",
        &format!("/__gately_auth/oauth/callback?state={state}&code=good-code"),
        "app.test",
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("回调已过期或重放"), "{body}");
    Ok(())
}
