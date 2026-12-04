//! Integration and Relying-Party end-to-end tests for WP-56 (Built-in OIDC
//! Single Sign-On Provider).
//!
//! Covers every test case in `docs/plan/WP-56-oidc-provider.md` §6, including
//! an end-to-end HTTP/1.1 Relying Party flow over `tokio::io::duplex` (no OS
//! socket bind required).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::signature::{RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use fg_gateway::web::access::{self, AccessDecision, DenyReason};
use fg_gateway::web::auth::SSO_COOKIE;
use fg_gateway::web::auth::session::{self, Scope};
use fg_gateway::web::auth::shared::{AuthUser, cred_fingerprint, new_user_id};
use fg_gateway::web::oidc::authorize::sign_reauth_token;
use fg_gateway::web::oidc::jwt::{compute_at_hash, verify_rs256};
use fg_gateway::web::oidc::model::{
    AUTHORIZE_PATH, CODE_TTL_SECS, DISCOVERY_PATH, JWKS_PATH, LOGIN_PATH, LOGOUT_PATH,
    MAX_FORM_BYTES, OIDC_SESSION_COOKIE, OIDC_TOTP_COOKIE, OidcClient, OidcSettings,
    REAUTH_TTL_SECS, REFRESH_TOKEN_TTL_SECS, SECRET_MASK, TOKEN_PATH, USERINFO_PATH,
};
use fg_gateway::web::oidc::token::compute_pkce_s256;
use fg_gateway::web::oidc::validate::prepare_settings_with_cost;
use fg_gateway::web::oidc::{OidcProvider, OidcRequest, OidcResponse};
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper::body::{Bytes, Incoming};
use hyper::client::conn::http1 as client_http1;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rsa::pkcs1::EncodeRsaPublicKey;
use serde_json::Value;

const AUTH_SECRET: &[u8] = b"wp56-test-auth-secret-32-bytes!!";
const ISSUER: &str = "https://auth.example.com";
const ISSUER_HOST: &str = "auth.example.com";
const CLIENT_SECRET: &str = "super-secret-client-key-0123456789";
const CLIENT_REDIRECT: &str = "https://app.example.com/oidc/callback";
const PUBLIC_REDIRECT: &str = "https://spa.example.com/cb";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk_valid_pkce_verifier";

fn ts(secs: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(secs)
}

fn base_time() -> SystemTime {
    ts(1_750_000_000)
}

fn make_user(name: &str, pass: &str, email: &str, display: &str, groups: &[&str]) -> AuthUser {
    AuthUser {
        id: new_user_id(),
        name: name.to_owned(),
        password: bcrypt::hash(pass, 4).expect("bcrypt hash"),
        totp_secret: String::new(),
        remark: String::new(),
        email: email.to_owned(),
        display_name: display.to_owned(),
        groups: groups.iter().map(|s| (*s).to_owned()).collect(),
    }
}

fn base_settings() -> OidcSettings {
    let raw = OidcSettings {
        enable: true,
        issuer: ISSUER.to_owned(),
        clients: vec![
            OidcClient {
                id: "app".to_owned(),
                name: "Demo App".to_owned(),
                secret: CLIENT_SECRET.to_owned(),
                public: false,
                rotate_refresh_tokens: false,
                redirect_uris: vec![CLIENT_REDIRECT.to_owned()],
                allow: vec![],
                remark: String::new(),
            },
            OidcClient {
                id: "spa".to_owned(),
                name: "Public SPA".to_owned(),
                secret: String::new(),
                public: true,
                rotate_refresh_tokens: false,
                redirect_uris: vec![PUBLIC_REDIRECT.to_owned()],
                allow: vec![],
                remark: String::new(),
            },
        ],
        signing_key: String::new(),
    };
    prepare_settings_with_cost(&raw, None, 4).expect("valid settings")
}

fn make_provider(users: Vec<AuthUser>, sso_domains: Vec<String>) -> OidcProvider {
    OidcProvider::new(base_settings(), AUTH_SECRET.to_vec(), users, sso_domains)
        .expect("create provider")
}

fn issue_oidc_cookie(user: &AuthUser, at: SystemTime) -> String {
    let fp = cred_fingerprint(AUTH_SECRET, user);
    let val = session::issue(AUTH_SECRET, &user.name, ISSUER_HOST, Scope::Site, &fp, at);
    format!("{OIDC_SESSION_COOKIE}={val}")
}

fn extract_cookie_pair(resp: &OidcResponse, name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    resp.set_cookies().into_iter().find_map(|header| {
        let first = header.split(';').next()?.trim();
        first.starts_with(&prefix).then(|| first.to_owned())
    })
}

fn query_param(url: &str, key: &str) -> Option<String> {
    let (_, q) = url.split_once('?')?;
    q.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        if k == key {
            Some(
                percent_encoding::percent_decode_str(&v.replace('+', " "))
                    .decode_utf8_lossy()
                    .into_owned(),
            )
        } else {
            None
        }
    })
}

fn basic_auth_header(id: &str, secret: &str) -> String {
    let raw = format!("{id}:{secret}");
    format!("Basic {}", STANDARD.encode(raw.as_bytes()))
}

fn https_req<'a>(
    method: &'a str,
    path: &'a str,
    query: &'a str,
    headers: Vec<(&'a str, &'a str)>,
    body: &'a [u8],
    now: SystemTime,
) -> OidcRequest<'a> {
    OidcRequest {
        method,
        host: ISSUER_HOST,
        path,
        query,
        headers,
        body,
        is_tls: true,
        peer_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
        from_trusted_proxy: false,
        now,
    }
}

fn url_enc(s: &str) -> String {
    percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string()
}

#[allow(clippy::too_many_arguments)]
fn authorize_code(
    provider: &OidcProvider,
    user: &AuthUser,
    client_id: &str,
    redirect_uri: &str,
    scope: &str,
    nonce: Option<&str>,
    challenge: Option<&str>,
    now: SystemTime,
) -> String {
    let cookie = issue_oidc_cookie(user, now);
    let mut q = format!(
        "client_id={}&redirect_uri={}&response_type=code&scope={}&state=st1",
        url_enc(client_id),
        url_enc(redirect_uri),
        url_enc(scope),
    );
    if let Some(n) = nonce {
        q.push_str(&format!("&nonce={}", url_enc(n)));
    }
    if let Some(ch) = challenge {
        q.push_str(&format!(
            "&code_challenge={}&code_challenge_method=S256",
            url_enc(ch)
        ));
    }
    let req = https_req(
        "GET",
        AUTHORIZE_PATH,
        &q,
        vec![("Cookie", &cookie)],
        b"",
        now,
    );
    let resp = provider.handle(&req).expect("handled");
    assert_eq!(
        resp.status,
        302,
        "expected code redirect, got: {}",
        resp.body_str()
    );
    let loc = resp.header("location").expect("location");
    assert_eq!(query_param(loc, "state").as_deref(), Some("st1"));
    query_param(loc, "code").expect("code in redirect")
}

fn exchange_code_basic(
    provider: &OidcProvider,
    client_id: &str,
    secret: &str,
    code: &str,
    redirect_uri: &str,
    verifier: Option<&str>,
    now: SystemTime,
) -> OidcResponse {
    let auth = basic_auth_header(client_id, secret);
    let mut form = format!(
        "grant_type=authorization_code&code={}&redirect_uri={}",
        url_enc(code),
        url_enc(redirect_uri),
    );
    if let Some(v) = verifier {
        form.push_str(&format!("&code_verifier={}", url_enc(v)));
    }
    let req = https_req(
        "POST",
        TOKEN_PATH,
        "",
        vec![
            ("Authorization", &auth),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        form.as_bytes(),
        now,
    );
    provider.handle(&req).expect("handled")
}

// ---------------------------------------------------------------------------
// 1. Redaction & API safety
// ---------------------------------------------------------------------------

#[test]
fn signing_key_not_returned_by_api() {
    let provider = make_provider(vec![], vec![]);
    let redacted = provider.settings_redacted();
    let serialized = serde_json::to_string(&redacted).expect("serialize redacted");

    assert!(redacted.signing_key.is_empty());
    assert!(!serialized.contains("signingKey"));
    assert!(!serialized.contains("BEGIN PRIVATE KEY"));
    assert!(!serialized.contains(CLIENT_SECRET));
    assert_eq!(redacted.clients[0].secret, SECRET_MASK);
    assert!(redacted.clients[1].secret.is_empty());
}

// ---------------------------------------------------------------------------
// 2. Routing, issuer without site, site access control precedence
// ---------------------------------------------------------------------------

#[test]
fn issuer_domain_needs_no_site() {
    let provider = make_provider(vec![], vec![]);
    let now = base_time();

    // Discovery and JWKS work directly on issuer host with no site configured.
    let disc = provider
        .handle(&https_req("GET", DISCOVERY_PATH, "", vec![], b"", now))
        .expect("discovery handled");
    assert_eq!(disc.status, 200);
    assert_eq!(disc.json().unwrap()["issuer"], ISSUER);

    let jwks = provider
        .handle(&https_req("GET", JWKS_PATH, "", vec![], b"", now))
        .expect("jwks handled");
    assert_eq!(jwks.status, 200);
    let keys = jwks.json().unwrap()["keys"].as_array().unwrap().clone();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0]["alg"], "RS256");

    // Non-OIDC paths on issuer domain are NOT intercepted.
    assert!(
        provider
            .handle(&https_req("GET", "/", "", vec![], b"", now))
            .is_none()
    );
    assert!(
        provider
            .handle(&https_req("GET", "/blog", "", vec![], b"", now))
            .is_none()
    );

    // Requests to other hosts are NOT intercepted.
    let mut other_host = https_req("GET", DISCOVERY_PATH, "", vec![], b"", now);
    other_host.host = "other.example.com";
    assert!(provider.handle(&other_host).is_none());

    // Disabling OIDC stops serving protocol paths while preserving clients & signing key.
    let mut disabled = base_settings();
    disabled.enable = false;
    provider
        .update_state(disabled, vec![], vec![], now)
        .expect("disable");
    assert!(
        provider
            .handle(&https_req("GET", DISCOVERY_PATH, "", vec![], b"", now))
            .is_none()
    );
    assert_eq!(provider.settings_redacted().clients.len(), 2);
}

#[test]
fn issuer_with_site_runs_site_access_control_first() {
    let provider = make_provider(vec![], vec![]);
    let now = base_time();
    let blocked_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99));
    let allowed_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5));

    let decision = AccessDecision {
        deny_entries: vec!["blocked-feed".to_owned()],
        ..AccessDecision::default()
    };
    let contains = |key: &str, ip: IpAddr| key == "blocked-feed" && ip == blocked_ip;
    let country = |_ip: IpAddr| None;

    // Blocked IP is stopped by site access control BEFORE reaching OIDC discovery.
    let mut blocked_req = https_req("GET", DISCOVERY_PATH, "", vec![], b"", now);
    blocked_req.peer_ip = blocked_ip;
    let resp = provider
        .handle_with_site_access(&blocked_req, || {
            access::decide(
                blocked_ip,
                false,
                &decision,
                &[],
                DISCOVERY_PATH,
                true,
                &country,
                &contains,
            )
        })
        .expect("handled with denial");
    assert_eq!(resp.status, 403);
    assert!(resp.body_str().contains("DenyList"));

    // Allowed IP passes site access control and reaches OIDC discovery.
    let mut ok_req = https_req("GET", DISCOVERY_PATH, "", vec![], b"", now);
    ok_req.peer_ip = allowed_ip;
    let resp = provider
        .handle_with_site_access(&ok_req, || {
            access::decide(
                allowed_ip,
                false,
                &decision,
                &[],
                DISCOVERY_PATH,
                true,
                &country,
                &contains,
            )
        })
        .expect("handled");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.json().unwrap()["issuer"], ISSUER);

    // Non-OIDC path returns None without running OIDC.
    let mut normal = https_req("GET", "/app", "", vec![], b"", now);
    normal.peer_ip = blocked_ip;
    assert!(
        provider
            .handle_with_site_access(&normal, || Err(DenyReason::Ban))
            .is_none()
    );
}

// ---------------------------------------------------------------------------
// 3. HTTPS enforcement & X-Forwarded-Proto trust boundaries
// ---------------------------------------------------------------------------

#[test]
fn https_issuer_redirects_get_and_rejects_other_methods() {
    let provider = make_provider(vec![], vec![]);
    let now = base_time();

    // Plain HTTP GET -> 302 redirect to HTTPS preserving query.
    let get_req = OidcRequest {
        method: "GET",
        host: ISSUER_HOST,
        path: AUTHORIZE_PATH,
        query: "client_id=app&response_type=code",
        headers: vec![],
        body: b"",
        is_tls: false,
        peer_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
        from_trusted_proxy: false,
        now,
    };
    let resp = provider.handle(&get_req).expect("handled");
    assert_eq!(resp.status, 302);
    assert_eq!(
        resp.header("location"),
        Some("https://auth.example.com/__gately_oidc/authorize?client_id=app&response_type=code")
    );

    // Plain HTTP POST -> rejected (403) so credentials/tokens are never accepted over plaintext.
    let post_req = OidcRequest {
        method: "POST",
        host: ISSUER_HOST,
        path: TOKEN_PATH,
        query: "",
        headers: vec![],
        body: b"grant_type=authorization_code",
        is_tls: false,
        peer_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
        from_trusted_proxy: false,
        now,
    };
    let resp = provider.handle(&post_req).expect("handled");
    assert_eq!(resp.status, 403);
}

#[test]
fn forwarded_proto_trusted_only_from_local_or_trusted_proxy() {
    let provider = make_provider(vec![], vec![]);
    let now = base_time();

    let cases = [
        (IpAddr::V4(Ipv4Addr::LOCALHOST), false, 200),
        (IpAddr::V6(Ipv6Addr::LOCALHOST), false, 200),
        (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), false, 200),
        (IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)), false, 200),
        (IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)), true, 200),
        // Public IP without trusted proxy cannot spoof X-Forwarded-Proto: https!
        (IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)), false, 302),
    ];

    for (peer_ip, from_trusted_proxy, expected_status) in cases {
        let req = OidcRequest {
            method: "GET",
            host: ISSUER_HOST,
            path: DISCOVERY_PATH,
            query: "",
            headers: vec![("X-Forwarded-Proto", "https")],
            body: b"",
            is_tls: false,
            peer_ip,
            from_trusted_proxy,
            now,
        };
        let resp = provider.handle(&req).expect("handled");
        assert_eq!(
            resp.status, expected_status,
            "peer={peer_ip}, trusted_proxy={from_trusted_proxy}"
        );
    }
}

// ---------------------------------------------------------------------------
// 4. Authorize validation: client, redirect_uri, response_type, PKCE, prompt, max_age
// ---------------------------------------------------------------------------

#[test]
fn authorize_rejects_unknown_client_and_mismatched_redirect() {
    let provider = make_provider(vec![], vec![]);
    let now = base_time();

    // Unknown client -> 400 HTML error page, no redirect.
    let unknown = provider
        .handle(&https_req(
            "GET",
            AUTHORIZE_PATH,
            "client_id=ghost&redirect_uri=https://evil.test/cb&response_type=code&scope=openid",
            vec![],
            b"",
            now,
        ))
        .expect("handled");
    assert_eq!(unknown.status, 400);
    assert!(unknown.header("location").is_none());

    // Mismatched redirect_uri -> 400 HTML error page showing the actual URI (escaped).
    let wrong_uri = "https://app.example.com/oidc/callback?extra=1&x=<script>";
    let q = format!(
        "client_id=app&redirect_uri={}&response_type=code&scope=openid",
        url_enc(wrong_uri)
    );
    let mismatch = provider
        .handle(&https_req("GET", AUTHORIZE_PATH, &q, vec![], b"", now))
        .expect("handled");
    assert_eq!(mismatch.status, 400);
    assert!(mismatch.header("location").is_none());
    let body = mismatch.body_str();
    assert!(body.contains("https://app.example.com/oidc/callback?extra=1&amp;x=&lt;script&gt;"));
    assert!(!body.contains("<script>"));
}

#[test]
fn authorize_requires_code_response_type() {
    let provider = make_provider(vec![], vec![]);
    let now = base_time();

    let q = format!(
        "client_id=app&redirect_uri={}&response_type=token&scope=openid&state=s99",
        url_enc(CLIENT_REDIRECT)
    );
    let resp = provider
        .handle(&https_req("GET", AUTHORIZE_PATH, &q, vec![], b"", now))
        .expect("handled");
    assert_eq!(resp.status, 302);
    let loc = resp.header("location").unwrap();
    assert!(loc.starts_with(CLIENT_REDIRECT));
    assert_eq!(
        query_param(loc, "error").as_deref(),
        Some("unsupported_response_type")
    );
    assert_eq!(query_param(loc, "state").as_deref(), Some("s99"));

    // response_mode=fragment also rejected.
    let q2 = format!(
        "client_id=app&redirect_uri={}&response_type=code&response_mode=fragment&scope=openid",
        url_enc(CLIENT_REDIRECT)
    );
    let resp2 = provider
        .handle(&https_req("GET", AUTHORIZE_PATH, &q2, vec![], b"", now))
        .expect("handled");
    assert_eq!(resp2.status, 302);
    assert_eq!(
        query_param(resp2.header("location").unwrap(), "error").as_deref(),
        Some("invalid_request")
    );
}

#[test]
fn authorize_pkce_s256_only() {
    let alice = make_user("alice", "pw", "alice@example.com", "Alice", &["devs"]);
    let provider = make_provider(vec![alice.clone()], vec![]);
    let now = base_time();
    let cookie = issue_oidc_cookie(&alice, now);

    // `plain` method rejected.
    let q_plain = format!(
        "client_id=app&redirect_uri={}&response_type=code&scope=openid&code_challenge={}&code_challenge_method=plain",
        url_enc(CLIENT_REDIRECT),
        url_enc(VERIFIER),
    );
    let resp = provider
        .handle(&https_req(
            "GET",
            AUTHORIZE_PATH,
            &q_plain,
            vec![("Cookie", &cookie)],
            b"",
            now,
        ))
        .expect("handled");
    assert_eq!(resp.status, 302);
    assert_eq!(
        query_param(resp.header("location").unwrap(), "error").as_deref(),
        Some("invalid_request")
    );

    // Public client without PKCE rejected.
    let q_pub_no_pkce = format!(
        "client_id=spa&redirect_uri={}&response_type=code&scope=openid",
        url_enc(PUBLIC_REDIRECT),
    );
    let resp = provider
        .handle(&https_req(
            "GET",
            AUTHORIZE_PATH,
            &q_pub_no_pkce,
            vec![("Cookie", &cookie)],
            b"",
            now,
        ))
        .expect("handled");
    assert_eq!(resp.status, 302);
    assert_eq!(
        query_param(resp.header("location").unwrap(), "error").as_deref(),
        Some("invalid_request")
    );

    // Public client WITH S256 succeeds & verifies at token endpoint.
    let challenge = compute_pkce_s256(VERIFIER);
    let code = authorize_code(
        &provider,
        &alice,
        "spa",
        PUBLIC_REDIRECT,
        "openid profile",
        Some("n1"),
        Some(&challenge),
        now,
    );
    let form = format!(
        "grant_type=authorization_code&client_id=spa&code={}&redirect_uri={}&code_verifier={}",
        url_enc(&code),
        url_enc(PUBLIC_REDIRECT),
        url_enc(VERIFIER),
    );
    let tok = provider
        .handle(&https_req(
            "POST",
            TOKEN_PATH,
            "",
            vec![("Content-Type", "application/x-www-form-urlencoded")],
            form.as_bytes(),
            now,
        ))
        .expect("handled");
    assert_eq!(tok.status, 200);
    let body = tok.json().unwrap();
    assert!(body["id_token"].is_string());
    assert!(body["access_token"].is_string());
    assert!(body.get("refresh_token").is_none());
}

#[test]
fn authorize_prompt_none_without_login_returns_login_required() {
    let mut settings = base_settings();
    settings.clients[0].allow = vec!["bob".to_owned()];
    let alice = make_user("alice", "pw", "", "Alice", &[]);
    let provider =
        OidcProvider::new(settings, AUTH_SECRET.to_vec(), vec![alice.clone()], vec![]).unwrap();
    let now = base_time();

    // Unauthenticated + prompt=none -> login_required (never shows login page).
    let q = format!(
        "client_id=app&redirect_uri={}&response_type=code&scope=openid&prompt=none&state=st-none",
        url_enc(CLIENT_REDIRECT)
    );
    let resp = provider
        .handle(&https_req("GET", AUTHORIZE_PATH, &q, vec![], b"", now))
        .expect("handled");
    assert_eq!(resp.status, 302);
    let loc = resp.header("location").unwrap();
    assert!(loc.starts_with(CLIENT_REDIRECT));
    assert_eq!(query_param(loc, "error").as_deref(), Some("login_required"));
    assert_eq!(query_param(loc, "state").as_deref(), Some("st-none"));

    // Authenticated but disallowed by `client.allow` + prompt=none -> access_denied.
    let cookie = issue_oidc_cookie(&alice, now);
    let resp2 = provider
        .handle(&https_req(
            "GET",
            AUTHORIZE_PATH,
            &q,
            vec![("Cookie", &cookie)],
            b"",
            now,
        ))
        .expect("handled");
    assert_eq!(resp2.status, 302);
    assert_eq!(
        query_param(resp2.header("location").unwrap(), "error").as_deref(),
        Some("access_denied")
    );
}

#[test]
fn authorize_prompt_login_forces_reauth_and_rejects_tampered_marker() {
    let alice = make_user("alice", "pw-secret", "a@example.com", "Alice", &[]);
    let provider = make_provider(vec![alice.clone()], vec![]);
    let t0 = base_time();
    let t1 = t0 + Duration::from_secs(120);
    let old_cookie = issue_oidc_cookie(&alice, t0);

    // 1. Existing session + prompt=login -> redirects to login page with reauth=1.
    let q = format!(
        "client_id=app&redirect_uri={}&response_type=code&scope=openid&prompt=login&state=s1",
        url_enc(CLIENT_REDIRECT)
    );
    let resp = provider
        .handle(&https_req(
            "GET",
            AUTHORIZE_PATH,
            &q,
            vec![("Cookie", &old_cookie)],
            b"",
            t1,
        ))
        .expect("handled");
    assert_eq!(resp.status, 302);
    let login_loc = resp.header("location").unwrap();
    assert!(login_loc.starts_with(LOGIN_PATH));
    assert_eq!(query_param(login_loc, "reauth").as_deref(), Some("1"));

    // 2. Forged/tampered gately_reauth marker is rejected (still redirects to login).
    let forged_q = format!("{q}&gately_reauth=Zm9yZ2Vk.deadbeef");
    let forged = provider
        .handle(&https_req(
            "GET",
            AUTHORIZE_PATH,
            &forged_q,
            vec![("Cookie", &old_cookie)],
            b"",
            t1,
        ))
        .expect("handled");
    assert_eq!(forged.status, 302);
    assert!(forged.header("location").unwrap().starts_with(LOGIN_PATH));

    // 3. Expired (>30 min) real gately_reauth marker is rejected.
    let expired_marker =
        sign_reauth_token(AUTH_SECRET, &alice.id, "app", 1_750_000_000, 1_750_000_000);
    let after_31m = t0 + Duration::from_secs(REAUTH_TTL_SECS + 60);
    let expired_q = format!("{q}&gately_reauth={}", url_enc(&expired_marker));
    let expired_resp = provider
        .handle(&https_req(
            "GET",
            AUTHORIZE_PATH,
            &expired_q,
            vec![("Cookie", &old_cookie)],
            b"",
            after_31m,
        ))
        .expect("handled");
    assert_eq!(expired_resp.status, 302);
    assert!(
        expired_resp
            .header("location")
            .unwrap()
            .starts_with(LOGIN_PATH)
    );

    // 4. Completing login POST mints a fresh cookie + signed gately_reauth on `next`.
    let next = query_param(login_loc, "next").expect("next url");
    let login_form = format!(
        "username=alice&password=pw-secret&client_id=app&reauth=1&next={}",
        url_enc(&next)
    );
    let post = provider
        .handle(&https_req(
            "POST",
            LOGIN_PATH,
            "",
            vec![
                ("Origin", ISSUER),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            login_form.as_bytes(),
            t1,
        ))
        .expect("login post");
    assert_eq!(post.status, 302);
    let new_cookie = extract_cookie_pair(&post, OIDC_SESSION_COOKIE).expect("fresh cookie");
    let next_with_reauth = post.header("location").unwrap();
    assert!(next_with_reauth.contains("gately_reauth="));

    // 5. Following `next_with_reauth` with the fresh cookie succeeds and issues code!
    let (_, next_query) = next_with_reauth.split_once('?').unwrap();
    let final_auth = provider
        .handle(&https_req(
            "GET",
            AUTHORIZE_PATH,
            next_query,
            vec![("Cookie", &new_cookie)],
            b"",
            t1,
        ))
        .expect("authorize after reauth");
    assert_eq!(final_auth.status, 302);
    let cb = final_auth.header("location").unwrap();
    assert!(cb.starts_with(CLIENT_REDIRECT));
    assert!(query_param(cb, "code").is_some());

    // 6. `max_age=60` with an older session (120s old) forces re-login too.
    let max_age_q = format!(
        "client_id=app&redirect_uri={}&response_type=code&scope=openid&max_age=60",
        url_enc(CLIENT_REDIRECT)
    );
    let stale = provider
        .handle(&https_req(
            "GET",
            AUTHORIZE_PATH,
            &max_age_q,
            vec![("Cookie", &old_cookie)],
            b"",
            t1,
        ))
        .expect("handled");
    assert_eq!(stale.status, 302);
    assert!(stale.header("location").unwrap().starts_with(LOGIN_PATH));
}

// ---------------------------------------------------------------------------
// 5. Code lifetime, single-use, binding, client auth, token claims, refresh
// ---------------------------------------------------------------------------

#[test]
fn code_single_use_and_expires_in_2min() {
    let alice = make_user("alice", "pw", "alice@example.com", "Alice", &[]);
    let provider = make_provider(vec![alice.clone()], vec![]);
    let now = base_time();

    // Single-use: second exchange rejected.
    let code1 = authorize_code(
        &provider,
        &alice,
        "app",
        CLIENT_REDIRECT,
        "openid",
        None,
        None,
        now,
    );
    let first = exchange_code_basic(
        &provider,
        "app",
        CLIENT_SECRET,
        &code1,
        CLIENT_REDIRECT,
        None,
        now,
    );
    assert_eq!(first.status, 200);
    let replay = exchange_code_basic(
        &provider,
        "app",
        CLIENT_SECRET,
        &code1,
        CLIENT_REDIRECT,
        None,
        now,
    );
    assert_eq!(replay.status, 400);
    assert_eq!(replay.json().unwrap()["error"], "invalid_grant");

    // 2-minute TTL: rejected at t + 120s.
    let code2 = authorize_code(
        &provider,
        &alice,
        "app",
        CLIENT_REDIRECT,
        "openid",
        None,
        None,
        now,
    );
    let expired = exchange_code_basic(
        &provider,
        "app",
        CLIENT_SECRET,
        &code2,
        CLIENT_REDIRECT,
        None,
        now + Duration::from_secs(CODE_TTL_SECS),
    );
    assert_eq!(expired.status, 400);
    assert_eq!(expired.json().unwrap()["error"], "invalid_grant");
}

#[test]
fn code_bound_to_client_redirect_and_pkce() {
    let mut settings = base_settings();
    settings.clients.push(OidcClient {
        id: "app2".to_owned(),
        name: "App 2".to_owned(),
        secret: bcrypt::hash(CLIENT_SECRET, 4).unwrap(),
        public: false,
        rotate_refresh_tokens: false,
        redirect_uris: vec![CLIENT_REDIRECT.to_owned()],
        allow: vec![],
        remark: String::new(),
    });
    let alice = make_user("alice", "pw", "", "Alice", &[]);
    let provider =
        OidcProvider::new(settings, AUTH_SECRET.to_vec(), vec![alice.clone()], vec![]).unwrap();
    let now = base_time();
    let challenge = compute_pkce_s256(VERIFIER);

    // Wrong client_id -> invalid_grant.
    let code_client = authorize_code(
        &provider,
        &alice,
        "app",
        CLIENT_REDIRECT,
        "openid",
        None,
        None,
        now,
    );
    let wrong_client = exchange_code_basic(
        &provider,
        "app2",
        CLIENT_SECRET,
        &code_client,
        CLIENT_REDIRECT,
        None,
        now,
    );
    assert_eq!(wrong_client.status, 400);
    assert_eq!(wrong_client.json().unwrap()["error"], "invalid_grant");

    // Wrong redirect_uri -> invalid_grant.
    let code_redir = authorize_code(
        &provider,
        &alice,
        "app",
        CLIENT_REDIRECT,
        "openid",
        None,
        None,
        now,
    );
    let wrong_redir = exchange_code_basic(
        &provider,
        "app",
        CLIENT_SECRET,
        &code_redir,
        "https://app.example.com/other",
        None,
        now,
    );
    assert_eq!(wrong_redir.status, 400);
    assert_eq!(wrong_redir.json().unwrap()["error"], "invalid_grant");

    // Wrong PKCE verifier -> invalid_grant.
    let code_pkce = authorize_code(
        &provider,
        &alice,
        "app",
        CLIENT_REDIRECT,
        "openid",
        None,
        Some(&challenge),
        now,
    );
    let wrong_verifier = exchange_code_basic(
        &provider,
        "app",
        CLIENT_SECRET,
        &code_pkce,
        CLIENT_REDIRECT,
        Some("wrong-verifier-that-is-at-least-43-characters-long-xxxx"),
        now,
    );
    assert_eq!(wrong_verifier.status, 400);
    assert_eq!(wrong_verifier.json().unwrap()["error"], "invalid_grant");
}

#[test]
fn token_client_auth_basic_post_public_and_body_limit() {
    let alice = make_user("alice", "pw", "", "Alice", &[]);
    let provider = make_provider(vec![alice.clone()], vec![]);
    let now = base_time();

    // 1. Wrong secret (Basic) -> 401 invalid_client.
    let code = authorize_code(
        &provider,
        &alice,
        "app",
        CLIENT_REDIRECT,
        "openid",
        None,
        None,
        now,
    );
    let bad_basic = exchange_code_basic(
        &provider,
        "app",
        "wrong-secret-0123456",
        &code,
        CLIENT_REDIRECT,
        None,
        now,
    );
    assert_eq!(bad_basic.status, 401);
    assert_eq!(bad_basic.json().unwrap()["error"], "invalid_client");

    // 2. client_secret_post works.
    let form = format!(
        "grant_type=authorization_code&client_id=app&client_secret={}&code={}&redirect_uri={}",
        url_enc(CLIENT_SECRET),
        url_enc(&code),
        url_enc(CLIENT_REDIRECT),
    );
    let ok_post = provider
        .handle(&https_req(
            "POST",
            TOKEN_PATH,
            "",
            vec![("Content-Type", "application/x-www-form-urlencoded")],
            form.as_bytes(),
            now,
        ))
        .expect("handled");
    assert_eq!(ok_post.status, 200);

    // 3. Using BOTH Basic and form client_secret -> 400 invalid_request.
    let both_auth = basic_auth_header("app", CLIENT_SECRET);
    let both = provider
        .handle(&https_req(
            "POST",
            TOKEN_PATH,
            "",
            vec![
                ("Authorization", &both_auth),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            form.as_bytes(),
            now,
        ))
        .expect("handled");
    assert_eq!(both.status, 400);
    assert_eq!(both.json().unwrap()["error"], "invalid_request");

    // 4. Form body > 64 KiB rejected with 413 invalid_request.
    let huge = vec![b'a'; MAX_FORM_BYTES + 1];
    let too_big = provider
        .handle(&https_req(
            "POST",
            TOKEN_PATH,
            "",
            vec![("Content-Type", "application/x-www-form-urlencoded")],
            &huge,
            now,
        ))
        .expect("handled");
    assert_eq!(too_big.status, 413);
    assert_eq!(too_big.json().unwrap()["error"], "invalid_request");
}

#[test]
fn token_issues_id_and_access_tokens_with_claims_and_at_hash() {
    let alice = make_user(
        "alice",
        "pw",
        "alice@example.com",
        "Alice Wonderland",
        &["devs", "ops"],
    );
    let bob_no_email = make_user("bob", "pw", "", "", &[]);
    let provider = make_provider(vec![alice.clone(), bob_no_email.clone()], vec![]);
    let now = base_time();
    let now_secs = 1_750_000_000i64;

    // Request with unknown extra scope `custom_ignored` and `openid` NOT first -> `openid` kept first, unknown ignored.
    let code = authorize_code(
        &provider,
        &alice,
        "app",
        CLIENT_REDIRECT,
        "profile email groups custom_ignored openid",
        Some("nonce-xyz"),
        None,
        now,
    );
    let resp = exchange_code_basic(
        &provider,
        "app",
        CLIENT_SECRET,
        &code,
        CLIENT_REDIRECT,
        None,
        now,
    );
    assert_eq!(resp.status, 200);
    let json = resp.json().unwrap();
    assert_eq!(json["token_type"], "Bearer");
    assert_eq!(json["expires_in"], 3600);
    assert_eq!(json["scope"], "openid profile email groups");
    assert!(json.get("refresh_token").is_none());

    let access_token = json["access_token"].as_str().unwrap();
    let id_token = json["id_token"].as_str().unwrap();

    let key = provider.key_pair().unwrap();
    let id_claims = verify_rs256(&key, id_token, now_secs, true).expect("verify ID token");
    assert_eq!(id_claims.iss, ISSUER);
    assert_eq!(id_claims.sub, alice.id);
    assert_eq!(id_claims.aud, "app");
    assert_eq!(id_claims.azp, "app");
    assert_eq!(id_claims.iat, now_secs);
    assert_eq!(id_claims.exp, now_secs + 3600);
    assert_eq!(id_claims.auth_time, Some(now_secs));
    assert_eq!(id_claims.nonce.as_deref(), Some("nonce-xyz"));
    assert_eq!(
        id_claims.at_hash.as_deref(),
        Some(compute_at_hash(access_token).as_str())
    );
    assert_eq!(id_claims.name.as_deref(), Some("Alice Wonderland"));
    assert_eq!(id_claims.preferred_username.as_deref(), Some("alice"));
    assert_eq!(id_claims.nickname.as_deref(), Some("alice"));
    assert_eq!(id_claims.email.as_deref(), Some("alice@example.com"));
    assert_eq!(id_claims.email_verified, Some(true));
    assert_eq!(
        id_claims.groups,
        Some(vec!["devs".to_owned(), "ops".to_owned()])
    );

    // User without email & display_name: `email`/`email_verified` omitted; `name` falls back to username.
    let code_bob = authorize_code(
        &provider,
        &bob_no_email,
        "app",
        CLIENT_REDIRECT,
        "openid profile email",
        None,
        None,
        now,
    );
    let resp_bob = exchange_code_basic(
        &provider,
        "app",
        CLIENT_SECRET,
        &code_bob,
        CLIENT_REDIRECT,
        None,
        now,
    );
    let bob_id = verify_rs256(
        &key,
        resp_bob.json().unwrap()["id_token"].as_str().unwrap(),
        now_secs,
        true,
    )
    .unwrap();
    assert_eq!(bob_id.name.as_deref(), Some("bob"));
    assert!(bob_id.email.is_none());
    assert!(bob_id.email_verified.is_none());
}

#[test]
fn token_offline_access_only_for_confidential_and_refresh_non_rotating_scope_narrowing() {
    let alice = make_user("alice", "pw", "alice@example.com", "Alice", &["devs"]);
    let provider = make_provider(vec![alice.clone()], vec![]);
    let now = base_time();
    let challenge = compute_pkce_s256(VERIFIER);

    // 1. Public client requesting `offline_access` does NOT get a refresh token.
    let pub_code = authorize_code(
        &provider,
        &alice,
        "spa",
        PUBLIC_REDIRECT,
        "openid offline_access",
        None,
        Some(&challenge),
        now,
    );
    let pub_form = format!(
        "grant_type=authorization_code&client_id=spa&code={}&redirect_uri={}&code_verifier={}",
        url_enc(&pub_code),
        url_enc(PUBLIC_REDIRECT),
        url_enc(VERIFIER),
    );
    let pub_tok = provider
        .handle(&https_req(
            "POST",
            TOKEN_PATH,
            "",
            vec![("Content-Type", "application/x-www-form-urlencoded")],
            pub_form.as_bytes(),
            now,
        ))
        .unwrap();
    assert_eq!(pub_tok.status, 200);
    assert!(pub_tok.json().unwrap().get("refresh_token").is_none());

    // 2. Confidential client requesting `offline_access` gets a 30-day non-rotating refresh token.
    let code = authorize_code(
        &provider,
        &alice,
        "app",
        CLIENT_REDIRECT,
        "openid profile email offline_access",
        None,
        None,
        now,
    );
    let tok = exchange_code_basic(
        &provider,
        "app",
        CLIENT_SECRET,
        &code,
        CLIENT_REDIRECT,
        None,
        now,
    );
    assert_eq!(tok.status, 200);
    let rt = tok.json().unwrap()["refresh_token"]
        .as_str()
        .expect("refresh_token")
        .to_owned();

    // 3. Refresh at day 29 with shrunk scope (`openid profile`) succeeds and returns SAME refresh_token.
    let day29 = now + Duration::from_secs(29 * 86400);
    let auth = basic_auth_header("app", CLIENT_SECRET);
    let shrink_form = format!(
        "grant_type=refresh_token&refresh_token={}&scope={}",
        url_enc(&rt),
        url_enc("openid profile"),
    );
    let refreshed = provider
        .handle(&https_req(
            "POST",
            TOKEN_PATH,
            "",
            vec![
                ("Authorization", &auth),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            shrink_form.as_bytes(),
            day29,
        ))
        .unwrap();
    assert_eq!(refreshed.status, 200);
    let ref_json = refreshed.json().unwrap();
    assert_eq!(
        ref_json["refresh_token"], rt,
        "refresh token must not rotate"
    );
    assert_eq!(ref_json["scope"], "openid profile");

    // 4. Refresh attempting to EXPAND scope (add `groups`) is rejected with `invalid_scope`.
    let expand_form = format!(
        "grant_type=refresh_token&refresh_token={}&scope={}",
        url_enc(&rt),
        url_enc("openid profile groups"),
    );
    let expanded = provider
        .handle(&https_req(
            "POST",
            TOKEN_PATH,
            "",
            vec![
                ("Authorization", &auth),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            expand_form.as_bytes(),
            day29,
        ))
        .unwrap();
    assert_eq!(expanded.status, 400);
    assert_eq!(expanded.json().unwrap()["error"], "invalid_scope");

    // 5. Fixed 30-day expiry (non-sliding): fails at t + 30 days even though refreshed on day 29!
    let day30 = now + Duration::from_secs(REFRESH_TOKEN_TTL_SECS);
    let plain_refresh = format!("grant_type=refresh_token&refresh_token={}", url_enc(&rt));
    let expired = provider
        .handle(&https_req(
            "POST",
            TOKEN_PATH,
            "",
            vec![
                ("Authorization", &auth),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            plain_refresh.as_bytes(),
            day30,
        ))
        .unwrap();
    assert_eq!(expired.status, 400);
    assert_eq!(expired.json().unwrap()["error"], "invalid_grant");
}

// ---------------------------------------------------------------------------
// 6. Immediate revocation triggers & UserInfo live updates
// ---------------------------------------------------------------------------

fn issue_full_set(
    provider: &OidcProvider,
    user: &AuthUser,
    now: SystemTime,
) -> (String, String, String) {
    let code_exchange = authorize_code(
        provider,
        user,
        "app",
        CLIENT_REDIRECT,
        "openid profile email groups offline_access",
        None,
        None,
        now,
    );
    let tok = exchange_code_basic(
        provider,
        "app",
        CLIENT_SECRET,
        &code_exchange,
        CLIENT_REDIRECT,
        None,
        now,
    )
    .json()
    .unwrap();
    let access = tok["access_token"].as_str().unwrap().to_owned();
    let refresh = tok["refresh_token"].as_str().unwrap().to_owned();
    // Also issue an unredeemed authorization code.
    let pending_code = authorize_code(
        provider,
        user,
        "app",
        CLIENT_REDIRECT,
        "openid",
        None,
        None,
        now,
    );
    (pending_code, refresh, access)
}

fn assert_all_revoked(
    provider: &OidcProvider,
    pending_code: &str,
    refresh_token: &str,
    access_token: &str,
    now: SystemTime,
) {
    // Unredeemed code rejected.
    let code_resp = exchange_code_basic(
        provider,
        "app",
        CLIENT_SECRET,
        pending_code,
        CLIENT_REDIRECT,
        None,
        now,
    );
    assert_ne!(code_resp.status, 200, "pending auth code must be revoked");

    // Refresh token rejected.
    let auth = basic_auth_header("app", CLIENT_SECRET);
    let rt_form = format!(
        "grant_type=refresh_token&refresh_token={}",
        url_enc(refresh_token)
    );
    let rt_resp = provider
        .handle(&https_req(
            "POST",
            TOKEN_PATH,
            "",
            vec![
                ("Authorization", &auth),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            rt_form.as_bytes(),
            now,
        ))
        .unwrap();
    assert_ne!(rt_resp.status, 200, "refresh token must be revoked");

    // Access token rejected at /userinfo.
    let bearer = format!("Bearer {access_token}");
    let ui_resp = provider
        .handle(&https_req(
            "GET",
            USERINFO_PATH,
            "",
            vec![("Authorization", &bearer)],
            b"",
            now,
        ))
        .unwrap();
    assert_eq!(
        ui_resp.status, 401,
        "access token must be revoked immediately"
    );
}

#[test]
fn revoked_by_password_totp_rename_delete_and_sub_stability() {
    let now = base_time();
    let settings = base_settings();

    // A. Password change.
    let alice = make_user("alice", "pw1", "a@example.com", "Alice", &["devs"]);
    let provider = OidcProvider::new(
        settings.clone(),
        AUTH_SECRET.to_vec(),
        vec![alice.clone()],
        vec![],
    )
    .unwrap();
    let (code, rt, at) = issue_full_set(&provider, &alice, now);
    let mut alice_pw2 = alice.clone();
    alice_pw2.password = bcrypt::hash("pw2", 4).unwrap();
    provider
        .update_state(settings.clone(), vec![alice_pw2], vec![], now)
        .unwrap();
    assert_all_revoked(&provider, &code, &rt, &at, now);

    // B. TOTP change.
    let alice = make_user("alice", "pw1", "a@example.com", "Alice", &["devs"]);
    let provider = OidcProvider::new(
        settings.clone(),
        AUTH_SECRET.to_vec(),
        vec![alice.clone()],
        vec![],
    )
    .unwrap();
    let (code, rt, at) = issue_full_set(&provider, &alice, now);
    let mut alice_totp = alice.clone();
    alice_totp.totp_secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".to_owned();
    provider
        .update_state(settings.clone(), vec![alice_totp], vec![], now)
        .unwrap();
    assert_all_revoked(&provider, &code, &rt, &at, now);

    // C. Username rename (revokes old tokens; new login preserves immutable `sub`!).
    let alice = make_user("alice", "pw1", "a@example.com", "Alice", &["devs"]);
    let orig_sub = alice.id.clone();
    let provider = OidcProvider::new(
        settings.clone(),
        AUTH_SECRET.to_vec(),
        vec![alice.clone()],
        vec![],
    )
    .unwrap();
    let (code, rt, at) = issue_full_set(&provider, &alice, now);
    let mut alice_renamed = alice.clone();
    alice_renamed.name = "alicia".to_owned();
    provider
        .update_state(settings.clone(), vec![alice_renamed.clone()], vec![], now)
        .unwrap();
    assert_all_revoked(&provider, &code, &rt, &at, now);
    // Logging in again after rename preserves immutable `sub`!
    let new_code = authorize_code(
        &provider,
        &alice_renamed,
        "app",
        CLIENT_REDIRECT,
        "openid",
        None,
        None,
        now,
    );
    let new_tok = exchange_code_basic(
        &provider,
        "app",
        CLIENT_SECRET,
        &new_code,
        CLIENT_REDIRECT,
        None,
        now,
    )
    .json()
    .unwrap();
    let id_claims = verify_rs256(
        &provider.key_pair().unwrap(),
        new_tok["id_token"].as_str().unwrap(),
        1_750_000_000,
        true,
    )
    .unwrap();
    assert_eq!(id_claims.sub, orig_sub);

    // D. User delete & same-name recreate -> old tokens revoked and recreated user gets NEW `sub`.
    let alice = make_user("alice", "pw1", "a@example.com", "Alice", &["devs"]);
    let old_sub = alice.id.clone();
    let provider = OidcProvider::new(
        settings.clone(),
        AUTH_SECRET.to_vec(),
        vec![alice.clone()],
        vec![],
    )
    .unwrap();
    let (code, rt, at) = issue_full_set(&provider, &alice, now);
    provider
        .update_state(settings.clone(), vec![], vec![], now)
        .unwrap();
    assert_all_revoked(&provider, &code, &rt, &at, now);

    let recreated = make_user("alice", "pw1", "a@example.com", "Alice", &["devs"]);
    assert_ne!(
        recreated.id, old_sub,
        "recreated user must have a new immutable sub"
    );
}

#[test]
fn revoked_by_allow_list_removal_and_client_delete() {
    let now = base_time();

    // A. Removed directly from client.allow.
    let mut settings = base_settings();
    settings.clients[0].allow = vec!["alice".to_owned(), "bob".to_owned()];
    let alice = make_user("alice", "pw", "", "Alice", &["devs"]);
    let provider = OidcProvider::new(
        settings.clone(),
        AUTH_SECRET.to_vec(),
        vec![alice.clone()],
        vec![],
    )
    .unwrap();
    let (code, rt, at) = issue_full_set(&provider, &alice, now);
    let mut s_removed = settings.clone();
    s_removed.clients[0].allow = vec!["bob".to_owned()];
    provider
        .update_state(s_removed, vec![alice.clone()], vec![], now)
        .unwrap();
    assert_all_revoked(&provider, &code, &rt, &at, now);

    // B. Removed from allowed group (`group:devs`).
    let mut settings_grp = base_settings();
    settings_grp.clients[0].allow = vec!["group:devs".to_owned()];
    let provider = OidcProvider::new(
        settings_grp.clone(),
        AUTH_SECRET.to_vec(),
        vec![alice.clone()],
        vec![],
    )
    .unwrap();
    let (code, rt, at) = issue_full_set(&provider, &alice, now);
    let mut alice_no_grp = alice.clone();
    alice_no_grp.groups.clear();
    provider
        .update_state(settings_grp, vec![alice_no_grp], vec![], now)
        .unwrap();
    assert_all_revoked(&provider, &code, &rt, &at, now);

    // C. Client deleted.
    let settings_del = base_settings();
    let provider = OidcProvider::new(
        settings_del.clone(),
        AUTH_SECRET.to_vec(),
        vec![alice.clone()],
        vec![],
    )
    .unwrap();
    let (code, rt, at) = issue_full_set(&provider, &alice, now);
    let mut s_deleted = settings_del;
    s_deleted.clients.retain(|c| c.id != "app");
    provider
        .update_state(s_deleted, vec![alice], vec![], now)
        .unwrap();
    assert_all_revoked(&provider, &code, &rt, &at, now);
}

#[test]
fn userinfo_reflects_profile_changes_immediately_and_limits_by_scope() {
    let mut alice = make_user("alice", "pw", "old@example.com", "Old Name", &["devs"]);
    let settings = base_settings();
    let provider = OidcProvider::new(
        settings.clone(),
        AUTH_SECRET.to_vec(),
        vec![alice.clone()],
        vec![],
    )
    .unwrap();
    let now = base_time();

    // 1. Full scope token.
    let code_full = authorize_code(
        &provider,
        &alice,
        "app",
        CLIENT_REDIRECT,
        "openid profile email groups",
        None,
        None,
        now,
    );
    let tok_full = exchange_code_basic(
        &provider,
        "app",
        CLIENT_SECRET,
        &code_full,
        CLIENT_REDIRECT,
        None,
        now,
    )
    .json()
    .unwrap();
    let at_full = tok_full["access_token"].as_str().unwrap();
    let id_token = tok_full["id_token"].as_str().unwrap();

    // Passing an ID Token as Bearer to /userinfo must be rejected!
    let bad_ui = provider
        .handle(&https_req(
            "GET",
            USERINFO_PATH,
            "",
            vec![("Authorization", &format!("Bearer {id_token}"))],
            b"",
            now,
        ))
        .unwrap();
    assert_eq!(bad_ui.status, 401);

    // 2. Update email, display_name, and groups (no credential/name change) -> token stays valid
    //    and UserInfo immediately returns the updated profile!
    alice.email = "new@example.com".to_owned();
    alice.display_name = "New Name".to_owned();
    alice.groups = vec!["devs".to_owned(), "leads".to_owned()];
    provider
        .update_state(settings, vec![alice.clone()], vec![], now)
        .unwrap();

    let ui = provider
        .handle(&https_req(
            "GET",
            USERINFO_PATH,
            "",
            vec![("Authorization", &format!("Bearer {at_full}"))],
            b"",
            now,
        ))
        .unwrap();
    assert_eq!(ui.status, 200);
    let body = ui.json().unwrap();
    assert_eq!(body["sub"], alice.id);
    assert_eq!(body["name"], "New Name");
    assert_eq!(body["preferred_username"], "alice");
    assert_eq!(body["nickname"], "alice");
    assert_eq!(body["email"], "new@example.com");
    assert_eq!(body["email_verified"], true);
    assert_eq!(body["groups"], serde_json::json!(["devs", "leads"]));

    // 3. Minimal `openid`-only scope returns ONLY `sub` (no profile/email/groups).
    let code_min = authorize_code(
        &provider,
        &alice,
        "app",
        CLIENT_REDIRECT,
        "openid",
        None,
        None,
        now,
    );
    let at_min = exchange_code_basic(
        &provider,
        "app",
        CLIENT_SECRET,
        &code_min,
        CLIENT_REDIRECT,
        None,
        now,
    )
    .json()
    .unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let ui_min = provider
        .handle(&https_req(
            "GET",
            USERINFO_PATH,
            "",
            vec![("Authorization", &format!("Bearer {at_min}"))],
            b"",
            now,
        ))
        .unwrap();
    assert_eq!(ui_min.status, 200);
    let min_obj = ui_min.json().unwrap();
    assert_eq!(min_obj["sub"], alice.id);
    assert!(min_obj.get("name").is_none());
    assert!(min_obj.get("email").is_none());
    assert!(min_obj.get("groups").is_none());
}

// ---------------------------------------------------------------------------
// 7. Logout, SSO interop (both directions), TOTP, and CORS
// ---------------------------------------------------------------------------

#[test]
fn logout_validates_id_token_hint_and_post_redirect_uri() {
    let alice = make_user("alice", "pw", "", "Alice", &[]);
    let provider = make_provider(vec![alice.clone()], vec!["example.com".to_owned()]);
    let now = base_time();

    let code = authorize_code(
        &provider,
        &alice,
        "app",
        CLIENT_REDIRECT,
        "openid",
        None,
        None,
        now,
    );
    let id_token = exchange_code_basic(
        &provider,
        "app",
        CLIENT_SECRET,
        &code,
        CLIENT_REDIRECT,
        None,
        now,
    )
    .json()
    .unwrap()["id_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // 1. Expired ID token hint (after 2 hours) + same-origin post_logout_redirect_uri -> ALLOWED!
    let after_2h = now + Duration::from_secs(7200);
    let same_origin_target = "https://app.example.com/signed-out";
    let q_ok = format!(
        "id_token_hint={}&post_logout_redirect_uri={}&state=bye1",
        url_enc(&id_token),
        url_enc(same_origin_target),
    );
    let resp = provider
        .handle(&https_req("GET", LOGOUT_PATH, &q_ok, vec![], b"", after_2h))
        .unwrap();
    assert_eq!(resp.status, 302);
    let loc = resp.header("location").unwrap();
    assert!(loc.starts_with(same_origin_target));
    assert_eq!(query_param(loc, "state").as_deref(), Some("bye1"));
    // Both gately_oidc and gately_sso cookies are cleared.
    let cookies = resp.set_cookies();
    assert!(
        cookies
            .iter()
            .any(|c| c.starts_with("gately_oidc=;") && c.contains("Max-Age=0"))
    );
    assert!(
        cookies
            .iter()
            .any(|c| c.starts_with("gately_sso=;") && c.contains("Max-Age=0"))
    );

    // 2. Cross-origin post_logout_redirect_uri -> falls back to login page.
    let q_evil = format!(
        "id_token_hint={}&post_logout_redirect_uri={}",
        url_enc(&id_token),
        url_enc("https://evil.example.com/phish"),
    );
    let evil = provider
        .handle(&https_req(
            "GET",
            LOGOUT_PATH,
            &q_evil,
            vec![],
            b"",
            after_2h,
        ))
        .unwrap();
    assert_eq!(evil.status, 302);
    assert_eq!(evil.header("location"), Some(LOGIN_PATH));

    // 3. Mismatched client_id with id_token_hint -> falls back to login page.
    let q_mismatch = format!(
        "id_token_hint={}&client_id=spa&post_logout_redirect_uri={}",
        url_enc(&id_token),
        url_enc(PUBLIC_REDIRECT),
    );
    let mismatch = provider
        .handle(&https_req(
            "GET",
            LOGOUT_PATH,
            &q_mismatch,
            vec![],
            b"",
            after_2h,
        ))
        .unwrap();
    assert_eq!(mismatch.status, 302);
    assert_eq!(mismatch.header("location"), Some(LOGIN_PATH));

    // 4. Forged id_token_hint -> falls back to login page.
    let q_forged = format!(
        "id_token_hint=a.b.c&post_logout_redirect_uri={}",
        url_enc(CLIENT_REDIRECT),
    );
    let forged = provider
        .handle(&https_req(
            "GET",
            LOGOUT_PATH,
            &q_forged,
            vec![],
            b"",
            after_2h,
        ))
        .unwrap();
    assert_eq!(forged.status, 302);
    assert_eq!(forged.header("location"), Some(LOGIN_PATH));
}

#[test]
fn sso_domain_interop_with_sites_and_totp_login() {
    let totp_seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"; // RFC 6238 vector ("287082" at t=59)
    let mut alice = make_user("alice", "pw-alice", "alice@example.com", "Alice", &["devs"]);
    alice.totp_secret = totp_seed.to_owned();
    let bob = make_user("bob", "pw-bob", "bob@example.com", "Bob", &[]);

    let provider = make_provider(
        vec![alice.clone(), bob.clone()],
        vec!["example.com".to_owned()],
    );
    let now = ts(59);

    // Direction A: User logged into another site (`web.example.com`) via WP-24 `gately_sso` cookie.
    let bob_fp = cred_fingerprint(AUTH_SECRET, &bob);
    let sso_val = session::issue(
        AUTH_SECRET,
        &bob.name,
        "web.example.com",
        Scope::Sso("example.com".to_owned()),
        &bob_fp,
        now,
    );
    let sso_cookie = format!("{SSO_COOKIE}={sso_val}");
    let q = format!(
        "client_id=app&redirect_uri={}&response_type=code&scope=openid",
        url_enc(CLIENT_REDIRECT),
    );
    let auth = provider
        .handle(&https_req(
            "GET",
            AUTHORIZE_PATH,
            &q,
            vec![("Cookie", &sso_cookie)],
            b"",
            now,
        ))
        .unwrap();
    assert_eq!(auth.status, 302);
    assert!(
        auth.header("location")
            .unwrap()
            .starts_with(CLIENT_REDIRECT),
        "SSO cookie from sibling site must authorize OIDC without re-login"
    );

    // Direction B: TOTP user logs in via `/__gately_oidc/login` -> receives BOTH `gately_oidc`
    // AND `gately_sso` cookies, and the SSO cookie verifies on sibling site `docs.example.com`!
    // First, cross-origin CSRF POST is rejected.
    let csrf_resp = provider
        .handle(&https_req(
            "POST",
            LOGIN_PATH,
            "",
            vec![
                ("Origin", "https://evil.test"),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            b"username=alice&password=pw-alice&next=/",
            now,
        ))
        .unwrap();
    assert_eq!(csrf_resp.status, 403);

    // Step 1: password -> sets one-time TOTP cookie.
    let step1 = provider
        .handle(&https_req(
            "POST",
            LOGIN_PATH,
            "",
            vec![
                ("Origin", ISSUER),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            b"username=alice&password=pw-alice&next=/__gately_oidc/authorize",
            now,
        ))
        .unwrap();
    assert_eq!(step1.status, 200);
    let totp_cookie = extract_cookie_pair(&step1, OIDC_TOTP_COOKIE).expect("totp cookie");

    // Step 2: RFC 6238 code "287082" at t=59 -> sets both gately_oidc and gately_sso!
    let step2 = provider
        .handle(&https_req(
            "POST",
            LOGIN_PATH,
            "",
            vec![
                ("Origin", ISSUER),
                ("Cookie", &totp_cookie),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            b"username=alice&password=pw-alice&code=287082&next=/__gately_oidc/authorize",
            now,
        ))
        .unwrap();
    assert_eq!(step2.status, 302);
    let oidc_pair = extract_cookie_pair(&step2, OIDC_SESSION_COOKIE).expect("oidc cookie");
    let sso_pair = extract_cookie_pair(&step2, SSO_COOKIE).expect("sso cookie");
    let sso_raw = sso_pair.strip_prefix("gately_sso=").unwrap();
    let verified_on_sibling = session::verify(AUTH_SECRET, sso_raw, "docs.example.com", now)
        .expect("SSO cookie from OIDC login must verify on sibling site");
    assert_eq!(verified_on_sibling.u, "alice");

    // When both `gately_oidc` and `gately_sso` exist, the most recently authenticated one wins.
    let later = ts(120);
    let bob_newer_sso = format!(
        "{SSO_COOKIE}={}",
        session::issue(
            AUTH_SECRET,
            "bob",
            "web.example.com",
            Scope::Sso("example.com".to_owned()),
            &bob_fp,
            later,
        )
    );
    let both_cookies = format!("{oidc_pair}; {bob_newer_sso}");
    let resolved = provider
        .resolve_session(&https_req(
            "GET",
            AUTHORIZE_PATH,
            "",
            vec![("Cookie", &both_cookies)],
            b"",
            later,
        ))
        .expect("resolved");
    assert_eq!(resolved.user.name, "bob");
    assert!(resolved.from_sso);
}

#[test]
fn cors_for_discovery_jwks_token_and_userinfo() {
    let provider = make_provider(vec![], vec![]);
    let now = base_time();

    for path in [DISCOVERY_PATH, JWKS_PATH, TOKEN_PATH, USERINFO_PATH] {
        let preflight = provider
            .handle(&https_req("OPTIONS", path, "", vec![], b"", now))
            .expect("preflight handled");
        assert_eq!(preflight.status, 204, "OPTIONS on {path}");
        assert_eq!(preflight.header("access-control-allow-origin"), Some("*"));
        assert!(preflight.header("access-control-allow-methods").is_some());
    }

    let disc = provider
        .handle(&https_req("GET", DISCOVERY_PATH, "", vec![], b"", now))
        .unwrap();
    assert_eq!(disc.header("access-control-allow-origin"), Some("*"));
    let jwks = provider
        .handle(&https_req("GET", JWKS_PATH, "", vec![], b"", now))
        .unwrap();
    assert_eq!(jwks.header("access-control-allow-origin"), Some("*"));
}

// ---------------------------------------------------------------------------
// 8. Full End-to-End Relying Party flow over HTTP/1.1 (`tokio::io::duplex`)
//    + Gitea / Grafana style client verification
// ---------------------------------------------------------------------------

async fn send_duplex_request(
    provider: Arc<OidcProvider>,
    req: Request<Full<Bytes>>,
    now: SystemTime,
) -> hyper::Response<Bytes> {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);

    let server_task = tokio::spawn(async move {
        let service = service_fn(move |incoming: Request<Incoming>| {
            let provider = Arc::clone(&provider);
            async move {
                let method = incoming.method().as_str().to_owned();
                let host = incoming
                    .headers()
                    .get("host")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_owned();
                let path = incoming.uri().path().to_owned();
                let query = incoming.uri().query().unwrap_or("").to_owned();
                let owned_headers: Vec<(String, String)> = incoming
                    .headers()
                    .iter()
                    .filter_map(|(k, v)| Some((k.as_str().to_owned(), v.to_str().ok()?.to_owned())))
                    .collect();
                let body = incoming
                    .into_body()
                    .collect()
                    .await
                    .expect("read body")
                    .to_bytes();
                let header_refs: Vec<(&str, &str)> = owned_headers
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect();
                let oidc_req = OidcRequest {
                    method: &method,
                    host: &host,
                    path: &path,
                    query: &query,
                    headers: header_refs,
                    body: &body,
                    is_tls: true,
                    peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    from_trusted_proxy: false,
                    now,
                };
                let resp = provider
                    .handle(&oidc_req)
                    .unwrap_or(OidcResponse {
                        status: 404,
                        headers: vec![],
                        body: b"not handled".to_vec(),
                    })
                    .into_hyper_response();
                Ok::<_, hyper::Error>(resp)
            }
        });
        let _ = server_http1::Builder::new()
            .serve_connection(TokioIo::new(server_io), service)
            .await;
    });

    let (mut sender, conn) = client_http1::handshake(TokioIo::new(client_io))
        .await
        .expect("http1 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let resp = sender.send_request(req).await.expect("send request");
    let (parts, body) = resp.into_parts();
    let bytes = body.collect().await.expect("collect resp").to_bytes();
    drop(sender);
    let _ = server_task.await;
    hyper::Response::from_parts(parts, bytes)
}

#[tokio::test]
async fn full_flow_with_mock_relying_party_over_duplex() {
    let alice = make_user(
        "alice",
        "hunter2-strong",
        "alice@corp.test",
        "Alice Engineer",
        &["engineering", "admins"],
    );
    let provider = Arc::new(make_provider(
        vec![alice.clone()],
        vec!["example.com".to_owned()],
    ));
    let now = base_time();

    // 1. RP fetches Discovery document over HTTP/1.1.
    let disc_resp = send_duplex_request(
        Arc::clone(&provider),
        Request::builder()
            .method("GET")
            .uri(DISCOVERY_PATH)
            .header("Host", ISSUER_HOST)
            .body(Full::new(Bytes::new()))
            .unwrap(),
        now,
    )
    .await;
    assert_eq!(disc_resp.status(), 200);
    let disc: Value = serde_json::from_slice(disc_resp.body()).unwrap();
    assert_eq!(disc["issuer"], ISSUER);

    // 2. RP fetches JWKS over HTTP/1.1.
    let jwks_path = disc["jwks_uri"]
        .as_str()
        .unwrap()
        .strip_prefix(ISSUER)
        .unwrap();
    let jwks_resp = send_duplex_request(
        Arc::clone(&provider),
        Request::builder()
            .method("GET")
            .uri(jwks_path)
            .header("Host", ISSUER_HOST)
            .body(Full::new(Bytes::new()))
            .unwrap(),
        now,
    )
    .await;
    assert_eq!(jwks_resp.status(), 200);
    let jwks: Value = serde_json::from_slice(jwks_resp.body()).unwrap();
    let jwk_kid = jwks["keys"][0]["kid"].as_str().unwrap().to_owned();

    // 3. Browser hits /authorize without session -> redirected to /__gately_oidc/login.
    let challenge = compute_pkce_s256(VERIFIER);
    let auth_uri = format!(
        "{AUTHORIZE_PATH}?client_id=app&redirect_uri={}&response_type=code&scope={}&state=rp-state&nonce=rp-nonce&code_challenge={}&code_challenge_method=S256",
        url_enc(CLIENT_REDIRECT),
        url_enc("openid profile email groups offline_access"),
        url_enc(&challenge),
    );
    let auth_unauth = send_duplex_request(
        Arc::clone(&provider),
        Request::builder()
            .method("GET")
            .uri(&auth_uri)
            .header("Host", ISSUER_HOST)
            .body(Full::new(Bytes::new()))
            .unwrap(),
        now,
    )
    .await;
    assert_eq!(auth_unauth.status(), 302);
    let login_loc = auth_unauth
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(login_loc.starts_with(LOGIN_PATH));

    // 4. Browser submits shared-user credentials to /__gately_oidc/login.
    let next = query_param(&login_loc, "next").unwrap();
    let login_body = format!(
        "username=alice&password=hunter2-strong&client_id=app&next={}",
        url_enc(&next)
    );
    let login_resp = send_duplex_request(
        Arc::clone(&provider),
        Request::builder()
            .method("POST")
            .uri(LOGIN_PATH)
            .header("Host", ISSUER_HOST)
            .header("Origin", ISSUER)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(Full::new(Bytes::from(login_body)))
            .unwrap(),
        now,
    )
    .await;
    assert_eq!(login_resp.status(), 302);
    let session_cookie = login_resp
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|s| {
            let first = s.split(';').next()?.trim();
            first.starts_with("gately_oidc=").then(|| first.to_owned())
        })
        .expect("gately_oidc cookie");

    // 5. Browser follows redirect back to /authorize with cookie -> receives code.
    let auth_ok = send_duplex_request(
        Arc::clone(&provider),
        Request::builder()
            .method("GET")
            .uri(&auth_uri)
            .header("Host", ISSUER_HOST)
            .header("Cookie", &session_cookie)
            .body(Full::new(Bytes::new()))
            .unwrap(),
        now,
    )
    .await;
    assert_eq!(auth_ok.status(), 302);
    let cb_loc = auth_ok.headers().get("location").unwrap().to_str().unwrap();
    assert!(cb_loc.starts_with(CLIENT_REDIRECT));
    assert_eq!(query_param(cb_loc, "state").as_deref(), Some("rp-state"));
    let code = query_param(cb_loc, "code").expect("authorization code");

    // 6. RP exchanges code at /token (with PKCE verifier + Basic auth).
    let tok_body = format!(
        "grant_type=authorization_code&code={}&redirect_uri={}&code_verifier={}",
        url_enc(&code),
        url_enc(CLIENT_REDIRECT),
        url_enc(VERIFIER),
    );
    let tok_resp = send_duplex_request(
        Arc::clone(&provider),
        Request::builder()
            .method("POST")
            .uri(TOKEN_PATH)
            .header("Host", ISSUER_HOST)
            .header("Authorization", basic_auth_header("app", CLIENT_SECRET))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(Full::new(Bytes::from(tok_body)))
            .unwrap(),
        now,
    )
    .await;
    assert_eq!(tok_resp.status(), 200);
    let tok_json: Value = serde_json::from_slice(tok_resp.body()).unwrap();
    let access_token = tok_json["access_token"].as_str().unwrap();
    let id_token = tok_json["id_token"].as_str().unwrap();
    let refresh_token = tok_json["refresh_token"].as_str().unwrap();

    // 7. RP verifies ID Token RS256 signature independently with AWS-LC + `kid` + `at_hash` + `nonce`.
    let parts: Vec<&str> = id_token.split('.').collect();
    assert_eq!(parts.len(), 3);
    let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
    assert_eq!(header["alg"], "RS256");
    assert_eq!(header["kid"], jwk_kid);

    let pkcs1_der = provider
        .key_pair()
        .unwrap()
        .public_key()
        .to_pkcs1_der()
        .unwrap();
    let aws_verifier = UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, pkcs1_der.as_bytes());
    let sig_bytes = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
    aws_verifier
        .verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig_bytes)
        .expect("AWS-LC independent verification of E2E ID token");

    let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
    assert_eq!(claims["sub"], alice.id);
    assert_eq!(claims["nonce"], "rp-nonce");
    assert_eq!(claims["at_hash"], compute_at_hash(access_token));
    assert_eq!(claims["preferred_username"], "alice");
    assert_eq!(claims["email"], "alice@corp.test");
    assert_eq!(
        claims["groups"],
        serde_json::json!(["engineering", "admins"])
    );

    // 8. RP calls /userinfo with Bearer Access Token.
    let ui_resp = send_duplex_request(
        Arc::clone(&provider),
        Request::builder()
            .method("GET")
            .uri(USERINFO_PATH)
            .header("Host", ISSUER_HOST)
            .header("Authorization", format!("Bearer {access_token}"))
            .body(Full::new(Bytes::new()))
            .unwrap(),
        now,
    )
    .await;
    assert_eq!(ui_resp.status(), 200);
    let ui_json: Value = serde_json::from_slice(ui_resp.body()).unwrap();
    assert_eq!(ui_json["sub"], alice.id);
    assert_eq!(ui_json["name"], "Alice Engineer");
    assert_eq!(ui_json["email"], "alice@corp.test");

    // 9. RP refreshes tokens 10 days later.
    let refresh_body = format!(
        "grant_type=refresh_token&refresh_token={}",
        url_enc(refresh_token)
    );
    let ref_resp = send_duplex_request(
        Arc::clone(&provider),
        Request::builder()
            .method("POST")
            .uri(TOKEN_PATH)
            .header("Host", ISSUER_HOST)
            .header("Authorization", basic_auth_header("app", CLIENT_SECRET))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(Full::new(Bytes::from(refresh_body)))
            .unwrap(),
        now + Duration::from_secs(10 * 86400),
    )
    .await;
    assert_eq!(ref_resp.status(), 200);
    let ref_json: Value = serde_json::from_slice(ref_resp.body()).unwrap();
    assert_eq!(ref_json["refresh_token"], refresh_token);

    // 10. Browser calls /logout with id_token_hint and same-origin post_logout_redirect_uri.
    let logout_uri = format!(
        "{LOGOUT_PATH}?id_token_hint={}&post_logout_redirect_uri={}&state=done",
        url_enc(id_token),
        url_enc("https://app.example.com/"),
    );
    let logout_resp = send_duplex_request(
        Arc::clone(&provider),
        Request::builder()
            .method("GET")
            .uri(&logout_uri)
            .header("Host", ISSUER_HOST)
            .header("Cookie", &session_cookie)
            .body(Full::new(Bytes::new()))
            .unwrap(),
        now + Duration::from_secs(10 * 86400),
    )
    .await;
    assert_eq!(logout_resp.status(), 302);
    assert_eq!(
        logout_resp
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap(),
        "https://app.example.com/?state=done"
    );
}

#[test]
fn gitea_and_grafana_style_client_flows() {
    let dev = make_user(
        "dev",
        "pw",
        "dev@example.com",
        "Dev Ops",
        &["gitea-admin", "grafana-editor"],
    );
    let raw = OidcSettings {
        enable: true,
        issuer: "https://auth.example.com:8443".to_owned(),
        clients: vec![
            OidcClient {
                id: "gitea".to_owned(),
                name: "Gitea".to_owned(),
                secret: "gitea-client-secret-1234567890".to_owned(),
                public: false,
                rotate_refresh_tokens: false,
                redirect_uris: vec![
                    "https://git.example.com/user/oauth2/gately/callback".to_owned(),
                ],
                allow: vec!["group:gitea-admin".to_owned()],
                remark: "Gitea OIDC".to_owned(),
            },
            OidcClient {
                id: "grafana".to_owned(),
                name: "Grafana".to_owned(),
                secret: "grafana-client-secret-1234567890".to_owned(),
                public: false,
                rotate_refresh_tokens: false,
                redirect_uris: vec!["https://grafana.example.com/login/generic_oauth".to_owned()],
                allow: vec!["group:grafana-editor".to_owned()],
                remark: "Grafana OIDC".to_owned(),
            },
        ],
        signing_key: String::new(),
    };
    let settings = prepare_settings_with_cost(&raw, None, 4).unwrap();
    let provider =
        OidcProvider::new(settings, AUTH_SECRET.to_vec(), vec![dev.clone()], vec![]).unwrap();
    let now = base_time();
    let key = provider.key_pair().unwrap();

    // Non-standard port issuer matches discovery verbatim.
    let disc = provider
        .handle(&OidcRequest {
            method: "GET",
            host: "auth.example.com:8443",
            path: DISCOVERY_PATH,
            query: "",
            headers: vec![],
            body: b"",
            is_tls: true,
            peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            from_trusted_proxy: false,
            now,
        })
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(disc["issuer"], "https://auth.example.com:8443");

    // Gitea flow (client_secret_basic, openid profile email groups).
    let gitea_cb = "https://git.example.com/user/oauth2/gately/callback";
    let gitea_code = authorize_code(
        &provider,
        &dev,
        "gitea",
        gitea_cb,
        "openid profile email groups",
        None,
        None,
        now,
    );
    let gitea_tok = exchange_code_basic(
        &provider,
        "gitea",
        "gitea-client-secret-1234567890",
        &gitea_code,
        gitea_cb,
        None,
        now,
    );
    assert_eq!(gitea_tok.status, 200);
    let gitea_id = verify_rs256(
        &key,
        gitea_tok.json().unwrap()["id_token"].as_str().unwrap(),
        1_750_000_000,
        true,
    )
    .unwrap();
    assert_eq!(gitea_id.iss, "https://auth.example.com:8443");
    assert_eq!(gitea_id.preferred_username.as_deref(), Some("dev"));
    assert!(gitea_id.groups.unwrap().contains(&"gitea-admin".to_owned()));

    // Grafana flow (client_secret_post + PKCE S256 + offline_access).
    let grafana_cb = "https://grafana.example.com/login/generic_oauth";
    let challenge = compute_pkce_s256(VERIFIER);
    let grafana_code = authorize_code(
        &provider,
        &dev,
        "grafana",
        grafana_cb,
        "openid profile email groups offline_access",
        Some("g-nonce"),
        Some(&challenge),
        now,
    );
    let form = format!(
        "grant_type=authorization_code&client_id=grafana&client_secret={}&code={}&redirect_uri={}&code_verifier={}",
        url_enc("grafana-client-secret-1234567890"),
        url_enc(&grafana_code),
        url_enc(grafana_cb),
        url_enc(VERIFIER),
    );
    let grafana_tok = provider
        .handle(&https_req(
            "POST",
            TOKEN_PATH,
            "",
            vec![("Content-Type", "application/x-www-form-urlencoded")],
            form.as_bytes(),
            now,
        ))
        .unwrap();
    assert_eq!(grafana_tok.status, 200);
    let gj = grafana_tok.json().unwrap();
    assert!(gj["refresh_token"].is_string());
    let bearer = format!("Bearer {}", gj["access_token"].as_str().unwrap());
    let grafana_ui = provider
        .handle(&https_req(
            "GET",
            USERINFO_PATH,
            "",
            vec![("Authorization", &bearer)],
            b"",
            now,
        ))
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(grafana_ui["email"], "dev@example.com");
    assert_eq!(
        grafana_ui["groups"],
        serde_json::json!(["gitea-admin", "grafana-editor"])
    );
}
