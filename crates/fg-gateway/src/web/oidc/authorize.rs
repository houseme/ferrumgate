//! OIDC authorization endpoint (`/__gately_oidc/authorize`) (WP-56).
//!
//! Enforces exact verbatim `redirect_uri` matching (rendering an informative
//! error page displaying the actual received URI on mismatch),
//! `response_type=code` and `response_mode=query`, PKCE `S256`-only (mandatory
//! for public clients), `prompt=none`/`login`, `max_age` with signed
//! `gately_reauth` markers, `client.allow` enforcement, and WP-24 shared-user /
//! SSO session resolution.

use aws_lc_rs::hmac;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};

use crate::web::auth::shared::{AuthUser, cred_fingerprint};

use super::model::{LOGIN_PATH, OidcClient, REAUTH_PARAM, REAUTH_TTL_SECS, SUPPORTED_SCOPES};
use super::revocation::{NewAuthCode, Revocation};
use super::{
    OidcRequest, OidcResponse, OidcState, ResolvedSession, append_query_params, html_escape,
    parse_query_params, percent_encode_query, unix_seconds,
};

/// Signed payload carried in the `gately_reauth` query parameter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReauthToken {
    /// Immutable shared user ID (`AuthUser.id`).
    pub u: String,
    /// Relying-party `client_id`.
    pub c: String,
    /// Authentication timestamp (`auth_time`) established by the re-login.
    pub t: i64,
    /// Expiration unix timestamp (`now + 30 min`).
    pub e: i64,
}

/// Signs a `gately_reauth` marker bound to `(user_id, client_id, auth_time)`.
pub fn sign_reauth_token(
    auth_secret: &[u8],
    user_id: &str,
    client_id: &str,
    auth_time: i64,
    now_secs: i64,
) -> String {
    let payload = ReauthToken {
        u: user_id.to_owned(),
        c: client_id.to_owned(),
        t: auth_time,
        e: now_secs.saturating_add(REAUTH_TTL_SECS as i64),
    };
    let json = serde_json::to_vec(&payload).expect("reauth serialization cannot fail");
    let encoded = URL_SAFE_NO_PAD.encode(json);
    let key = hmac::Key::new(hmac::HMAC_SHA256, auth_secret);
    let tag = hmac::sign(&key, encoded.as_bytes());
    format!("{encoded}.{}", to_hex(tag.as_ref()))
}

/// Verifies a `gately_reauth` marker: HMAC-SHA256 signature, expiry,
/// `user_id`, and `client_id` must all match.
pub fn verify_reauth_token(
    auth_secret: &[u8],
    token: &str,
    user_id: &str,
    client_id: &str,
    now_secs: i64,
) -> Option<ReauthToken> {
    let (encoded, tag_hex) = token.split_once('.')?;
    let tag = from_hex(tag_hex)?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, auth_secret);
    hmac::verify(&key, encoded.as_bytes(), &tag).ok()?;
    let json = URL_SAFE_NO_PAD.decode(encoded).ok()?;
    let payload: ReauthToken = serde_json::from_slice(&json).ok()?;
    if payload.e <= now_secs {
        return None;
    }
    if payload.u != user_id || payload.c != client_id {
        return None;
    }
    Some(payload)
}

/// Handles `/__gately_oidc/authorize` (GET / HEAD).
pub fn handle_authorize(
    req: &OidcRequest<'_>,
    state: &OidcState,
    revocation: &Revocation,
    session: Option<ResolvedSession>,
) -> OidcResponse {
    if req.method != "GET" && req.method != "HEAD" {
        return OidcResponse::method_not_allowed("GET, HEAD");
    }

    let params = parse_query_params(req.query);
    let get = |name: &str| -> &str {
        params
            .iter()
            .find(|(k, _)| k == name)
            .map_or("", |(_, v)| v.as_str())
    };

    let client_id = get("client_id");
    let redirect_uri = get("redirect_uri");
    let response_type = get("response_type");
    let response_mode = get("response_mode");
    let scope_raw = get("scope");
    let state_param = get("state");
    let nonce_param = get("nonce");
    let code_challenge = get("code_challenge");
    let code_challenge_method = get("code_challenge_method");
    let prompt_raw = get("prompt");
    let max_age_raw = get("max_age");
    let reauth_raw = get(REAUTH_PARAM);

    // 1. Validate client_id and redirect_uri BEFORE any redirect back to the RP.
    let Some(client) = state.settings.find_client(client_id) else {
        return authorize_error_page(
            "未知的 OIDC 客户端",
            &format!("未找到客户端 ID：{client_id}"),
            None,
        );
    };

    if redirect_uri.is_empty() || !client.has_redirect_uri(redirect_uri) {
        return authorize_error_page(
            "回调地址不匹配",
            "应用发送的 redirect_uri 未在该客户端的回调地址列表中登记（须逐字一致）。",
            Some(redirect_uri),
        );
    }

    // From this point on, redirect_uri is verified; protocol errors redirect to the RP.
    let opt_state = (!state_param.is_empty()).then_some(state_param);

    // 2. response_type & response_mode.
    if response_type != "code" {
        return redirect_oauth_error(
            redirect_uri,
            "unsupported_response_type",
            "only response_type=code is supported",
            opt_state,
        );
    }
    if !response_mode.is_empty() && response_mode != "query" {
        return redirect_oauth_error(
            redirect_uri,
            "invalid_request",
            "only response_mode=query is supported",
            opt_state,
        );
    }

    // 3. Scope parsing: `openid` is mandatory; unknown scopes are ignored.
    let Some(scopes) = normalize_scopes(scope_raw) else {
        return redirect_oauth_error(
            redirect_uri,
            "invalid_scope",
            "scope must include openid",
            opt_state,
        );
    };

    // 4. PKCE validation: S256 only; mandatory for public clients.
    let pkce = match validate_pkce(client, code_challenge, code_challenge_method) {
        Ok(pkce) => pkce,
        Err(desc) => {
            return redirect_oauth_error(redirect_uri, "invalid_request", desc, opt_state);
        }
    };

    // 5. prompt & max_age validation.
    let prompt = match parse_prompt(prompt_raw) {
        Ok(p) => p,
        Err(desc) => {
            return redirect_oauth_error(redirect_uri, "invalid_request", desc, opt_state);
        }
    };
    let max_age = match parse_max_age(max_age_raw) {
        Ok(m) => m,
        Err(desc) => {
            return redirect_oauth_error(redirect_uri, "invalid_request", desc, opt_state);
        }
    };

    let now_secs = unix_seconds(req.now);

    // 6. Check whether login / re-authentication is required.
    let valid_reauth = session.as_ref().and_then(|s| {
        if reauth_raw.is_empty() {
            return None;
        }
        verify_reauth_token(
            &state.auth_secret,
            reauth_raw,
            &s.user.id,
            &client.id,
            now_secs,
        )
        .filter(|tok| tok.t == s.auth_time)
    });

    let needs_login = match &session {
        None => true,
        Some(resolved) => {
            let prompt_forces_login = prompt == Prompt::Login && valid_reauth.is_none();
            let max_age_exceeded = match max_age {
                Some(0) => valid_reauth.is_none(),
                Some(limit) => now_secs.saturating_sub(resolved.auth_time) > limit,
                None => false,
            };
            prompt_forces_login || max_age_exceeded
        }
    };

    if needs_login {
        if prompt == Prompt::None {
            return redirect_oauth_error(
                redirect_uri,
                "login_required",
                "user authentication is required",
                opt_state,
            );
        }
        let force_reauth = prompt == Prompt::Login || max_age.is_some();
        let next_url = build_authorize_next_url(req.path, req.query);
        let mut login_params = vec![
            ("client_id", client.id.as_str()),
            ("next", next_url.as_str()),
        ];
        if force_reauth {
            login_params.push(("reauth", "1"));
        }
        let location = append_query_params(LOGIN_PATH, &login_params);
        return OidcResponse::redirect(location, Vec::new());
    }

    let resolved = session.expect("session verified non-empty above");

    // 7. Enforce client.allow (shared user / group allow-list).
    if !client.allows_user(&resolved.user) {
        return redirect_oauth_error(
            redirect_uri,
            "access_denied",
            "user is not permitted to access this client",
            opt_state,
        );
    }

    // 8. Issue single-use 2-minute authorization code bound to client, redirect_uri, PKCE.
    let (pkce_challenge, pkce_method) = match pkce {
        Some((challenge, method)) => (Some(challenge), Some(method)),
        None => (None, None),
    };
    let fp = cred_fingerprint(&state.auth_secret, &resolved.user);
    let Some(auth_code) = revocation.issue_code(
        NewAuthCode {
            client_id: client.id.clone(),
            redirect_uri: redirect_uri.to_owned(),
            user_id: resolved.user.id.clone(),
            username: resolved.user.name.clone(),
            cred_fingerprint: fp,
            groups: resolved.user.groups.clone(),
            scopes,
            nonce: (!nonce_param.is_empty()).then(|| nonce_param.to_owned()),
            code_challenge: pkce_challenge,
            code_challenge_method: pkce_method,
            auth_time: resolved.auth_time,
        },
        now_secs,
    ) else {
        return redirect_oauth_error(
            redirect_uri,
            "temporarily_unavailable",
            "authorization capacity reached",
            opt_state,
        );
    };

    let mut cb_params = vec![("code", auth_code.code.as_str())];
    if let Some(st) = opt_state {
        cb_params.push(("state", st));
    }
    let location = append_query_params(redirect_uri, &cb_params);
    OidcResponse::redirect(location, Vec::new())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Prompt {
    Default,
    None,
    Login,
}

fn parse_prompt(raw: &str) -> Result<Prompt, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Prompt::Default);
    }
    let mut has_none = false;
    let mut has_login = false;
    for token in trimmed.split_ascii_whitespace() {
        match token {
            "none" => has_none = true,
            "login" => has_login = true,
            _ => return Err("unsupported prompt value"),
        }
    }
    if has_none && has_login {
        return Err("prompt=none cannot be combined with prompt=login");
    }
    if has_none {
        Ok(Prompt::None)
    } else if has_login {
        Ok(Prompt::Login)
    } else {
        Ok(Prompt::Default)
    }
}

fn parse_max_age(raw: &str) -> Result<Option<i64>, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    match trimmed.parse::<i64>() {
        Ok(v) if v >= 0 => Ok(Some(v)),
        _ => Err("max_age must be a non-negative integer"),
    }
}

/// Validates and filters scopes: requires `openid`, preserves `openid` first,
/// keeps only supported scopes, deduplicates, and ignores unknown scopes.
pub(crate) fn normalize_scopes(raw: &str) -> Option<Vec<String>> {
    let mut has_openid = false;
    let mut out = Vec::new();
    for item in raw.split_ascii_whitespace() {
        if item == "openid" {
            has_openid = true;
            continue;
        }
        if SUPPORTED_SCOPES.contains(&item) && !out.iter().any(|s: &String| s == item) {
            out.push(item.to_owned());
        }
    }
    if !has_openid {
        return None;
    }
    out.insert(0, "openid".to_owned());
    Some(out)
}

fn validate_pkce(
    client: &OidcClient,
    code_challenge: &str,
    code_challenge_method: &str,
) -> Result<Option<(String, String)>, &'static str> {
    if code_challenge.is_empty() && code_challenge_method.is_empty() {
        if client.public {
            return Err("public clients must use PKCE with S256");
        }
        return Ok(None);
    }
    if code_challenge_method != "S256" {
        return Err("PKCE code_challenge_method must be S256 (plain is not supported)");
    }
    if !is_valid_code_challenge(code_challenge) {
        return Err("invalid PKCE code_challenge");
    }
    Ok(Some((code_challenge.to_owned(), "S256".to_owned())))
}

fn is_valid_code_challenge(challenge: &str) -> bool {
    (43..=128).contains(&challenge.len())
        && challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

/// Rebuilds the authorize path+query stripping any stale `gately_reauth` param
/// so the login POST can attach a freshly signed one.
fn build_authorize_next_url(path: &str, query: &str) -> String {
    let filtered: Vec<String> = parse_query_params(query)
        .into_iter()
        .filter(|(k, _)| k != REAUTH_PARAM)
        .map(|(k, v)| format!("{}={}", percent_encode_query(&k), percent_encode_query(&v)))
        .collect();
    if filtered.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{}", filtered.join("&"))
    }
}

fn redirect_oauth_error(
    redirect_uri: &str,
    error: &str,
    description: &str,
    state: Option<&str>,
) -> OidcResponse {
    let mut params = vec![("error", error), ("error_description", description)];
    if let Some(st) = state {
        params.push(("state", st));
    }
    let location = append_query_params(redirect_uri, &params);
    OidcResponse::redirect(location, Vec::new())
}

fn authorize_error_page(
    title: &str,
    message: &str,
    actual_redirect_uri: Option<&str>,
) -> OidcResponse {
    let mut html = String::with_capacity(1024);
    html.push_str("<!doctype html>\n<html lang=\"zh-CN\">\n<head>\n");
    html.push_str(
        "<meta charset=\"utf-8\">\n<meta name=\"robots\" content=\"noindex,nofollow\">\n",
    );
    html.push_str("<title>");
    html.push_str(&html_escape(title));
    html.push_str("</title>\n</head>\n<body>\n<main>\n<h1>");
    html.push_str(&html_escape(title));
    html.push_str("</h1>\n<p>");
    html.push_str(&html_escape(message));
    html.push_str("</p>\n");
    if let Some(uri) = actual_redirect_uri {
        html.push_str("<p>实际收到的回调地址：<code>");
        html.push_str(&html_escape(uri));
        html.push_str("</code></p>\n");
    }
    html.push_str("</main>\n</body>\n</html>\n");
    OidcResponse::html(400, html)
}

pub(crate) fn user_allows_scopes(user: &AuthUser, client: &OidcClient) -> bool {
    client.allows_user(user)
}

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn from_hex(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    hex.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&[hi, lo]| Some((hex_val(hi)? << 4) | hex_val(lo)?))
        .collect()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
