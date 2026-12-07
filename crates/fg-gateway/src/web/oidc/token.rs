//! OIDC token endpoint (`/__gately_oidc/token`) (WP-56).
//!
//! Supports:
//! - Client authentication: `client_secret_basic`, `client_secret_post`, and `none` (public clients).
//! - `grant_type=authorization_code`: single-use code, PKCE S256 verification,
//!   1h RS256 ID Token + Access Token, optional 30d Refresh Token (confidential + `offline_access`).
//! - `grant_type=refresh_token`: fixed 30d lifetime from initial issuance,
//!   with optional single-use replacement for confidential clients,
//!   scope narrowing allowed, scope expansion rejected.
//! - 64 KiB form body cap, RFC 6749 JSON errors, and CORS headers.

use aws_lc_rs::digest;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use serde_json::{Value, json};
use tracing::warn;

use crate::web::auth::shared::{AuthUser, cred_fingerprint};

use super::jwt::{Claims, compute_at_hash, sign_rs256, verify_rs256};
use super::keys::KeyPair;
use super::model::{ACCESS_TOKEN_TTL_SECS, ID_TOKEN_TTL_SECS, MAX_FORM_BYTES, OidcClient};
use super::revocation::{NewRefreshToken, RefreshToken, Revocation};
use super::userinfo::validate_access_subject;
use super::{
    OidcRequest, OidcResponse, OidcState, cors_preflight_response, decode_form_component,
    json_response_with_cors, parse_form_params, unix_seconds,
};

const TOKEN_CORS_METHODS: &str = "POST, OPTIONS";
const NO_STORE: &str = "no-store";

enum RefreshReply<'a> {
    Existing(&'a str),
    Replace(&'a RefreshToken),
}

/// Handles `/__gately_oidc/token` (POST / OPTIONS).
pub fn handle_token(
    req: &OidcRequest<'_>,
    state: &OidcState,
    key_pair: &KeyPair,
    issuer: &str,
    revocation: &Revocation,
) -> OidcResponse {
    if req.method == "OPTIONS" {
        return cors_preflight_response(TOKEN_CORS_METHODS);
    }
    if req.method != "POST" {
        return OidcResponse::method_not_allowed(TOKEN_CORS_METHODS);
    }

    if req.body.len() > MAX_FORM_BYTES {
        warn!(
            bytes = req.body.len(),
            "OIDC token request body exceeded 64 KiB cap"
        );
        return oauth_error(413, "invalid_request", "request body exceeds 64 KiB", false);
    }

    let form = parse_form_params(req.body);
    let get = |name: &str| -> &str {
        form.iter()
            .find(|(k, _)| k == name)
            .map_or("", |(_, v)| v.as_str())
    };

    // 1. Authenticate client (`client_secret_basic`, `client_secret_post`, or public `none`).
    let (client, used_basic) = match authenticate_client(req, &form, &state.settings.clients) {
        Ok(res) => res,
        Err(resp) => return resp,
    };

    let grant_type = get("grant_type");
    let now_secs = unix_seconds(req.now);

    match grant_type {
        "authorization_code" => handle_authorization_code(
            client, used_basic, &form, state, key_pair, issuer, revocation, now_secs,
        ),
        "refresh_token" => {
            handle_refresh_token(client, &form, state, key_pair, issuer, revocation, now_secs)
        }
        "" => oauth_error(400, "invalid_request", "missing grant_type", false),
        _ => {
            warn!(client_id = client.id, "unsupported OIDC grant_type");
            oauth_error(
                400,
                "unsupported_grant_type",
                "only authorization_code and refresh_token are supported",
                false,
            )
        }
    }
}

/// Handles confidential client refresh- and access-token revocation (RFC 7009).
pub(super) fn handle_revoke(
    req: &OidcRequest<'_>,
    clients: &[OidcClient],
    key_pair: &KeyPair,
    issuer: &str,
    revocation: &Revocation,
) -> OidcResponse {
    if !req.is_tls {
        return oauth_error(
            403,
            "invalid_request",
            "HTTPS is required for revocation",
            false,
        );
    }
    if req.method == "OPTIONS" {
        return cors_preflight_response(TOKEN_CORS_METHODS);
    }
    if req.method != "POST" {
        return OidcResponse::method_not_allowed(TOKEN_CORS_METHODS);
    }
    if req.body.len() > MAX_FORM_BYTES {
        return oauth_error(413, "invalid_request", "request body exceeds 64 KiB", false);
    }

    let form = parse_form_params(req.body);
    let token = match submitted_token(&form) {
        Ok(token) => token,
        Err(error) => return error,
    };
    let (client, _) = match authenticate_client(req, &form, clients) {
        Ok(authenticated) => authenticated,
        Err(error) => return error,
    };
    if client.public {
        return oauth_error(
            400,
            "unauthorized_client",
            "revocation requires a confidential client",
            false,
        );
    }

    // The token type hint is advisory. Unknown tokens and ownership mismatches
    // deliberately receive the same success response as a valid revocation.
    revocation.revoke_refresh_token(&client.id, token);
    if let Ok(claims) = verify_rs256(key_pair, token, unix_seconds(req.now), true)
        && claims.iss == issuer
        && claims.aud == client.id
        && claims.azp == client.id
        && claims.at_hash.is_none()
        && claims.has_scope("openid")
    {
        revocation.revoke_access_token(&claims);
    }
    OidcResponse {
        status: 200,
        headers: vec![
            ("Cache-Control".to_owned(), NO_STORE.to_owned()),
            ("Access-Control-Allow-Origin".to_owned(), "*".to_owned()),
        ],
        body: Vec::new(),
    }
}

/// Reports the activity of a token belonging to the authenticated client (RFC 7662).
pub(super) fn handle_introspection(
    req: &OidcRequest<'_>,
    state: &OidcState,
    key_pair: &KeyPair,
    issuer: &str,
    revocation: &Revocation,
) -> OidcResponse {
    if !req.is_tls {
        return oauth_error(403, "invalid_request", "HTTPS is required", false);
    }
    if req.method != "POST" {
        return OidcResponse::method_not_allowed("POST");
    }
    if req.body.len() > MAX_FORM_BYTES {
        return oauth_error(413, "invalid_request", "request body exceeds 64 KiB", false);
    }
    if !req.header("content-type").is_some_and(|value| {
        value.split(';').next().is_some_and(|media_type| {
            media_type
                .trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        })
    }) {
        return oauth_error(
            415,
            "invalid_request",
            "URL-encoded form is required",
            false,
        );
    }

    let form = parse_form_params(req.body);
    let token = match submitted_token(&form) {
        Ok(token) => token,
        Err(error) => return error,
    };
    let (client, used_basic) = match authenticate_client(req, &form, &state.settings.clients) {
        Ok(authenticated) => authenticated,
        Err(error) => return error,
    };
    if client.public {
        return oauth_error(
            401,
            "invalid_client",
            "introspection requires a confidential client",
            used_basic,
        );
    }

    let now = unix_seconds(req.now);
    let body = if let Some(record) = revocation.lookup_refresh_token(token, now)
        && record.client_id == client.id
        && verify_live_user(
            &state.auth_users,
            &state.auth_secret,
            client,
            &record.user_id,
            &record.username,
            &record.cred_fingerprint,
        )
        .is_some()
    {
        json!({
            "active": true,
            "client_id": client.id,
            "sub": record.user_id,
            "iss": issuer,
            "scope": record.scopes.join(" "),
            "iat": record.issued_at,
            "exp": record.expires_at,
        })
    } else if let Ok(claims) = verify_rs256(key_pair, token, now, true)
        && claims.aud == client.id
        && claims.azp == client.id
        && validate_access_subject(state, &claims, issuer, revocation).is_ok()
    {
        json!({
            "active": true,
            "client_id": client.id,
            "sub": claims.sub,
            "aud": claims.aud,
            "iss": claims.iss,
            "scope": claims.scope,
            "token_type": "Bearer",
            "iat": claims.iat,
            "exp": claims.exp,
        })
    } else {
        json!({"active": false})
    };
    json_response_with_cors(200, &body, "POST", NO_STORE)
}

fn submitted_token(form: &[(String, String)]) -> Result<&str, OidcResponse> {
    if ["token", "token_type_hint", "client_id", "client_secret"]
        .iter()
        .any(|key| form.iter().filter(|(name, _)| name == key).nth(1).is_some())
    {
        return Err(oauth_error(
            400,
            "invalid_request",
            "duplicate form parameter",
            false,
        ));
    }
    form.iter()
        .find(|(name, value)| name == "token" && !value.is_empty())
        .map(|(_, token)| token.as_str())
        .ok_or_else(|| oauth_error(400, "invalid_request", "token is required", false))
}

#[allow(clippy::too_many_arguments)]
fn handle_authorization_code(
    client: &OidcClient,
    _used_basic: bool,
    form: &[(String, String)],
    state: &OidcState,
    key_pair: &KeyPair,
    issuer: &str,
    revocation: &Revocation,
    now_secs: i64,
) -> OidcResponse {
    let get = |name: &str| -> &str {
        form.iter()
            .find(|(k, _)| k == name)
            .map_or("", |(_, v)| v.as_str())
    };

    let code = get("code");
    let redirect_uri = get("redirect_uri");
    let code_verifier = get("code_verifier");

    if code.is_empty() || redirect_uri.is_empty() {
        return oauth_error(
            400,
            "invalid_request",
            "code and redirect_uri are required",
            false,
        );
    }

    // Consume authorization code atomically (single-use + expiry + revocation check).
    let Some(auth_code) = revocation.consume_code(code, now_secs) else {
        warn!(
            client_id = client.id,
            "OIDC invalid, expired, reused, or revoked auth code"
        );
        return oauth_error(
            400,
            "invalid_grant",
            "invalid or expired authorization code",
            false,
        );
    };

    // Binding checks: client_id & redirect_uri must match verbatim.
    if auth_code.client_id != client.id || auth_code.redirect_uri != redirect_uri {
        warn!(
            client_id = client.id,
            code_client = auth_code.client_id,
            "OIDC authorization code client/redirect_uri mismatch"
        );
        return oauth_error(
            400,
            "invalid_grant",
            "authorization code binding mismatch",
            false,
        );
    }

    // PKCE S256 verification.
    match (&auth_code.code_challenge, &auth_code.code_challenge_method) {
        (Some(expected_challenge), Some(method)) => {
            if method != "S256" || !verify_pkce_s256(code_verifier, expected_challenge) {
                warn!(client_id = client.id, "OIDC PKCE S256 verification failed");
                return oauth_error(400, "invalid_grant", "PKCE verification failed", false);
            }
        }
        (None, _) => {
            if client.public || !code_verifier.is_empty() {
                warn!(client_id = client.id, "OIDC PKCE state mismatch");
                return oauth_error(400, "invalid_grant", "PKCE verification failed", false);
            }
        }
        _ => {
            return oauth_error(400, "invalid_grant", "invalid PKCE state", false);
        }
    }

    // Verify live shared user, credentials unchanged, username unchanged, and allow-list.
    let Some(user) = verify_live_user(
        &state.auth_users,
        &state.auth_secret,
        client,
        &auth_code.user_id,
        &auth_code.username,
        &auth_code.cred_fingerprint,
    ) else {
        warn!(
            client_id = client.id,
            user_id = auth_code.user_id,
            "OIDC user deleted, renamed, credentials changed, or disallowed before code exchange"
        );
        return oauth_error(400, "invalid_grant", "user is no longer eligible", false);
    };

    // Refresh token: only for confidential clients requesting `offline_access`.
    let refresh_token = if !client.public && auth_code.scopes.iter().any(|s| s == "offline_access")
    {
        let Some(rt) = revocation.issue_refresh_token(
            NewRefreshToken {
                client_id: client.id.clone(),
                user_id: user.id.clone(),
                username: user.name.clone(),
                cred_fingerprint: auth_code.cred_fingerprint.clone(),
                groups: user.groups.clone(),
                scopes: auth_code.scopes.clone(),
                auth_time: auth_code.auth_time,
            },
            now_secs,
        ) else {
            return oauth_error(
                503,
                "temporarily_unavailable",
                "refresh token capacity reached",
                false,
            );
        };
        Some(rt.token)
    } else {
        None
    };

    let response = issue_token_response(
        key_pair,
        issuer,
        client,
        user,
        &auth_code.cred_fingerprint,
        &auth_code.scopes,
        auth_code.nonce.as_deref(),
        auth_code.auth_time,
        refresh_token.as_deref().map(RefreshReply::Existing),
        revocation,
        now_secs,
    );
    if response.status != 200
        && let Some(token) = refresh_token.as_deref()
    {
        revocation.discard_refresh_token(token);
    }
    response
}

#[allow(clippy::too_many_arguments)]
fn handle_refresh_token(
    client: &OidcClient,
    form: &[(String, String)],
    state: &OidcState,
    key_pair: &KeyPair,
    issuer: &str,
    revocation: &Revocation,
    now_secs: i64,
) -> OidcResponse {
    if client.public {
        warn!(
            client_id = client.id,
            "public OIDC client attempted refresh_token grant"
        );
        return oauth_error(
            400,
            "unauthorized_client",
            "public clients do not support refresh tokens",
            false,
        );
    }

    let get = |name: &str| -> &str {
        form.iter()
            .find(|(k, _)| k == name)
            .map_or("", |(_, v)| v.as_str())
    };
    let rt_value = get("refresh_token");
    if rt_value.is_empty() {
        return oauth_error(400, "invalid_request", "missing refresh_token", false);
    }

    let Some(record) = revocation.lookup_refresh_token(rt_value, now_secs) else {
        warn!(
            client_id = client.id,
            "OIDC invalid, expired, or revoked refresh token"
        );
        return oauth_error(
            400,
            "invalid_grant",
            "invalid or expired refresh token",
            false,
        );
    };

    if record.client_id != client.id {
        warn!(client_id = client.id, "OIDC refresh token client mismatch");
        return oauth_error(400, "invalid_grant", "refresh token client mismatch", false);
    }

    // Verify live user state & allow-list.
    let Some(user) = verify_live_user(
        &state.auth_users,
        &state.auth_secret,
        client,
        &record.user_id,
        &record.username,
        &record.cred_fingerprint,
    ) else {
        revocation.revoke_user_from_client_at(&record.user_id, &client.id, now_secs);
        warn!(
            client_id = client.id,
            user_id = record.user_id,
            "OIDC user ineligible on refresh"
        );
        return oauth_error(400, "invalid_grant", "user is no longer eligible", false);
    };

    // Scope narrowing: requested scopes may shrink, never expand beyond original grant.
    let scope_raw = get("scope").trim();
    let granted_scopes = if scope_raw.is_empty() {
        record.scopes.clone()
    } else {
        let mut narrowed = Vec::new();
        for item in scope_raw.split_ascii_whitespace() {
            if !record.scopes.iter().any(|orig| orig == item) {
                warn!(
                    client_id = client.id,
                    requested_scope = item,
                    "OIDC refresh attempted to expand scope"
                );
                return oauth_error(
                    400,
                    "invalid_scope",
                    "requested scope exceeds originally granted scope",
                    false,
                );
            }
            if !narrowed.iter().any(|s: &String| s == item) {
                narrowed.push(item.to_owned());
            }
        }
        if !narrowed.iter().any(|s| s == "openid") {
            return oauth_error(400, "invalid_scope", "scope must include openid", false);
        }
        // Keep `openid` first.
        if let Some(pos) = narrowed.iter().position(|s| s == "openid")
            && pos != 0
        {
            narrowed.remove(pos);
            narrowed.insert(0, "openid".to_owned());
        }
        narrowed
    };

    let refresh_reply = if client.rotate_refresh_tokens {
        RefreshReply::Replace(&record)
    } else {
        RefreshReply::Existing(rt_value)
    };
    issue_token_response(
        key_pair,
        issuer,
        client,
        user,
        &record.cred_fingerprint,
        &granted_scopes,
        None,
        record.auth_time,
        Some(refresh_reply),
        revocation,
        now_secs,
    )
}

#[allow(clippy::too_many_arguments)]
fn issue_token_response(
    key_pair: &KeyPair,
    issuer: &str,
    client: &OidcClient,
    user: &AuthUser,
    cred_fp: &str,
    scopes: &[String],
    nonce: Option<&str>,
    auth_time: i64,
    refresh_reply: Option<RefreshReply<'_>>,
    revocation: &Revocation,
    now_secs: i64,
) -> OidcResponse {
    let scope_str = scopes.join(" ");
    let access_exp = now_secs.saturating_add(ACCESS_TOKEN_TTL_SECS as i64);
    let id_exp = now_secs.saturating_add(ID_TOKEN_TTL_SECS as i64);

    let Some(jti) = revocation.register_access_token(
        &client.id,
        &user.id,
        &user.name,
        cred_fp,
        user.groups.clone(),
        now_secs,
        access_exp,
    ) else {
        return oauth_error(
            503,
            "temporarily_unavailable",
            "access token capacity reached",
            false,
        );
    };

    let access_claims = Claims {
        iss: issuer.to_owned(),
        sub: user.id.clone(),
        aud: client.id.clone(),
        azp: client.id.clone(),
        iat: now_secs,
        exp: access_exp,
        auth_time: Some(auth_time),
        jti: Some(jti.clone()),
        scope: Some(scope_str.clone()),
        ..Claims::default()
    };

    let Ok(access_token) = sign_rs256(key_pair, &access_claims) else {
        revocation.discard_access_token(&jti);
        return oauth_error(500, "server_error", "failed to sign access token", false);
    };

    let at_hash = compute_at_hash(&access_token);
    let mut id_claims = Claims {
        iss: issuer.to_owned(),
        sub: user.id.clone(),
        aud: client.id.clone(),
        azp: client.id.clone(),
        iat: now_secs,
        exp: id_exp,
        auth_time: Some(auth_time),
        nonce: nonce.map(str::to_owned),
        at_hash: Some(at_hash),
        ..Claims::default()
    };
    populate_user_claims(&mut id_claims, user, scopes);

    let Ok(id_token) = sign_rs256(key_pair, &id_claims) else {
        revocation.discard_access_token(&jti);
        return oauth_error(500, "server_error", "failed to sign id token", false);
    };

    let refresh_token = match refresh_reply {
        Some(RefreshReply::Existing(token)) => Some(token.to_owned()),
        Some(RefreshReply::Replace(original)) => {
            let Some(token) = revocation.rotate_refresh_token(original, now_secs) else {
                revocation.discard_access_token(&jti);
                return oauth_error(
                    400,
                    "invalid_grant",
                    "invalid or expired refresh token",
                    false,
                );
            };
            Some(token)
        }
        None => None,
    };

    let mut body = json!({
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": ACCESS_TOKEN_TTL_SECS,
        "id_token": id_token,
        "scope": scope_str,
    });
    if let Some(rt) = refresh_token
        && let Some(obj) = body.as_object_mut()
    {
        obj.insert("refresh_token".to_owned(), Value::String(rt));
    }

    let mut resp = json_response_with_cors(200, &body, TOKEN_CORS_METHODS, NO_STORE);
    resp.headers
        .push(("Pragma".to_owned(), "no-cache".to_owned()));
    resp
}

/// Populates ID Token user claims according to the granted OIDC scopes.
pub(crate) fn populate_user_claims(claims: &mut Claims, user: &AuthUser, scopes: &[String]) {
    if scopes.iter().any(|s| s == "profile") {
        let display = if user.display_name.is_empty() {
            user.name.clone()
        } else {
            user.display_name.clone()
        };
        claims.name = Some(display);
        claims.preferred_username = Some(user.name.clone());
        claims.nickname = Some(user.name.clone());
    }
    if scopes.iter().any(|s| s == "email") && !user.email.is_empty() {
        claims.email = Some(user.email.clone());
        claims.email_verified = Some(true);
    }
    if scopes.iter().any(|s| s == "groups") {
        claims.groups = Some(user.groups.clone());
    }
}

fn verify_live_user<'a>(
    users: &'a [AuthUser],
    auth_secret: &[u8],
    client: &OidcClient,
    user_id: &str,
    expected_username: &str,
    expected_fingerprint: &str,
) -> Option<&'a AuthUser> {
    let user = users.iter().find(|u| u.id == user_id)?;
    if user.name != expected_username {
        return None;
    }
    if cred_fingerprint(auth_secret, user) != expected_fingerprint {
        return None;
    }
    if !client.allows_user(user) {
        return None;
    }
    Some(user)
}

fn authenticate_client<'a>(
    req: &OidcRequest<'_>,
    form: &[(String, String)],
    clients: &'a [OidcClient],
) -> Result<(&'a OidcClient, bool), OidcResponse> {
    let basic = parse_basic_auth(req.header("authorization"));
    let form_id = form
        .iter()
        .find(|(k, _)| k == "client_id")
        .map(|(_, v)| v.as_str())
        .filter(|s| !s.is_empty());
    let form_secret = form
        .iter()
        .find(|(k, _)| k == "client_secret")
        .map(|(_, v)| v.as_str())
        .filter(|s| !s.is_empty());

    if basic.is_some() && form_secret.is_some() {
        return Err(oauth_error(
            400,
            "invalid_request",
            "multiple client authentication methods used",
            false,
        ));
    }

    let (client_id, presented_secret, used_basic) = match basic {
        Some((id, secret)) => {
            if let Some(fid) = form_id
                && fid != id
            {
                return Err(oauth_error(
                    400,
                    "invalid_request",
                    "client_id mismatch between Authorization header and form body",
                    false,
                ));
            }
            (id, Some(secret), true)
        }
        None => {
            let Some(id) = form_id else {
                return Err(oauth_error(
                    401,
                    "invalid_client",
                    "missing client authentication",
                    false,
                ));
            };
            (id.to_owned(), form_secret.map(str::to_owned), false)
        }
    };

    let Some(client) = clients.iter().find(|c| c.id == client_id) else {
        return Err(oauth_error(
            401,
            "invalid_client",
            "unknown client",
            used_basic,
        ));
    };

    if client.public {
        if presented_secret.is_some() {
            return Err(oauth_error(
                401,
                "invalid_client",
                "public client must not send client_secret",
                used_basic,
            ));
        }
        return Ok((client, used_basic));
    }

    let Some(secret) = presented_secret else {
        return Err(oauth_error(
            401,
            "invalid_client",
            "confidential client must authenticate with client_secret",
            used_basic,
        ));
    };
    if !client.verify_secret(&secret) {
        warn!(
            client_id = client.id,
            "OIDC client secret verification failed"
        );
        return Err(oauth_error(
            401,
            "invalid_client",
            "invalid client credentials",
            used_basic,
        ));
    }

    Ok((client, used_basic))
}

/// Parses HTTP Basic authentication header (`client_secret_basic`, RFC 6749 §2.3.1).
fn parse_basic_auth(header: Option<&str>) -> Option<(String, String)> {
    let value = header?.trim();
    let (scheme, encoded) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = STANDARD.decode(encoded.trim()).ok()?;
    let text = String::from_utf8(decoded).ok()?;
    let (raw_id, raw_secret) = text.split_once(':')?;
    // RFC 6749 §2.3.1 form-urlencodes id and secret inside Basic credentials.
    Some((
        decode_form_component(raw_id),
        decode_form_component(raw_secret),
    ))
}

/// Verifies PKCE S256: `BASE64URL(SHA256(code_verifier)) == code_challenge` (constant-time).
pub fn verify_pkce_s256(code_verifier: &str, expected_challenge: &str) -> bool {
    if !(43..=128).contains(&code_verifier.len())
        || !code_verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
    {
        return false;
    }
    let computed = compute_pkce_s256(code_verifier);
    ct_eq(computed.as_bytes(), expected_challenge.as_bytes())
}

/// Computes PKCE S256 `code_challenge` from a `code_verifier`.
pub fn compute_pkce_s256(code_verifier: &str) -> String {
    let hash = digest::digest(&digest::SHA256, code_verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(hash.as_ref())
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    for (x, y) in a.iter().zip(b) {
        diff |= usize::from(x ^ y);
    }
    diff == 0
}

fn oauth_error(status: u16, error: &str, description: &str, www_basic: bool) -> OidcResponse {
    let body = json!({
        "error": error,
        "error_description": description,
    });
    let mut resp = json_response_with_cors(status, &body, TOKEN_CORS_METHODS, NO_STORE);
    resp.headers
        .push(("Pragma".to_owned(), "no-cache".to_owned()));
    if www_basic {
        resp.headers.push((
            "WWW-Authenticate".to_owned(),
            "Basic realm=\"oidc\"".to_owned(),
        ));
    }
    resp
}
