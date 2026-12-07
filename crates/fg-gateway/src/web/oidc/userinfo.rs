//! OIDC UserInfo endpoint (`/__gately_oidc/userinfo`) (WP-56).
//!
//! Authenticates requests with an RS256 Bearer Access Token, checks the
//! immediate revocation index as well as live shared-user / client allow-list
//! state, and returns live profile claims filtered by granted scope.

use serde_json::{Map, Value};

use crate::web::auth::shared::{AuthUser, cred_fingerprint};

use super::jwt::{Claims, verify_rs256};
use super::keys::KeyPair;
use super::model::MAX_FORM_BYTES;
use super::revocation::Revocation;
use super::{
    OidcRequest, OidcResponse, OidcState, cors_preflight_response, json_response_with_cors,
    parse_form_params, unix_seconds,
};

const USERINFO_CORS_METHODS: &str = "GET, POST, OPTIONS";

/// Handles `/__gately_oidc/userinfo` (GET / POST / OPTIONS).
pub fn handle_userinfo(
    req: &OidcRequest<'_>,
    state: &OidcState,
    key_pair: &KeyPair,
    issuer: &str,
    revocation: &Revocation,
) -> OidcResponse {
    if req.method == "OPTIONS" {
        return cors_preflight_response(USERINFO_CORS_METHODS);
    }
    if req.method != "GET" && req.method != "POST" {
        return OidcResponse::method_not_allowed(USERINFO_CORS_METHODS);
    }

    let token = extract_bearer_token(req);
    let Some(token) = token else {
        return unauthorized("missing bearer token");
    };

    let now_secs = unix_seconds(req.now);
    let Ok(claims) = verify_rs256(key_pair, &token, now_secs, true) else {
        return unauthorized("invalid or expired access token");
    };

    let user = match validate_access_subject(state, &claims, issuer, revocation) {
        Ok(user) => user,
        Err(description) => return unauthorized(description),
    };

    // Build live claims filtered strictly by the token's granted scopes.
    let mut obj = Map::new();
    obj.insert("sub".to_owned(), Value::String(user.id.clone()));

    if claims.has_scope("profile") {
        let display = if user.display_name.is_empty() {
            user.name.clone()
        } else {
            user.display_name.clone()
        };
        obj.insert("name".to_owned(), Value::String(display));
        obj.insert(
            "preferred_username".to_owned(),
            Value::String(user.name.clone()),
        );
        obj.insert("nickname".to_owned(), Value::String(user.name.clone()));
    }

    if claims.has_scope("email") && !user.email.is_empty() {
        obj.insert("email".to_owned(), Value::String(user.email.clone()));
        obj.insert("email_verified".to_owned(), Value::Bool(true));
    }

    if claims.has_scope("groups") {
        let groups = user.groups.iter().cloned().map(Value::String).collect();
        obj.insert("groups".to_owned(), Value::Array(groups));
    }

    let body = Value::Object(obj);
    json_response_with_cors(200, &body, USERINFO_CORS_METHODS, "no-store")
}

/// Checks live issuance and authorization state for a signature-verified access token.
pub(super) fn validate_access_subject<'a>(
    state: &'a OidcState,
    claims: &Claims,
    issuer: &str,
    revocation: &Revocation,
) -> Result<&'a AuthUser, &'static str> {
    if claims.iss != issuer || claims.at_hash.is_some() || !claims.has_scope("openid") {
        return Err("token is not a valid access token for this issuer");
    }
    if !revocation.is_access_token_valid(claims) {
        return Err("access token has been revoked");
    }
    let client = state
        .settings
        .find_client(claims.client_id())
        .ok_or("client no longer exists")?;
    let user = state
        .auth_users
        .iter()
        .find(|u| u.id == claims.sub)
        .ok_or("user no longer exists")?;
    // Generation changes and restarts invalidate issuance state.
    let record = claims
        .jti
        .as_deref()
        .and_then(|jti| revocation.access_token_record(jti))
        .ok_or("access token is no longer active")?;
    if record.username != user.name
        || record.cred_fingerprint != cred_fingerprint(&state.auth_secret, user)
    {
        return Err("user credentials or username changed");
    }
    if !client.allows_user(user) {
        return Err("user is no longer permitted for this client");
    }
    Ok(user)
}

fn extract_bearer_token(req: &OidcRequest<'_>) -> Option<String> {
    if let Some(auth) = req.header("authorization") {
        let trimmed = auth.trim();
        if let Some((scheme, rest)) = trimmed.split_once(' ')
            && scheme.eq_ignore_ascii_case("bearer")
        {
            let tok = rest.trim();
            if !tok.is_empty() {
                return Some(tok.to_owned());
            }
        }
        return None;
    }
    if req.method == "POST" && req.body.len() <= MAX_FORM_BYTES {
        let form = parse_form_params(req.body);
        if let Some((_, val)) = form.into_iter().find(|(k, _)| k == "access_token")
            && !val.is_empty()
        {
            return Some(val);
        }
    }
    None
}

fn unauthorized(description: &str) -> OidcResponse {
    let body = serde_json::json!({
        "error": "invalid_token",
        "error_description": description,
    });
    let mut resp = json_response_with_cors(401, &body, USERINFO_CORS_METHODS, "no-store");
    resp.headers.push((
        "WWW-Authenticate".to_owned(),
        format!("Bearer error=\"invalid_token\", error_description=\"{description}\""),
    ));
    resp
}
