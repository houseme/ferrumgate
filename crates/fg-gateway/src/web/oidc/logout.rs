//! OIDC RP-Initiated Logout endpoint (`/__gately_oidc/logout`) (WP-56).
//!
//! Clears the OIDC virtual-site session cookie (and parent SSO cookie when the
//! issuer host lies within an SSO domain). Validates `id_token_hint` (allowing
//! expired tokens signed by this issuer), `client_id`, and
//! `post_logout_redirect_uri` (registered redirect URI or same origin); falls
//! back to `/__gately_oidc/login` whenever the redirect target cannot be
//! verified.

use crate::web::auth::SSO_COOKIE;
use crate::web::auth::shared::sso_for;

use super::jwt::verify_rs256;
use super::keys::KeyPair;
use super::model::{LOGIN_PATH, MAX_FORM_BYTES, OIDC_SESSION_COOKIE};
use super::validate::ParsedIssuer;
use super::{
    OidcRequest, OidcResponse, OidcState, append_query_params, parse_form_params,
    parse_query_params, unix_seconds,
};

/// Handles `/__gately_oidc/logout` (GET / POST).
pub fn handle_logout(
    req: &OidcRequest<'_>,
    state: &OidcState,
    key_pair: &KeyPair,
    issuer: &ParsedIssuer,
) -> OidcResponse {
    if req.method != "GET" && req.method != "POST" {
        return OidcResponse::method_not_allowed("GET, POST");
    }

    let params = if req.method == "POST" && !req.body.is_empty() && req.body.len() <= MAX_FORM_BYTES
    {
        let mut combined = parse_query_params(req.query);
        combined.extend(parse_form_params(req.body));
        combined
    } else {
        parse_query_params(req.query)
    };

    let get = |name: &str| -> &str {
        params
            .iter()
            .find(|(k, _)| k == name)
            .map_or("", |(_, v)| v.as_str())
    };

    let id_token_hint = get("id_token_hint");
    let client_id_param = get("client_id");
    let post_logout_uri = get("post_logout_redirect_uri");
    let state_param = get("state");

    // Always clear OIDC session cookie (+ SSO cookie if issuer is in an SSO domain).
    let secure_attr = if issuer.is_https() { "; Secure" } else { "" };
    let mut set_cookies = vec![format!(
        "{OIDC_SESSION_COOKIE}=; Path=/; HttpOnly; Max-Age=0; SameSite=Lax{secure_attr}"
    )];
    if let Some(sso_domain) = sso_for(&state.sso_domains, &issuer.host) {
        set_cookies.push(format!(
            "{SSO_COOKIE}=; Domain={sso_domain}; Path=/; HttpOnly; Max-Age=0; SameSite=Lax{secure_attr}"
        ));
    }

    // Validate post_logout_redirect_uri when present.
    let now_secs = unix_seconds(req.now);
    let validated_target = resolve_post_logout_redirect(
        state,
        key_pair,
        &issuer.canonical,
        id_token_hint,
        client_id_param,
        post_logout_uri,
        state_param,
        now_secs,
    );

    let location = validated_target.unwrap_or_else(|| LOGIN_PATH.to_owned());
    OidcResponse::redirect(location, set_cookies)
}

#[allow(clippy::too_many_arguments)]
fn resolve_post_logout_redirect(
    state: &OidcState,
    key_pair: &KeyPair,
    issuer: &str,
    id_token_hint: &str,
    client_id_param: &str,
    post_logout_uri: &str,
    state_param: &str,
    now_secs: i64,
) -> Option<String> {
    if post_logout_uri.is_empty() {
        return None;
    }

    let hint_client_id = if !id_token_hint.is_empty() {
        // Logout explicitly allows expired ID tokens (`check_exp = false`)
        // provided signature and issuer match.
        let claims = verify_rs256(key_pair, id_token_hint, now_secs, false).ok()?;
        if claims.iss != issuer {
            return None;
        }
        let cid = claims.client_id().to_owned();
        if cid.is_empty() {
            return None;
        }
        Some(cid)
    } else {
        None
    };

    let target_client_id = match (hint_client_id.as_deref(), client_id_param) {
        (Some(hint_cid), "") => hint_cid,
        (Some(hint_cid), explicit_cid) => {
            if hint_cid != explicit_cid {
                return None;
            }
            hint_cid
        }
        (None, "") => return None,
        (None, explicit_cid) => explicit_cid,
    };

    let client = state.settings.find_client(target_client_id)?;
    if !client.allows_post_logout_uri(post_logout_uri) {
        return None;
    }

    if state_param.is_empty() {
        Some(post_logout_uri.to_owned())
    } else {
        Some(append_query_params(
            post_logout_uri,
            &[("state", state_param)],
        ))
    }
}
