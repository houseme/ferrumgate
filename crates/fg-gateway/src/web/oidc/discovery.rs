//! OpenID Connect Discovery 1.0 (`/.well-known/openid-configuration`) and
//! JWKS (`/__gately_oidc/jwks`) endpoints with CORS support (WP-56).

use serde_json::{Value, json};

use super::keys::KeyPair;
use super::model::{
    AUTHORIZE_PATH, INTROSPECTION_PATH, JWKS_PATH, LOGOUT_PATH, REVOKE_PATH, SUPPORTED_SCOPES,
    TOKEN_PATH, USERINFO_PATH,
};
use super::{OidcRequest, OidcResponse, cors_preflight_response, json_response_with_cors};

/// Builds the OpenID Connect Discovery 1.0 metadata document for `issuer`.
pub fn discovery_document(issuer: &str) -> Value {
    let mut document = json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}{AUTHORIZE_PATH}"),
        "token_endpoint": format!("{issuer}{TOKEN_PATH}"),
        "userinfo_endpoint": format!("{issuer}{USERINFO_PATH}"),
        "jwks_uri": format!("{issuer}{JWKS_PATH}"),
        "end_session_endpoint": format!("{issuer}{LOGOUT_PATH}"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "scopes_supported": SUPPORTED_SCOPES,
        "token_endpoint_auth_methods_supported": [
            "client_secret_basic",
            "client_secret_post",
            "none"
        ],
        "claims_supported": [
            "sub",
            "iss",
            "aud",
            "azp",
            "exp",
            "iat",
            "auth_time",
            "nonce",
            "at_hash",
            "name",
            "preferred_username",
            "nickname",
            "email",
            "email_verified",
            "groups"
        ],
        "code_challenge_methods_supported": ["S256"]
    });
    if issuer.starts_with("https://") {
        document["revocation_endpoint"] = json!(format!("{issuer}{REVOKE_PATH}"));
        document["revocation_endpoint_auth_methods_supported"] =
            json!(["client_secret_basic", "client_secret_post"]);
        document["introspection_endpoint"] = json!(format!("{issuer}{INTROSPECTION_PATH}"));
        document["introspection_endpoint_auth_methods_supported"] =
            json!(["client_secret_basic", "client_secret_post"]);
    }
    document
}

/// Handles `/.well-known/openid-configuration` (GET / HEAD / OPTIONS).
pub fn handle_discovery(req: &OidcRequest<'_>, issuer: &str) -> OidcResponse {
    match req.method {
        "OPTIONS" => cors_preflight_response("GET, OPTIONS"),
        "GET" | "HEAD" => {
            let doc = discovery_document(issuer);
            let mut resp =
                json_response_with_cors(200, &doc, "GET, OPTIONS", "public, max-age=3600");
            if req.method == "HEAD" {
                resp.body.clear();
            }
            resp
        }
        _ => OidcResponse::method_not_allowed("GET, OPTIONS"),
    }
}

/// Handles `/__gately_oidc/jwks` (GET / HEAD / OPTIONS).
pub fn handle_jwks(req: &OidcRequest<'_>, key_pair: &KeyPair) -> OidcResponse {
    match req.method {
        "OPTIONS" => cors_preflight_response("GET, OPTIONS"),
        "GET" | "HEAD" => {
            let doc = key_pair.jwks_json();
            let mut resp =
                json_response_with_cors(200, &doc, "GET, OPTIONS", "public, max-age=3600");
            if req.method == "HEAD" {
                resp.body.clear();
            }
            resp
        }
        _ => OidcResponse::method_not_allowed("GET, OPTIONS"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_document_fields() {
        let doc = discovery_document("https://auth.example.com:8443");
        assert_eq!(doc["issuer"], "https://auth.example.com:8443");
        assert_eq!(
            doc["authorization_endpoint"],
            "https://auth.example.com:8443/__gately_oidc/authorize"
        );
        assert_eq!(
            doc["token_endpoint"],
            "https://auth.example.com:8443/__gately_oidc/token"
        );
        assert_eq!(
            doc["revocation_endpoint"],
            "https://auth.example.com:8443/__gately_oidc/revoke"
        );
        assert_eq!(
            doc["revocation_endpoint_auth_methods_supported"],
            json!(["client_secret_basic", "client_secret_post"])
        );
        assert_eq!(
            doc["userinfo_endpoint"],
            "https://auth.example.com:8443/__gately_oidc/userinfo"
        );
        assert_eq!(
            doc["jwks_uri"],
            "https://auth.example.com:8443/__gately_oidc/jwks"
        );
        assert_eq!(
            doc["end_session_endpoint"],
            "https://auth.example.com:8443/__gately_oidc/logout"
        );
        assert_eq!(doc["response_types_supported"], json!(["code"]));
        assert_eq!(doc["response_modes_supported"], json!(["query"]));
        assert_eq!(
            doc["grant_types_supported"],
            json!(["authorization_code", "refresh_token"])
        );
        assert_eq!(
            doc["id_token_signing_alg_values_supported"],
            json!(["RS256"])
        );
        assert_eq!(
            doc["scopes_supported"],
            json!(["openid", "profile", "email", "groups", "offline_access"])
        );
        assert_eq!(
            doc["token_endpoint_auth_methods_supported"],
            json!(["client_secret_basic", "client_secret_post", "none"])
        );
        assert_eq!(doc["code_challenge_methods_supported"], json!(["S256"]));
        assert!(
            discovery_document("http://localhost")
                .get("revocation_endpoint")
                .is_none()
        );
        assert!(
            discovery_document("http://localhost")
                .get("introspection_endpoint")
                .is_none()
        );
    }
}
