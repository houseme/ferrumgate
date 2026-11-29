//! RS256 JWT signing and verification, plus OIDC `at_hash` computation (WP-56).

use std::fmt;

use aws_lc_rs::digest;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rsa::pkcs1v15::{Signature, SigningKey, VerifyingKey};
use rsa::sha2::Sha256;
use rsa::signature::{SignatureEncoding, Signer, Verifier};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::keys::KeyPair;

/// JWT header for RS256-signed OIDC tokens.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwtHeader {
    pub alg: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub typ: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kid: String,
}

/// Standard and OIDC claims carried in ID Tokens and Access Tokens.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claims {
    pub iss: String,
    pub sub: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub aud: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub azp: String,
    pub exp: i64,
    pub iat: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_time: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nickname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub groups: Option<Vec<String>>,
}

impl Claims {
    /// Returns the relying-party client ID associated with this token
    /// (`azp` when present, falling back to `aud`).
    pub fn client_id(&self) -> &str {
        if !self.azp.is_empty() {
            &self.azp
        } else {
            &self.aud
        }
    }

    /// Returns whether this token's `scope` claim grants `name`.
    pub fn has_scope(&self, name: &str) -> bool {
        self.scope
            .as_deref()
            .is_some_and(|s| s.split_ascii_whitespace().any(|item| item == name))
    }
}

/// Errors returned during JWT signing or verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JwtError {
    Malformed,
    UnsupportedAlg(String),
    UnknownKid(String),
    InvalidSignature,
    Expired,
    Serialize(String),
    Deserialize(String),
}

impl fmt::Display for JwtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => write!(f, "JWT 格式无效"),
            Self::UnsupportedAlg(alg) => write!(f, "不支持的 JWT 签名算法：{alg}"),
            Self::UnknownKid(kid) => write!(f, "未知的 JWT 密钥 ID：{kid}"),
            Self::InvalidSignature => write!(f, "JWT 签名验证失败"),
            Self::Expired => write!(f, "JWT 已过期"),
            Self::Serialize(e) => write!(f, "JWT 序列化失败：{e}"),
            Self::Deserialize(e) => write!(f, "JWT 反序列化失败：{e}"),
        }
    }
}

impl std::error::Error for JwtError {}

/// Computes OIDC Core §3.1.3.6 `at_hash` for RS256 (SHA-256):
/// base64url-unpadded encoding of the left-most 128 bits (16 bytes) of
/// `SHA-256(access_token_ascii)`.
pub fn compute_at_hash(access_token: &str) -> String {
    let hash = digest::digest(&digest::SHA256, access_token.as_bytes());
    URL_SAFE_NO_PAD.encode(&hash.as_ref()[..16])
}

/// Signs [`Claims`] as an RS256 JWT (`header.payload.signature`).
pub fn sign_rs256(key: &KeyPair, claims: &Claims) -> Result<String, JwtError> {
    let value = serde_json::to_value(claims).map_err(|e| JwtError::Serialize(e.to_string()))?;
    sign_rs256_value(key, &value)
}

/// Signs an arbitrary JSON claims object as an RS256 JWT.
pub fn sign_rs256_value(key: &KeyPair, claims: &Value) -> Result<String, JwtError> {
    let header = JwtHeader {
        alg: "RS256".to_owned(),
        typ: "JWT".to_owned(),
        kid: key.kid().to_owned(),
    };
    let header_json =
        serde_json::to_vec(&header).map_err(|e| JwtError::Serialize(e.to_string()))?;
    let payload_json =
        serde_json::to_vec(claims).map_err(|e| JwtError::Serialize(e.to_string()))?;

    let header_b64 = URL_SAFE_NO_PAD.encode(header_json);
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload_json);
    let signing_input = format!("{header_b64}.{payload_b64}");

    let signing_key = SigningKey::<Sha256>::new(key.private_key().clone());
    let signature = signing_key.sign(signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(signature.to_bytes());

    Ok(format!("{signing_input}.{sig_b64}"))
}

/// Verifies an RS256 JWT against `key` at `now_secs`.
///
/// Set `check_exp = false` only for RP-Initiated Logout (`id_token_hint`),
/// where OIDC permits expired ID tokens whose signature and issuer are valid.
pub fn verify_rs256(
    key: &KeyPair,
    token: &str,
    now_secs: i64,
    check_exp: bool,
) -> Result<Claims, JwtError> {
    let mut parts = token.split('.');
    let Some(header_b64) = parts.next() else {
        return Err(JwtError::Malformed);
    };
    let Some(payload_b64) = parts.next() else {
        return Err(JwtError::Malformed);
    };
    let Some(sig_b64) = parts.next() else {
        return Err(JwtError::Malformed);
    };
    if parts.next().is_some()
        || header_b64.is_empty()
        || payload_b64.is_empty()
        || sig_b64.is_empty()
    {
        return Err(JwtError::Malformed);
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|_| JwtError::Malformed)?;
    let header: JwtHeader =
        serde_json::from_slice(&header_bytes).map_err(|e| JwtError::Deserialize(e.to_string()))?;
    if header.alg != "RS256" {
        return Err(JwtError::UnsupportedAlg(header.alg));
    }
    if !header.kid.is_empty() && header.kid != key.kid() {
        return Err(JwtError::UnknownKid(header.kid));
    }

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| JwtError::InvalidSignature)?;
    let signature =
        Signature::try_from(sig_bytes.as_slice()).map_err(|_| JwtError::InvalidSignature)?;

    let signing_input = format!("{header_b64}.{payload_b64}");
    let verifying_key = VerifyingKey::<Sha256>::new(key.public_key());
    verifying_key
        .verify(signing_input.as_bytes(), &signature)
        .map_err(|_| JwtError::InvalidSignature)?;

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| JwtError::Malformed)?;
    let claims: Claims =
        serde_json::from_slice(&payload_bytes).map_err(|e| JwtError::Deserialize(e.to_string()))?;

    if check_exp && claims.exp <= now_secs {
        return Err(JwtError::Expired);
    }

    Ok(claims)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::{RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};
    use rsa::pkcs8::EncodePublicKey;

    #[test]
    fn jwt_sign_verify_rs256_and_at_hash() {
        let key = KeyPair::generate().expect("generate RSA key");
        let access_token = "sample-access-token-value";
        let at_hash = compute_at_hash(access_token);
        // Left-half of SHA-256 = 16 bytes -> 22 base64url chars without padding.
        assert_eq!(at_hash.len(), 22);

        let claims = Claims {
            iss: "https://auth.example.com".to_owned(),
            sub: "user-immutable-id".to_owned(),
            aud: "gitea".to_owned(),
            azp: "gitea".to_owned(),
            iat: 1_700_000_000,
            exp: 1_700_003_600,
            auth_time: Some(1_699_999_900),
            nonce: Some("nonce-123".to_owned()),
            at_hash: Some(at_hash.clone()),
            jti: Some("jti-1".to_owned()),
            scope: None,
            preferred_username: Some("alice".to_owned()),
            name: Some("Alice Smith".to_owned()),
            nickname: Some("alice".to_owned()),
            email: Some("alice@example.com".to_owned()),
            email_verified: Some(true),
            groups: Some(vec!["devs".to_owned(), "admins".to_owned()]),
        };

        let token = sign_rs256(&key, &claims).expect("sign RS256");

        // Self-verify.
        let verified = verify_rs256(&key, &token, 1_700_000_100, true).expect("verify RS256");
        assert_eq!(verified, claims);

        // Cross-verify the RS256 signature with an independent crypto backend (AWS-LC).
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3);
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let sig_bytes = URL_SAFE_NO_PAD.decode(parts[2]).expect("sig b64");
        let spki_der = key.public_key().to_public_key_der().expect("SPKI DER");
        // Extract RSA PKCS#1 RSAPublicKey bytes or verify via AWS-LC SPKI?
        // AWS-LC `RSA_PKCS1_2048_8192_SHA256` accepts SubjectPublicKeyInfo OR RSAPublicKey;
        // let's check both header kid and AWS-LC signature verification.
        let header: JwtHeader =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
        assert_eq!(header.alg, "RS256");
        assert_eq!(header.kid, key.kid());

        // Cross-verify with AWS-LC using RSA PKCS#1 public key DER from rsa::pkcs1.
        use rsa::pkcs1::EncodeRsaPublicKey;
        let pkcs1_der = key.public_key().to_pkcs1_der().expect("PKCS#1 DER");
        let aws_pub = UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, pkcs1_der.as_bytes());
        aws_pub
            .verify(signing_input.as_bytes(), &sig_bytes)
            .expect("AWS-LC independent RS256 verification must succeed");
        let _ = spki_der;

        // Tampered payload rejected.
        let mut tampered_payload = parts[1].to_owned();
        tampered_payload.replace_range(
            ..1,
            if tampered_payload.starts_with('A') {
                "B"
            } else {
                "A"
            },
        );
        let tampered = format!("{}.{tampered_payload}.{}", parts[0], parts[2]);
        assert!(verify_rs256(&key, &tampered, 1_700_000_100, true).is_err());

        // Different key rejected.
        let other_key = KeyPair::generate().expect("other key");
        assert!(verify_rs256(&other_key, &token, 1_700_000_100, true).is_err());
    }

    #[test]
    fn jwt_verify_allows_expired_for_logout_only() {
        let key = KeyPair::generate().expect("generate RSA key");
        let claims = Claims {
            iss: "https://auth.example.com".to_owned(),
            sub: "u1".to_owned(),
            aud: "app".to_owned(),
            azp: "app".to_owned(),
            iat: 1_000,
            exp: 2_000,
            ..Claims::default()
        };
        let token = sign_rs256(&key, &claims).expect("sign");

        // Strict verification rejects at and after `exp`.
        assert_eq!(
            verify_rs256(&key, &token, 2_000, true),
            Err(JwtError::Expired)
        );
        assert_eq!(
            verify_rs256(&key, &token, 9_999, true),
            Err(JwtError::Expired)
        );

        // Logout hint mode accepts expired token with valid signature.
        let ok = verify_rs256(&key, &token, 9_999, false).expect("logout allows expired");
        assert_eq!(ok.sub, "u1");
    }
}
