//! 2048-bit RSA signing keys, PKCS#8 PEM serialization, JWK export, and
//! RFC 7638 SHA-256 JWK thumbprint (`kid`) (WP-56).

use std::fmt;

use aws_lc_rs::digest;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use rsa::rand_core::UnwrapErr;
use rsa::traits::PublicKeyParts;
use rsa::{PrivateKey, PublicKey};
use serde_json::{Value, json};

/// Key size for generated OIDC RSA signing keys (2048 bits).
pub const RSA_KEY_BITS: usize = 2048;

/// Errors returned when generating or loading an RSA signing key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyError {
    Generation(String),
    PemDecode(String),
    PemEncode(String),
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Generation(e) => write!(f, "RSA 密钥生成失败：{e}"),
            Self::PemDecode(e) => write!(f, "RSA 私钥 PEM 解析失败：{e}"),
            Self::PemEncode(e) => write!(f, "RSA 私钥 PEM 编码失败：{e}"),
        }
    }
}

impl std::error::Error for KeyError {}

/// An RSA signing key pair together with its precomputed public JWK and
/// RFC 7638 SHA-256 JWK thumbprint (`kid`).
#[derive(Clone, Debug)]
pub struct KeyPair {
    private_key: PrivateKey,
    pem: String,
    public_jwk: Value,
    kid: String,
}

impl KeyPair {
    /// Generates a fresh 2048-bit RSA key pair using OS randomness.
    pub fn generate() -> Result<Self, KeyError> {
        let mut rng = UnwrapErr(getrandom::SysRng);
        let private_key = PrivateKey::new(&mut rng, RSA_KEY_BITS)
            .map_err(|err| KeyError::Generation(err.to_string()))?;
        Self::from_private_key(private_key)
    }

    /// Loads an RSA key pair from a PKCS#8 PEM string (`-----BEGIN PRIVATE KEY-----`).
    pub fn from_pem(pem: &str) -> Result<Self, KeyError> {
        let private_key = PrivateKey::from_pkcs8_pem(pem.trim())
            .map_err(|err| KeyError::PemDecode(err.to_string()))?;
        Self::from_private_key(private_key)
    }

    /// Builds a `KeyPair` from a `rsa::PrivateKey`.
    pub fn from_private_key(private_key: PrivateKey) -> Result<Self, KeyError> {
        let pem = private_key
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|err| KeyError::PemEncode(err.to_string()))?
            .to_string();
        let public = PublicKey::from(&private_key);
        let (n_b64, e_b64) = rsa_public_jwk_coords(&public);
        let kid = rsa_jwk_thumbprint(&n_b64, &e_b64);
        let public_jwk = json!({
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": kid,
            "n": n_b64,
            "e": e_b64,
        });
        Ok(Self {
            private_key,
            pem,
            public_jwk,
            kid,
        })
    }

    /// Returns the PKCS#8 PEM representation of the private key.
    pub fn to_pem(&self) -> String {
        self.pem.clone()
    }

    /// Returns the underlying `rsa::PrivateKey`.
    pub fn private_key(&self) -> &PrivateKey {
        &self.private_key
    }

    /// Returns the corresponding `rsa::PublicKey`.
    pub fn public_key(&self) -> PublicKey {
        PublicKey::from(&self.private_key)
    }

    /// Returns the RFC 7638 SHA-256 JWK thumbprint used as JWT `kid`.
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// Returns the public JWK JSON object.
    pub fn public_jwk(&self) -> &Value {
        &self.public_jwk
    }

    /// Returns the JWKS document JSON (`{"keys": [...]}`).
    pub fn jwks_json(&self) -> Value {
        json!({ "keys": [self.public_jwk] })
    }
}

/// Computes the RFC 7638 SHA-256 JWK thumbprint for an RSA public key from its
/// base64url-encoded `n` and `e` components.
///
/// Canonical JSON per RFC 7638 §3.2: `{"e":"<e>","kty":"RSA","n":"<n>"}`.
pub fn rsa_jwk_thumbprint(n_b64: &str, e_b64: &str) -> String {
    let canonical = format!("{{\"e\":\"{e_b64}\",\"kty\":\"RSA\",\"n\":\"{n_b64}\"}}");
    let hash = digest::digest(&digest::SHA256, canonical.as_bytes());
    URL_SAFE_NO_PAD.encode(hash.as_ref())
}

/// Extracts `(n, e)` as RFC 7518 Base64urlUInt strings (minimal big-endian
/// unsigned octets, no leading zero bytes).
fn rsa_public_jwk_coords(public: &PublicKey) -> (String, String) {
    let n_bytes = public.n().to_be_bytes();
    let e_bytes = public.e().to_be_bytes();
    (
        encode_base64url_uint(&n_bytes),
        encode_base64url_uint(&e_bytes),
    )
}

fn encode_base64url_uint(be_bytes: &[u8]) -> String {
    let first_nonzero = be_bytes.iter().position(|&b| b != 0);
    let trimmed = match first_nonzero {
        Some(idx) => &be_bytes[idx..],
        None => &[0u8],
    };
    URL_SAFE_NO_PAD.encode(trimmed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kid_matches_rfc7638_vector() {
        // Official RFC 7638 §3.1 test vector.
        let n = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";
        let e = "AQAB";
        assert_eq!(
            rsa_jwk_thumbprint(n, e),
            "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
        );
    }

    #[test]
    fn keypair_generate_pem_roundtrip_and_jwk() {
        let pair = KeyPair::generate().expect("generate 2048-bit RSA");
        let pem = pair.to_pem();
        assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----"));
        let reloaded = KeyPair::from_pem(&pem).expect("reload PKCS#8 PEM");
        assert_eq!(pair.kid(), reloaded.kid());
        assert_eq!(pair.public_jwk(), reloaded.public_jwk());
        assert_eq!(pair.public_jwk()["kty"], "RSA");
        assert_eq!(pair.public_jwk()["use"], "sig");
        assert_eq!(pair.public_jwk()["alg"], "RS256");
        assert_eq!(pair.public_jwk()["kid"], pair.kid());
        assert_eq!(pair.public_jwk()["e"], "AQAB");
        // 2048-bit modulus is 256 bytes -> 342 base64url chars without padding.
        let n = pair.public_jwk()["n"].as_str().expect("n string");
        assert_eq!(URL_SAFE_NO_PAD.decode(n).unwrap().len(), 256);
    }
}
