//! Wire-compatible pure-Rust implementation of the `minisign` public key and
//! signature formats.

use std::fmt;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use blake2::{Blake2b512, Digest};
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey};
use subtle::ConstantTimeEq;

/// Legacy minisign signature algorithm identifier (signs message directly).
pub const ALG_LEGACY: &str = "Ed";

/// Prehashed minisign signature algorithm identifier (signs `BLAKE2b-512(msg)`).
pub const ALG_PREHASHED: &str = "ED";

/// Length of a minisign key identifier in bytes.
pub const KEY_ID_LEN: usize = 8;

/// Length of an Ed25519 public key in bytes.
pub const PUBLIC_KEY_LEN: usize = 32;

/// Length of an Ed25519 signature in bytes.
pub const SIGNATURE_LEN: usize = 64;

/// Required prefix on the first line of `.pub`, `.key`, and `.minisig` files.
pub const UNTRUSTED_COMMENT_PREFIX: &str = "untrusted comment: ";

/// Required prefix on the third line of `.minisig` files.
pub const TRUSTED_COMMENT_PREFIX: &str = "trusted comment: ";

const PUBLIC_KEY_BLOB_LEN: usize = 2 + KEY_ID_LEN + PUBLIC_KEY_LEN; // 42
const SIGNATURE_BLOB_LEN: usize = 2 + KEY_ID_LEN + SIGNATURE_LEN; // 74

/// An 8-byte minisign key identifier.
///
/// Displays as 16 uppercase hexadecimal characters representing the little-endian
/// `u64` value, matching the official `minisign` CLI.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyId(pub [u8; KEY_ID_LEN]);

impl fmt::Debug for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyId({self})")
    }
}

impl KeyId {
    /// Creates a `KeyId` from raw bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; KEY_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// Returns the raw 8-byte key identifier.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; KEY_ID_LEN] {
        &self.0
    }

    /// Interprets the key identifier as a little-endian `u64`.
    #[must_use]
    pub const fn to_u64(self) -> u64 {
        u64::from_le_bytes(self.0)
    }

    /// Constant-time equality comparison against another `KeyId`.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:016X}", self.to_u64())
    }
}

/// A parsed minisign Ed25519 public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicKey {
    /// 8-byte minisign key identifier.
    pub id: KeyId,
    /// Raw 32-byte Ed25519 public key.
    pub key: [u8; PUBLIC_KEY_LEN],
}

impl PublicKey {
    /// Encodes this public key into the single-line base64 minisign format
    /// (`"Ed" || key_id(8) || ed25519_pub(32)`).
    #[must_use]
    pub fn to_base64(&self) -> String {
        let mut buf = [0u8; PUBLIC_KEY_BLOB_LEN];
        buf[..2].copy_from_slice(ALG_LEGACY.as_bytes());
        buf[2..10].copy_from_slice(&self.id.0);
        buf[10..42].copy_from_slice(&self.key);
        STANDARD.encode(buf)
    }

    /// Encodes this public key into the 2-line minisign `.pub` file format.
    ///
    /// If `untrusted_comment` is empty, uses `"minisign public key <KEY_ID>"`.
    #[must_use]
    pub fn to_pub_file(&self, untrusted_comment: &str) -> String {
        let comment = if untrusted_comment.is_empty() {
            format!("minisign public key {}", self.id)
        } else {
            untrusted_comment.to_owned()
        };
        format!(
            "{UNTRUSTED_COMMENT_PREFIX}{comment}\n{}\n",
            self.to_base64()
        )
    }

    /// Verifies a minisign signature (both primary signature and global signature
    /// over `sig || trusted_comment`) against `msg`.
    ///
    /// Supports both legacy (`Ed`) and prehashed (`ED`, `BLAKE2b-512`) signatures.
    pub fn verify(&self, msg: &[u8], sig: &Signature) -> Result<()> {
        if !self.id.ct_eq(&sig.key_id) {
            bail!(
                "minisign key ID mismatch: signature has {}, public key has {}",
                sig.key_id,
                self.id
            );
        }

        let verifying_key = VerifyingKey::from_bytes(&self.key)
            .map_err(|_| anyhow!("invalid Ed25519 public key"))?;

        let primary_sig = Ed25519Signature::from_bytes(&sig.sig);
        match sig.algorithm.as_str() {
            ALG_PREHASHED => {
                let digest = Blake2b512::digest(msg);
                verifying_key
                    .verify_strict(&digest, &primary_sig)
                    .map_err(|_| anyhow!("minisign prehashed signature verification failed"))?;
            }
            ALG_LEGACY => {
                verifying_key
                    .verify_strict(msg, &primary_sig)
                    .map_err(|_| anyhow!("minisign legacy signature verification failed"))?;
            }
            other => {
                bail!("unsupported minisign signature algorithm: {other:?}");
            }
        }

        // Global signature covers raw 64-byte primary signature || trusted_comment bytes.
        let mut global_msg = Vec::with_capacity(SIGNATURE_LEN + sig.trusted_comment.len());
        global_msg.extend_from_slice(&sig.sig);
        global_msg.extend_from_slice(sig.trusted_comment.as_bytes());

        let global_sig = Ed25519Signature::from_bytes(&sig.global_sig);
        verifying_key
            .verify_strict(&global_msg, &global_sig)
            .map_err(|_| anyhow!("minisign global signature verification failed"))?;

        Ok(())
    }
}

/// Parses a minisign public key from either a full 2-line `.pub` file or a
/// single base64-encoded line.
pub fn parse_public_key(text: &str) -> Result<PublicKey> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        bail!("empty minisign public key");
    }

    let lines: Vec<&str> = trimmed
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();

    let b64_line = match lines.as_slice() {
        [single] => *single,
        [comment, key_line] => {
            if !comment.starts_with(UNTRUSTED_COMMENT_PREFIX) {
                bail!("invalid minisign public key header: missing '{UNTRUSTED_COMMENT_PREFIX}'");
            }
            key_line.trim()
        }
        _ => bail!(
            "invalid minisign public key: expected 1 or 2 lines, got {}",
            lines.len()
        ),
    };

    let raw = STANDARD
        .decode(b64_line)
        .context("invalid base64 in minisign public key")?;

    if raw.len() != PUBLIC_KEY_BLOB_LEN {
        bail!(
            "invalid minisign public key length: expected {PUBLIC_KEY_BLOB_LEN} bytes, got {}",
            raw.len()
        );
    }

    if &raw[..2] != ALG_LEGACY.as_bytes() {
        bail!("invalid minisign public key algorithm prefix");
    }

    let mut id_bytes = [0u8; KEY_ID_LEN];
    id_bytes.copy_from_slice(&raw[2..10]);

    let mut key_bytes = [0u8; PUBLIC_KEY_LEN];
    key_bytes.copy_from_slice(&raw[10..42]);

    // Ensure the decoded bytes represent a valid Ed25519 point.
    VerifyingKey::from_bytes(&key_bytes).map_err(|_| anyhow!("invalid Ed25519 public key"))?;

    Ok(PublicKey {
        id: KeyId(id_bytes),
        key: key_bytes,
    })
}

/// A parsed 4-line minisign signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    /// Signature algorithm: `"Ed"` (legacy) or `"ED"` (prehashed BLAKE2b-512).
    pub algorithm: String,
    /// 8-byte key identifier of the signing key.
    pub key_id: KeyId,
    /// 64-byte Ed25519 signature over the message (or its BLAKE2b-512 hash).
    pub sig: [u8; SIGNATURE_LEN],
    /// Untrusted comment (not covered by signature).
    pub untrusted_comment: String,
    /// Trusted comment (covered by `global_sig`).
    pub trusted_comment: String,
    /// 64-byte Ed25519 signature over `sig || trusted_comment.as_bytes()`.
    pub global_sig: [u8; SIGNATURE_LEN],
}

impl Signature {
    /// Serializes this signature into the canonical 4-line minisign wire format.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut sig_blob = Vec::with_capacity(SIGNATURE_BLOB_LEN);
        sig_blob.extend_from_slice(self.algorithm.as_bytes());
        sig_blob.extend_from_slice(&self.key_id.0);
        sig_blob.extend_from_slice(&self.sig);

        let sig_b64 = STANDARD.encode(&sig_blob);
        let global_b64 = STANDARD.encode(self.global_sig);

        format!(
            "{UNTRUSTED_COMMENT_PREFIX}{}\n{sig_b64}\n{TRUSTED_COMMENT_PREFIX}{}\n{global_b64}\n",
            self.untrusted_comment, self.trusted_comment
        )
        .into_bytes()
    }
}

/// Parses a strict 4-line minisign `.minisig` signature document.
pub fn parse_signature(text: &str) -> Result<Signature> {
    let stripped = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);

    let lines: Vec<&str> = stripped
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();

    if lines.len() != 4 {
        bail!(
            "invalid minisign signature: expected 4 lines, got {}",
            lines.len()
        );
    }

    let untrusted_comment = lines[0]
        .strip_prefix(UNTRUSTED_COMMENT_PREFIX)
        .ok_or_else(|| {
            anyhow!(
                "invalid minisign signature: line 1 must start with '{UNTRUSTED_COMMENT_PREFIX}'"
            )
        })?
        .to_owned();

    let sig_blob = STANDARD
        .decode(lines[1])
        .context("invalid base64 on line 2 of minisign signature")?;

    if sig_blob.len() != SIGNATURE_BLOB_LEN {
        bail!(
            "invalid minisign signature blob length: expected {SIGNATURE_BLOB_LEN} bytes, got {}",
            sig_blob.len()
        );
    }

    let algorithm = match &sig_blob[..2] {
        b"Ed" => ALG_LEGACY.to_owned(),
        b"ED" => ALG_PREHASHED.to_owned(),
        raw_alg => bail!("unsupported minisign signature algorithm: {raw_alg:?}"),
    };

    let mut key_id = [0u8; KEY_ID_LEN];
    key_id.copy_from_slice(&sig_blob[2..10]);

    let mut sig = [0u8; SIGNATURE_LEN];
    sig.copy_from_slice(&sig_blob[10..74]);

    let trusted_comment = lines[2]
        .strip_prefix(TRUSTED_COMMENT_PREFIX)
        .ok_or_else(|| {
            anyhow!("invalid minisign signature: line 3 must start with '{TRUSTED_COMMENT_PREFIX}'")
        })?
        .to_owned();

    let global_blob = STANDARD
        .decode(lines[3])
        .context("invalid base64 on line 4 of minisign signature")?;

    if global_blob.len() != SIGNATURE_LEN {
        bail!(
            "invalid minisign global signature length: expected {SIGNATURE_LEN} bytes, got {}",
            global_blob.len()
        );
    }

    let mut global_sig = [0u8; SIGNATURE_LEN];
    global_sig.copy_from_slice(&global_blob);

    Ok(Signature {
        algorithm,
        key_id: KeyId(key_id),
        sig,
        untrusted_comment,
        trusted_comment,
        global_sig,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_id_little_endian_hex_and_ct_eq() {
        let id = KeyId([0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]);
        assert_eq!(id.to_u64(), 0xefcd_ab89_6745_2301);
        assert_eq!(id.to_string(), "EFCDAB8967452301");
        assert_eq!(format!("{id:?}"), "KeyId(EFCDAB8967452301)");
        assert!(id.ct_eq(&KeyId::from_bytes(*id.as_bytes())));
        assert!(!id.ct_eq(&KeyId([0u8; 8])));

        // Zero-padded uppercase hex.
        let small = KeyId([0x0a, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(small.to_string(), "000000000000000A");
    }

    #[test]
    fn public_key_custom_comment_roundtrip() {
        let pk = parse_public_key("RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3")
            .expect("parse");
        let file = pk.to_pub_file("FerrumGate release signing key");
        assert!(file.starts_with("untrusted comment: FerrumGate release signing key\n"));
        assert_eq!(parse_public_key(&file).expect("re-parse"), pk);
    }
}
