//! Encrypted backup envelope (`scrypt` KDF + AES-256-GCM AEAD).
//!
//! Primary FerrumGate envelope format (`"FGBK\x01"`):
//! ```text
//! [0..5]             Magic header: b"FGBK\x01"
//! [5]                scrypt log2(N) (u8, default 15 => N = 32768)
//! [6..10]            scrypt r (u32 big-endian, default 8)
//! [10..14]           scrypt p (u32 big-endian, default 1)
//! [14]               salt length (u8, 16 or 32; default 16)
//! [15..15+salt_len]  random salt from OS CSPRNG
//! [..+12]            random 12-byte AES-256-GCM nonce
//! [..]               AES-256-GCM ciphertext || 16-byte tag (AAD = full header through nonce)
//! ```
//!
//! For migration compatibility with upstream Gately encrypted backups (WP-70 §3.4),
//! [`decrypt`] and [`is_encrypted`] also recognize the legacy `GATELYBK1` envelope
//! (`magic[9] || salt[16] || nonce[12] || ciphertext+tag`, scrypt N=32768, r=8, p=1,
//! AAD = `GATELYBK1`).

use std::fmt;

use aes_gcm::{
    Aes256Gcm, Key, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use scrypt::{Params as ScryptParams, scrypt};

/// Primary FerrumGate backup envelope magic header (`"FGBK\x01"`).
pub const MAGIC: &[u8; 5] = b"FGBK\x01";

/// Legacy upstream Gately encrypted backup magic header.
pub const LEGACY_GATELY_MAGIC: &[u8; 9] = b"GATELYBK1";

/// Default salt length in bytes.
pub const DEFAULT_SALT_LEN: usize = 16;

/// AES-256-GCM nonce length in bytes.
pub const NONCE_LEN: usize = 12;

/// AES-256-GCM authentication tag length in bytes.
pub const TAG_LEN: usize = 16;

/// Default scrypt log2(N) (`2^15 = 32768`).
pub const DEFAULT_SCRYPT_LOG_N: u8 = 15;
/// Default scrypt block size parameter `r`.
pub const DEFAULT_SCRYPT_R: u32 = 8;
/// Default scrypt parallelization parameter `p`.
pub const DEFAULT_SCRYPT_P: u32 = 1;

/// Safety upper bounds for untrusted scrypt parameters parsed from an envelope header.
const MIN_SCRYPT_LOG_N: u8 = 1;
const MAX_SCRYPT_LOG_N: u8 = 20;
const MAX_SCRYPT_R: u32 = 32;
const MAX_SCRYPT_P: u32 = 16;

/// KDF parameters recorded in the `"FGBK\x01"` envelope header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub log_n: u8,
    pub r: u32,
    pub p: u32,
    pub salt_len: u8,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            log_n: DEFAULT_SCRYPT_LOG_N,
            r: DEFAULT_SCRYPT_R,
            p: DEFAULT_SCRYPT_P,
            salt_len: DEFAULT_SALT_LEN as u8,
        }
    }
}

/// Errors produced by backup encryption or decryption.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CryptoError {
    EmptyPassword,
    InvalidFormat(String),
    InvalidParams(String),
    DecryptionFailed,
    RngFailed(String),
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyPassword => write!(f, "backup encryption password cannot be empty"),
            Self::InvalidFormat(msg) => write!(f, "invalid encrypted backup format: {msg}"),
            Self::InvalidParams(msg) => write!(f, "invalid scrypt parameters: {msg}"),
            Self::DecryptionFailed => {
                write!(
                    f,
                    "backup decryption failed: wrong password or corrupted data"
                )
            }
            Self::RngFailed(msg) => write!(f, "OS random generator failed: {msg}"),
        }
    }
}

impl std::error::Error for CryptoError {}

/// Returns `true` if `data` begins with a recognized encrypted backup magic header.
pub fn is_encrypted(data: &[u8]) -> bool {
    data.starts_with(MAGIC) || data.starts_with(LEGACY_GATELY_MAGIC)
}

/// Derives a 256-bit AES key from `password` and `salt` using `scrypt`.
pub fn derive_key(
    password: &str,
    salt: &[u8],
    log_n: u8,
    r: u32,
    p: u32,
) -> Result<[u8; 32], CryptoError> {
    if password.is_empty() {
        return Err(CryptoError::EmptyPassword);
    }
    if !(MIN_SCRYPT_LOG_N..=MAX_SCRYPT_LOG_N).contains(&log_n)
        || r == 0
        || r > MAX_SCRYPT_R
        || p == 0
        || p > MAX_SCRYPT_P
    {
        return Err(CryptoError::InvalidParams(format!(
            "log_n={log_n}, r={r}, p={p} out of safe bounds"
        )));
    }
    let params = ScryptParams::new(log_n, r, p)
        .map_err(|err| CryptoError::InvalidParams(err.to_string()))?;
    let mut key = [0u8; 32];
    scrypt(password.as_bytes(), salt, &params, &mut key)
        .map_err(|err| CryptoError::InvalidParams(err.to_string()))?;
    Ok(key)
}

/// Encrypts `plaintext` into a `"FGBK\x01"` envelope using default strong scrypt parameters
/// (`N = 32768, r = 8, p = 1`, 16-byte random salt, 12-byte random nonce).
pub fn encrypt(plaintext: &[u8], password: &str) -> Result<Vec<u8>, CryptoError> {
    encrypt_with_params(plaintext, password, KdfParams::default())
}

/// Encrypts `plaintext` into a `"FGBK\x01"` envelope with explicit [`KdfParams`].
pub fn encrypt_with_params(
    plaintext: &[u8],
    password: &str,
    params: KdfParams,
) -> Result<Vec<u8>, CryptoError> {
    if password.is_empty() {
        return Err(CryptoError::EmptyPassword);
    }
    if params.salt_len != 16 && params.salt_len != 32 {
        return Err(CryptoError::InvalidParams(format!(
            "salt length must be 16 or 32, got {}",
            params.salt_len
        )));
    }

    let mut salt = vec![0u8; usize::from(params.salt_len)];
    getrandom::fill(&mut salt).map_err(|err| CryptoError::RngFailed(err.to_string()))?;

    let mut nonce_bytes = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce_bytes).map_err(|err| CryptoError::RngFailed(err.to_string()))?;

    let key_bytes = derive_key(password, &salt, params.log_n, params.r, params.p)?;

    // Build authenticated header: magic || log_n || r || p || salt_len || salt || nonce.
    let header_len = MAGIC.len() + 1 + 4 + 4 + 1 + salt.len() + NONCE_LEN;
    let mut out = Vec::with_capacity(header_len + plaintext.len() + TAG_LEN);
    out.extend_from_slice(MAGIC);
    out.push(params.log_n);
    out.extend_from_slice(&params.r.to_be_bytes());
    out.extend_from_slice(&params.p.to_be_bytes());
    out.push(params.salt_len);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce_bytes);

    let key = Key::<Aes256Gcm>::from(key_bytes);
    let cipher = Aes256Gcm::new(&key);
    let nonce = Nonce::from(nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: &out[..header_len],
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;

    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypts an encrypted backup envelope (`"FGBK\x01"` or legacy `"GATELYBK1"`).
///
/// Any wrong password, truncated payload, or bit-flip anywhere in the header or
/// ciphertext returns [`CryptoError::DecryptionFailed`] (or [`CryptoError::InvalidFormat`]
/// when the envelope header itself cannot be parsed).
pub fn decrypt(data: &[u8], password: &str) -> Result<Vec<u8>, CryptoError> {
    decrypt_with_budget(data, password, None)
}

/// Decrypts an archive using the default scrypt work and memory costs or lower.
/// Legacy envelopes always use the default parameters.
#[cfg(unix)]
pub fn decrypt_with_default_budget(data: &[u8], password: &str) -> Result<Vec<u8>, CryptoError> {
    const MAX_WORK: u64 =
        (1_u64 << DEFAULT_SCRYPT_LOG_N) * DEFAULT_SCRYPT_R as u64 * DEFAULT_SCRYPT_P as u64;
    decrypt_with_budget(data, password, Some(MAX_WORK))
}

fn decrypt_with_budget(
    data: &[u8],
    password: &str,
    max_work: Option<u64>,
) -> Result<Vec<u8>, CryptoError> {
    if password.is_empty() {
        return Err(CryptoError::EmptyPassword);
    }
    if data.starts_with(MAGIC) {
        decrypt_fgbk(data, password, max_work)
    } else if data.starts_with(LEGACY_GATELY_MAGIC) {
        decrypt_legacy_gately(data, password)
    } else {
        Err(CryptoError::InvalidFormat(
            "unrecognized encrypted backup magic header".into(),
        ))
    }
}

fn within_scrypt_budget(log_n: u8, r: u32, p: u32, limit: u64) -> bool {
    1_u64
        .checked_shl(log_n.into())
        .is_some_and(|n| n.saturating_mul(r.into()).saturating_mul(p.max(1).into()) <= limit)
}

fn decrypt_fgbk(
    data: &[u8],
    password: &str,
    max_work: Option<u64>,
) -> Result<Vec<u8>, CryptoError> {
    // Fixed prefix: magic(5) + log_n(1) + r(4) + p(4) + salt_len(1) = 15 bytes.
    const FIXED_PREFIX_LEN: usize = MAGIC.len() + 1 + 4 + 4 + 1;
    if data.len() < FIXED_PREFIX_LEN {
        return Err(CryptoError::DecryptionFailed);
    }

    let log_n = data[5];
    let r = u32::from_be_bytes([data[6], data[7], data[8], data[9]]);
    let p = u32::from_be_bytes([data[10], data[11], data[12], data[13]]);
    let salt_len = usize::from(data[14]);
    if salt_len != 16 && salt_len != 32 {
        return Err(CryptoError::DecryptionFailed);
    }

    let salt_start = FIXED_PREFIX_LEN;
    let nonce_start = salt_start + salt_len;
    let ciphertext_start = nonce_start + NONCE_LEN;
    if data.len() < ciphertext_start + TAG_LEN {
        return Err(CryptoError::DecryptionFailed);
    }
    if max_work.is_some_and(|limit| !within_scrypt_budget(log_n, r, p, limit)) {
        return Err(CryptoError::InvalidParams(
            "backup exceeds preflight scrypt budget".into(),
        ));
    }

    let salt = &data[salt_start..nonce_start];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    nonce_bytes.copy_from_slice(&data[nonce_start..ciphertext_start]);
    let aad = &data[..ciphertext_start];
    let ciphertext = &data[ciphertext_start..];

    let key_bytes = derive_key(password, salt, log_n, r, p)?;
    let key = Key::<Aes256Gcm>::from(key_bytes);
    let cipher = Aes256Gcm::new(&key);
    let nonce = Nonce::from(nonce_bytes);
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)
}

fn decrypt_legacy_gately(data: &[u8], password: &str) -> Result<Vec<u8>, CryptoError> {
    let salt_start = LEGACY_GATELY_MAGIC.len();
    let nonce_start = salt_start + DEFAULT_SALT_LEN;
    let ciphertext_start = nonce_start + NONCE_LEN;
    if data.len() < ciphertext_start + TAG_LEN {
        return Err(CryptoError::DecryptionFailed);
    }

    let salt = &data[salt_start..nonce_start];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    nonce_bytes.copy_from_slice(&data[nonce_start..ciphertext_start]);
    let ciphertext = &data[ciphertext_start..];

    let key_bytes = derive_key(
        password,
        salt,
        DEFAULT_SCRYPT_LOG_N,
        DEFAULT_SCRYPT_R,
        DEFAULT_SCRYPT_P,
    )?;
    let key = Key::<Aes256Gcm>::from(key_bytes);
    let cipher = Aes256Gcm::new(&key);
    let nonce = Nonce::from(nonce_bytes);
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad: LEGACY_GATELY_MAGIC,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast_params() -> KdfParams {
        KdfParams {
            log_n: 10,
            r: 8,
            p: 1,
            salt_len: 16,
        }
    }

    #[test]
    fn preflight_budget_covers_only_default_or_lower_scrypt_cost() {
        let work = (1_u64 << DEFAULT_SCRYPT_LOG_N)
            * u64::from(DEFAULT_SCRYPT_R)
            * u64::from(DEFAULT_SCRYPT_P);
        assert!(within_scrypt_budget(
            DEFAULT_SCRYPT_LOG_N,
            DEFAULT_SCRYPT_R,
            DEFAULT_SCRYPT_P,
            work
        ));
        assert!(!within_scrypt_budget(
            DEFAULT_SCRYPT_LOG_N + 1,
            DEFAULT_SCRYPT_R,
            DEFAULT_SCRYPT_P,
            work
        ));
        assert!(!within_scrypt_budget(
            DEFAULT_SCRYPT_LOG_N,
            DEFAULT_SCRYPT_R,
            DEFAULT_SCRYPT_P + 1,
            work
        ));
        assert!(!within_scrypt_budget(u8::MAX, u32::MAX, u32::MAX, work));
    }

    #[test]
    fn crypto_roundtrip_default_and_32_byte_salt() {
        let plain = b"{\"ferrumgate\":\"backup-payload\"}";
        let enc = encrypt_with_params(plain, "correct-horse-battery", fast_params()).unwrap();
        assert!(enc.starts_with(MAGIC));
        assert!(is_encrypted(&enc));
        assert_eq!(decrypt(&enc, "correct-horse-battery").unwrap(), plain);

        let params32 = KdfParams {
            salt_len: 32,
            ..fast_params()
        };
        let enc32 = encrypt_with_params(plain, "pw32", params32).unwrap();
        assert_eq!(decrypt(&enc32, "pw32").unwrap(), plain);
    }

    #[test]
    fn crypto_wrong_password_or_corrupt_fails() {
        let plain = b"sensitive-config-data";
        let enc = encrypt_with_params(plain, "right-password", fast_params()).unwrap();

        assert_eq!(
            decrypt(&enc, "wrong-password"),
            Err(CryptoError::DecryptionFailed)
        );

        // Tamper with ciphertext byte.
        let mut tampered_ct = enc.clone();
        let last = tampered_ct.len() - 1;
        tampered_ct[last] ^= 0x01;
        assert_eq!(
            decrypt(&tampered_ct, "right-password"),
            Err(CryptoError::DecryptionFailed)
        );

        // Tamper with nonce/salt header byte (authenticated via AAD).
        let mut tampered_hdr = enc.clone();
        tampered_hdr[16] ^= 0x80;
        assert_eq!(
            decrypt(&tampered_hdr, "right-password"),
            Err(CryptoError::DecryptionFailed)
        );

        // Truncated envelope fails cleanly.
        assert_eq!(
            decrypt(&enc[..20], "right-password"),
            Err(CryptoError::DecryptionFailed)
        );
    }

    #[test]
    fn crypto_rejects_empty_password_and_unknown_magic() {
        assert_eq!(encrypt(b"x", ""), Err(CryptoError::EmptyPassword));
        assert_eq!(
            decrypt(b"not-encrypted", "pw"),
            Err(CryptoError::InvalidFormat(
                "unrecognized encrypted backup magic header".into()
            ))
        );
    }

    #[test]
    fn crypto_decrypts_legacy_gately_envelope() {
        // Construct a legacy GATELYBK1 envelope matching upstream layout.
        let salt = [0x42u8; 16];
        let nonce_bytes = [0x24u8; 12];
        let password = "gately-migration-pass";
        let key_bytes = derive_key(password, &salt, 15, 8, 1).unwrap();
        let key = Key::<Aes256Gcm>::from(key_bytes);
        let cipher = Aes256Gcm::new(&key);
        let plain = b"legacy-gately-zip-bytes";
        let ct = cipher
            .encrypt(
                &Nonce::from(nonce_bytes),
                Payload {
                    msg: plain,
                    aad: LEGACY_GATELY_MAGIC,
                },
            )
            .unwrap();

        let mut env = Vec::new();
        env.extend_from_slice(LEGACY_GATELY_MAGIC);
        env.extend_from_slice(&salt);
        env.extend_from_slice(&nonce_bytes);
        env.extend_from_slice(&ct);

        assert!(is_encrypted(&env));
        assert_eq!(decrypt(&env, password).unwrap(), plain);
        assert_eq!(
            decrypt(&env, "bad-pass"),
            Err(CryptoError::DecryptionFailed)
        );
    }
}
