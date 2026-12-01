//! Wire-compatible pure-Rust implementation of the `minisign` secret key format,
//! libsodium-compatible scrypt parameter selection, key generation, and signing.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use blake2::digest::consts::U32;
use blake2::{Blake2b, Blake2b512, Digest};
use ed25519_dalek::{Signer, SigningKey};
use subtle::ConstantTimeEq;

use crate::minisign::{
    ALG_LEGACY, ALG_PREHASHED, KEY_ID_LEN, KeyId, PUBLIC_KEY_LEN, PublicKey, SIGNATURE_LEN,
    Signature, UNTRUSTED_COMMENT_PREFIX,
};

type Blake2b256 = Blake2b<U32>;

const KDF_ALG_SCRYPT: &[u8; 2] = b"Sc";
const KDF_ALG_NONE: &[u8; 2] = b"\0\0";
const CKSUM_ALG_BLAKE2B: &[u8; 2] = b"B2";

const SALT_LEN: usize = 32;
const ED25519_SECRET_LEN: usize = 64; // seed(32) || public(32)
const CHECKSUM_LEN: usize = 32;
const KEYNUM_SK_LEN: usize = KEY_ID_LEN + ED25519_SECRET_LEN + CHECKSUM_LEN; // 104
const SECRET_KEY_BLOB_LEN: usize = 2 + 2 + 2 + SALT_LEN + 8 + 8 + KEYNUM_SK_LEN; // 158

/// Libsodium `crypto_pwhash_scryptsalsa208sha256_OPSLIMIT_SENSITIVE` (2^25).
pub const KDF_OPSLIMIT_SENSITIVE: u64 = 33_554_432;
/// Libsodium `crypto_pwhash_scryptsalsa208sha256_MEMLIMIT_SENSITIVE` (1 GiB).
pub const KDF_MEMLIMIT_SENSITIVE: u64 = 1_073_741_824;

/// Libsodium `crypto_pwhash_scryptsalsa208sha256_OPSLIMIT_INTERACTIVE` (2^19).
pub const KDF_OPSLIMIT_INTERACTIVE: u64 = 524_288;
/// Libsodium `crypto_pwhash_scryptsalsa208sha256_MEMLIMIT_INTERACTIVE` (16 MiB).
pub const KDF_MEMLIMIT_INTERACTIVE: u64 = 16_777_216;

/// Fast minimum opslimit for unit tests (`N=1024, r=8, p=1`, ~1 MiB).
pub const KDF_OPSLIMIT_MIN: u64 = 32_768;
/// Fast minimum memlimit for unit tests (`N=1024, r=8, p=1`, ~1 MiB).
pub const KDF_MEMLIMIT_MIN: u64 = 1_048_576;

/// Scrypt parameters derived from libsodium `(opslimit, memlimit)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScryptParams {
    /// Base-2 logarithm of scrypt cost `N` (`N = 1 << log_n`).
    pub log_n: u8,
    /// Block size `r`.
    pub r: u32,
    /// Parallelization factor `p`.
    pub p: u32,
}

impl ScryptParams {
    /// Returns the scrypt cost parameter `N = 1 << log_n`.
    #[must_use]
    pub const fn n(self) -> u64 {
        1u64 << self.log_n
    }
}

/// Maps libsodium `scryptsalsa208sha256` `(opslimit, memlimit)` limits to
/// scrypt `(log_n, r, p)` using libsodium's exact `pickparams` algorithm.
pub fn pick_scrypt_params(opslimit: u64, memlimit: u64) -> Result<ScryptParams> {
    if memlimit < 2048 {
        bail!("invalid scrypt memlimit: must be at least 2048 bytes");
    }

    let opslimit = opslimit.max(32_768);
    let r: u32 = 8;
    let r64 = u64::from(r);

    let (log_n, p) = if opslimit < memlimit / 32 {
        let p = 1u32;
        let max_n = opslimit / (r64 * 4);
        let mut log_n = 1u8;
        while log_n < 63 {
            if (1u64 << log_n) > max_n / 2 {
                break;
            }
            log_n += 1;
        }
        (log_n, p)
    } else {
        let max_n = memlimit / (r64 * 128);
        let mut log_n = 1u8;
        while log_n < 63 {
            if (1u64 << log_n) > max_n / 2 {
                break;
            }
            log_n += 1;
        }
        let max_rp = ((opslimit / 4) / (1u64 << log_n)).min(0x3fff_ffff);
        let p = u32::try_from(max_rp / r64)
            .map_err(|_| anyhow!("scrypt parallelization parameter overflow"))?;
        if p == 0 {
            bail!("invalid scrypt parameters: computed p == 0");
        }
        (log_n, p)
    };

    // Validate against the scrypt crate's bounds as well.
    scrypt::Params::new(log_n, r, p)
        .map_err(|_| anyhow!("unsupported scrypt parameters (log_n={log_n}, r={r}, p={p})"))?;

    Ok(ScryptParams { log_n, r, p })
}

/// A minisign Ed25519 secret key.
///
/// Secret key material is redacted in `Debug` output and cleared on `Drop`.
#[derive(Clone)]
pub struct SecretKey {
    id: KeyId,
    seed: [u8; 32],
    public: [u8; PUBLIC_KEY_LEN],
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretKey")
            .field("id", &self.id)
            .field("seed", &"[REDACTED]")
            .finish()
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.seed.fill(0);
    }
}

impl SecretKey {
    /// Generates a fresh random minisign Ed25519 key pair using the OS CSPRNG.
    pub fn generate() -> Result<Self> {
        let mut id = [0u8; KEY_ID_LEN];
        let mut seed = [0u8; 32];
        getrandom::fill(&mut id).map_err(|_| anyhow!("failed to generate random key ID"))?;
        getrandom::fill(&mut seed).map_err(|_| anyhow!("failed to generate random secret seed"))?;
        Ok(Self::from_seed(KeyId(id), seed))
    }

    /// Constructs a `SecretKey` deterministically from a `KeyId` and 32-byte Ed25519 seed.
    #[must_use]
    pub fn from_seed(id: KeyId, seed: [u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(&seed);
        let public = signing_key.verifying_key().to_bytes();
        Self { id, seed, public }
    }

    /// Returns this key's 8-byte `KeyId`.
    #[must_use]
    pub const fn key_id(&self) -> KeyId {
        self.id
    }

    /// Returns the corresponding `PublicKey`.
    #[must_use]
    pub const fn public_key(&self) -> PublicKey {
        PublicKey {
            id: self.id,
            key: self.public,
        }
    }

    /// Encodes the secret key in the official minisign password-encrypted `.key` format.
    pub fn encode_encrypted(&self, password: &str, opslimit: u64, memlimit: u64) -> Result<String> {
        let params = pick_scrypt_params(opslimit, memlimit)?;
        let scrypt_params = scrypt::Params::new(params.log_n, params.r, params.p)
            .map_err(|_| anyhow!("invalid scrypt parameters"))?;

        let mut salt = [0u8; SALT_LEN];
        getrandom::fill(&mut salt).map_err(|_| anyhow!("failed to generate scrypt salt"))?;

        let mut stream = [0u8; KEYNUM_SK_LEN];
        scrypt::scrypt(password.as_bytes(), &salt, &scrypt_params, &mut stream)
            .map_err(|_| anyhow!("scrypt key derivation failed"))?;

        let mut keynum_sk = self.build_keynum_sk();
        for (byte, mask) in keynum_sk.iter_mut().zip(stream.iter()) {
            *byte ^= *mask;
        }
        stream.fill(0);

        let blob = assemble_secret_blob(KDF_ALG_SCRYPT, &salt, opslimit, memlimit, &keynum_sk);
        Ok(format!(
            "{UNTRUSTED_COMMENT_PREFIX}minisign encrypted secret key\n{}\n",
            STANDARD.encode(blob)
        ))
    }

    /// Encodes the secret key in the official minisign unencrypted `.key` format (`kdf = \0\0`).
    #[must_use]
    pub fn encode_unencrypted(&self) -> String {
        let keynum_sk = self.build_keynum_sk();
        let blob = assemble_secret_blob(KDF_ALG_NONE, &[0u8; SALT_LEN], 0, 0, &keynum_sk);
        format!(
            "{UNTRUSTED_COMMENT_PREFIX}minisign secret key\n{}\n",
            STANDARD.encode(blob)
        )
    }

    /// Parses a minisign `.key` file (encrypted with scrypt or unencrypted).
    ///
    /// Never leaks password or secret key material in error messages.
    pub fn parse(text: &str, password: &str) -> Result<Self> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            bail!("empty minisign secret key");
        }

        let lines: Vec<&str> = trimmed
            .split('\n')
            .map(|l| l.strip_suffix('\r').unwrap_or(l))
            .collect();

        let b64_line = match lines.as_slice() {
            [single] => *single,
            [comment, key_line] => {
                if !comment.starts_with(UNTRUSTED_COMMENT_PREFIX) {
                    bail!(
                        "invalid minisign secret key header: missing '{UNTRUSTED_COMMENT_PREFIX}'"
                    );
                }
                key_line.trim()
            }
            _ => bail!(
                "invalid minisign secret key: expected 1 or 2 lines, got {}",
                lines.len()
            ),
        };

        let raw = STANDARD
            .decode(b64_line)
            .map_err(|_| anyhow!("invalid base64 in minisign secret key"))?;

        if raw.len() != SECRET_KEY_BLOB_LEN {
            bail!(
                "invalid minisign secret key length: expected {SECRET_KEY_BLOB_LEN} bytes, got {}",
                raw.len()
            );
        }

        if &raw[0..2] != ALG_LEGACY.as_bytes() {
            bail!("unsupported minisign secret key algorithm");
        }
        let kdf_alg = &raw[2..4];
        if &raw[4..6] != CKSUM_ALG_BLAKE2B {
            bail!("unsupported minisign secret key checksum algorithm");
        }

        let salt = &raw[6..38];
        let opslimit = u64::from_le_bytes(raw[38..46].try_into().expect("8-byte slice"));
        let memlimit = u64::from_le_bytes(raw[46..54].try_into().expect("8-byte slice"));

        let mut keynum_sk = [0u8; KEYNUM_SK_LEN];
        keynum_sk.copy_from_slice(&raw[54..158]);

        if kdf_alg == KDF_ALG_SCRYPT {
            let params = pick_scrypt_params(opslimit, memlimit)?;
            let scrypt_params = scrypt::Params::new(params.log_n, params.r, params.p)
                .map_err(|_| anyhow!("invalid scrypt parameters in secret key"))?;

            let mut stream = [0u8; KEYNUM_SK_LEN];
            scrypt::scrypt(password.as_bytes(), salt, &scrypt_params, &mut stream)
                .map_err(|_| anyhow!("scrypt key derivation failed"))?;

            for (byte, mask) in keynum_sk.iter_mut().zip(stream.iter()) {
                *byte ^= *mask;
            }
            stream.fill(0);
        } else if kdf_alg != KDF_ALG_NONE {
            bail!("unsupported minisign secret key KDF");
        }

        let mut id_bytes = [0u8; KEY_ID_LEN];
        id_bytes.copy_from_slice(&keynum_sk[0..8]);

        let sk_64 = &keynum_sk[8..72];
        let expected_cksum = &keynum_sk[72..104];
        let actual_cksum = compute_secret_checksum(&id_bytes, sk_64);

        // Upstream `minisign -G -W` leaves the checksum zeroed for plaintext
        // keys. A supplied checksum still has to match, including for scrypt.
        let missing_plaintext_checksum =
            kdf_alg == KDF_ALG_NONE && expected_cksum == [0; CHECKSUM_LEN];
        if !missing_plaintext_checksum && !bool::from(actual_cksum.ct_eq(expected_cksum)) {
            keynum_sk.fill(0);
            bail!("minisign secret key checksum mismatch (wrong password or corrupted key)");
        }

        let mut seed = [0u8; 32];
        seed.copy_from_slice(&sk_64[0..32]);
        let mut stored_pub = [0u8; PUBLIC_KEY_LEN];
        stored_pub.copy_from_slice(&sk_64[32..64]);
        keynum_sk.fill(0);

        let signing_key = SigningKey::from_bytes(&seed);
        let derived_pub = signing_key.verifying_key().to_bytes();
        if !bool::from(derived_pub.ct_eq(&stored_pub)) {
            seed.fill(0);
            bail!("minisign secret key public component mismatch");
        }

        Ok(Self {
            id: KeyId(id_bytes),
            seed,
            public: derived_pub,
        })
    }

    /// Signs `msg` using the prehashed minisign format (`"ED"`, `BLAKE2b-512(msg)`)
    /// and returns the canonical 4-line `.minisig` bytes.
    pub fn sign(&self, msg: &[u8], untrusted: &str, trusted: &str) -> Result<Vec<u8>> {
        self.sign_with_alg(ALG_PREHASHED, msg, untrusted, trusted)
    }

    /// Signs `msg` using the legacy minisign format (`"Ed"`, signing `msg` directly).
    ///
    /// Legacy signatures are rejected by [`crate::releasesig::verify`] and should
    /// only be used for compatibility testing.
    pub fn sign_legacy(&self, msg: &[u8], untrusted: &str, trusted: &str) -> Result<Vec<u8>> {
        self.sign_with_alg(ALG_LEGACY, msg, untrusted, trusted)
    }

    fn sign_with_alg(
        &self,
        algorithm: &str,
        msg: &[u8],
        untrusted: &str,
        trusted: &str,
    ) -> Result<Vec<u8>> {
        if untrusted.contains('\n') || untrusted.contains('\r') {
            bail!("untrusted comment must not contain newlines");
        }
        if trusted.contains('\n') || trusted.contains('\r') {
            bail!("trusted comment must not contain newlines");
        }

        let signing_key = SigningKey::from_bytes(&self.seed);
        let sig_bytes: [u8; SIGNATURE_LEN] = match algorithm {
            ALG_PREHASHED => {
                let digest = Blake2b512::digest(msg);
                signing_key.sign(&digest).to_bytes()
            }
            ALG_LEGACY => signing_key.sign(msg).to_bytes(),
            other => bail!("unsupported signing algorithm: {other:?}"),
        };

        let mut global_msg = Vec::with_capacity(SIGNATURE_LEN + trusted.len());
        global_msg.extend_from_slice(&sig_bytes);
        global_msg.extend_from_slice(trusted.as_bytes());
        let global_sig = signing_key.sign(&global_msg).to_bytes();

        let signature = Signature {
            algorithm: algorithm.to_owned(),
            key_id: self.id,
            sig: sig_bytes,
            untrusted_comment: untrusted.to_owned(),
            trusted_comment: trusted.to_owned(),
            global_sig,
        };
        Ok(signature.to_bytes())
    }

    fn build_keynum_sk(&self) -> [u8; KEYNUM_SK_LEN] {
        let mut sk_64 = [0u8; ED25519_SECRET_LEN];
        sk_64[0..32].copy_from_slice(&self.seed);
        sk_64[32..64].copy_from_slice(&self.public);

        let cksum = compute_secret_checksum(&self.id.0, &sk_64);

        let mut out = [0u8; KEYNUM_SK_LEN];
        out[0..8].copy_from_slice(&self.id.0);
        out[8..72].copy_from_slice(&sk_64);
        out[72..104].copy_from_slice(&cksum);
        sk_64.fill(0);
        out
    }
}

fn compute_secret_checksum(key_id: &[u8; KEY_ID_LEN], sk_64: &[u8]) -> [u8; CHECKSUM_LEN] {
    let mut hasher = Blake2b256::new();
    hasher.update(ALG_LEGACY.as_bytes());
    hasher.update(key_id);
    hasher.update(sk_64);
    let digest = hasher.finalize();
    let mut out = [0u8; CHECKSUM_LEN];
    out.copy_from_slice(&digest);
    out
}

fn assemble_secret_blob(
    kdf_alg: &[u8; 2],
    salt: &[u8; SALT_LEN],
    opslimit: u64,
    memlimit: u64,
    keynum_sk: &[u8; KEYNUM_SK_LEN],
) -> [u8; SECRET_KEY_BLOB_LEN] {
    let mut blob = [0u8; SECRET_KEY_BLOB_LEN];
    blob[0..2].copy_from_slice(ALG_LEGACY.as_bytes());
    blob[2..4].copy_from_slice(kdf_alg);
    blob[4..6].copy_from_slice(CKSUM_ALG_BLAKE2B);
    blob[6..38].copy_from_slice(salt);
    blob[38..46].copy_from_slice(&opslimit.to_le_bytes());
    blob[46..54].copy_from_slice(&memlimit.to_le_bytes());
    blob[54..158].copy_from_slice(keynum_sk);
    blob
}

/// Generates a new key pair in `dir`, writing `fgate.pub` and a password-encrypted
/// `fgate.key` with `0600` permissions (on Unix) using libsodium sensitive scrypt
/// parameters (`N=2^20, r=8, p=1`).
pub fn keygen_to_dir(dir: &Path, password: &str) -> Result<KeyId> {
    keygen_to_dir_with_kdf(
        dir,
        password,
        KDF_OPSLIMIT_SENSITIVE,
        KDF_MEMLIMIT_SENSITIVE,
    )
}

/// Generates a new key pair in `dir` with explicit scrypt KDF limits, writing
/// `fgate.pub` and a `0600`-permissioned encrypted `fgate.key`.
pub fn keygen_to_dir_with_kdf(
    dir: &Path,
    password: &str,
    opslimit: u64,
    memlimit: u64,
) -> Result<KeyId> {
    if password.is_empty() {
        bail!("secret key password must not be empty");
    }

    fs::create_dir_all(dir)
        .with_context(|| format!("failed to create key directory {}", dir.display()))?;

    let sk = SecretKey::generate()?;
    let pk = sk.public_key();
    let encoded_sk = sk.encode_encrypted(password, opslimit, memlimit)?;
    let encoded_pk = pk.to_pub_file("");

    let key_path = dir.join("fgate.key");
    let pub_path = dir.join("fgate.pub");

    write_secret_file(&key_path, encoded_sk.as_bytes())?;

    let mut pub_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&pub_path)
        .with_context(|| format!("failed to create {}", pub_path.display()))?;
    pub_file
        .write_all(encoded_pk.as_bytes())
        .with_context(|| format!("failed to write {}", pub_path.display()))?;

    Ok(sk.key_id())
}

fn write_secret_file(path: &Path, contents: &[u8]) -> Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        opts.mode(0o600);
        let mut file = opts
            .open(path)
            .with_context(|| format!("failed to create {}", path.display()))?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("failed to set 0600 permissions on {}", path.display()))?;
        file.write_all(contents)
            .with_context(|| format!("failed to write {}", path.display()))?;
        Ok(())
    }

    #[cfg(not(unix))]
    {
        let mut file = opts
            .open(path)
            .with_context(|| format!("failed to create {}", path.display()))?;
        file.write_all(contents)
            .with_context(|| format!("failed to write {}", path.display()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_upstream_plaintext_keys_without_a_checksum() -> Result<()> {
        let key = SecretKey::from_seed(KeyId([8; 8]), [0x55; 32]);
        let encoded = key.encode_unencrypted();
        let mut blob = STANDARD.decode(encoded.lines().nth(1).unwrap())?;
        blob[SECRET_KEY_BLOB_LEN - CHECKSUM_LEN..].fill(0);

        let imported = SecretKey::parse(&STANDARD.encode(&blob), "")?;
        assert_eq!(imported.public_key(), key.public_key());

        // The plaintext seed must still derive the stored public key.
        blob[SECRET_KEY_BLOB_LEN - CHECKSUM_LEN - PUBLIC_KEY_LEN] ^= 1;
        let error = SecretKey::parse(&STANDARD.encode(&blob), "").unwrap_err();
        assert!(error.to_string().contains("public component mismatch"));
        Ok(())
    }

    #[test]
    fn secret_key_parse_rejects_malformed_blobs() {
        assert!(SecretKey::parse("", "pw").is_err());
        assert!(SecretKey::parse("bad header\nAAAA", "pw").is_err());
        assert!(SecretKey::parse("untrusted comment: a\n!!!", "pw").is_err());
        assert!(
            SecretKey::parse(
                &format!("untrusted comment: a\n{}\n", STANDARD.encode([0u8; 100])),
                "pw"
            )
            .is_err()
        );

        let sk = SecretKey::from_seed(KeyId([1, 2, 3, 4, 5, 6, 7, 8]), [0x55u8; 32]);
        let plain = sk.encode_unencrypted();
        let b64 = plain.lines().nth(1).unwrap();
        let orig = STANDARD.decode(b64).unwrap();

        // Bad sig_alg
        let mut bad_alg = orig.clone();
        bad_alg[0..2].copy_from_slice(b"ED");
        assert!(SecretKey::parse(&STANDARD.encode(&bad_alg), "").is_err());

        // Bad kdf_alg
        let mut bad_kdf = orig.clone();
        bad_kdf[2..4].copy_from_slice(b"XX");
        assert!(SecretKey::parse(&STANDARD.encode(&bad_kdf), "").is_err());

        // Bad cksum_alg
        let mut bad_ck = orig.clone();
        bad_ck[4..6].copy_from_slice(b"S2");
        assert!(SecretKey::parse(&STANDARD.encode(&bad_ck), "").is_err());

        // Corrupted checksum
        let mut bad_sum = orig.clone();
        bad_sum[157] ^= 0x01;
        assert!(SecretKey::parse(&STANDARD.encode(&bad_sum), "").is_err());

        // Corrupted public component with recomputed checksum -> caught by derived pub check.
        let mut bad_pub = orig;
        bad_pub[54 + 8 + 32] ^= 0xff; // flip first byte of stored public key
        let mut id = [0u8; 8];
        id.copy_from_slice(&bad_pub[54..62]);
        let new_ck = compute_secret_checksum(&id, &bad_pub[62..126]);
        bad_pub[126..158].copy_from_slice(&new_ck);
        assert!(SecretKey::parse(&STANDARD.encode(&bad_pub), "").is_err());
    }
}
