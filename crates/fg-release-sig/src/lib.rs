//! WP-93 minisign Ed25519 release signing, provenance & verification crate.
//!
//! Pure-Rust, `#![forbid(unsafe_code)]`, wire-compatible with the official
//! `minisign` public key, secret key, and 4-line signature formats.

#![forbid(unsafe_code)]

pub mod minisign;
pub mod releasesig;
pub mod secret_key;

pub use minisign::{
    ALG_LEGACY, ALG_PREHASHED, KEY_ID_LEN, KeyId, PUBLIC_KEY_LEN, PublicKey, SIGNATURE_LEN,
    Signature, TRUSTED_COMMENT_PREFIX, UNTRUSTED_COMMENT_PREFIX, parse_public_key, parse_signature,
};
pub use releasesig::{
    ChecksumEntry, SIGNATURE_FILE, artifact_name_key, parse_trusted_keys_env, sha256_reader,
    trusted_keys, verify, verify_checksums_file, verify_manifest,
};
pub use secret_key::{
    KDF_MEMLIMIT_INTERACTIVE, KDF_MEMLIMIT_MIN, KDF_MEMLIMIT_SENSITIVE, KDF_OPSLIMIT_INTERACTIVE,
    KDF_OPSLIMIT_MIN, KDF_OPSLIMIT_SENSITIVE, ScryptParams, SecretKey, keygen_to_dir,
    keygen_to_dir_with_kdf, pick_scrypt_params,
};
