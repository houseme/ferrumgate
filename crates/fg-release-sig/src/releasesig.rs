//! Release signature policy, compile-time trusted key injection, and
//! `checksums.txt` format validation.

use std::collections::HashSet;
use std::io::{self, Read};

use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};

use crate::minisign::{ALG_PREHASHED, parse_public_key, parse_signature};

/// Canonical detached minisign signature filename for release checksums.
pub const SIGNATURE_FILE: &str = "checksums.txt.minisig";

const EMBEDDED_PUBKEYS_RAW: Option<&str> = option_env!("FERRUMGATE_SIGNING_PUBKEY");

/// Returns the compile-time trusted minisign public keys injected via
/// `FERRUMGATE_SIGNING_PUBKEY` (comma-separated, up to 2 keys: primary and
/// optional secondary rotation key).
#[must_use]
pub fn trusted_keys() -> Vec<&'static str> {
    parse_trusted_keys_env(EMBEDDED_PUBKEYS_RAW)
}

/// Parses a comma-separated `FERRUMGATE_SIGNING_PUBKEY` value into up to 2
/// non-empty trimmed key strings.
#[must_use]
pub fn parse_trusted_keys_env(raw: Option<&'static str>) -> Vec<&'static str> {
    match raw {
        None => Vec::new(),
        Some(value) => value
            .split(',')
            .map(str::trim)
            .filter(|k| !k.is_empty())
            .take(2)
            .collect(),
    }
}

/// Verifies a release `checksums.txt` signature against the provided trusted
/// public keys.
///
/// Enforces the WP-93 release policy:
/// - **Strictly rejects legacy `"Ed"` signatures** — only prehashed `"ED"`
///   signatures are accepted.
/// - Accepts any trusted key in `keys` (supporting primary + rotation key).
/// - Returns the matching signing key's 16-char uppercase hex `KeyId` on success.
pub fn verify(keys: &[&str], checksums: &[u8], sig_bytes: &[u8]) -> Result<String> {
    let mut parsed_keys = Vec::new();
    for raw_key in keys {
        let trimmed = raw_key.trim();
        if trimmed.is_empty() {
            continue;
        }
        parsed_keys.push(parse_public_key(trimmed)?);
    }

    if parsed_keys.is_empty() {
        bail!("no trusted release signing keys configured");
    }

    let sig_text = std::str::from_utf8(sig_bytes)
        .map_err(|_| anyhow::anyhow!("release signature is not valid UTF-8"))?;
    let sig = parse_signature(sig_text)?;

    if sig.algorithm != ALG_PREHASHED {
        bail!(
            "rejected release signature algorithm {:?}: only prehashed ({ALG_PREHASHED}) signatures are accepted",
            sig.algorithm
        );
    }

    let mut matched_key_err: Option<anyhow::Error> = None;
    for pk in &parsed_keys {
        if pk.id.ct_eq(&sig.key_id) {
            match pk.verify(checksums, &sig) {
                Ok(()) => return Ok(pk.id.to_string()),
                Err(err) => matched_key_err = Some(err),
            }
        }
    }

    if let Some(err) = matched_key_err {
        return Err(err);
    }

    bail!(
        "signature key ID {} is not in the trusted release keys",
        sig.key_id
    );
}

/// Verifies the detached signature before interpreting the canonical checksum manifest.
pub fn verify_manifest(
    keys: &[&str],
    checksums: &[u8],
    signature: &[u8],
) -> Result<(String, Vec<ChecksumEntry>)> {
    let key_id = verify(keys, checksums, signature).context("verify release checksum signature")?;
    let checksums = std::str::from_utf8(checksums).context("checksum file is not valid UTF-8")?;
    Ok((key_id, verify_checksums_file(checksums)?))
}

/// Streams an artifact's SHA-256 digest as lowercase hexadecimal with fixed memory.
pub fn sha256_reader(mut reader: impl Read) -> io::Result<String> {
    use std::fmt::Write as _;

    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 16 << 10];
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    let mut encoded = String::with_capacity(64);
    for byte in hasher.finalize() {
        write!(encoded, "{byte:02x}").expect("writing to a String cannot fail");
    }
    Ok(encoded)
}

/// A validated entry in `checksums.txt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChecksumEntry {
    /// 64-character lowercase hexadecimal SHA-256 digest.
    pub sha256: String,
    /// Portable release artifact basename in its original case.
    pub filename: String,
}

/// Validates a portable artifact basename and returns its case-insensitive
/// duplicate-detection key. Use the original filename when opening a file.
pub fn artifact_name_key(filename: &str) -> Result<String> {
    ensure!(
        !filename.is_empty()
            && filename.len() <= 255
            && filename.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'+')
            })
            && !filename.ends_with('.')
            && !filename.contains(".."),
        "artifact name must be a portable ASCII basename"
    );

    let name = filename.to_ascii_lowercase();
    let stem = name.split('.').next().expect("nonempty artifact name");
    let numbered_device = |prefix| {
        stem.strip_prefix(prefix)
            .is_some_and(|suffix| matches!(suffix.as_bytes(), [b'1'..=b'9']))
    };
    ensure!(
        !matches!(stem, "con" | "prn" | "aux" | "nul")
            && !numbered_device("com")
            && !numbered_device("lpt"),
        "artifact name uses a reserved device name"
    );
    ensure!(
        name != "checksums.txt",
        "checksums.txt must not list itself"
    );
    ensure!(
        ![".minisig", ".sigstore.json", ".sig", ".asc"]
            .into_iter()
            .any(|suffix| name.ends_with(suffix)),
        "checksums.txt must not list signature files"
    );
    Ok(name)
}

/// Validates a `checksums.txt` file formatted by `sha256sum` (`<64-hex>  <filename>`).
///
/// Rejects:
/// - Empty files or blank lines
/// - CRLF (`\r`) line endings
/// - Malformed hashes or separators other than two ASCII spaces (`"  "`)
/// - Nonportable basenames, including path separators, device names and trailing periods
/// - Self-referential `checksums.txt` entries or signature files (`.minisig`, `.sigstore.json`, `.sig`, `.asc`)
/// - Duplicate names after ASCII case folding
pub fn verify_checksums_file(content: &str) -> Result<Vec<ChecksumEntry>> {
    if content.contains('\r') {
        bail!("checksums.txt must use LF line endings (found CR)");
    }

    let body = content.strip_suffix('\n').unwrap_or(content);
    if body.is_empty() {
        bail!("checksums.txt is empty");
    }

    let mut entries = Vec::new();
    let mut seen = HashSet::new();

    for (idx, line) in body.split('\n').enumerate() {
        let line_no = idx + 1;
        if line.is_empty() {
            bail!("checksums.txt line {line_no} is empty");
        }

        let Some((hash, filename)) = line.split_once("  ") else {
            bail!("checksums.txt line {line_no} must have '<64-hex>  <filename>' format");
        };

        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("checksums.txt line {line_no} has invalid SHA-256 digest");
        }

        let name = artifact_name_key(filename)
            .with_context(|| format!("checksums.txt line {line_no} has invalid artifact name"))?;
        if !seen.insert(name) {
            bail!("checksums.txt contains duplicate entry for '{filename}'");
        }

        entries.push(ChecksumEntry {
            sha256: hash.to_ascii_lowercase(),
            filename: filename.to_owned(),
        });
    }

    Ok(entries)
}
