//! Comprehensive WP-93 minisign & release signature verification tests.

use std::fs;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use blake2::{Blake2b512, Digest};
use ed25519_dalek::{Signer, SigningKey};
use fg_release_sig::{
    ALG_LEGACY, ALG_PREHASHED, ChecksumEntry, KDF_MEMLIMIT_INTERACTIVE, KDF_MEMLIMIT_MIN,
    KDF_MEMLIMIT_SENSITIVE, KDF_OPSLIMIT_INTERACTIVE, KDF_OPSLIMIT_MIN, KDF_OPSLIMIT_SENSITIVE,
    KeyId, SIGNATURE_FILE, ScryptParams, SecretKey, keygen_to_dir_with_kdf, parse_public_key,
    parse_signature, parse_trusted_keys_env, pick_scrypt_params, trusted_keys, verify,
    verify_checksums_file,
};
use tempfile::TempDir;

const SAMPLE_CHECKSUMS: &str = "\
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  ferrumgate-v1.0.0-linux-amd64.tar.gz\n\
0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  ferrumgate-v1.0.0-darwin-arm64.tar.gz\n";

fn deterministic_key(tag: u8) -> SecretKey {
    let id = KeyId([
        tag,
        tag.wrapping_add(1),
        tag.wrapping_add(2),
        tag.wrapping_add(3),
        tag.wrapping_add(4),
        tag.wrapping_add(5),
        tag.wrapping_add(6),
        tag.wrapping_add(7),
    ]);
    let mut seed = [0u8; 32];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = tag.wrapping_mul(31).wrapping_add(i as u8);
    }
    SecretKey::from_seed(id, seed)
}

#[test]
fn verify_minisign_spec_vectors() {
    // 1. Official minisign README public key vector:
    //    untrusted comment: minisign public key E7620F1842B4E81F
    //    RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3
    let official_b64 = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3";
    let official_pub_file =
        format!("untrusted comment: minisign public key E7620F1842B4E81F\n{official_b64}\n");

    let pk_from_b64 = parse_public_key(official_b64).expect("parse official base64 pubkey");
    let pk_from_file = parse_public_key(&official_pub_file).expect("parse official .pub file");
    assert_eq!(pk_from_b64, pk_from_file);
    assert_eq!(pk_from_b64.id.to_string(), "E7620F1842B4E81F");
    assert_eq!(pk_from_b64.to_base64(), official_b64);
    assert_eq!(pk_from_b64.to_pub_file(""), official_pub_file);

    // 2. Deterministic key & prehashed ("ED") signature byte-for-byte spec snapshot:
    let key_id = KeyId([0x1f, 0xe8, 0xb4, 0x42, 0x18, 0x0f, 0x62, 0xe7]);
    let seed = [0x42u8; 32];
    let sk = SecretKey::from_seed(key_id, seed);
    let pk = sk.public_key();
    assert_eq!(pk.id.to_string(), "E7620F1842B4E81F");

    let msg = b"ferrumgate release payload\n";
    let untrusted = "signature from minisign secret key";
    let trusted = "timestamp:1700000000\tfile:checksums.txt\thashed";

    let sig_bytes = sk
        .sign(msg, untrusted, trusted)
        .expect("sign prehashed message");

    // Independently construct the exact minisign wire format from first principles
    // (BLAKE2b-512 prehash + Ed25519 + global signature over sig || trusted_comment).
    let signing_key = SigningKey::from_bytes(&seed);
    let prehash = Blake2b512::digest(msg);
    let expected_raw_sig = signing_key.sign(&prehash).to_bytes();

    let mut expected_sig_blob = Vec::with_capacity(74);
    expected_sig_blob.extend_from_slice(b"ED");
    expected_sig_blob.extend_from_slice(&key_id.0);
    expected_sig_blob.extend_from_slice(&expected_raw_sig);

    let mut expected_global_msg = Vec::with_capacity(64 + trusted.len());
    expected_global_msg.extend_from_slice(&expected_raw_sig);
    expected_global_msg.extend_from_slice(trusted.as_bytes());
    let expected_global_sig = signing_key.sign(&expected_global_msg).to_bytes();

    let expected_wire = format!(
        "untrusted comment: {untrusted}\n{}\ntrusted comment: {trusted}\n{}\n",
        STANDARD.encode(&expected_sig_blob),
        STANDARD.encode(expected_global_sig),
    );

    assert_eq!(
        sig_bytes,
        expected_wire.as_bytes(),
        "signature file must match minisign 4-line spec byte-for-byte"
    );

    // Parse & verify roundtrip.
    let parsed = parse_signature(std::str::from_utf8(&sig_bytes).unwrap()).expect("parse sig");
    assert_eq!(parsed.algorithm, ALG_PREHASHED);
    assert_eq!(parsed.key_id, key_id);
    assert_eq!(parsed.untrusted_comment, untrusted);
    assert_eq!(parsed.trusted_comment, trusted);
    assert_eq!(parsed.to_bytes(), sig_bytes);
    pk.verify(msg, &parsed).expect("verify prehashed signature");

    // Changing only the untrusted comment MUST still verify (it is untrusted by spec).
    let mut different_untrusted = parsed.clone();
    different_untrusted.untrusted_comment = "modified untrusted note".to_owned();
    pk.verify(msg, &different_untrusted)
        .expect("untrusted comment is not covered by signature");

    // CRLF line endings in signature text must also parse and verify cleanly.
    let crlf_sig = expected_wire.replace('\n', "\r\n");
    let parsed_crlf = parse_signature(&crlf_sig).expect("parse CRLF signature");
    pk.verify(msg, &parsed_crlf).expect("verify CRLF signature");
}

#[test]
fn verify_rejects_tampering() {
    let sk = deterministic_key(0x11);
    let pk = sk.public_key();
    let msg = b"original checksums content\n";
    let sig_bytes = sk
        .sign(
            msg,
            "release build",
            "timestamp:1700000001\tfile:checksums.txt",
        )
        .expect("sign");
    let sig_str = std::str::from_utf8(&sig_bytes).unwrap();
    let sig = parse_signature(sig_str).expect("parse");

    // Baseline passes.
    pk.verify(msg, &sig).expect("baseline verifies");

    // 1. Tampered content.
    let mut tampered_msg = msg.to_vec();
    tampered_msg[0] ^= 0x01;
    assert!(
        pk.verify(&tampered_msg, &sig).is_err(),
        "tampered message must fail verification"
    );

    // 2. Tampered primary signature byte.
    let mut tampered_sig = sig.clone();
    tampered_sig.sig[0] ^= 0x80;
    assert!(
        pk.verify(msg, &tampered_sig).is_err(),
        "tampered primary signature must fail verification"
    );

    // 3. Tampered trusted comment.
    let mut tampered_comment = sig.clone();
    tampered_comment.trusted_comment.push_str(" evil");
    assert!(
        pk.verify(msg, &tampered_comment).is_err(),
        "tampered trusted comment must fail global signature verification"
    );

    // 4. Tampered global signature byte.
    let mut tampered_global = sig.clone();
    tampered_global.global_sig[63] ^= 0x01;
    assert!(
        pk.verify(msg, &tampered_global).is_err(),
        "tampered global signature must fail verification"
    );

    // 5. Algorithm downgrade tampering ("ED" -> "Ed").
    let mut downgraded = sig.clone();
    downgraded.algorithm = ALG_LEGACY.to_owned();
    assert!(
        pk.verify(msg, &downgraded).is_err(),
        "changing algorithm tag without re-signing must fail verification"
    );

    // 6. Key ID mismatch.
    let mut wrong_id = sig;
    wrong_id.key_id.0[0] ^= 0xff;
    assert!(
        pk.verify(msg, &wrong_id).is_err(),
        "mismatched key ID must fail verification"
    );
}

#[test]
fn parse_signature_errors() {
    let sk = deterministic_key(0x22);
    let valid_bytes = sk
        .sign(b"hello", "untrusted", "trusted")
        .expect("sign valid");
    let valid = std::str::from_utf8(&valid_bytes).unwrap();
    let lines: Vec<&str> = valid.trim_end().split('\n').collect();
    assert_eq!(lines.len(), 4);

    // 1. Bad line count (empty, 3 lines, 5 lines).
    assert!(parse_signature("").is_err());
    assert!(parse_signature(&lines[..3].join("\n")).is_err());
    assert!(parse_signature(&format!("{valid}extra line\n")).is_err());
    assert!(parse_signature(&format!("{valid}\n")).is_err());

    // 2. Bad prefix on line 1 and line 3.
    let bad_prefix_1 = format!("comment: nope\n{}\n{}\n{}\n", lines[1], lines[2], lines[3]);
    assert!(parse_signature(&bad_prefix_1).is_err());

    let bad_prefix_3 = format!("{}\n{}\ntrusted: nope\n{}\n", lines[0], lines[1], lines[3]);
    assert!(parse_signature(&bad_prefix_3).is_err());

    // 3. Invalid base64 on line 2 and line 4.
    let bad_b64_2 = format!(
        "{}\n!!!not-base64!!!\n{}\n{}\n",
        lines[0], lines[2], lines[3]
    );
    assert!(parse_signature(&bad_b64_2).is_err());

    let bad_b64_4 = format!(
        "{}\n{}\n{}\n!!!not-base64!!!\n",
        lines[0], lines[1], lines[2]
    );
    assert!(parse_signature(&bad_b64_4).is_err());

    // 4. Wrong decoded lengths.
    let short_sig = format!(
        "{}\n{}\n{}\n{}\n",
        lines[0],
        STANDARD.encode([0u8; 73]),
        lines[2],
        lines[3]
    );
    assert!(parse_signature(&short_sig).is_err());

    let short_global = format!(
        "{}\n{}\n{}\n{}\n",
        lines[0],
        lines[1],
        lines[2],
        STANDARD.encode([0u8; 63])
    );
    assert!(parse_signature(&short_global).is_err());

    // 5. Unsupported algorithm tag (e.g., "XX").
    let mut bad_alg_blob = [0u8; 74];
    bad_alg_blob[..2].copy_from_slice(b"XX");
    let bad_alg = format!(
        "{}\n{}\n{}\n{}\n",
        lines[0],
        STANDARD.encode(bad_alg_blob),
        lines[2],
        lines[3]
    );
    assert!(parse_signature(&bad_alg).is_err());

    // 6. Reject newlines in comments when signing.
    assert!(sk.sign(b"msg", "bad\ncomment", "ok").is_err());
    assert!(sk.sign(b"msg", "ok", "bad\rcomment").is_err());
}

#[test]
fn secret_key_round_trip() {
    let sk = SecretKey::generate().expect("generate random secret key");
    let pk = sk.public_key();
    let msg = b"round-trip verification payload";
    let password = "correct-horse-battery-staple";

    // 1. Password-encrypted scrypt roundtrip (fast test KDF limits).
    let enc = sk
        .encode_encrypted(password, KDF_OPSLIMIT_MIN, KDF_MEMLIMIT_MIN)
        .expect("encode encrypted key");
    assert!(enc.starts_with("untrusted comment: minisign encrypted secret key\n"));

    let parsed_enc = SecretKey::parse(&enc, password).expect("decrypt valid secret key");
    assert_eq!(parsed_enc.key_id(), sk.key_id());
    assert_eq!(parsed_enc.public_key(), pk);

    let sig = parsed_enc
        .sign(msg, "enc test", "trusted enc")
        .expect("sign with decrypted key");
    let parsed_sig = parse_signature(std::str::from_utf8(&sig).unwrap()).expect("parse sig");
    pk.verify(msg, &parsed_sig)
        .expect("verify signature from decrypted key");

    // Wrong password must be rejected and must NOT leak the password in the error message.
    let wrong_pw = "super-secret-wrong-password-12345";
    let err = SecretKey::parse(&enc, wrong_pw).expect_err("wrong password must fail");
    let err_msg = format!("{err:#}");
    assert!(
        !err_msg.contains(wrong_pw),
        "error message must never echo password: {err_msg}"
    );
    assert!(
        !err_msg.contains(password),
        "error message must never echo original password"
    );

    // 2. Unencrypted roundtrip (kdf = \0\0).
    let plain = sk.encode_unencrypted();
    assert!(plain.starts_with("untrusted comment: minisign secret key\n"));

    let parsed_plain = SecretKey::parse(&plain, "").expect("parse unencrypted key");
    assert_eq!(parsed_plain.key_id(), sk.key_id());
    assert_eq!(parsed_plain.public_key(), pk);

    let sig2 = parsed_plain
        .sign(msg, "plain test", "trusted plain")
        .expect("sign with unencrypted key");
    let parsed_sig2 = parse_signature(std::str::from_utf8(&sig2).unwrap()).expect("parse sig2");
    pk.verify(msg, &parsed_sig2)
        .expect("verify signature from unencrypted key");

    // 3. Debug formatting redacts seed material.
    let debug_str = format!("{sk:?}");
    assert!(debug_str.contains("[REDACTED]"));
    assert!(debug_str.contains(&sk.key_id().to_string()));
}

#[test]
fn pick_scrypt_params_matches_libsodium() {
    // Libsodium SENSITIVE: opslimit = 2^25 (33554432), memlimit = 1 GiB (1073741824)
    // -> log_n = 20 (N = 2^20 = 1048576), r = 8, p = 1.
    let sensitive = pick_scrypt_params(KDF_OPSLIMIT_SENSITIVE, KDF_MEMLIMIT_SENSITIVE)
        .expect("sensitive params");
    assert_eq!(
        sensitive,
        ScryptParams {
            log_n: 20,
            r: 8,
            p: 1
        }
    );
    assert_eq!(sensitive.n(), 1 << 20);

    // Libsodium INTERACTIVE: opslimit = 2^19 (524288), memlimit = 16 MiB (16777216)
    // -> log_n = 14 (N = 2^14 = 16384), r = 8, p = 1.
    let interactive = pick_scrypt_params(KDF_OPSLIMIT_INTERACTIVE, KDF_MEMLIMIT_INTERACTIVE)
        .expect("interactive params");
    assert_eq!(
        interactive,
        ScryptParams {
            log_n: 14,
            r: 8,
            p: 1
        }
    );
    assert_eq!(interactive.n(), 1 << 14);

    // Min fast test limits: opslimit = 32768, memlimit = 1 MiB -> log_n = 10, r = 8, p = 1.
    let min_params = pick_scrypt_params(KDF_OPSLIMIT_MIN, KDF_MEMLIMIT_MIN).expect("min params");
    assert_eq!(
        min_params,
        ScryptParams {
            log_n: 10,
            r: 8,
            p: 1
        }
    );

    // Opslimit < memlimit / 32 branch: opslimit = 32768, memlimit = 16 MiB -> log_n = 10, r = 8, p = 1.
    let ops_bound = pick_scrypt_params(32_768, KDF_MEMLIMIT_INTERACTIVE).expect("ops-bound");
    assert_eq!(
        ops_bound,
        ScryptParams {
            log_n: 10,
            r: 8,
            p: 1
        }
    );

    // Opslimit clamped up to 32768 when smaller than minimum.
    let clamped = pick_scrypt_params(1, KDF_MEMLIMIT_INTERACTIVE).expect("clamped opslimit");
    assert_eq!(clamped, ops_bound);

    // High opslimit relative to memlimit increases p proportionally:
    // opslimit = 4 * INTERACTIVE, memlimit = INTERACTIVE -> log_n = 14, r = 8, p = 4.
    let high_p = pick_scrypt_params(KDF_OPSLIMIT_INTERACTIVE * 4, KDF_MEMLIMIT_INTERACTIVE)
        .expect("high p params");
    assert_eq!(
        high_p,
        ScryptParams {
            log_n: 14,
            r: 8,
            p: 4
        }
    );

    // Too-small memlimit rejected.
    assert!(pick_scrypt_params(KDF_OPSLIMIT_MIN, 0).is_err());
    assert!(pick_scrypt_params(KDF_OPSLIMIT_MIN, 1024).is_err());
}

#[test]
fn verify_accepts_any_trusted_key_returns_id() {
    let primary_sk = deterministic_key(0x31);
    let secondary_sk = deterministic_key(0x32);

    let primary_pub = primary_sk.public_key().to_base64();
    let secondary_pub = secondary_sk.public_key().to_base64();
    let keys = [primary_pub.as_str(), secondary_pub.as_str()];

    // Signed by primary key -> returns primary key ID.
    let sig_primary = primary_sk
        .sign(
            SAMPLE_CHECKSUMS.as_bytes(),
            "release v1.0.0",
            "file:checksums.txt",
        )
        .expect("sign primary");
    let matched_primary =
        verify(&keys, SAMPLE_CHECKSUMS.as_bytes(), &sig_primary).expect("verify primary");
    assert_eq!(matched_primary, primary_sk.key_id().to_string());

    // Signed by secondary (rotation) key -> returns secondary key ID.
    let sig_secondary = secondary_sk
        .sign(
            SAMPLE_CHECKSUMS.as_bytes(),
            "release v1.1.0",
            "file:checksums.txt",
        )
        .expect("sign secondary");
    let matched_secondary =
        verify(&keys, SAMPLE_CHECKSUMS.as_bytes(), &sig_secondary).expect("verify secondary");
    assert_eq!(matched_secondary, secondary_sk.key_id().to_string());

    // Verify parse_trusted_keys_env handles 0, 1, 2, and >2 comma-separated entries.
    assert!(parse_trusted_keys_env(None).is_empty());
    assert!(parse_trusted_keys_env(Some("  ,  ")).is_empty());
    assert_eq!(parse_trusted_keys_env(Some("RWKey1")), vec!["RWKey1"]);
    assert_eq!(
        parse_trusted_keys_env(Some(" RWKey1 , RWKey2 , RWKey3 ")),
        vec!["RWKey1", "RWKey2"]
    );

    // Every compile-time embedded key (if set in the build environment) must parse cleanly.
    for embedded in trusted_keys() {
        parse_public_key(embedded).expect("embedded trusted key must be valid minisign pubkey");
    }
    assert_eq!(SIGNATURE_FILE, "checksums.txt.minisig");
}

#[test]
fn verify_rejects_legacy_algorithm() {
    let sk = deterministic_key(0x41);
    let pk = sk.public_key();
    let pub_b64 = pk.to_base64();

    let legacy_sig_bytes = sk
        .sign_legacy(
            SAMPLE_CHECKSUMS.as_bytes(),
            "legacy comment",
            "trusted legacy comment",
        )
        .expect("create legacy Ed signature");
    let legacy_sig = parse_signature(std::str::from_utf8(&legacy_sig_bytes).unwrap())
        .expect("parse legacy signature");
    assert_eq!(legacy_sig.algorithm, ALG_LEGACY);

    // Low-level PublicKey::verify accepts legacy "Ed" signatures.
    pk.verify(SAMPLE_CHECKSUMS.as_bytes(), &legacy_sig)
        .expect("low-level verify must accept legacy Ed signature");

    // High-level releasesig::verify MUST strictly reject legacy "Ed" signatures!
    let err = verify(
        &[pub_b64.as_str()],
        SAMPLE_CHECKSUMS.as_bytes(),
        &legacy_sig_bytes,
    )
    .expect_err("releasesig::verify must reject legacy Ed algorithm");
    assert!(
        err.to_string().contains("ED"),
        "error should mention required ED algorithm: {err}"
    );
}

#[test]
fn verify_rejects_untrusted_key() {
    let trusted_sk = deterministic_key(0x51);
    let untrusted_sk = deterministic_key(0x52);

    let trusted_pub = trusted_sk.public_key().to_base64();
    let sig_bytes = untrusted_sk
        .sign(
            SAMPLE_CHECKSUMS.as_bytes(),
            "rogue release",
            "file:checksums.txt",
        )
        .expect("sign with untrusted key");

    let err = verify(
        &[trusted_pub.as_str()],
        SAMPLE_CHECKSUMS.as_bytes(),
        &sig_bytes,
    )
    .expect_err("untrusted key must be rejected");
    assert!(
        err.to_string().contains(&untrusted_sk.key_id().to_string()),
        "error should report untrusted key ID: {err}"
    );

    // Empty trusted key list must also be rejected.
    assert!(verify(&[], SAMPLE_CHECKSUMS.as_bytes(), &sig_bytes).is_err());
    assert!(verify(&["", "  "], SAMPLE_CHECKSUMS.as_bytes(), &sig_bytes).is_err());
}

#[test]
fn keygen_writes_0600_secret_key_and_verifies_signed_checksums() {
    let dir = TempDir::new().expect("create temp dir");
    let password = "integration-test-strong-passphrase";

    // Reject empty password.
    assert!(keygen_to_dir_with_kdf(dir.path(), "", KDF_OPSLIMIT_MIN, KDF_MEMLIMIT_MIN).is_err());

    let key_id = keygen_to_dir_with_kdf(dir.path(), password, KDF_OPSLIMIT_MIN, KDF_MEMLIMIT_MIN)
        .expect("keygen_to_dir_with_kdf");

    let key_path = dir.path().join("fgate.key");
    let pub_path = dir.path().join("fgate.pub");
    assert!(key_path.is_file());
    assert!(pub_path.is_file());

    // Verify 0600 permissions on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&key_path)
            .expect("stat fgate.key")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "fgate.key must have 0600 permissions");
    }

    // Refuse to overwrite existing key files.
    assert!(
        keygen_to_dir_with_kdf(dir.path(), password, KDF_OPSLIMIT_MIN, KDF_MEMLIMIT_MIN).is_err()
    );

    // Load generated key pair, sign checksums.txt, and verify with releasesig::verify.
    let key_text = fs::read_to_string(&key_path).expect("read fgate.key");
    let pub_text = fs::read_to_string(&pub_path).expect("read fgate.pub");

    let sk = SecretKey::parse(&key_text, password).expect("parse generated fgate.key");
    let pk = parse_public_key(&pub_text).expect("parse generated fgate.pub");
    assert_eq!(sk.key_id(), key_id);
    assert_eq!(pk.id, key_id);
    assert_eq!(sk.public_key(), pk);

    // Validate checksums.txt, sign it, and verify signature.
    let entries = verify_checksums_file(SAMPLE_CHECKSUMS).expect("valid checksums.txt");
    assert_eq!(entries.len(), 2);

    let sig_bytes = sk
        .sign(
            SAMPLE_CHECKSUMS.as_bytes(),
            "FerrumGate release v1.0.0",
            "timestamp:1700000100\tfile:checksums.txt\thashed",
        )
        .expect("sign checksums.txt");

    let matched = verify(
        &[pub_text.as_str()],
        SAMPLE_CHECKSUMS.as_bytes(),
        &sig_bytes,
    )
    .expect("verify signed checksums");
    assert_eq!(matched, key_id.to_string());
}

#[test]
fn checksums_format_rejects_self_and_spaces() {
    let entries = verify_checksums_file(SAMPLE_CHECKSUMS).expect("valid checksums");
    assert_eq!(
        entries,
        vec![
            ChecksumEntry {
                sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                    .to_owned(),
                filename: "ferrumgate-v1.0.0-linux-amd64.tar.gz".to_owned(),
            },
            ChecksumEntry {
                sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                    .to_owned(),
                filename: "ferrumgate-v1.0.0-darwin-arm64.tar.gz".to_owned(),
            },
        ]
    );

    let hash = "a".repeat(64);

    // Reject self-reference (checksums.txt, case-insensitive).
    assert!(verify_checksums_file(&format!("{hash}  checksums.txt\n")).is_err());
    assert!(verify_checksums_file(&format!("{hash}  Checksums.TXT\n")).is_err());

    // Reject signature files (.minisig, .sigstore.json, .sig, .asc).
    assert!(verify_checksums_file(&format!("{hash}  checksums.txt.minisig\n")).is_err());
    assert!(verify_checksums_file(&format!("{hash}  pkg.tar.gz.minisig\n")).is_err());
    assert!(verify_checksums_file(&format!("{hash}  checksums.txt.sigstore.json\n")).is_err());

    // Reject spaces, tabs, or extra separator spaces in filenames.
    assert!(verify_checksums_file(&format!("{hash}  my file.tar.gz\n")).is_err());
    assert!(verify_checksums_file(&format!("{hash}   leading-space.tar.gz\n")).is_err());
    assert!(verify_checksums_file(&format!("{hash}  tab\tfile.tar.gz\n")).is_err());

    // Reject CRLF line endings.
    assert!(verify_checksums_file(&format!("{hash}  pkg.tar.gz\r\n")).is_err());

    // Reject path separators / traversal.
    assert!(verify_checksums_file(&format!("{hash}  ../evil.tar.gz\n")).is_err());
    assert!(verify_checksums_file(&format!("{hash}  dir/pkg.tar.gz\n")).is_err());
    assert!(verify_checksums_file(&format!("{hash}  dir\\pkg.tar.gz\n")).is_err());

    // Reject single-space separator, bad hash length, non-hex hash, empty, blank lines, duplicates.
    assert!(verify_checksums_file(&format!("{hash} pkg.tar.gz\n")).is_err());
    assert!(verify_checksums_file("abcd  pkg.tar.gz\n").is_err());
    assert!(verify_checksums_file(&format!("{}  pkg.tar.gz\n", "z".repeat(64))).is_err());
    assert!(verify_checksums_file("").is_err());
    assert!(verify_checksums_file(&format!("{hash}  a.tar.gz\n\n{hash}  b.tar.gz\n")).is_err());
    assert!(verify_checksums_file(&format!("{hash}  dup.tar.gz\n{hash}  dup.tar.gz\n")).is_err());
}

#[test]
fn checksums_require_portable_unique_artifact_names() {
    let hash = "a".repeat(64);
    let artifact = "fgate_v1.2.3-rc.1+build_linux_amd64.tar.gz";
    let valid = verify_checksums_file(&format!("{hash}  {artifact}\n")).unwrap();
    assert_eq!(valid[0].filename, artifact);

    for invalid in [
        ".",
        "artifact.tar.gz.",
        "C:artifact.tar.gz",
        "artifact.tar.gz:stream",
        "artifact\0.tar.gz",
        "artifact\x1b.tar.gz",
        "artifact?.tar.gz",
        "cön.tar.gz",
        "CON.tar.gz",
        "lpt9.fpk",
        "Com1.exe",
        "AUX.ipk",
        &"a".repeat(256),
    ] {
        let manifest = format!("{hash}  {invalid}\n");
        assert!(verify_checksums_file(&manifest).is_err(), "{invalid:?}");
    }

    let collision = format!("{hash}  fgate.tar.gz\n{hash}  FGATE.tar.gz\n");
    assert!(
        verify_checksums_file(&collision)
            .unwrap_err()
            .to_string()
            .contains("duplicate entry")
    );
}

#[test]
fn parse_public_key_errors() {
    assert!(parse_public_key("").is_err());
    assert!(parse_public_key("not-base64!!!").is_err());
    assert!(
        parse_public_key("bad header\nRWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3")
            .is_err()
    );
    assert!(
        parse_public_key(
            "untrusted comment: a\nRWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3\nextra"
        )
        .is_err()
    );

    // Wrong length (41 bytes instead of 42).
    assert!(parse_public_key(&STANDARD.encode([0u8; 41])).is_err());

    // Wrong algorithm header ("ED" instead of "Ed" in a public key).
    let mut bad_pub = [0u8; 42];
    bad_pub[..2].copy_from_slice(b"ED");
    assert!(parse_public_key(&STANDARD.encode(bad_pub)).is_err());
}
