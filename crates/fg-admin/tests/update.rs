#![forbid(unsafe_code)]

//! Comprehensive integration and end-to-end tests for WP-94 Update Check &
//! Online Self-Upgrade (`fg_admin::update`).

use std::{
    cmp::Ordering,
    collections::HashMap,
    fs,
    io::{Cursor, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicUsize, Ordering as AtomicOrdering},
    },
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use axum::http::{HeaderMap, StatusCode, header};
use data_encoding::HEXLOWER;
use fg_admin::{
    Admin, ApiRouter, Principal,
    update::{
        CACHE_FILE, CHECK_DELAY, CHECK_INTERVAL, CHECK_RETRY, CancelOutcome, DEFAULT_REPO_BASE,
        DeployEnv, FetchFn, FetchRequest, FetchResponse, GhAdvisory, GhAdvisoryPackage,
        GhAdvisoryVulnerability, GhAsset, GhRelease, KeyVerifyFn, MANUAL_CHECK_MIN_GAP,
        MAX_ADVISORY_SUMMARY, MAX_NOTES_BYTES, MAX_RELEASES_BODY, MAX_UPGRADE_BINARY,
        ParsedVersion, PendingNotification, ProgramCheckResult, ProgramChecker, ReleaseBrief,
        SecurityAdvisory, SignatureVerifier, UpdateCache, UpdateChecker, UpdateCheckerConfig,
        UpdateSettingsSnapshot, UpdateView, UpgradeManager, UpgradeManagerConfig, UpgradeReason,
        UpgradeState, UpgradeStatus, UpgradeSupport, affects, checksum_for, compare_version,
        compute_view, deploy_upgrade_support, detect_upgrade_support, executable_dir_writable,
        extract_binary, has_security_section, install_binary, load_cache, mount_cached_state,
        mount_manual_check, mount_update_routes, next_check, parse_advisories, parse_loose_version,
        parse_releases, parse_version, pending_notifications, probe_binary, release_base,
        release_requires_signature, sanitize_repo_url, save_cache, verify_release_signature,
        verify_sha256, version_comparable, version_in_range, version_newer,
    },
};
use fg_core::events::{EventBus, Kind};
use flate2::{Compression, write::GzEncoder};
use http_body_util::{BodyExt, Full};
use hyper::{
    body::Bytes, client::conn::http1 as client_http1, server::conn::http1 as server_http1,
};
use hyper_util::{rt::TokioIo, service::TowerToHyperService};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use time::OffsetDateTime;
use tokio::sync::{Notify, watch};
use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

// ---------------------------------------------------------------------------
// Real Rust test binary compilation helpers (zero shell scripts)
// ---------------------------------------------------------------------------

struct CompiledBinaries {
    _dir: TempDir,
    v1_1_0: Vec<u8>,
    v1_2_0: Vec<u8>,
    v1_3_0: Vec<u8>,
    crashing: Vec<u8>,
    silent: Vec<u8>,
    mismatch_banner: Vec<u8>,
}

fn compile_rust_binary(dir: &Path, name: &str, source: &str) -> Result<PathBuf> {
    let src_path = dir.join(format!("{name}.rs"));
    let bin_name = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_owned()
    };
    let out_path = dir.join(bin_name);
    fs::write(&src_path, source).with_context(|| format!("write {}", src_path.display()))?;

    let output = Command::new("rustc")
        .args(["--edition", "2024", "-C", "debuginfo=0", "-o"])
        .arg(&out_path)
        .arg(&src_path)
        .output()
        .context("invoke rustc for test binary")?;
    if !output.status.success() {
        bail!(
            "rustc failed for {name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(out_path)
}

fn test_binaries() -> &'static CompiledBinaries {
    static BINARIES: OnceLock<CompiledBinaries> = OnceLock::new();
    BINARIES.get_or_init(|| {
        let dir = tempfile::tempdir().expect("create tempdir for rustc test binaries");

        let v1_1_0_src = r#"
            fn main() {
                let args: Vec<String> = std::env::args().collect();
                if args.iter().any(|a| a == "--version" || a == "-version") {
                    println!("fgate v1.1.0");
                }
            }
        "#;
        let v1_2_0_src = r#"
            use std::io::Read;
            fn main() {
                let args: Vec<String> = std::env::args().collect();
                if args.iter().any(|a| a == "--version" || a == "-version") {
                    println!("fgate v1.2.0");
                } else if args.iter().any(|a| a == "--hold-stdin") {
                    println!("READY-1.2.0");
                    let mut buf = [0u8; 1];
                    let _ = std::io::stdin().read(&mut buf);
                    println!("DONE-1.2.0");
                }
            }
        "#;
        let v1_3_0_src = r#"
            fn main() {
                let args: Vec<String> = std::env::args().collect();
                if args.iter().any(|a| a == "--version" || a == "-version") {
                    println!("fgate v1.3.0");
                }
            }
        "#;
        let crashing_src = r#"
            fn main() {
                eprintln!("simulated fatal startup error");
                std::process::exit(1);
            }
        "#;
        let silent_src = r#"
            fn main() {
                // Exits 0 without printing any version output.
            }
        "#;
        let mismatch_src = r#"
            fn main() {
                println!("custom-tool dev-snapshot");
            }
        "#;

        let p_1_1_0 = compile_rust_binary(dir.path(), "fgate_1_1_0", v1_1_0_src).unwrap();
        let p_1_2_0 = compile_rust_binary(dir.path(), "fgate_1_2_0", v1_2_0_src).unwrap();
        let p_1_3_0 = compile_rust_binary(dir.path(), "fgate_1_3_0", v1_3_0_src).unwrap();
        let p_crash = compile_rust_binary(dir.path(), "fgate_crash", crashing_src).unwrap();
        let p_silent = compile_rust_binary(dir.path(), "fgate_silent", silent_src).unwrap();
        let p_mismatch = compile_rust_binary(dir.path(), "fgate_mismatch", mismatch_src).unwrap();

        CompiledBinaries {
            v1_1_0: fs::read(p_1_1_0).unwrap(),
            v1_2_0: fs::read(p_1_2_0).unwrap(),
            v1_3_0: fs::read(p_1_3_0).unwrap(),
            crashing: fs::read(p_crash).unwrap(),
            silent: fs::read(p_silent).unwrap(),
            mismatch_banner: fs::read(p_mismatch).unwrap(),
            _dir: dir,
        }
    })
}

fn write_executable(path: &Path, bytes: &[u8]) -> Result<()> {
    fs::write(path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// In-memory archive builders (.tar.gz and .zip)
// ---------------------------------------------------------------------------

enum TarItem<'a> {
    File {
        name: &'a str,
        mode: u32,
        data: &'a [u8],
    },
    Dir {
        name: &'a str,
    },
    Symlink {
        name: &'a str,
        target: &'a str,
    },
}

fn write_ustar_header(name: &str, mode: u32, size: u64, typeflag: u8, linkname: &str) -> [u8; 512] {
    let mut header = [0u8; 512];
    let name_bytes = name.as_bytes();
    header[..name_bytes.len()].copy_from_slice(name_bytes);
    write!(&mut header[100..107], "{mode:07o}").unwrap();
    write!(&mut header[108..115], "{:07o}", 0u32).unwrap();
    write!(&mut header[116..123], "{:07o}", 0u32).unwrap();
    write!(&mut header[124..135], "{size:011o}").unwrap();
    write!(&mut header[136..147], "{:011o}", 0u64).unwrap();
    header[148..156].fill(b' ');
    header[156] = typeflag;
    if !linkname.is_empty() {
        let link_bytes = linkname.as_bytes();
        header[157..157 + link_bytes.len()].copy_from_slice(link_bytes);
    }
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let checksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
    write!(&mut header[148..154], "{checksum:06o}").unwrap();
    header[154] = 0;
    header[155] = b' ';
    header
}

fn build_tar_gz(items: &[TarItem<'_>]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    for item in items {
        match *item {
            TarItem::File { name, mode, data } => {
                let header = write_ustar_header(name, mode, data.len() as u64, b'0', "");
                enc.write_all(&header).unwrap();
                enc.write_all(data).unwrap();
                let rem = data.len() % 512;
                if rem != 0 {
                    enc.write_all(&vec![0u8; 512 - rem]).unwrap();
                }
            }
            TarItem::Dir { name } => {
                let header = write_ustar_header(name, 0o755, 0, b'5', "");
                enc.write_all(&header).unwrap();
            }
            TarItem::Symlink { name, target } => {
                let header = write_ustar_header(name, 0o777, 0, b'2', target);
                enc.write_all(&header).unwrap();
            }
        }
    }
    enc.write_all(&[0u8; 1024]).unwrap();
    enc.finish().unwrap()
}

enum ZipItem<'a> {
    File {
        name: &'a str,
        mode: u32,
        data: &'a [u8],
    },
    Dir {
        name: &'a str,
    },
    Symlink {
        name: &'a str,
        target: &'a str,
    },
}

fn build_zip(items: &[ZipItem<'_>]) -> Vec<u8> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    for item in items {
        match *item {
            ZipItem::File { name, mode, data } => {
                let opts = SimpleFileOptions::default()
                    .compression_method(CompressionMethod::Deflated)
                    .unix_permissions(mode);
                writer.start_file(name, opts).unwrap();
                writer.write_all(data).unwrap();
            }
            ZipItem::Dir { name } => {
                let opts = SimpleFileOptions::default().unix_permissions(0o755);
                writer.add_directory(name, opts).unwrap();
            }
            ZipItem::Symlink { name, target } => {
                let opts = SimpleFileOptions::default();
                writer.add_symlink(name, target, opts).unwrap();
            }
        }
    }
    writer.finish().unwrap().into_inner()
}

// ---------------------------------------------------------------------------
// Ed25519 signing helpers (`aws-lc-rs`)
// ---------------------------------------------------------------------------

fn ed25519_keypair(seed_byte: u8) -> Ed25519KeyPair {
    let seed = [seed_byte; 32];
    Ed25519KeyPair::from_seed_unchecked(&seed).expect("valid Ed25519 seed")
}

fn key_verify_fn(kp: &Ed25519KeyPair) -> KeyVerifyFn {
    let pub_bytes = kp.public_key().as_ref().to_vec();
    Arc::new(move |payload: &[u8], sig: &[u8]| {
        UnparsedPublicKey::new(&ED25519, &pub_bytes)
            .verify(payload, sig)
            .map_err(|_| anyhow!("Ed25519 signature verification failed"))
    })
}

// ---------------------------------------------------------------------------
// In-memory HTTP driver over `tokio::io::duplex` (zero TcpListener sockets)
// ---------------------------------------------------------------------------

async fn send_duplex_raw(
    admin: &Admin,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Vec<u8>,
) -> Result<(StatusCode, HeaderMap, Bytes)> {
    let (client_io, server_io) = tokio::io::duplex(256 * 1024);
    let service = TowerToHyperService::new(admin.router.clone());

    let server_task = tokio::spawn(async move {
        let _ = server_http1::Builder::new()
            .serve_connection(TokioIo::new(server_io), service)
            .await;
    });

    let (mut sender, conn) = client_http1::handshake(TokioIo::new(client_io)).await?;
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut builder = hyper::Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, "localhost");
    for &(k, v) in headers {
        builder = builder.header(k, v);
    }
    let req = builder.body(Full::new(Bytes::from(body)))?;
    let resp = sender.send_request(req).await?;
    let (parts, resp_body) = resp.into_parts();
    let collected = resp_body.collect().await?.to_bytes();

    drop(sender);
    let _ = conn_task.await;
    let _ = server_task.await;

    Ok((parts.status, parts.headers, collected))
}

async fn send_duplex_json(
    admin: &Admin,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Vec<u8>,
) -> Result<(StatusCode, Value)> {
    let (status, _, bytes) = send_duplex_raw(admin, method, path, headers, body).await?;
    let val = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .with_context(|| format!("decode JSON body: {}", String::from_utf8_lossy(&bytes)))?
    };
    Ok((status, val))
}

// ===========================================================================
// 1. Version parsing, comparison, git-describe base, and GHSA range matching
// ===========================================================================

#[test]
fn version_parse_and_compare() {
    // Leading `v` / `V` stripping and 3-to-4 segment normalization.
    let v3 = parse_version("v1.2.0").expect("parse v1.2.0");
    let v4 = parse_version("V1.2.0.0").expect("parse V1.2.0.0");
    assert_eq!(
        v3,
        ParsedVersion {
            nums: [1, 2, 0, 0],
            pre: String::new(),
        }
    );
    assert_eq!(compare_version(&v3, &v4), Ordering::Equal);
    assert!(!version_newer("v1.2.0", "1.2.0.0"));
    assert!(version_newer("1.2.0.1", "1.2.0"));

    // Pre-release < release (`1.2.0-rc.1 < 1.2.0`), pre-release lexicographic order.
    let rc1 = parse_version("1.2.0-rc.1").unwrap();
    let rc2 = parse_version("1.2.0-rc.2").unwrap();
    let alpha = parse_version("1.2.0-alpha.1").unwrap();
    assert_eq!(compare_version(&rc1, &v3), Ordering::Less);
    assert_eq!(compare_version(&v3, &rc1), Ordering::Greater);
    assert_eq!(compare_version(&alpha, &rc1), Ordering::Less);
    assert_eq!(compare_version(&rc1, &rc2), Ordering::Less);
    assert!(version_newer("1.2.0", "1.2.0-rc.1"));
    assert!(!version_newer("1.2.0-rc.1", "1.2.0"));

    // Build metadata (`+...`) is ignored during version comparison.
    let b1 = parse_version("v1.2.0+20261129.sha111").unwrap();
    let b2 = parse_version("1.2.0+20261130.sha222").unwrap();
    assert_eq!(compare_version(&b1, &b2), Ordering::Equal);
    let pre_build = parse_version("v1.2.0-rc.1+exp.sha.5114f85").unwrap();
    assert_eq!(compare_version(&pre_build, &rc1), Ordering::Equal);

    // Loose version extraction (`major.minor`) allowed only in `parse_loose_version`.
    assert!(parse_version("1.2").is_none());
    assert_eq!(
        parse_loose_version("v1.2").unwrap(),
        ParsedVersion {
            nums: [1, 2, 0, 0],
            pre: String::new(),
        }
    );

    // `git describe` normalization avoids treating commits ahead of a tag as pre-releases.
    assert_eq!(release_base("v1.2.0-5-gabc1234"), "v1.2.0");
    assert_eq!(release_base("v1.2.0-5-gabc1234-dirty"), "v1.2.0");
    assert_eq!(release_base("v1.2.0-dirty"), "v1.2.0");
    assert_eq!(release_base("v1.2.0-rc.1-3-gdeadbeef"), "v1.2.0-rc.1");
    assert!(!version_newer("v1.2.0", "v1.2.0-5-gabc1234-dirty"));
    assert!(version_newer("v1.2.1", "v1.2.0-5-gabc1234-dirty"));

    // Reject malformed inputs.
    for bad in [
        "",
        "dev",
        "nightly",
        "v1.2.0-",
        "v1.2.0+",
        "1.2.3.4.5",
        "v1..0",
    ] {
        assert!(parse_version(bad).is_none(), "expected None for {bad:?}");
        assert!(!version_comparable(bad, "v1.2.0"));
    }
}

#[test]
fn version_range_matching() {
    let v120 = parse_version("v1.2.0").unwrap();
    let v123 = parse_version("v1.2.3").unwrap();
    let v120_rc1 = parse_version("v1.2.0-rc.1").unwrap();

    // Standard GHSA / Maven-style comma-separated ranges.
    assert_eq!(version_in_range(&v120, ">= 1.0.0, < 1.2.3"), (true, true));
    assert_eq!(version_in_range(&v123, ">= 1.0.0, < 1.2.3"), (false, true));
    assert_eq!(version_in_range(&v123, ">= 1.0.0, <= 1.2.3"), (true, true));
    assert_eq!(version_in_range(&v120, "= 1.2.0"), (true, true));
    assert_eq!(version_in_range(&v120, "== v1.2.0.0"), (true, true));
    assert_eq!(version_in_range(&v120, "1.2.0"), (true, true));

    // Loose 2-segment bounds in GHSA advisories.
    assert_eq!(version_in_range(&v120, ">= 1.1, < 1.3"), (true, true));
    assert_eq!(version_in_range(&v120, "< 1.2"), (false, true));

    // Pre-release ordering against release bounds.
    assert_eq!(version_in_range(&v120_rc1, "< 1.2.0"), (true, true));
    assert_eq!(version_in_range(&v120_rc1, ">= 1.2.0"), (false, true));

    // Unparseable or empty ranges report `parsed == false`.
    for invalid in [
        "",
        "   ",
        ">= 1.0.0, ",
        "!= 1.2.0",
        ">= latest",
        "[1.0.0, 1.2.0)",
    ] {
        assert_eq!(
            version_in_range(&v120, invalid),
            (false, false),
            "expected unparseable for {invalid:?}"
        );
    }
}

// ===========================================================================
// 2. Advisories filtering, truncation bounds, URL sanitization, security notes
// ===========================================================================

#[test]
fn advisories_filter_and_bounds() {
    let cjk_summary = "安全漏洞说明".repeat(80); // > 300 Unicode scalar values
    assert!(cjk_summary.chars().count() > MAX_ADVISORY_SUMMARY);

    let raw_advisories = vec![
        // Matches `ferrumgate` directly; exercises summary truncation & URL sanitization.
        GhAdvisory {
            ghsa_id: "GHSA-1111-2222-3333".into(),
            summary: cjk_summary,
            severity: Some("CRITICAL".into()),
            html_url: "javascript:alert(document.cookie)".into(),
            state: "published".into(),
            vulnerabilities: vec![GhAdvisoryVulnerability {
                package: Some(GhAdvisoryPackage {
                    ecosystem: Some("cargo".into()),
                    name: Some("ferrumgate".into()),
                }),
                vulnerable_version_range: Some(">= 1.0.0, < 1.2.3".into()),
                first_patched_version: Some("1.2.3".into()),
                patched_versions: None,
            }],
            ..Default::default()
        },
        // Matches full module path tail (`github.com/houseme/ferrumgate`).
        GhAdvisory {
            ghsa_id: "GHSA-4444-5555-6666".into(),
            summary: "Fallback patched check".into(),
            severity: Some("moderate".into()),
            html_url:
                "https://github.com/houseme/ferrumgate/security/advisories/GHSA-4444-5555-6666"
                    .into(),
            state: "published".into(),
            vulnerabilities: vec![GhAdvisoryVulnerability {
                package: Some(GhAdvisoryPackage {
                    ecosystem: Some("go".into()),
                    name: Some("github.com/houseme/ferrumgate".into()),
                }),
                vulnerable_version_range: Some("unparseable-expression".into()),
                first_patched_version: None,
                patched_versions: Some(">= 1.2.5".into()),
            }],
            ..Default::default()
        },
        // Matches upstream `gately` package when queried for `gately`.
        GhAdvisory {
            ghsa_id: "GHSA-7777-8888-9999".into(),
            summary: "Upstream gately advisory".into(),
            state: "published".into(),
            vulnerabilities: vec![GhAdvisoryVulnerability {
                package: Some(GhAdvisoryPackage {
                    ecosystem: Some("go".into()),
                    name: Some("github.com/gately/gately".into()),
                }),
                vulnerable_version_range: Some("< 1.2.0".into()),
                first_patched_version: Some("1.2.0".into()),
                patched_versions: None,
            }],
            ..Default::default()
        },
        // Excluded: withdrawn advisory.
        GhAdvisory {
            ghsa_id: "GHSA-aaaa-bbbb-cccc".into(),
            summary: "Withdrawn".into(),
            state: "published".into(),
            withdrawn_at: Some(OffsetDateTime::UNIX_EPOCH),
            vulnerabilities: vec![GhAdvisoryVulnerability {
                package: Some(GhAdvisoryPackage {
                    ecosystem: None,
                    name: Some("ferrumgate".into()),
                }),
                vulnerable_version_range: Some("< 9.9.9".into()),
                ..Default::default()
            }],
            ..Default::default()
        },
        // Excluded: draft state.
        GhAdvisory {
            ghsa_id: "GHSA-dddd-eeee-ffff".into(),
            summary: "Draft".into(),
            state: "draft".into(),
            vulnerabilities: vec![GhAdvisoryVulnerability {
                package: Some(GhAdvisoryPackage {
                    ecosystem: None,
                    name: Some("ferrumgate".into()),
                }),
                vulnerable_version_range: Some("< 9.9.9".into()),
                ..Default::default()
            }],
            ..Default::default()
        },
    ];

    let fg_parsed = parse_advisories(&raw_advisories, "ferrumgate");
    assert_eq!(fg_parsed.len(), 2);
    assert_eq!(fg_parsed[0].ghsa_id, "GHSA-1111-2222-3333");
    assert_eq!(fg_parsed[0].summary.chars().count(), MAX_ADVISORY_SUMMARY);
    assert_eq!(fg_parsed[0].severity.as_deref(), Some("critical"));
    assert_eq!(
        fg_parsed[0].url,
        format!("{DEFAULT_REPO_BASE}/security/advisories/GHSA-1111-2222-3333")
    );

    let gately_parsed = parse_advisories(&raw_advisories, "gately");
    assert_eq!(gately_parsed.len(), 1);
    assert_eq!(gately_parsed[0].ghsa_id, "GHSA-7777-8888-9999");

    // Patched version exclusion & fallback when vulnerable_version_range is unparseable.
    let cur_122 = parse_version("v1.2.2").unwrap();
    let cur_123 = parse_version("v1.2.3").unwrap();
    let cur_125 = parse_version("v1.2.5").unwrap();
    assert!(affects(&fg_parsed[0], &cur_122));
    assert!(!affects(&fg_parsed[0], &cur_123)); // Patched at 1.2.3
    assert!(affects(&fg_parsed[1], &cur_123)); // Fallback `< 1.2.5`
    assert!(!affects(&fg_parsed[1], &cur_125)); // Patched at 1.2.5

    // URL sanitization rejects javascript:, http:, external hosts, userinfo, and sibling repos.
    for untrusted in [
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "http://github.com/houseme/ferrumgate/releases/tag/v1.2.0",
        "https://evil.example/houseme/ferrumgate/releases/tag/v1.2.0",
        "https://attacker@github.com/houseme/ferrumgate/releases/tag/v1.2.0",
        "https://github.com/houseme/ferrumgate-fork/releases/tag/v1.2.0",
    ] {
        assert_eq!(
            sanitize_repo_url(untrusted, DEFAULT_REPO_BASE, "releases/tag/v1.2.0"),
            "https://github.com/houseme/ferrumgate/releases/tag/v1.2.0",
            "expected fallback for untrusted URL {untrusted:?}"
        );
    }
    assert_eq!(
        sanitize_repo_url(
            "https://github.com/houseme/ferrumgate/releases/tag/v1.2.0",
            DEFAULT_REPO_BASE,
            "releases/tag/v1.2.0"
        ),
        "https://github.com/houseme/ferrumgate/releases/tag/v1.2.0"
    );

    // Release notes UTF-8 safe byte truncation at MAX_NOTES_BYTES (64 KiB).
    let multibyte_notes = format!("### 安全修复\n{}", "中".repeat(MAX_NOTES_BYTES));
    assert!(multibyte_notes.len() > MAX_NOTES_BYTES);
    let (latest, notes, sec_rels) = parse_releases(&[GhRelease {
        tag_name: "v1.3.0".into(),
        html_url: "https://evil.example/release".into(),
        body: multibyte_notes,
        ..Default::default()
    }]);
    assert_eq!(latest.unwrap().tag, "v1.3.0");
    assert!(notes.len() <= MAX_NOTES_BYTES);
    assert!(notes.len() > MAX_NOTES_BYTES - 4);
    assert_eq!(sec_rels.len(), 1);
}

#[test]
fn release_notes_security_detection() {
    for positive in [
        "### Security Fixes\n- Fixed session fixation",
        "## Security Update\n- Rotated keys",
        "### Security Hardening\n- Stricter headers",
        "## Security Advisory: GHSA-xxxx",
        "### Security Patch",
        "### Security Vulnerability",
        "### 安全修复\n- 修复越权访问",
        "### 安全更新\n- 升级依赖",
        "## 🔒 安全加固",
        "### 安全问题",
        "### 安全公告",
        "### 安全补丁",
        "### 安全漏洞",
    ] {
        assert!(
            has_security_section(positive),
            "expected security section to be detected in: {positive:?}"
        );
    }

    for negative in [
        "## Features\n- Added TLS dashboard",
        "### 安全入口\n- 支持自定义管理面板路径",
        "### Security Score\n- Added exposure check",
        "### Security\nGeneric word with no fix/advisory noun",
        "```markdown\n### Security Fixes\n### 安全修复\n```",
        "~~~\n## Security Vulnerability\n~~~",
    ] {
        assert!(
            !has_security_section(negative),
            "expected NO security section match in: {negative:?}"
        );
    }
}

// ===========================================================================
// 3. Cache persistence, dynamic view, notification dedup, check scheduling
// ===========================================================================

#[tokio::test]
async fn cache_roundtrip_view_and_notification_dedup() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let t0 = OffsetDateTime::from_unix_timestamp(1_730_000_000)?;

    // Schedule intervals: initial 3m delay, 12h interval, 1h retry, clock rollback clamp.
    assert_eq!(next_check(&UpdateCache::default(), t0), CHECK_DELAY);
    let ok_cache = UpdateCache {
        checked_at: Some(t0 - time::Duration::hours(4)),
        ..Default::default()
    };
    assert_eq!(
        next_check(&ok_cache, t0),
        CHECK_INTERVAL - Duration::from_secs(4 * 3600)
    );
    let retry_cache = UpdateCache {
        checked_at: Some(t0 - time::Duration::hours(13)),
        failed_at: Some(t0 - time::Duration::minutes(15)),
        ..Default::default()
    };
    assert_eq!(
        next_check(&retry_cache, t0),
        CHECK_RETRY - Duration::from_secs(15 * 60)
    );
    let rollback_cache = UpdateCache {
        checked_at: Some(t0 + time::Duration::days(30)),
        ..Default::default()
    };
    assert_eq!(next_check(&rollback_cache, t0), CHECK_INTERVAL);

    // Atomic save_cache / load_cache roundtrip and leftover temp cleanup check.
    let sample_cache = UpdateCache {
        checked_at: Some(t0),
        latest: Some(ReleaseBrief {
            tag: "v1.3.0".into(),
            url: "https://github.com/houseme/ferrumgate/releases/tag/v1.3.0".into(),
            notes: String::new(),
            published_at: Some(t0),
        }),
        notes: "Upgrade notes".into(),
        security_releases: vec![ReleaseBrief {
            tag: "v1.2.2".into(),
            url: "https://github.com/houseme/ferrumgate/releases/tag/v1.2.2".into(),
            notes: String::new(),
            published_at: Some(t0),
        }],
        advisories: vec![SecurityAdvisory {
            ghsa_id: "GHSA-sec1-0000-1111".into(),
            summary: "Auth bypass".into(),
            severity: Some("high".into()),
            url: "https://github.com/houseme/ferrumgate/security/advisories/GHSA-sec1-0000-1111"
                .into(),
            vulnerable_version_range: "< 1.2.2".into(),
            patched_versions: "1.2.2".into(),
            published_at: Some(t0),
        }],
        ..Default::default()
    };
    save_cache(dir.path(), &sample_cache)?;
    assert!(dir.path().join(CACHE_FILE).is_file());
    for entry in fs::read_dir(dir.path())? {
        let name = entry?.file_name();
        assert!(
            !name.to_string_lossy().starts_with(".update-check."),
            "leftover temp file {}",
            name.to_string_lossy()
        );
    }
    let loaded = load_cache(dir.path());
    assert_eq!(loaded, sample_cache);

    let support = UpgradeSupport {
        supported: false,
        reason: Some(UpgradeReason::Os),
        executable: None,
        custom: false,
    };

    // Dynamic `compute_view` recalculation across upgrades without hitting network.
    let view_120 = compute_view(&loaded, "v1.2.0", true, support.clone());
    assert!(view_120.has_update);
    assert!(view_120.security);
    assert_eq!(view_120.advisories.len(), 1);
    assert_eq!(view_120.security_releases.len(), 1);
    assert_eq!(pending_notifications(&loaded, &view_120).len(), 3);

    let view_122 = compute_view(&loaded, "v1.2.2", true, support.clone());
    assert!(view_122.has_update);
    assert!(!view_122.security); // Security issue fixed at v1.2.2!
    assert!(view_122.advisories.is_empty());
    assert!(view_122.security_releases.is_empty());
    assert_eq!(
        pending_notifications(&loaded, &view_122),
        vec![PendingNotification::NewVersion(
            loaded.latest.clone().unwrap()
        )]
    );

    let view_130 = compute_view(&loaded, "v1.3.0", true, support);
    assert!(!view_130.has_update);
    assert!(!view_130.security);
    assert!(pending_notifications(&loaded, &view_130).is_empty());

    // End-to-end notification deduplication across checks and simulated restarts via EventBus.
    let checker_dir = tempfile::tempdir()?;
    let bus = EventBus::default();
    let delivered = Arc::new(Mutex::new(Vec::new()));
    let delivered_sink = Arc::clone(&delivered);
    let _sub = bus.subscribe(move |ev| {
        let sink = Arc::clone(&delivered_sink);
        async move {
            sink.lock().unwrap().push((ev.kind, ev.dedup.clone()));
        }
    })?;

    let releases_json = serde_json::to_vec(&vec![GhRelease {
        tag_name: "v1.3.0".into(),
        html_url: "https://github.com/houseme/ferrumgate/releases/tag/v1.3.0".into(),
        body: "### Security Fixes\n- Hardened auth".into(),
        ..Default::default()
    }])?;
    let advisories_json = serde_json::to_vec(&vec![GhAdvisory {
        ghsa_id: "GHSA-dedup-1111-2222".into(),
        summary: "Token leak".into(),
        severity: Some("high".into()),
        state: "published".into(),
        vulnerabilities: vec![GhAdvisoryVulnerability {
            package: Some(GhAdvisoryPackage {
                ecosystem: Some("cargo".into()),
                name: Some("ferrumgate".into()),
            }),
            vulnerable_version_range: Some("< 1.3.0".into()),
            first_patched_version: Some("1.3.0".into()),
            patched_versions: None,
        }],
        ..Default::default()
    }])?;

    let fetcher: FetchFn = Arc::new(move |req: FetchRequest| {
        let rel = releases_json.clone();
        let adv = advisories_json.clone();
        Box::pin(async move {
            let body = if req.url.contains("/releases") {
                rel
            } else {
                adv
            };
            Ok(FetchResponse { status: 200, body })
        })
    });

    let now_clock = Arc::new(Mutex::new(t0));
    let make_checker = |clock: Arc<Mutex<OffsetDateTime>>| {
        let mut cfg = UpdateCheckerConfig::new(
            checker_dir.path().to_path_buf(),
            "v1.2.0",
            Arc::clone(&fetcher),
            Arc::new(|| UpgradeSupport {
                supported: false,
                reason: Some(UpgradeReason::Os),
                executable: None,
                custom: false,
            }),
        );
        cfg.events = Some(bus.clone());
        cfg.now_fn = Some(Arc::new(move || *clock.lock().unwrap()));
        UpdateChecker::new(cfg)
    };

    let checker1 = make_checker(Arc::clone(&now_clock));
    let first_view = checker1.check_now(false).await;
    assert!(first_view.has_update);
    assert!(first_view.security);

    // Wait briefly for async EventBus subscriber delivery.
    for _ in 0..50 {
        if delivered.lock().unwrap().len() >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    {
        let events = delivered.lock().unwrap();
        assert_eq!(events.len(), 3);
        assert!(events.contains(&(
            Kind::SystemSecurity,
            Some("advisory:GHSA-dedup-1111-2222".into())
        )));
        assert!(events.contains(&(Kind::SystemSecurity, Some("security:v1.3.0".into()))));
        assert!(events.contains(&(Kind::SystemUpdate, Some("version:v1.3.0".into()))));
    }

    // Advance clock by 2 hours and recreate UpdateChecker from persisted `update-check.json`
    // (simulating daemon restart); running check again must emit ZERO duplicate events.
    *now_clock.lock().unwrap() = t0 + time::Duration::hours(2);
    let checker2 = make_checker(Arc::clone(&now_clock));
    let _ = checker2.check_now(true).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(delivered.lock().unwrap().len(), 3);

    Ok(())
}

// ===========================================================================
// 4. UpdateChecker manual throttle, HTTP failure fallback, managed programs
// ===========================================================================

#[tokio::test]
async fn update_checker_manual_cooldown_and_managed_programs() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let t0 = OffsetDateTime::from_unix_timestamp(1_735_000_000)?;
    let clock = Arc::new(Mutex::new(t0));
    let fetch_calls = Arc::new(AtomicUsize::new(0));
    let fail_network = Arc::new(Mutex::new(false));
    let observed_requests: Arc<Mutex<Vec<FetchRequest>>> = Arc::new(Mutex::new(Vec::new()));

    let releases_body = serde_json::to_vec(&vec![GhRelease {
        tag_name: "v1.4.0".into(),
        html_url: "https://github.com/houseme/ferrumgate/releases/tag/v1.4.0".into(),
        body: "Release v1.4.0".into(),
        ..Default::default()
    }])?;
    let advisories_body = serde_json::to_vec(&Vec::<GhAdvisory>::new())?;

    let fetch_calls_cl = Arc::clone(&fetch_calls);
    let fail_cl = Arc::clone(&fail_network);
    let reqs_cl = Arc::clone(&observed_requests);
    let fetcher: FetchFn = Arc::new(move |req: FetchRequest| {
        fetch_calls_cl.fetch_add(1, AtomicOrdering::SeqCst);
        reqs_cl.lock().unwrap().push(req.clone());
        let should_fail = *fail_cl.lock().unwrap();
        let rel = releases_body.clone();
        let adv = advisories_body.clone();
        Box::pin(async move {
            if should_fail {
                return Ok(FetchResponse {
                    status: 502,
                    body: b"bad gateway".to_vec(),
                });
            }
            let body = if req.url.contains("/releases") {
                rel
            } else {
                adv
            };
            Ok(FetchResponse { status: 200, body })
        })
    });

    let clock_cl = Arc::clone(&clock);
    let mut cfg = UpdateCheckerConfig::new(
        dir.path().to_path_buf(),
        "v1.2.0",
        fetcher,
        Arc::new(|| UpgradeSupport {
            supported: false,
            reason: Some(UpgradeReason::Os),
            executable: None,
            custom: false,
        }),
    );
    cfg.now_fn = Some(Arc::new(move || *clock_cl.lock().unwrap()));
    cfg.settings = Arc::new(|| UpdateSettingsSnapshot {
        disable_update_check: false,
        update_proxy: "socks5://127.0.0.1:1080".into(),
        restrict_outbound: true,
    });
    cfg.programs = vec![
        ProgramChecker::new("frp", || async {
            Ok(Some(ProgramCheckResult {
                current: "0.59.0".into(),
                latest: "0.61.0".into(),
                url: "https://github.com/fatedier/frp/releases/tag/v0.61.0".into(),
                has_update: true,
            }))
        }),
        ProgramChecker::new("tailscale", || async {
            Ok(Some(ProgramCheckResult {
                current: "1.76.1".into(),
                latest: "1.76.1".into(),
                url: "https://tailscale.com".into(),
                has_update: false,
            }))
        }),
        ProgramChecker::new("uninstalled_prog", || async { Ok(None) }),
    ];

    let checker = UpdateChecker::new(cfg);

    // 1st manual check hits FetchFn (releases + advisories = 2 HTTP calls) and runs ProgramCheckers.
    let v1 = checker.check_now(true).await;
    assert_eq!(fetch_calls.load(AtomicOrdering::SeqCst), 2);
    assert_eq!(v1.latest, "v1.4.0");
    assert!(v1.has_update);
    assert!(v1.error.is_none());
    assert_eq!(v1.programs.len(), 2);
    assert_eq!(v1.programs["frp"].latest, "0.61.0");
    assert!(v1.programs["frp"].has_update);
    assert!(!v1.programs["tailscale"].has_update);
    assert!(!v1.programs.contains_key("uninstalled_prog"));

    // Verify proxy and restrict_outbound settings propagated into FetchRequest.
    {
        let reqs = observed_requests.lock().unwrap();
        assert_eq!(reqs.len(), 2);
        assert_eq!(reqs[0].proxy.as_deref(), Some("socks5://127.0.0.1:1080"));
        assert!(reqs[0].restrict_outbound);
    }

    // Manual check within cooldown (`< MANUAL_CHECK_MIN_GAP`) returns cached view without network.
    let half_gap = MANUAL_CHECK_MIN_GAP / 2;
    *clock.lock().unwrap() = t0 + time::Duration::seconds(half_gap.as_secs() as i64);
    let v2 = checker.check_now(true).await;
    assert_eq!(fetch_calls.load(AtomicOrdering::SeqCst), 2);
    assert_eq!(v2.latest, "v1.4.0");

    // Advance past `MANUAL_CHECK_MIN_GAP` and simulate upstream HTTP 502 failure:
    // error is recorded, but previous cached `latest` and `programs` are preserved!
    let past_gap = MANUAL_CHECK_MIN_GAP + Duration::from_secs(5);
    *clock.lock().unwrap() = t0 + time::Duration::seconds(past_gap.as_secs() as i64);
    *fail_network.lock().unwrap() = true;
    let v3 = checker.check_now(true).await;
    assert_eq!(fetch_calls.load(AtomicOrdering::SeqCst), 3);
    assert!(v3.error.as_deref().unwrap_or("").contains("502"));
    assert!(v3.failed_at.is_some());
    assert_eq!(v3.latest, "v1.4.0");
    assert!(v3.has_update);
    assert_eq!(v3.programs["frp"].latest, "0.61.0");

    // Manual check immediately after failure is ALSO rate-limited by `MANUAL_CHECK_MIN_GAP`.
    let v4 = checker.check_now(true).await;
    assert_eq!(fetch_calls.load(AtomicOrdering::SeqCst), 3);
    assert!(v4.error.is_some());

    // Malformed JSON and oversized response bodies are rejected cleanly without corrupting cache.
    let bad_dir = tempfile::tempdir()?;
    let mode = Arc::new(Mutex::new("malformed"));
    let mode_cl = Arc::clone(&mode);
    let bad_fetcher: FetchFn = Arc::new(move |_req: FetchRequest| {
        let m = *mode_cl.lock().unwrap();
        Box::pin(async move {
            let body = match m {
                "malformed" => b"<<<not-json>>>".to_vec(),
                _ => vec![b' '; (MAX_RELEASES_BODY as usize) + 1],
            };
            Ok(FetchResponse { status: 200, body })
        })
    });
    let bad_checker = UpdateChecker::new(UpdateCheckerConfig::new(
        bad_dir.path().to_path_buf(),
        "v1.2.0",
        bad_fetcher,
        Arc::new(deploy_upgrade_support),
    ));
    let (_tx, rx) = watch::channel(false);
    let malformed_view = bad_checker.run_check_once(rx.clone()).await;
    assert!(malformed_view.error.is_some());

    *mode.lock().unwrap() = "oversized";
    let oversized_view = bad_checker.run_check_once(rx).await;
    assert!(
        oversized_view
            .error
            .as_deref()
            .unwrap_or("")
            .contains("exceeds")
    );

    Ok(())
}

// ===========================================================================
// 5. Deployment upgrade support matrix (all 7 unsupported reasons + Linux bin)
// ===========================================================================

#[test]
fn deploy_support_matrix() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let exe_path = dir.path().join("fgate");
    write_executable(&exe_path, b"placeholder")?;

    let base_linux_env = DeployEnv {
        os: "linux".into(),
        executable: Some(exe_path.clone()),
        custom_build: false,
        docker_env_paths: vec![dir.path().join("nonexistent-dockerenv")],
        is_fnos: false,
        opkg_status_path: Some(dir.path().join("nonexistent-opkg")),
        apk_installed_path: Some(dir.path().join("nonexistent-apk")),
        package_names: vec!["ferrumgate".into(), "gately".into()],
        probe_writable: true,
    };

    // 1. Writable Linux binary deployment -> supported!
    let writable_bin = detect_upgrade_support(&base_linux_env);
    assert!(writable_bin.supported);
    assert_eq!(writable_bin.reason, None);
    assert!(writable_bin.upload_allowed());
    assert!(executable_dir_writable(&exe_path));

    // 2. Non-Linux OS (`macos` / `windows`) -> `UpgradeReason::Os`.
    let mut macos_env = base_linux_env.clone();
    macos_env.os = "macos".into();
    let macos_sup = detect_upgrade_support(&macos_env);
    assert!(!macos_sup.supported);
    assert_eq!(macos_sup.reason, Some(UpgradeReason::Os));
    assert!(!macos_sup.upload_allowed());

    // 3. Docker / Podman container (`/.dockerenv` or `/.containerenv`) -> `UpgradeReason::Docker`.
    let docker_marker = dir.path().join(".dockerenv");
    fs::write(&docker_marker, b"")?;
    let mut docker_env = base_linux_env.clone();
    docker_env.docker_env_paths = vec![docker_marker];
    let docker_sup = detect_upgrade_support(&docker_env);
    assert!(!docker_sup.supported);
    assert_eq!(docker_sup.reason, Some(UpgradeReason::Docker));
    assert!(!docker_sup.upload_allowed());

    // 4. fnOS package deployment -> `UpgradeReason::Fnos`.
    let mut fnos_env = base_linux_env.clone();
    fnos_env.is_fnos = true;
    let fnos_sup = detect_upgrade_support(&fnos_env);
    assert!(!fnos_sup.supported);
    assert_eq!(fnos_sup.reason, Some(UpgradeReason::Fnos));
    assert!(!fnos_sup.upload_allowed());

    // 5. OpenWrt `opkg` (`Package: ferrumgate`) -> `UpgradeReason::Opkg`.
    let opkg_status = dir.path().join("opkg-status");
    fs::write(
        &opkg_status,
        "Package: luci\nVersion: 1.0\n\nPackage: ferrumgate\nVersion: 1.2.0\n",
    )?;
    let mut opkg_env = base_linux_env.clone();
    opkg_env.opkg_status_path = Some(opkg_status);
    let opkg_sup = detect_upgrade_support(&opkg_env);
    assert!(!opkg_sup.supported);
    assert_eq!(opkg_sup.reason, Some(UpgradeReason::Opkg));
    assert!(!opkg_sup.upload_allowed());

    // 6. OpenWrt `apk` (`P:gately`) -> `UpgradeReason::Apk`.
    let apk_installed = dir.path().join("apk-installed");
    fs::write(&apk_installed, "C:Q1...\nP:gately\nV:1.2.0\n")?;
    let mut apk_env = base_linux_env.clone();
    apk_env.apk_installed_path = Some(apk_installed);
    let apk_sup = detect_upgrade_support(&apk_env);
    assert!(!apk_sup.supported);
    assert_eq!(apk_sup.reason, Some(UpgradeReason::Apk));
    assert!(!apk_sup.upload_allowed());

    // 7. Read-only / missing executable directory -> `UpgradeReason::Readonly`.
    let mut ro_env = base_linux_env.clone();
    ro_env.executable = Some(dir.path().join("missing-subdir").join("fgate"));
    let ro_sup = detect_upgrade_support(&ro_env);
    assert!(!ro_sup.supported);
    assert_eq!(ro_sup.reason, Some(UpgradeReason::Readonly));
    assert!(!ro_sup.upload_allowed());

    // 8. Custom trimmed build -> online disabled (`UpgradeReason::Custom`), manual upload allowed!
    let mut custom_env = base_linux_env;
    custom_env.custom_build = true;
    let custom_sup = detect_upgrade_support(&custom_env);
    assert!(!custom_sup.supported);
    assert!(custom_sup.custom);
    assert_eq!(custom_sup.reason, Some(UpgradeReason::Custom));
    assert!(custom_sup.upload_allowed());

    // Live host check never panics and matches platform expectation on non-Linux.
    let host_sup = deploy_upgrade_support();
    if cfg!(not(target_os = "linux")) {
        assert!(!host_sup.supported);
        assert_eq!(host_sup.reason, Some(UpgradeReason::Os));
    }

    Ok(())
}

// ===========================================================================
// 6. Binary archive extraction (.tar.gz & .zip), SHA-256, Ed25519 signatures
// ===========================================================================

#[test]
fn extract_binary_and_checksum_and_signature() -> Result<()> {
    let bins = test_binaries();

    // `.tar.gz` containing docs, directory, symlink pointing outside, and real `fgate` binary.
    let tar_gz = build_tar_gz(&[
        TarItem::File {
            name: "README.md",
            mode: 0o644,
            data: b"release documentation",
        },
        TarItem::Dir { name: "bin" },
        TarItem::Symlink {
            name: "fgate",
            target: "../etc/passwd",
        },
        TarItem::File {
            name: "bin/fgate",
            mode: 0o755,
            data: &bins.v1_3_0,
        },
    ]);
    let extracted_from_tar = extract_binary(&tar_gz)?;
    assert_eq!(extracted_from_tar, bins.v1_3_0);

    // `.zip` containing docs, directory, symlink, and real `fgate` binary.
    let zip_archive = build_zip(&[
        ZipItem::File {
            name: "LICENSE",
            mode: 0o644,
            data: b"Apache-2.0",
        },
        ZipItem::Dir { name: "bin/" },
        ZipItem::Symlink {
            name: "fgate",
            target: "../evil",
        },
        ZipItem::File {
            name: "bin/fgate",
            mode: 0o755,
            data: &bins.v1_3_0,
        },
    ]);
    let extracted_from_zip = extract_binary(&zip_archive)?;
    assert_eq!(extracted_from_zip, bins.v1_3_0);

    // Path traversal entries (`../evil`) MUST be rejected in both `.tar.gz` and `.zip`,
    // regardless of whether `../evil` appears before or after `bin/fgate`!
    for bad_tar in [
        build_tar_gz(&[
            TarItem::File {
                name: "../evil",
                mode: 0o755,
                data: b"pwn",
            },
            TarItem::File {
                name: "bin/fgate",
                mode: 0o755,
                data: &bins.v1_3_0,
            },
        ]),
        build_tar_gz(&[
            TarItem::File {
                name: "bin/fgate",
                mode: 0o755,
                data: &bins.v1_3_0,
            },
            TarItem::File {
                name: "../evil",
                mode: 0o755,
                data: b"pwn",
            },
        ]),
    ] {
        assert!(extract_binary(&bad_tar).is_err());
    }

    for bad_zip in [
        build_zip(&[
            ZipItem::File {
                name: "../evil",
                mode: 0o755,
                data: b"pwn",
            },
            ZipItem::File {
                name: "bin/fgate",
                mode: 0o755,
                data: &bins.v1_3_0,
            },
        ]),
        build_zip(&[
            ZipItem::File {
                name: "bin/fgate",
                mode: 0o755,
                data: &bins.v1_3_0,
            },
            ZipItem::File {
                name: "../evil",
                mode: 0o755,
                data: b"pwn",
            },
        ]),
    ] {
        assert!(extract_binary(&bad_zip).is_err());
    }

    // Oversized tar entry (> MAX_UPGRADE_BINARY = 256 MiB) is rejected immediately.
    let oversized_header = write_ustar_header("fgate", 0o755, MAX_UPGRADE_BINARY + 1024, b'0', "");
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&oversized_header)?;
    let oversized_tar_gz = gz.finish()?;
    assert!(extract_binary(&oversized_tar_gz).is_err());

    // `checksum_for` & `verify_sha256` pass on matching SHA-256 and reject tampered bytes.
    let archive_sha = HEXLOWER.encode(&Sha256::digest(&tar_gz));
    let checksums_txt = format!(
        "# Release SHA-256 checksums\n\
         {archive_sha}  ferrumgate_v1.3.0_linux_amd64.tar.gz\n\
         0000000000000000000000000000000000000000000000000000000000000000 *other.tar.gz\n"
    );
    let looked_up = checksum_for(
        checksums_txt.as_bytes(),
        "ferrumgate_v1.3.0_linux_amd64.tar.gz",
    )
    .expect("checksum found");
    assert_eq!(looked_up, archive_sha);
    verify_sha256(&tar_gz, &looked_up)?;

    let mut tampered = tar_gz.clone();
    *tampered.last_mut().unwrap() ^= 0xff;
    assert!(verify_sha256(&tampered, &looked_up).is_err());

    // `release_requires_signature` (`< v1.2.0` optional vs `>= v1.2.0` mandatory)
    // and `verify_release_signature` with primary + rotation Ed25519 keys.
    assert!(!release_requires_signature("v1.1.9", "v1.2.0"));
    assert!(release_requires_signature("v1.2.0", "v1.2.0"));
    assert!(release_requires_signature("v1.3.0", "v1.2.0"));
    assert!(release_requires_signature("unparseable", "v1.2.0")); // fails closed

    let primary_kp = ed25519_keypair(0x11);
    let rotation_kp = ed25519_keypair(0x22);
    let untrusted_kp = ed25519_keypair(0x99);
    let verifier = SignatureVerifier::from_keys(vec![
        key_verify_fn(&primary_kp),
        key_verify_fn(&rotation_kp),
    ]);

    let primary_sig = primary_kp.sign(checksums_txt.as_bytes());
    let rotation_sig = rotation_kp.sign(checksums_txt.as_bytes());
    let untrusted_sig = untrusted_kp.sign(checksums_txt.as_bytes());

    // Valid primary and rotation signatures return `Ok(false)` (`unsigned == false`).
    assert!(!verify_release_signature(
        "v1.3.0",
        "v1.2.0",
        checksums_txt.as_bytes(),
        Some(primary_sig.as_ref()),
        &verifier,
    )?);
    assert!(!verify_release_signature(
        "v1.3.0",
        "v1.2.0",
        checksums_txt.as_bytes(),
        Some(rotation_sig.as_ref()),
        &verifier,
    )?);

    // Missing signature on `>= v1.2.0` is rejected; `< v1.2.0` returns `Ok(true)` (`unsigned = true`).
    assert!(
        verify_release_signature(
            "v1.2.0",
            "v1.2.0",
            checksums_txt.as_bytes(),
            None,
            &verifier
        )
        .is_err()
    );
    assert!(verify_release_signature(
        "v1.1.0",
        "v1.2.0",
        checksums_txt.as_bytes(),
        None,
        &verifier,
    )?);

    // Untrusted key or tampered checksums payload is ALWAYS rejected (even on `< v1.2.0`).
    assert!(
        verify_release_signature(
            "v1.1.0",
            "v1.2.0",
            checksums_txt.as_bytes(),
            Some(untrusted_sig.as_ref()),
            &verifier,
        )
        .is_err()
    );
    assert!(
        verify_release_signature(
            "v1.3.0",
            "v1.2.0",
            b"tampered checksums.txt",
            Some(primary_sig.as_ref()),
            &verifier,
        )
        .is_err()
    );

    Ok(())
}

// ===========================================================================
// 7. Binary `--version` probing and atomic same-directory replacement
// ===========================================================================

#[tokio::test]
async fn probe_and_atomic_install_binary() -> Result<()> {
    let bins = test_binaries();
    let dir = tempfile::tempdir()?;

    let healthy_path = dir.path().join("candidate_v130");
    write_executable(&healthy_path, &bins.v1_3_0)?;
    let crashing_path = dir.path().join("candidate_crash");
    write_executable(&crashing_path, &bins.crashing)?;
    let silent_path = dir.path().join("candidate_silent");
    write_executable(&silent_path, &bins.silent)?;
    let mismatch_path = dir.path().join("candidate_mismatch");
    write_executable(&mismatch_path, &bins.mismatch_banner)?;

    // `probe_binary` accepts healthy `v1.3.0`, returns raw first line for non-semver banners,
    // and rejects crashing (`exit(1)`) or silent binaries.
    assert_eq!(probe_binary(&healthy_path).await?, "v1.3.0");
    assert_eq!(
        probe_binary(&mismatch_path).await?,
        "custom-tool dev-snapshot"
    );
    let crash_err = probe_binary(&crashing_path).await.unwrap_err().to_string();
    assert!(crash_err.contains("simulated fatal startup error") || crash_err.contains("exited"));
    assert!(probe_binary(&silent_path).await.is_err());

    // Prepare an active target binary (`v1.2.0`) inside its own install directory.
    let install_dir = tempfile::tempdir()?;
    let target_exe = install_dir
        .path()
        .join(if cfg!(windows) { "fgate.exe" } else { "fgate" });
    write_executable(&target_exe, &bins.v1_2_0)?;
    assert_eq!(probe_binary(&target_exe).await?, "v1.2.0");

    // Failed install (crashing binary or garbage bytes) leaves target untouched and
    // cleans up all `.fgate-upgrade-*` temp files!
    assert!(install_binary(&target_exe, &bins.crashing).await.is_err());
    assert!(
        install_binary(&target_exe, b"not-an-executable-binary")
            .await
            .is_err()
    );
    assert_eq!(probe_binary(&target_exe).await?, "v1.2.0");
    assert_no_upgrade_temp_files(install_dir.path())?;

    // Spawn the existing `v1.2.0` binary so it stays running while `install_binary` replaces `fgate`!
    let mut running_child = Command::new(&target_exe)
        .arg("--hold-stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .context("spawn running v1.2.0 process")?;

    let installed_ver = install_binary(&target_exe, &bins.v1_3_0).await?;
    assert_eq!(installed_ver, "v1.3.0");
    assert_eq!(probe_binary(&target_exe).await?, "v1.3.0");
    assert_no_upgrade_temp_files(install_dir.path())?;

    // Verify executable permissions are preserved on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&target_exe)?.permissions().mode();
        assert_ne!(mode & 0o111, 0, "installed binary must remain executable");
    }

    // Verify `<name>.old` backup exists and still reports `v1.2.0`.
    let backup_exe = install_dir.path().join(if cfg!(windows) {
        "fgate.exe.old"
    } else {
        "fgate.old"
    });
    assert!(backup_exe.is_file());
    assert_eq!(probe_binary(&backup_exe).await?, "v1.2.0");

    // Signal the still-running old process to exit cleanly; it must be unaffected by atomic rename.
    if let Some(mut stdin) = running_child.stdin.take() {
        let _ = stdin.write_all(b"x");
    }
    let out = running_child.wait_with_output()?;
    assert!(out.status.success());
    let stdout_text = String::from_utf8_lossy(&out.stdout);
    assert!(stdout_text.contains("READY-1.2.0") && stdout_text.contains("DONE-1.2.0"));

    Ok(())
}

fn assert_no_upgrade_temp_files(dir: &Path) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name();
        let name_str = name.to_string_lossy();
        ensure!(
            !name_str.starts_with(".fgate-upgrade-"),
            "unexpected leftover temp file {name_str} in {}",
            dir.display()
        );
    }
    Ok(())
}

// ===========================================================================
// 8. End-to-end HTTP routes over `tokio::io::duplex`:
//    update check, RBAC, online upgrade, cancel, and manual binary upload
// ===========================================================================

fn auth_from_header(headers: &HeaderMap) -> Option<Principal> {
    match headers.get("x-test-role").and_then(|v| v.to_str().ok()) {
        Some("admin") => Some(Principal::Session { read_only: false }),
        Some("readonly") => Some(Principal::Session { read_only: true }),
        Some("token-read") => Some(Principal::Token {
            scopes: vec!["status:read".into()],
        }),
        Some("token-write") => Some(Principal::Token {
            scopes: vec!["status:write".into()],
        }),
        _ => None,
    }
}

#[tokio::test]
async fn scheduled_update_checks_obey_live_policy_share_work_and_drain() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let blocked = UpdateSettingsSnapshot {
        restrict_outbound: true,
        ..UpdateSettingsSnapshot::default()
    };
    let (policy, changes) = watch::channel(blocked);
    let live = changes.clone();
    let (drain, signal) = watch::channel(false);
    let calls = Arc::new(AtomicUsize::new(0));
    let started = Arc::new(Notify::new());
    let count = calls.clone();
    let began = started.clone();
    let fetch: FetchFn = Arc::new(move |request| {
        assert!(!request.restrict_outbound);
        assert!(request.proxy.is_none());
        count.fetch_add(1, AtomicOrdering::Relaxed);
        began.notify_one();
        Box::pin(std::future::pending())
    });
    let mut config = UpdateCheckerConfig::new(
        dir.path().to_owned(),
        "v1.0.0",
        fetch,
        Arc::new(deploy_upgrade_support),
    );
    config.settings = Arc::new(move || live.borrow().clone());
    let initial = OffsetDateTime::UNIX_EPOCH - time::Duration::hours(13);
    config.now_fn = Some(Arc::new(|| OffsetDateTime::UNIX_EPOCH));
    let checker = UpdateChecker::with_cache(
        config,
        UpdateCache {
            checked_at: Some(initial),
            ..UpdateCache::default()
        },
    );
    let scheduler = tokio::spawn(checker.clone().run_scheduler(changes, signal));
    tokio::task::yield_now().await;
    assert_eq!(calls.load(AtomicOrdering::Relaxed), 0);
    for blocked in [
        UpdateSettingsSnapshot {
            disable_update_check: true,
            ..UpdateSettingsSnapshot::default()
        },
        UpdateSettingsSnapshot {
            update_proxy: "http://proxy.test:8080".to_owned(),
            ..UpdateSettingsSnapshot::default()
        },
    ] {
        policy.send(blocked)?;
        tokio::task::yield_now().await;
        assert_eq!(calls.load(AtomicOrdering::Relaxed), 0);
    }
    policy.send(UpdateSettingsSnapshot::default())?;
    tokio::time::timeout(Duration::from_secs(2), started.notified()).await?;
    let manual = checker.check_now(true);
    tokio::pin!(manual);
    tokio::select! {
        biased;
        _ = &mut manual => panic!("manual check did not join the active fetch"),
        _ = std::future::ready(()) => {}
    }
    assert_eq!(calls.load(AtomicOrdering::Relaxed), 1);
    drain.send(true)?;
    tokio::time::timeout(Duration::from_secs(2), scheduler).await??;
    let view = tokio::time::timeout(Duration::from_secs(2), manual).await?;
    assert_eq!(calls.load(AtomicOrdering::Relaxed), 1);
    assert_eq!(view.checked_at, Some(initial));
    assert!(view.failed_at.is_none());
    assert!(!dir.path().join(CACHE_FILE).exists());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn automatic_timer_skips_a_cache_refreshed_by_manual_check() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (_settings, changes) = watch::channel(());
    let (drain, signal) = watch::channel(false);
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let fetch: FetchFn = Arc::new(move |_| {
        count.fetch_add(1, AtomicOrdering::Relaxed);
        Box::pin(async {
            Ok(FetchResponse {
                status: 200,
                body: b"[]".to_vec(),
            })
        })
    });
    let mut config = UpdateCheckerConfig::new(
        dir.path().to_owned(),
        "v1.0.0",
        fetch,
        Arc::new(deploy_upgrade_support),
    );
    config.now_fn = Some(Arc::new(|| OffsetDateTime::UNIX_EPOCH));
    let checker = UpdateChecker::with_cache(config, UpdateCache::default());
    let scheduler = tokio::spawn(checker.clone().run_scheduler(changes, signal));
    tokio::task::yield_now().await;
    assert_eq!(calls.load(AtomicOrdering::Relaxed), 0);
    let result = checker.check_now(true).await;
    assert_eq!(result.checked_at, Some(OffsetDateTime::UNIX_EPOCH));
    tokio::time::advance(CHECK_DELAY).await;
    tokio::task::yield_now().await;
    assert_eq!(calls.load(AtomicOrdering::Relaxed), 2);
    drain.send(true)?;
    scheduler.await?;
    Ok(())
}

#[tokio::test]
async fn manual_release_check_requires_write_and_preserves_safe_status() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let now = Arc::new(Mutex::new(OffsetDateTime::UNIX_EPOCH));
    let fetches = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&fetches);
    let fetch: FetchFn = Arc::new(move |request| {
        let attempt = count.fetch_add(1, AtomicOrdering::Relaxed);
        Box::pin(async move {
            let body = match attempt {
                0 => {
                    assert!(request.url.ends_with("/releases?per_page=100"));
                    br#"[{"tag_name":"v1.3.0","html_url":"https://example.test/private","body":"private notes"}]"#
                        .to_vec()
                }
                1 => {
                    assert!(request.url.contains("/security-advisories?state=published"));
                    b"[]".to_vec()
                }
                _ => bail!("private transport error"),
            };
            Ok(FetchResponse { status: 200, body })
        })
    });
    let mut config = UpdateCheckerConfig::new(
        dir.path().to_owned(),
        "v1.2.0",
        fetch,
        Arc::new(|| UpgradeSupport {
            supported: false,
            reason: None,
            executable: None,
            custom: false,
        }),
    );
    let clock = Arc::clone(&now);
    config.now_fn = Some(Arc::new(move || *clock.lock().unwrap()));
    let (drain, signal) = watch::channel(false);
    let admin = mount_manual_check(
        ApiRouter::new(auth_from_header),
        UpdateChecker::new(config),
        signal,
    )
    .finish();
    let path = "/api/system/update";
    let state = "/api/system/update/state";
    for (headers, expected) in [
        (vec![], StatusCode::UNAUTHORIZED),
        (vec![("x-test-role", "token-read")], StatusCode::FORBIDDEN),
        (
            vec![("x-test-role", "admin"), ("origin", "https://other.test")],
            StatusCode::FORBIDDEN,
        ),
    ] {
        assert_eq!(
            send_duplex_json(&admin, "POST", path, &headers, Vec::new())
                .await?
                .0,
            expected
        );
    }
    let read_headers = [("x-test-role", "token-read")];
    let get_state = || send_duplex_json(&admin, "GET", state, &read_headers, Vec::new());
    assert_eq!(get_state().await?.1["latest"], "");
    assert_eq!(fetches.load(AtomicOrdering::Relaxed), 0);

    let write_headers = [("x-test-role", "token-write")];
    let check = || send_duplex_json(&admin, "POST", path, &write_headers, Vec::new());
    let (status, refreshed) = check().await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(refreshed["latest"], "v1.3.0");
    assert_eq!(refreshed["notes"], "");
    assert_eq!(
        refreshed["url"],
        format!("{DEFAULT_REPO_BASE}/releases/tag/v1.3.0")
    );
    assert_eq!(get_state().await?.1, refreshed);
    assert_eq!(check().await?.1, refreshed);
    assert_eq!(fetches.load(AtomicOrdering::Relaxed), 2);

    *now.lock().unwrap() += time::Duration::seconds(31);
    let (status, failed) = check().await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(failed["latest"], "v1.3.0");
    assert_eq!(failed["failedAt"], "1970-01-01T00:00:31Z");
    assert!(failed.get("error").is_none());
    assert_eq!(get_state().await?.1, failed);
    assert_eq!(load_cache(dir.path()).latest.unwrap().tag, "v1.3.0");

    drain.send_replace(true);
    assert_eq!(check().await?.0, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(fetches.load(AtomicOrdering::Relaxed), 3);
    Ok(())
}

#[tokio::test]
async fn http_routes_check_online_upgrade_cancel_and_manual_upload() -> Result<()> {
    let bins = test_binaries();
    let config_dir = tempfile::tempdir()?;
    let bin_dir = tempfile::tempdir()?;
    let exe_path = bin_dir.path().join("fgate");
    write_executable(&exe_path, &bins.v1_2_0)?;

    // Build signed v1.3.0 `.tar.gz` release fixture in memory.
    let archive_name = "ferrumgate_v1.3.0_linux_amd64.tar.gz";
    let archive_bytes = build_tar_gz(&[
        TarItem::File {
            name: "README.md",
            mode: 0o644,
            data: b"FerrumGate v1.3.0",
        },
        TarItem::File {
            name: "fgate",
            mode: 0o755,
            data: &bins.v1_3_0,
        },
    ]);
    let archive_sha = HEXLOWER.encode(&Sha256::digest(&archive_bytes));
    let checksums_bytes = format!("{archive_sha}  {archive_name}\n").into_bytes();

    let signing_key =
        fg_release_sig::SecretKey::from_seed(fg_release_sig::KeyId([0x42; 8]), [0x42; 32]);
    let sig_bytes = signing_key.sign(&checksums_bytes, "fixture signature", "FerrumGate v1.3.0")?;
    let verifier = SignatureVerifier::from_minisign_keys(vec![
        signing_key.public_key().to_pub_file("fixture key"),
    ]);

    let releases_payload = serde_json::to_vec(&vec![GhRelease {
        tag_name: "v1.3.0".into(),
        html_url: "https://github.com/houseme/ferrumgate/releases/tag/v1.3.0".into(),
        body: "### Security Fixes\n- Hardened TLS defaults".into(),
        assets: vec![
            GhAsset {
                name: archive_name.into(),
                browser_download_url: format!("https://releases.test/{archive_name}"),
                size: archive_bytes.len() as u64,
            },
            GhAsset {
                name: "checksums.txt".into(),
                browser_download_url: "https://releases.test/checksums.txt".into(),
                size: checksums_bytes.len() as u64,
            },
            GhAsset {
                name: "checksums.txt.sig".into(),
                browser_download_url: "https://releases.test/checksums.txt.sig".into(),
                size: 1,
            },
            GhAsset {
                name: "checksums.txt.minisig".into(),
                browser_download_url: "https://releases.test/checksums.txt.minisig".into(),
                size: sig_bytes.len() as u64,
            },
        ],
        ..Default::default()
    }])?;
    let advisories_payload = serde_json::to_vec(&Vec::<GhAdvisory>::new())?;

    let check_fetch_count = Arc::new(AtomicUsize::new(0));
    let check_count_cl = Arc::clone(&check_fetch_count);
    let rel_for_check = releases_payload.clone();
    let adv_for_check = advisories_payload.clone();
    let check_fetcher: FetchFn = Arc::new(move |req: FetchRequest| {
        check_count_cl.fetch_add(1, AtomicOrdering::SeqCst);
        let rel = rel_for_check.clone();
        let adv = adv_for_check.clone();
        Box::pin(async move {
            let body = if req.url.contains("/releases") {
                rel
            } else {
                adv
            };
            Ok(FetchResponse { status: 200, body })
        })
    });

    let exe_for_sup = exe_path.clone();
    let support_fn: Arc<dyn Fn() -> UpgradeSupport + Send + Sync> =
        Arc::new(move || UpgradeSupport {
            supported: true,
            reason: None,
            executable: Some(exe_for_sup.clone()),
            custom: false,
        });

    let checker = UpdateChecker::new(UpdateCheckerConfig::new(
        config_dir.path().to_path_buf(),
        "v1.2.0",
        check_fetcher,
        Arc::clone(&support_fn),
    ));

    let mut routes_map: HashMap<String, Vec<u8>> = HashMap::new();
    routes_map.insert(
        "https://api.github.com/repos/houseme/ferrumgate/releases?per_page=100".into(),
        releases_payload.clone(),
    );
    routes_map.insert(
        "https://releases.test/checksums.txt".into(),
        checksums_bytes.clone(),
    );
    routes_map.insert(
        "https://releases.test/checksums.txt.minisig".into(),
        sig_bytes.clone(),
    );
    routes_map.insert(
        format!("https://releases.test/{archive_name}"),
        archive_bytes.clone(),
    );
    let routes_map = Arc::new(routes_map);

    let upgrade_fetcher: FetchFn = Arc::new(move |req: FetchRequest| {
        let map = Arc::clone(&routes_map);
        Box::pin(async move {
            match map.get(&req.url) {
                Some(body) => Ok(FetchResponse {
                    status: 200,
                    body: body.clone(),
                }),
                None => Ok(FetchResponse {
                    status: 404,
                    body: b"not found".to_vec(),
                }),
            }
        })
    });

    let restart_calls = Arc::new(AtomicUsize::new(0));
    let restart_cl = Arc::clone(&restart_calls);
    let mut upg_cfg = UpgradeManagerConfig::new(
        "v1.2.0",
        upgrade_fetcher,
        Arc::clone(&support_fn),
        Arc::new(move || {
            restart_cl.fetch_add(1, AtomicOrdering::SeqCst);
        }),
    );
    upg_cfg.asset_os = "linux".into();
    upg_cfg.asset_arch = "amd64".into();
    upg_cfg.first_signed_release = "v1.2.0".into();
    upg_cfg.verifier = verifier.clone();
    let upgrader = UpgradeManager::new(upg_cfg);

    let admin = mount_update_routes(
        ApiRouter::new(auth_from_header),
        Arc::clone(&checker),
        Arc::clone(&upgrader),
    )
    .finish();

    // --- A. Auth & read-only protection on `/api/system/update*` and `/api/system/upgrade*` ---
    let (unauth_status, _) =
        send_duplex_json(&admin, "GET", "/api/system/update", &[], Vec::new()).await?;
    assert_eq!(unauth_status, StatusCode::UNAUTHORIZED);

    // Read-only session and `status:read` token get cached state WITHOUT hitting FetchFn!
    for role in ["readonly", "token-read"] {
        let (st, body) = send_duplex_json(
            &admin,
            "GET",
            "/api/system/update",
            &[("x-test-role", role)],
            Vec::new(),
        )
        .await?;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body["latest"], "");
        assert_eq!(check_fetch_count.load(AtomicOrdering::SeqCst), 0);
    }

    // Read-only session and API tokens are forbidden from upgrade endpoints (session-only).
    for role in ["readonly", "token-read", "token-write"] {
        let (st, _) = send_duplex_json(
            &admin,
            "POST",
            "/api/system/upgrade",
            &[("x-test-role", role)],
            Vec::new(),
        )
        .await?;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }

    // Admin `GET /api/system/update/state` also never hits network.
    let (st, state_before) = send_duplex_json(
        &admin,
        "GET",
        "/api/system/update/state",
        &[("x-test-role", "admin")],
        Vec::new(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(state_before["latest"], "");
    assert_eq!(check_fetch_count.load(AtomicOrdering::SeqCst), 0);

    // Admin `GET /api/system/update` triggers update check and populates cache.
    let (st, update_json) = send_duplex_json(
        &admin,
        "GET",
        "/api/system/update",
        &[("x-test-role", "admin")],
        Vec::new(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let view: UpdateView = serde_json::from_value(update_json)?;
    assert_eq!(view.latest, "v1.3.0");
    assert!(view.has_update);
    assert!(view.security);
    assert_eq!(check_fetch_count.load(AtomicOrdering::SeqCst), 2);

    // --- B. Cancel when idle returns 409 Conflict ---
    let (cancel_idle_st, _) = send_duplex_json(
        &admin,
        "POST",
        "/api/system/upgrade/cancel",
        &[("x-test-role", "admin")],
        Vec::new(),
    )
    .await?;
    assert_eq!(cancel_idle_st, StatusCode::CONFLICT);

    // --- C. End-to-end online upgrade (`POST /api/system/upgrade`) ---
    let (start_st, _) = send_duplex_json(
        &admin,
        "POST",
        "/api/system/upgrade",
        &[("x-test-role", "admin")],
        Vec::new(),
    )
    .await?;
    assert_eq!(start_st, StatusCode::OK);

    // Poll `GET /api/system/upgrade/status` until `Restarting` is reached.
    let mut final_status = UpgradeStatus::default();
    for _ in 0..200 {
        let (st, val) = send_duplex_json(
            &admin,
            "GET",
            "/api/system/upgrade/status",
            &[("x-test-role", "admin")],
            Vec::new(),
        )
        .await?;
        assert_eq!(st, StatusCode::OK);
        let snap: UpgradeStatus = serde_json::from_value(val)?;
        if matches!(
            snap.state,
            Some(UpgradeState::Restarting | UpgradeState::Failed | UpgradeState::Canceled)
        ) {
            final_status = snap;
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(
        final_status.state,
        Some(UpgradeState::Restarting),
        "online upgrade failed: {:?}",
        final_status.error
    );
    assert_eq!(final_status.from, "v1.2.0");
    assert_eq!(final_status.to.as_deref(), Some("v1.3.0"));
    assert!(!final_status.unsigned);
    assert_eq!(restart_calls.load(AtomicOrdering::SeqCst), 1);
    assert_eq!(probe_binary(&exe_path).await?, "v1.3.0");
    assert_eq!(
        probe_binary(&bin_dir.path().join("fgate.old")).await?,
        "v1.2.0"
    );

    // Once `Restarting` is reached, upgrade lock remains held (409) and cancel returns 409!
    let (dup_st, _) = send_duplex_json(
        &admin,
        "POST",
        "/api/system/upgrade",
        &[("x-test-role", "admin")],
        Vec::new(),
    )
    .await?;
    assert_eq!(dup_st, StatusCode::CONFLICT);

    let (late_cancel_st, _) = send_duplex_json(
        &admin,
        "POST",
        "/api/system/upgrade/cancel",
        &[("x-test-role", "admin")],
        Vec::new(),
    )
    .await?;
    assert_eq!(late_cancel_st, StatusCode::CONFLICT);

    // --- D. Canceling an in-progress download (`POST /api/system/upgrade/cancel`) ---
    let cancel_bin_dir = tempfile::tempdir()?;
    let cancel_exe = cancel_bin_dir.path().join("fgate");
    write_executable(&cancel_exe, &bins.v1_2_0)?;
    let entered_download = Arc::new(Notify::new());
    let entered_cl = Arc::clone(&entered_download);

    let blocking_fetcher: FetchFn = Arc::new(move |_req: FetchRequest| {
        let entered = Arc::clone(&entered_cl);
        Box::pin(async move {
            entered.notify_waiters();
            tokio::time::sleep(Duration::from_secs(30)).await;
            Ok(FetchResponse {
                status: 200,
                body: Vec::new(),
            })
        })
    });
    let cancel_exe_sup = cancel_exe.clone();
    let cancel_upgrader = UpgradeManager::new(UpgradeManagerConfig::new(
        "v1.2.0",
        blocking_fetcher,
        Arc::new(move || UpgradeSupport {
            supported: true,
            reason: None,
            executable: Some(cancel_exe_sup.clone()),
            custom: false,
        }),
        Arc::new(|| {}),
    ));
    let cancel_admin = mount_update_routes(
        ApiRouter::new(auth_from_header),
        Arc::clone(&checker),
        Arc::clone(&cancel_upgrader),
    )
    .finish();

    let notified = entered_download.notified();
    let (st, _) = send_duplex_json(
        &cancel_admin,
        "POST",
        "/api/system/upgrade",
        &[("x-test-role", "admin")],
        Vec::new(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    tokio::time::timeout(Duration::from_secs(2), notified).await?;

    let (cancel_st, cancel_body) = send_duplex_json(
        &cancel_admin,
        "POST",
        "/api/system/upgrade/cancel",
        &[("x-test-role", "admin")],
        Vec::new(),
    )
    .await?;
    assert_eq!(cancel_st, StatusCode::OK);
    assert_eq!(cancel_body["state"], "canceled");
    assert_eq!(probe_binary(&cancel_exe).await?, "v1.2.0");

    // --- E. Manual upload (`POST /api/system/upgrade/upload`): bad binary rejected, valid downgrade accepted ---
    let upload_dir = tempfile::tempdir()?;
    let upload_exe = upload_dir.path().join("fgate");
    write_executable(&upload_exe, &bins.v1_3_0)?;
    let upload_restarts = Arc::new(AtomicUsize::new(0));
    let upload_restarts_cl = Arc::clone(&upload_restarts);
    let upload_exe_sup = upload_exe.clone();

    // Simulate a custom build (`supported: false, reason: Custom`) where online upgrade is
    // rejected with 400, while manual upload upgrade IS permitted!
    let upload_upgrader = UpgradeManager::new(UpgradeManagerConfig::new(
        "v1.3.0",
        Arc::new(|_| Box::pin(async { bail!("unexpected network call during upload") })),
        Arc::new(move || UpgradeSupport {
            supported: false,
            reason: Some(UpgradeReason::Custom),
            executable: Some(upload_exe_sup.clone()),
            custom: true,
        }),
        Arc::new(move || {
            upload_restarts_cl.fetch_add(1, AtomicOrdering::SeqCst);
        }),
    ));
    let upload_admin = mount_update_routes(
        ApiRouter::new(auth_from_header),
        Arc::clone(&checker),
        Arc::clone(&upload_upgrader),
    )
    .finish();

    // Online upgrade rejected on custom build (400 Bad Request).
    let (online_custom_st, _) = send_duplex_json(
        &upload_admin,
        "POST",
        "/api/system/upgrade",
        &[("x-test-role", "admin")],
        Vec::new(),
    )
    .await?;
    assert_eq!(online_custom_st, StatusCode::BAD_REQUEST);

    // 1) Uploading a crashing binary via multipart/form-data fails with 400 and releases lock.
    let bad_multipart = build_multipart_file("boundary123", "fgate", &bins.crashing);
    let (bad_up_st, bad_up_body) = send_duplex_json(
        &upload_admin,
        "POST",
        "/api/system/upgrade/upload",
        &[
            ("x-test-role", "admin"),
            ("content-type", "multipart/form-data; boundary=boundary123"),
        ],
        bad_multipart,
    )
    .await?;
    assert_eq!(bad_up_st, StatusCode::BAD_REQUEST);
    assert!(bad_up_body["error"].as_str().is_some());
    assert_eq!(upload_upgrader.status().state, Some(UpgradeState::Failed));
    assert_eq!(probe_binary(&upload_exe).await?, "v1.3.0");
    assert_eq!(upload_restarts.load(AtomicOrdering::SeqCst), 0);

    // 2) Uploading a valid `v1.1.0` `.tar.gz` via multipart/form-data succeeds (allows downgrade!).
    let v110_tar_gz = build_tar_gz(&[TarItem::File {
        name: "fgate",
        mode: 0o755,
        data: &bins.v1_1_0,
    }]);
    let good_multipart = build_multipart_file("boundary456", "fgate_v1.1.0.tar.gz", &v110_tar_gz);
    let (good_up_st, good_up_body) = send_duplex_json(
        &upload_admin,
        "POST",
        "/api/system/upgrade/upload",
        &[
            ("x-test-role", "admin"),
            ("content-type", "multipart/form-data; boundary=boundary456"),
        ],
        good_multipart,
    )
    .await?;
    assert_eq!(good_up_st, StatusCode::OK);
    assert_eq!(good_up_body["state"], "restarting");
    assert_eq!(good_up_body["to"], "v1.1.0");
    assert_eq!(upload_restarts.load(AtomicOrdering::SeqCst), 1);
    assert_eq!(probe_binary(&upload_exe).await?, "v1.1.0");
    assert_eq!(
        probe_binary(&upload_dir.path().join("fgate.old")).await?,
        "v1.3.0"
    );

    Ok(())
}

fn build_multipart_file(boundary: &str, filename: &str, payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    write!(
        &mut body,
        "--{boundary}\r\n\
         Content-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\n\
         Content-Type: application/octet-stream\r\n\r\n"
    )
    .unwrap();
    body.extend_from_slice(payload);
    write!(&mut body, "\r\n--{boundary}--\r\n").unwrap();
    body
}

// ===========================================================================
// Additional security-boundary tests for online upgrade & `mount_cached_state`
// ===========================================================================

#[tokio::test]
async fn signed_upgrade_metadata_failures_stop_before_archive_download() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let installed = dir.path().join("fgate");
    fs::write(&installed, b"installed fixture")?;
    let archive_name = "ferrumgate_v1.3.0_linux_amd64.tar.gz";
    let archive = build_tar_gz(&[TarItem::File {
        name: "fgate",
        mode: 0o755,
        data: b"artifact fixture",
    }]);
    let digest = HEXLOWER.encode(&Sha256::digest(&archive));
    let manifest = format!("{digest}  {archive_name}\n");
    let duplicate = format!(
        "{manifest}{digest}  {}\n",
        archive_name.to_ascii_uppercase()
    );
    let trusted =
        fg_release_sig::SecretKey::from_seed(fg_release_sig::KeyId([0x51; 8]), [0x51; 32]);
    let wrong = fg_release_sig::SecretKey::from_seed(fg_release_sig::KeyId([0x51; 8]), [0x52; 32]);
    let verifier = SignatureVerifier::from_minisign_keys(vec![
        trusted.public_key().to_pub_file("pinned test key"),
    ]);
    let releases = serde_json::to_vec(&[GhRelease {
        tag_name: "v1.3.0".into(),
        assets: vec![
            GhAsset {
                name: archive_name.into(),
                browser_download_url: "https://fixture.test/archive.tar.gz".into(),
                size: archive.len() as u64,
            },
            GhAsset {
                name: "checksums.txt".into(),
                browser_download_url: "https://fixture.test/checksums.txt".into(),
                size: manifest.len() as u64,
            },
            GhAsset {
                name: "checksums.txt.minisig".into(),
                browser_download_url: "https://fixture.test/checksums.txt.minisig".into(),
                size: 0,
            },
        ],
        ..Default::default()
    }])?;
    for (sums, status, signature, expected_error) in [
        (
            manifest.as_bytes().to_vec(),
            404,
            Vec::new(),
            "failed to download release signature (HTTP 404)",
        ),
        (
            manifest.as_bytes().to_vec(),
            200,
            wrong.sign(manifest.as_bytes(), "fixture", "wrong key")?,
            "release signature verification failed",
        ),
        (
            duplicate.as_bytes().to_vec(),
            200,
            trusted.sign(duplicate.as_bytes(), "fixture", "duplicate entries")?,
            "invalid signed checksums.txt",
        ),
    ] {
        let attempts = Arc::new(AtomicUsize::new(0));
        let archive_attempts = Arc::clone(&attempts);
        let releases = releases.clone();
        let exe = installed.clone();
        let mut config = UpgradeManagerConfig::new(
            "v1.2.0",
            Arc::new(move |req| {
                let (status, body) = if req.url.contains("/releases?") {
                    (200, releases.clone())
                } else if req.url.ends_with("/checksums.txt") {
                    (200, sums.clone())
                } else if req.url.ends_with("/checksums.txt.minisig") {
                    (status, signature.clone())
                } else {
                    archive_attempts.fetch_add(1, AtomicOrdering::SeqCst);
                    (404, Vec::new())
                };
                Box::pin(async move { Ok(FetchResponse { status, body }) })
            }),
            Arc::new(move || UpgradeSupport {
                supported: true,
                reason: None,
                executable: Some(exe.clone()),
                custom: false,
            }),
            Arc::new(|| panic!("failed metadata verification must never restart")),
        );
        config.asset_os = "linux".into();
        config.asset_arch = "amd64".into();
        config.first_signed_release = "v2.0.0".into();
        config.verifier = verifier.clone();
        let status = UpgradeManager::new(config)
            .run_online_and_wait()
            .await
            .map_err(|(_, error)| anyhow!(error))?;
        assert_eq!(status.state, Some(UpgradeState::Failed));
        assert!(
            status
                .error
                .as_deref()
                .unwrap_or_default()
                .contains(expected_error),
            "{status:?}"
        );
        assert!(!status.unsigned);
        assert_eq!(attempts.load(AtomicOrdering::SeqCst), 0);
        assert_eq!(fs::read(&installed)?, b"installed fixture");
    }
    Ok(())
}

#[tokio::test]
async fn online_upgrade_rejects_already_latest_bad_checksum_missing_sig_and_allows_pre_signed_warn()
-> Result<()> {
    let bins = test_binaries();
    let dir = tempfile::tempdir()?;
    let exe_path = dir.path().join("fgate");
    write_executable(&exe_path, &bins.v1_2_0)?;

    let archive_name = "ferrumgate_v1.3.0_linux_amd64.tar.gz";
    let archive_bytes = build_tar_gz(&[TarItem::File {
        name: "fgate",
        mode: 0o755,
        data: &bins.v1_3_0,
    }]);
    let real_sha = HEXLOWER.encode(&Sha256::digest(&archive_bytes));

    let primary_kp = ed25519_keypair(0x51);
    let rotation_kp = ed25519_keypair(0x52);
    let verifier = SignatureVerifier::from_keys(vec![
        key_verify_fn(&primary_kp),
        key_verify_fn(&rotation_kp),
    ]);

    // 1. Already running latest (`v1.3.0` >= `v1.3.0`) -> Failed.
    {
        let rel_json = serde_json::to_vec(&vec![GhRelease {
            tag_name: "v1.3.0".into(),
            ..Default::default()
        }])?;
        let exe = exe_path.clone();
        let mut cfg = UpgradeManagerConfig::new(
            "v1.3.0",
            Arc::new(move |_| {
                let b = rel_json.clone();
                Box::pin(async move {
                    Ok(FetchResponse {
                        status: 200,
                        body: b,
                    })
                })
            }),
            Arc::new(move || UpgradeSupport {
                supported: true,
                reason: None,
                executable: Some(exe.clone()),
                custom: false,
            }),
            Arc::new(|| {}),
        );
        cfg.asset_os = "linux".into();
        cfg.asset_arch = "amd64".into();
        let mgr = UpgradeManager::new(cfg);
        let snap = mgr.run_online_and_wait().await.unwrap();
        assert_eq!(snap.state, Some(UpgradeState::Failed));
        assert!(
            snap.error
                .as_deref()
                .unwrap_or("")
                .contains("already running")
        );
    }

    // 2. Bad SHA-256 checksum (signed checksums.txt lists wrong digest for archive) -> Failed.
    {
        let wrong_sums = format!(
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff  {archive_name}\n"
        )
        .into_bytes();
        let sig = rotation_kp.sign(&wrong_sums).as_ref().to_vec();
        let rel_json = serde_json::to_vec(&vec![GhRelease {
            tag_name: "v1.3.0".into(),
            assets: vec![
                GhAsset {
                    name: archive_name.into(),
                    browser_download_url: "https://r.test/pkg.tar.gz".into(),
                    size: archive_bytes.len() as u64,
                },
                GhAsset {
                    name: "checksums.txt".into(),
                    browser_download_url: "https://r.test/checksums.txt".into(),
                    size: wrong_sums.len() as u64,
                },
                GhAsset {
                    name: "checksums.txt.minisig".into(),
                    browser_download_url: "https://r.test/checksums.txt.minisig".into(),
                    size: sig.len() as u64,
                },
            ],
            ..Default::default()
        }])?;
        let pkg = archive_bytes.clone();
        let exe = exe_path.clone();
        let mut cfg = UpgradeManagerConfig::new(
            "v1.2.0",
            Arc::new(move |req: FetchRequest| {
                let body = if req.url.contains("/releases") {
                    rel_json.clone()
                } else if req.url.ends_with("checksums.txt") {
                    wrong_sums.clone()
                } else if req.url.ends_with(".minisig") {
                    sig.clone()
                } else {
                    pkg.clone()
                };
                Box::pin(async move { Ok(FetchResponse { status: 200, body }) })
            }),
            Arc::new(move || UpgradeSupport {
                supported: true,
                reason: None,
                executable: Some(exe.clone()),
                custom: false,
            }),
            Arc::new(|| {}),
        );
        cfg.asset_os = "linux".into();
        cfg.asset_arch = "amd64".into();
        cfg.first_signed_release = "v1.2.0".into();
        cfg.verifier = verifier.clone();
        let mgr = UpgradeManager::new(cfg);
        let snap = mgr.run_online_and_wait().await.unwrap();
        assert_eq!(snap.state, Some(UpgradeState::Failed));
        assert!(snap.error.as_deref().unwrap_or("").contains("SHA-256"));
        assert_eq!(probe_binary(&exe_path).await?, "v1.2.0");
    }

    // 3. Unsigned release BEFORE `first_signed_release` (`v1.3.0 < v2.0.0`) succeeds with `unsigned = true`!
    {
        let sums = format!("{real_sha}  {archive_name}\n").into_bytes();
        let rel_json = serde_json::to_vec(&vec![GhRelease {
            tag_name: "v1.3.0".into(),
            assets: vec![
                GhAsset {
                    name: archive_name.into(),
                    browser_download_url: "https://r.test/pkg.tar.gz".into(),
                    size: archive_bytes.len() as u64,
                },
                GhAsset {
                    name: "checksums.txt".into(),
                    browser_download_url: "https://r.test/checksums.txt".into(),
                    size: sums.len() as u64,
                },
            ],
            ..Default::default()
        }])?;
        let pkg = archive_bytes;
        let exe = exe_path.clone();
        let mut cfg = UpgradeManagerConfig::new(
            "v1.2.0",
            Arc::new(move |req: FetchRequest| {
                let body = if req.url.contains("/releases") {
                    rel_json.clone()
                } else if req.url.ends_with("checksums.txt") {
                    sums.clone()
                } else {
                    pkg.clone()
                };
                Box::pin(async move { Ok(FetchResponse { status: 200, body }) })
            }),
            Arc::new(move || UpgradeSupport {
                supported: true,
                reason: None,
                executable: Some(exe.clone()),
                custom: false,
            }),
            Arc::new(|| {}),
        );
        cfg.asset_os = "linux".into();
        cfg.asset_arch = "amd64".into();
        cfg.first_signed_release = "v2.0.0".into();
        cfg.verifier = verifier;
        let mgr = UpgradeManager::new(cfg);
        let snap = mgr.run_online_and_wait().await.unwrap();
        assert_eq!(snap.state, Some(UpgradeState::Restarting));
        assert!(snap.unsigned);
        assert_eq!(probe_binary(&exe_path).await?, "v1.3.0");
    }

    // 4. `mount_cached_state` sanitizes URLs/notes/summaries and works with `status:read`.
    let raw_cache = UpdateCache {
        latest: Some(ReleaseBrief {
            tag: "v1.5.0".into(),
            url: "https://evil.example/tag".into(),
            notes: "secret notes".into(),
            published_at: None,
        }),
        notes: "cached notes".into(),
        error: Some("internal network error".into()),
        advisories: vec![SecurityAdvisory {
            ghsa_id: "GHSA-xxxx-yyyy-zzzz".into(),
            summary: "long summary".into(),
            severity: Some("critical".into()),
            url: "https://evil.example/adv".into(),
            vulnerable_version_range: "< 1.5.0".into(),
            patched_versions: "1.5.0".into(),
            published_at: None,
        }],
        ..Default::default()
    };
    let readonly_admin =
        mount_cached_state(ApiRouter::new(auth_from_header), raw_cache, "v1.3.0").finish();
    let (st, state_val) = send_duplex_json(
        &readonly_admin,
        "GET",
        "/api/system/update/state",
        &[("x-test-role", "token-read")],
        Vec::new(),
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        state_val,
        json!({
            "autoCheck": false,
            "current": "v1.3.0",
            "latest": "v1.5.0",
            "url": "https://github.com/houseme/ferrumgate/releases/tag/v1.5.0",
            "notes": "",
            "hasUpdate": true,
            "comparable": true,
            "security": true,
            "advisories": [{
                "ghsaId": "GHSA-xxxx-yyyy-zzzz",
                "summary": "",
                "severity": "critical",
                "url": "https://github.com/houseme/ferrumgate/security/advisories/GHSA-xxxx-yyyy-zzzz",
                "vulnerableVersionRange": "",
                "patchedVersions": ""
            }],
            "securityReleases": [],
            "selfUpgrade": {
                "supported": false,
                "custom": false
            }
        })
    );

    Ok(())
}

#[test]
fn tracker_cancel_outcomes_cover_all_phases() {
    let tracker = fg_admin::update::UpgradeTracker::new();
    assert_eq!(tracker.cancel(), CancelOutcome::NotRunning);

    let _rx = tracker
        .try_start("v1.0.0".into(), UpgradeState::Checking)
        .unwrap();
    assert_eq!(tracker.cancel(), CancelOutcome::Canceled);
    assert!(tracker.enter_installing().is_err());

    let _rx2 = tracker
        .try_start("v1.0.0".into(), UpgradeState::Verifying)
        .unwrap();
    tracker.enter_installing().unwrap();
    assert_eq!(tracker.cancel(), CancelOutcome::TooLate);
    tracker.finish_restarting(Some("v1.1.0".into()));
    assert_eq!(tracker.cancel(), CancelOutcome::TooLate);
}
