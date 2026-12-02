//! Validation, normalization, and secret masking for storage mounts (WP-67).

use std::{collections::HashSet, path::Path};

use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::model::{FileConfig, Mount, MountKind, SmbTarget, generate_key, limits};

/// A single validation error tied to a schema field path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Problem {
    pub field: String,
    pub reason: String,
}

impl Problem {
    pub fn new(field: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            reason: reason.into(),
        }
    }
}

/// Checks whether `key` is a valid non-empty mount identifier (`[a-zA-Z0-9_-]`, max 64 chars).
pub fn is_valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= limits::MAX_KEY_LEN
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Normalizes a single mount in-place (trims text fields and assigns a random key if empty).
pub fn normalize_mount(mount: &mut Mount) {
    mount.key = mount.key.trim().to_string();
    if mount.key.is_empty() {
        mount.key = generate_key();
    }
    mount.name = mount.name.trim().to_string();
    mount.group = mount.group.trim().to_string();
    mount.remark = mount.remark.trim().to_string();
    mount.url = mount.url.trim().to_string();
    mount.username = mount.username.trim().to_string();
    mount.domain = mount.domain.trim().to_string();
    mount.share = mount.share.trim().trim_matches('/').to_string();
}

/// Normalizes every mount in `cfg`, guaranteeing freshly generated keys never collide.
pub fn normalize_config(cfg: &mut FileConfig) {
    let mut seen: HashSet<String> = cfg
        .mounts
        .iter()
        .map(|m| m.key.trim().to_string())
        .filter(|k| !k.is_empty())
        .collect();
    for mount in &mut cfg.mounts {
        if mount.key.trim().is_empty() {
            let mut key = generate_key();
            while !seen.insert(key.clone()) {
                key = generate_key();
            }
            mount.key = key;
        }
        normalize_mount(mount);
    }
}

/// Returns a copy of `mount` with any non-empty password replaced by `********`.
pub fn mask_mount(mount: &Mount) -> Mount {
    let mut masked = mount.clone();
    masked.webdav_check_ca_pem = None;
    if !masked.password.is_empty() {
        masked.password = limits::SECRET_MASK.to_string();
    }
    masked
}

/// Returns a copy of `cfg` with all mount passwords masked.
pub fn mask_config(cfg: &FileConfig) -> FileConfig {
    let mut masked = cfg.clone();
    masked.mounts = cfg.mounts.iter().map(mask_mount).collect();
    masked
}

/// Preserves the existing stored password when an update submits `********`
/// (or submits an empty password with an unchanged username, per conventions §3.3).
pub fn merge_mount_secrets(incoming: &mut Mount, existing: &Mount) {
    let preserve = incoming.password == limits::SECRET_MASK
        || (incoming.password.is_empty()
            && !existing.password.is_empty()
            && incoming.username == existing.username);
    if preserve {
        incoming.password = existing.password.clone();
    }
}

/// Validates a local mount root path.
///
/// Enforces:
/// - non-empty and absolute path
/// - cannot be or lie inside a protected configuration directory (`fg_files::root::is_exposable`)
/// - when `check_exists` is `true`: path must exist, be a directory, and its canonicalized target
///   must also pass `is_exposable` (blocks symlinks pointing into the config directory).
///
/// Note: a parent directory that *contains* a protected configuration directory is allowed;
/// the protected subtree is hidden automatically by `ConfinedRoot`.
pub fn validate_local_path(path: &Path, check_exists: bool) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err("local mount path is required".to_string());
    }
    let raw = path.to_string_lossy();
    if raw.contains('\0') {
        return Err("local mount path contains NUL byte".to_string());
    }
    if !path.is_absolute() {
        return Err("local mount path must be an absolute path".to_string());
    }
    fg_files::root::is_exposable(path).map_err(|err| err.to_string())?;

    if check_exists {
        let meta = std::fs::metadata(path).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                "local mount path does not exist".to_string()
            } else {
                format!("cannot access local mount path: {err}")
            }
        })?;
        if !meta.is_dir() {
            return Err("local mount path must be a directory".to_string());
        }
        let canonical = std::fs::canonicalize(path)
            .map_err(|err| format!("cannot canonicalize local mount path: {err}"))?;
        fg_files::root::is_exposable(&canonical).map_err(|err| err.to_string())?;
    }
    Ok(())
}

/// Validates a WebDAV endpoint URL (`http://` or `https://`).
pub fn validate_webdav_url(raw: &str) -> Result<Url, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("WebDAV URL is required".to_string());
    }
    if trimmed.len() > limits::MAX_URL_LEN {
        return Err(format!(
            "WebDAV URL exceeds maximum length of {} bytes",
            limits::MAX_URL_LEN
        ));
    }
    let url = Url::parse(trimmed).map_err(|err| format!("invalid WebDAV URL: {err}"))?;
    match url.scheme() {
        "http" | "https" => {}
        other => {
            return Err(format!(
                "WebDAV URL scheme must be http or https, got {other:?}"
            ));
        }
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err("WebDAV URL must include a host".to_string());
    }
    if url.fragment().is_some() {
        return Err("WebDAV URL must not contain a fragment".to_string());
    }
    let raw_path = raw_url_path(trimmed);
    for seg in raw_path.split('/') {
        let decoded = percent_decode_str(seg).decode_utf8_lossy();
        if seg == ".."
            || decoded == ".."
            || decoded.contains('\\')
            || decoded.contains('\0')
            || decoded.contains('/')
        {
            return Err("WebDAV URL path must not contain traversal segments".to_string());
        }
    }
    Ok(url)
}

fn raw_url_path(raw: &str) -> &str {
    let after_scheme = raw.split_once("://").map_or(raw, |(_, rest)| rest);
    let after_host = after_scheme
        .find('/')
        .map_or("", |idx| &after_scheme[idx..]);
    after_host.split(['?', '#']).next().unwrap_or(after_host)
}

/// Parses and validates an SMB mount target from `mount.url` and `mount.share`.
///
/// Accepts `smb://host[:port]/share[/subdir]` or `smb://host[:port]` combined with
/// an explicit `mount.share`. Empty `username` configures guest access.
pub fn parse_smb_target(mount: &Mount) -> Result<SmbTarget, String> {
    let raw = mount.url.trim();
    if raw.is_empty() {
        return Err("SMB URL is required".to_string());
    }
    if raw.len() > limits::MAX_URL_LEN {
        return Err(format!(
            "SMB URL exceeds maximum length of {} bytes",
            limits::MAX_URL_LEN
        ));
    }
    if raw.contains('\0') {
        return Err("SMB URL contains NUL byte".to_string());
    }

    let url = Url::parse(raw).map_err(|err| format!("invalid SMB URL: {err}"))?;
    if !url.scheme().eq_ignore_ascii_case("smb") {
        return Err(format!(
            "SMB URL must use smb:// scheme, got {}",
            url.scheme()
        ));
    }
    let host = url
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| "SMB URL must include a host".to_string())?
        .to_string();
    let port = match url.port() {
        Some(0) => return Err("SMB port must be between 1 and 65535".to_string()),
        Some(p) => p,
        None => limits::DEFAULT_SMB_PORT,
    };
    if url.query().is_some() || url.fragment().is_some() {
        return Err("SMB URL must not contain query or fragment".to_string());
    }

    let raw_path = raw_url_path(raw);
    for seg in raw_path.split('/') {
        let decoded = percent_decode_str(seg).decode_utf8_lossy();
        if seg == ".."
            || decoded == ".."
            || decoded.contains('\\')
            || decoded.contains('\0')
            || decoded.contains('/')
        {
            return Err("SMB URL path contains invalid segment".to_string());
        }
    }

    let mut segments = Vec::new();
    for seg in url.path().split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        let decoded = percent_decode_str(seg)
            .decode_utf8()
            .map_err(|_| "SMB URL path contains invalid UTF-8 percent-encoding".to_string())?;
        if decoded == ".."
            || decoded == "."
            || decoded.contains('/')
            || decoded.contains('\\')
            || decoded.contains('\0')
        {
            return Err("SMB URL path contains invalid segment".to_string());
        }
        segments.push(decoded.into_owned());
    }

    let explicit_share = mount.share.trim().trim_matches('/');
    if explicit_share.contains('/')
        || explicit_share.contains('\\')
        || explicit_share.contains('\0')
        || explicit_share == ".."
        || explicit_share == "."
    {
        return Err("SMB share name contains invalid characters".to_string());
    }

    let (share, subpath) = if let Some((url_share, rest)) = segments.split_first() {
        if !explicit_share.is_empty() && explicit_share != url_share {
            return Err(format!(
                "SMB share field ({explicit_share:?}) conflicts with URL share ({url_share:?})"
            ));
        }
        (url_share.clone(), rest.join("/"))
    } else if !explicit_share.is_empty() {
        (explicit_share.to_string(), String::new())
    } else {
        return Err(
            "SMB mount must specify a share name in the URL path or share field".to_string(),
        );
    };

    if mount.domain.contains('\0') || mount.domain.contains('\n') || mount.domain.contains('\r') {
        return Err("SMB domain contains invalid control characters".to_string());
    }

    Ok(SmbTarget {
        host,
        port,
        share,
        subpath,
        username: mount.username.clone(),
        password: mount.password.clone(),
        domain: mount.domain.clone(),
        guest: mount.username.is_empty(),
    })
}

/// Validates a single mount entry.
pub fn validate_mount(mount: &Mount, prefix: &str, check_local_exists: bool) -> Vec<Problem> {
    let field = |name: &str| {
        if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{prefix}.{name}")
        }
    };
    let mut problems = validate_mount_metadata(mount, field);

    match mount.kind {
        MountKind::Local => {
            if let Err(reason) = validate_local_path(&mount.path, check_local_exists) {
                problems.push(Problem::new(field("path"), reason));
            }
        }
        MountKind::Webdav => {
            if let Err(reason) = validate_webdav_url(&mount.url) {
                problems.push(Problem::new(field("url"), reason));
            }
        }
        MountKind::Smb => {
            if let Err(reason) = parse_smb_target(mount) {
                problems.push(Problem::new(field("url"), reason));
            }
        }
    }

    problems
}

pub(crate) fn validate_mount_metadata(
    mount: &Mount,
    field: impl Fn(&str) -> String,
) -> Vec<Problem> {
    let mut problems = Vec::new();

    if !mount.key.is_empty() && !is_valid_key(&mount.key) {
        problems.push(Problem::new(
            field("key"),
            "mount key must contain only ASCII letters, digits, '-' or '_'",
        ));
    }

    let name = mount.name.trim();
    if name.is_empty() {
        problems.push(Problem::new(field("name"), "mount name is required"));
    } else if name.len() > limits::MAX_NAME_LEN {
        problems.push(Problem::new(
            field("name"),
            format!("mount name exceeds {} bytes", limits::MAX_NAME_LEN),
        ));
    }

    if mount.group.len() > limits::MAX_GROUP_LEN {
        problems.push(Problem::new(
            field("group"),
            format!("group exceeds {} bytes", limits::MAX_GROUP_LEN),
        ));
    }
    if mount.remark.len() > limits::MAX_REMARK_LEN {
        problems.push(Problem::new(
            field("remark"),
            format!("remark exceeds {} bytes", limits::MAX_REMARK_LEN),
        ));
    }

    problems
}

/// Validates the complete `storage.json` configuration.
pub fn validate_config(cfg: &FileConfig, check_local_exists: bool) -> Vec<Problem> {
    let mut problems = Vec::new();

    if cfg.mounts.len() > limits::MAX_MOUNTS {
        problems.push(Problem::new(
            "mounts",
            format!("too many mounts (maximum {})", limits::MAX_MOUNTS),
        ));
    }

    let mut seen_keys = HashSet::new();
    for (idx, mount) in cfg.mounts.iter().enumerate() {
        let prefix = format!("mounts[{idx}]");
        if mount.key.is_empty() {
            problems.push(Problem::new(
                format!("{prefix}.key"),
                "mount key is required",
            ));
        } else if !seen_keys.insert(mount.key.as_str()) {
            problems.push(Problem::new(
                format!("{prefix}.key"),
                format!("duplicate mount key {:?}", mount.key),
            ));
        }
        problems.extend(validate_mount(mount, &prefix, check_local_exists));
    }

    problems
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use fg_core::fsperm;

    use super::*;

    #[test]
    fn validate_local_path_exists_absolute_not_config_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_dir = tmp.path().join("cfg");
        let cfg_sub = cfg_dir.join("nested");
        let data_dir = tmp.path().join("data");
        std::fs::create_dir_all(&cfg_sub).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();
        fsperm::protect(&cfg_dir);

        // Relative path rejected.
        assert!(validate_local_path(Path::new("relative/dir"), false).is_err());
        // Missing path rejected when check_exists = true.
        assert!(validate_local_path(&tmp.path().join("does-not-exist"), true).is_err());
        // Protected config dir & its child rejected.
        assert!(validate_local_path(&cfg_dir, true).is_err());
        assert!(validate_local_path(&cfg_sub, true).is_err());
        // Sibling data dir accepted.
        assert!(validate_local_path(&data_dir, true).is_ok());
        // Parent containing protected config dir is accepted (config dir is hidden at runtime).
        assert!(validate_local_path(tmp.path(), true).is_ok());

        // Regular file (not directory) rejected.
        let file = data_dir.join("plain.txt");
        std::fs::write(&file, b"hi").unwrap();
        assert!(validate_local_path(&file, true).is_err());

        // Symlink pointing into protected config dir rejected.
        #[cfg(unix)]
        {
            let link = tmp.path().join("cfg-link");
            std::os::unix::fs::symlink(&cfg_dir, &link).unwrap();
            assert!(validate_local_path(&link, true).is_err());
        }
    }

    #[test]
    fn validate_webdav_and_smb_url_shapes() {
        // WebDAV valid URLs.
        assert!(validate_webdav_url("http://127.0.0.1:8080/dav").is_ok());
        assert!(validate_webdav_url("https://nas.example.com/remote.php/dav/files/alice").is_ok());
        // WebDAV invalid URLs.
        assert!(validate_webdav_url("").is_err());
        assert!(validate_webdav_url("ftp://nas.local/files").is_err());
        assert!(validate_webdav_url("smb://nas.local/share").is_err());
        assert!(validate_webdav_url("https://nas.local/a/../b").is_err());
        assert!(validate_webdav_url("https://nas.local/a/%2e%2e/b").is_err());

        // SMB valid shapes.
        let smb1 = Mount {
            name: "SMB1".into(),
            kind: MountKind::Smb,
            url: "smb://192.168.1.20/public/sub%20dir".into(),
            ..Default::default()
        };
        let t1 = parse_smb_target(&smb1).unwrap();
        assert_eq!(t1.host, "192.168.1.20");
        assert_eq!(t1.port, 445);
        assert_eq!(t1.share, "public");
        assert_eq!(t1.subpath, "sub dir");
        assert!(t1.guest);

        let smb2 = Mount {
            name: "SMB2".into(),
            kind: MountKind::Smb,
            url: "smb://nas.local:1445".into(),
            share: "backups".into(),
            username: "admin".into(),
            password: "secret".into(),
            domain: "HOME".into(),
            ..Default::default()
        };
        let t2 = parse_smb_target(&smb2).unwrap();
        assert_eq!(t2.host, "nas.local");
        assert_eq!(t2.port, 1445);
        assert_eq!(t2.share, "backups");
        assert_eq!(t2.subpath, "");
        assert!(!t2.guest);

        // SMB invalid shapes.
        for bad in [
            Mount {
                name: "bad".into(),
                kind: MountKind::Smb,
                url: "http://nas.local/share".into(),
                ..Default::default()
            },
            Mount {
                name: "bad".into(),
                kind: MountKind::Smb,
                url: "smb://nas.local".into(),
                ..Default::default()
            },
            Mount {
                name: "bad".into(),
                kind: MountKind::Smb,
                url: "smb://nas.local/share/%2e%2e/escape".into(),
                ..Default::default()
            },
            Mount {
                name: "bad".into(),
                kind: MountKind::Smb,
                url: "smb://nas.local/share1".into(),
                share: "share2".into(),
                ..Default::default()
            },
        ] {
            assert!(parse_smb_target(&bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn secret_masking_and_merge_preserve_password() {
        let existing = Mount {
            key: "a1b2c3d4e5f6".into(),
            name: "DAV".into(),
            kind: MountKind::Webdav,
            url: "https://dav.local".into(),
            username: "alice".into(),
            password: "super-secret-password".into(),
            ..Default::default()
        };
        let masked = mask_mount(&existing);
        assert_eq!(masked.password, limits::SECRET_MASK);

        // Submitting masked placeholder keeps original password.
        let mut update_masked = masked.clone();
        update_masked.remark = "updated".into();
        merge_mount_secrets(&mut update_masked, &existing);
        assert_eq!(update_masked.password, "super-secret-password");

        // Submitting empty password with same username keeps original password.
        let mut update_empty = existing.clone();
        update_empty.password = String::new();
        merge_mount_secrets(&mut update_empty, &existing);
        assert_eq!(update_empty.password, "super-secret-password");

        // Clearing username (switching to guest) with empty password clears password.
        let mut switch_guest = existing.clone();
        switch_guest.username = String::new();
        switch_guest.password = String::new();
        merge_mount_secrets(&mut switch_guest, &existing);
        assert_eq!(switch_guest.password, "");

        // Submitting a new plaintext password replaces it.
        let mut update_new = existing.clone();
        update_new.password = "new-secret".into();
        merge_mount_secrets(&mut update_new, &existing);
        assert_eq!(update_new.password, "new-secret");
    }

    #[test]
    fn validate_config_rejects_duplicate_keys() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = FileConfig {
            mounts: vec![
                Mount {
                    key: "samekey12345".into(),
                    name: "One".into(),
                    kind: MountKind::Local,
                    path: PathBuf::from(tmp.path()),
                    ..Default::default()
                },
                Mount {
                    key: "samekey12345".into(),
                    name: "Two".into(),
                    kind: MountKind::Local,
                    path: PathBuf::from(tmp.path()),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let problems = validate_config(&cfg, true);
        assert!(
            problems
                .iter()
                .any(|p| p.field == "mounts[1].key" && p.reason.contains("duplicate"))
        );
    }
}
