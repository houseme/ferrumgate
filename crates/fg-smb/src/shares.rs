//! SMB share layout builder, protected-directory `veto files` derivation,
//! and per-platform connection address formatter (WP-65 §3.3).

use std::{
    collections::{BTreeSet, HashMap},
    net::IpAddr,
    path::{Path, PathBuf},
};

use fg_core::fsperm;
use serde::Serialize;

use crate::{
    model::{LocalUser, limits},
    validate::{AccountSource, EffectiveAccount},
};

/// Per-platform client connection strings for one SMB share (WP-65 §3.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionAddresses {
    /// Windows Explorer UNC path (`\\host\share`).
    pub windows: String,
    /// Windows `net use` command line.
    pub windows_net_use: String,
    /// macOS Finder URL (`smb://host/share` or `smb://host:port/share`).
    pub macos: String,
    /// Linux CIFS mount command.
    pub linux: String,
    /// Present when `port != 445`, since Windows clients can only connect to port 445.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub windows_port_warning: Option<String>,
}

/// One resolved SMB share bound to a specific user and directory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShareSpec {
    /// Share name exposed to SMB clients (single dir -> username; multi-mount -> mount.name).
    pub share_name: String,
    /// SMB username permitted to access this share (`valid users`).
    pub owner: String,
    /// Origin of the owning account (`local` or `shared`).
    pub source: AccountSource,
    /// Absolute host filesystem directory shared by this entry.
    pub path: PathBuf,
    /// Whether writes are rejected (`read only = yes`).
    pub read_only: bool,
    /// Protected directory names to hide via Samba `veto files` when `path` is
    /// an ancestor of a protected configuration directory.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub veto_files: Vec<String>,
    /// Always `true`: symlinks inside the share root are followed.
    pub follow_symlinks: bool,
    /// Always `false`: symlinks pointing outside the share root are blocked.
    pub wide_links: bool,
}

/// Public API view of an SMB share including client connection addresses.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShareView {
    pub share_name: String,
    pub owner: String,
    pub source: AccountSource,
    pub path: String,
    pub read_only: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub veto_files: Vec<String>,
    pub addresses: ConnectionAddresses,
}

/// Convenience helper returning the derived shares for a single [`LocalUser`]
/// (WP-65 §3.2 `shares(user)`).
pub fn shares_for_local_user(user: &LocalUser, protected_dirs: &[PathBuf]) -> Vec<ShareSpec> {
    let account = EffectiveAccount {
        name: user.name.clone(),
        password: user.password.clone(),
        root: user.root.clone(),
        read_only: user.read_only,
        mounts: user.mounts.clone(),
        source: AccountSource::Local,
    };
    shares_for_account(&account, protected_dirs)
}

/// Derives all SMB shares for one [`EffectiveAccount`]:
/// - Single directory (`mounts` empty) -> one share named `<username>`.
/// - Multiple mounts (`mounts` non-empty) -> one share per mount named `<mount.name>`.
///
/// Always sets `follow_symlinks = true` and `wide_links = false` to allow
/// intra-root symlinks while preventing symlink escapes outside the share root.
/// Any protected configuration directory contained inside a share path is
/// recorded in `veto_files` so Samba hides and blocks access to it.
pub fn shares_for_account(
    account: &EffectiveAccount,
    protected_dirs: &[PathBuf],
) -> Vec<ShareSpec> {
    if account.mounts.is_empty() {
        let path = PathBuf::from(&account.root);
        let veto_files = compute_veto_files(&path, protected_dirs);
        vec![ShareSpec {
            share_name: account.name.clone(),
            owner: account.name.clone(),
            source: account.source,
            path,
            read_only: account.read_only,
            veto_files,
            follow_symlinks: true,
            wide_links: false,
        }]
    } else {
        account
            .mounts
            .iter()
            .map(|mount| {
                let veto_files = compute_veto_files(&mount.path, protected_dirs);
                ShareSpec {
                    share_name: mount.name.clone(),
                    owner: account.name.clone(),
                    source: account.source,
                    path: mount.path.clone(),
                    read_only: mount.read_only,
                    veto_files,
                    follow_symlinks: true,
                    wide_links: false,
                }
            })
            .collect()
    }
}

/// Builds the full share list across all resolved accounts.
pub fn build_shares(accounts: &[EffectiveAccount], protected_dirs: &[PathBuf]) -> Vec<ShareSpec> {
    accounts
        .iter()
        .flat_map(|account| shares_for_account(account, protected_dirs))
        .collect()
}

/// Returns `true` if two or more different users expose the same share name
/// (case-insensitively), which requires per-user `include = users/%U.conf`
/// sections in Samba so each user sees their own directory under that share name.
pub fn has_colliding_share_names(shares: &[ShareSpec]) -> bool {
    let mut seen: HashMap<String, &str> = HashMap::new();
    for share in shares {
        let lower = share.share_name.to_lowercase();
        if let Some(prev_owner) = seen.get(&lower) {
            if !prev_owner.eq_ignore_ascii_case(&share.owner) {
                return true;
            }
        } else {
            seen.insert(lower, &share.owner);
        }
    }
    false
}

/// Computes Samba `veto files` entries needed to hide any protected
/// configuration directory that lies strictly inside `share_path`.
///
/// Inspects both the explicit `protected_dirs` slice and the process-global
/// `fg_core::fsperm::contains` registry.
pub fn compute_veto_files(share_path: &Path, protected_dirs: &[PathBuf]) -> Vec<String> {
    let mut candidates: Vec<PathBuf> = protected_dirs.to_vec();
    if let Some(global_protected) = fsperm::contains(share_path)
        && !candidates.contains(&global_protected)
    {
        candidates.push(global_protected);
    }

    let mut veto = BTreeSet::new();
    for protected in &candidates {
        if let Some(entry) = veto_pattern_for(share_path, protected) {
            veto.insert(entry);
        }
    }
    veto.into_iter().collect()
}

fn veto_pattern_for(share_path: &Path, protected: &Path) -> Option<String> {
    let rel = relative_descendant(share_path, protected)?;
    // Use the protected directory's leaf name (or direct child name) for Samba's
    // component-based `veto files` matching. When `protected` is a direct child
    // (e.g. `/srv/cfg`), `rel` has 1 component `cfg`. When nested (`/srv/a/cfg`),
    // vetoing the leaf directory name `cfg` prevents opening/listing it anywhere
    // beneath the share while keeping the sibling parent directory accessible.
    let leaf = rel
        .file_name()
        .map(|os| os.to_string_lossy().into_owned())?;
    if leaf.is_empty() || leaf.contains('/') || leaf.chars().any(char::is_control) {
        return None;
    }
    Some(leaf)
}

fn relative_descendant(parent: &Path, child: &Path) -> Option<PathBuf> {
    if let Ok(rel) = strip_prefix_normalized(parent, child)
        && !rel.as_os_str().is_empty()
    {
        return Some(rel);
    }
    let canon_parent = parent.canonicalize().ok()?;
    let canon_child = child.canonicalize().ok()?;
    let rel = strip_prefix_normalized(&canon_parent, &canon_child).ok()?;
    if rel.as_os_str().is_empty() {
        None
    } else {
        Some(rel)
    }
}

fn strip_prefix_normalized(parent: &Path, child: &Path) -> Result<PathBuf, ()> {
    #[cfg(any(target_os = "macos", windows))]
    {
        let p_str = parent.to_string_lossy().to_lowercase();
        let c_str = child.to_string_lossy().to_lowercase();
        let p_low = Path::new(&p_str);
        let c_low = Path::new(&c_str);
        if c_low.starts_with(p_low) {
            let count = p_low.components().count();
            let rel: PathBuf = child.components().skip(count).collect();
            return Ok(rel);
        }
        Err(())
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        child
            .strip_prefix(parent)
            .map(Path::to_path_buf)
            .map_err(|_| ())
    }
}

/// Formats platform-specific SMB connection addresses for display in the UI
/// and `GET /api/smb/shares` (WP-65 §3.3).
pub fn connection_addresses(
    host: &str,
    port: u16,
    share_name: &str,
    username: &str,
) -> ConnectionAddresses {
    let trimmed_host = host.trim();
    let effective_host = if trimmed_host.is_empty() {
        "localhost"
    } else {
        trimmed_host
    };
    let is_v6 = effective_host
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_ipv6());
    let url_host = if is_v6 {
        format!("[{effective_host}]")
    } else {
        effective_host.to_string()
    };

    let windows = format!("\\\\{effective_host}\\{share_name}");
    let windows_net_use = format!("net use Z: \\\\{effective_host}\\{share_name} /user:{username}");
    let macos = if port == limits::DEFAULT_PORT {
        format!("smb://{url_host}/{share_name}")
    } else {
        format!("smb://{url_host}:{port}/{share_name}")
    };
    let linux =
        format!("mount -t cifs //{url_host}/{share_name} /mnt -o username={username},port={port}");
    let windows_port_warning = (port != limits::DEFAULT_PORT)
        .then(|| format!("Windows SMB clients only connect to port 445 (current port: {port})"));

    ConnectionAddresses {
        windows,
        windows_net_use,
        macos,
        linux,
        windows_port_warning,
    }
}

impl ShareSpec {
    /// Converts this share spec into an API view with connection addresses.
    pub fn to_view(&self, host: &str, port: u16) -> ShareView {
        ShareView {
            share_name: self.share_name.clone(),
            owner: self.owner.clone(),
            source: self.source,
            path: self.path.to_string_lossy().into_owned(),
            read_only: self.read_only,
            veto_files: self.veto_files.clone(),
            addresses: connection_addresses(host, port, &self.share_name, &self.owner),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fg_files::Mount;

    #[test]
    fn shares_single_dir_named_after_user() {
        let user = LocalUser {
            name: "alice".to_string(),
            password: "pw".to_string(),
            root: "/srv/alice".to_string(),
            read_only: true,
            ..LocalUser::default()
        };
        let shares = shares_for_local_user(&user, &[]);
        assert_eq!(shares.len(), 1);
        assert_eq!(shares[0].share_name, "alice");
        assert_eq!(shares[0].owner, "alice");
        assert_eq!(shares[0].path, PathBuf::from("/srv/alice"));
        assert!(shares[0].read_only);
        assert!(shares[0].follow_symlinks);
        assert!(!shares[0].wide_links);
    }

    #[test]
    fn shares_multi_dir_each_mount_and_same_name_across_users() {
        let accounts = vec![
            EffectiveAccount {
                name: "alice".to_string(),
                password: "pw1".to_string(),
                root: String::new(),
                read_only: false,
                mounts: vec![
                    Mount {
                        name: "docs".to_string(),
                        path: PathBuf::from("/srv/alice/docs"),
                        read_only: true,
                    },
                    Mount {
                        name: "media".to_string(),
                        path: PathBuf::from("/srv/alice/media"),
                        read_only: false,
                    },
                ],
                source: AccountSource::Local,
            },
            EffectiveAccount {
                name: "bob".to_string(),
                password: "pw2".to_string(),
                root: String::new(),
                read_only: false,
                mounts: vec![Mount {
                    name: "docs".to_string(),
                    path: PathBuf::from("/srv/bob/docs"),
                    read_only: false,
                }],
                source: AccountSource::Shared,
            },
        ];

        let shares = build_shares(&accounts, &[]);
        assert_eq!(shares.len(), 3);
        assert_eq!(shares[0].share_name, "docs");
        assert_eq!(shares[0].owner, "alice");
        assert!(shares[0].read_only);
        assert_eq!(shares[1].share_name, "media");
        assert_eq!(shares[1].owner, "alice");
        assert!(!shares[1].read_only);
        assert_eq!(shares[2].share_name, "docs");
        assert_eq!(shares[2].owner, "bob");
        assert!(!shares[2].read_only);
        assert!(has_colliding_share_names(&shares));
    }

    #[test]
    fn veto_files_hides_protected_config_dir_when_parent_shared() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_dir = tmp.path().join("fg-config");
        std::fs::create_dir_all(&cfg_dir).unwrap();

        let veto = compute_veto_files(tmp.path(), std::slice::from_ref(&cfg_dir));
        assert_eq!(veto, vec!["fg-config".to_string()]);

        // Unrelated sibling directory has no veto files.
        let sibling = tmp.path().join("public");
        std::fs::create_dir_all(&sibling).unwrap();
        assert!(compute_veto_files(&sibling, &[cfg_dir]).is_empty());
    }

    #[test]
    fn connection_addresses_per_platform() {
        let a445 = connection_addresses("192.168.1.2", 445, "alice", "alice");
        assert_eq!(a445.windows, r"\\192.168.1.2\alice");
        assert_eq!(
            a445.windows_net_use,
            r"net use Z: \\192.168.1.2\alice /user:alice"
        );
        assert_eq!(a445.macos, "smb://192.168.1.2/alice");
        assert_eq!(
            a445.linux,
            "mount -t cifs //192.168.1.2/alice /mnt -o username=alice,port=445"
        );
        assert_eq!(a445.windows_port_warning, None);

        let a4445 = connection_addresses("192.168.1.2", 4445, "docs", "bob");
        assert_eq!(a4445.macos, "smb://192.168.1.2:4445/docs");
        assert_eq!(
            a4445.linux,
            "mount -t cifs //192.168.1.2/docs /mnt -o username=bob,port=4445"
        );
        assert!(a4445.windows_port_warning.is_some());

        let v6 = connection_addresses("2001:db8::1", 445, "media", "alice");
        assert_eq!(v6.macos, "smb://[2001:db8::1]/media");
    }
}
