//! Pre-installation privilege-escalation safety checks.
//!
//! When registering a root/SYSTEM service, any directory along the executable path
//! or configuration directory path that is writable by non-root users allows those
//! users to swap the binary or configuration and escalate to root.
//!
//! These checks **warn only** and never block installation, giving the user specific
//! details on which path is unsafe, why, and where to move it.

use std::io::Write;
use std::path::Path;
#[cfg(unix)]
use std::{collections::HashSet, path::PathBuf};

use crate::unit::{PROTECTED_DIR_SDDL, Spec};

/// macOS built-in `admin` group GID (members can already `sudo`).
pub const MACOS_ADMIN_GID: u32 = 80;

/// Pure permission evaluator for Unix root-service safety checks.
///
/// Returns `Some(reason)` if a path with the given metadata could be modified by a
/// non-root user:
/// - `uid != 0`: owned by a non-root user
/// - world-writable (`mode & 0o002 != 0`) unless it is a directory with the sticky bit (`0o1000`)
/// - group-writable (`mode & 0o020 != 0`) with `gid != 0` (and on macOS, `gid != 80` / `admin`)
#[must_use]
pub fn mode_unsafe_reason(
    uid: u32,
    gid: u32,
    mode: u32,
    is_dir: bool,
    allow_macos_admin_gid: bool,
) -> Option<String> {
    if uid != 0 {
        return Some(format!("owned by non-root user (uid {uid})"));
    }

    let perm = mode & 0o7777;
    let world_writable = (perm & 0o002) != 0;
    let sticky = (perm & 0o1000) != 0;
    if world_writable && !(is_dir && sticky) {
        return Some(format!(
            "world-writable without sticky bit (mode {perm:04o})"
        ));
    }

    let group_writable = (perm & 0o020) != 0;
    let privileged_gid = gid == 0 || (allow_macos_admin_gid && gid == MACOS_ADMIN_GID);
    if group_writable && !privileged_gid {
        return Some(format!(
            "group-writable by non-root group gid {gid} (mode {perm:04o})"
        ));
    }

    None
}

/// Inspect a single path on Unix and return a reason if it is unsafe for root execution.
#[cfg(unix)]
#[must_use]
pub fn single_path_unsafe_reason(path: &Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt;

    let meta = std::fs::metadata(path).ok()?;
    mode_unsafe_reason(
        meta.uid(),
        meta.gid(),
        meta.mode(),
        meta.is_dir(),
        cfg!(target_os = "macos"),
    )
}

/// Collect all unsafe `(path, reason)` findings along `target` and all of its ancestors.
///
/// Non-existent leaf paths (e.g., a config directory not yet created) are skipped while
/// all existing ancestor directories are still inspected. When an existing ancestor resolves
/// via symlink (such as `/etc -> /private/etc` on macOS), the canonical ancestors are also
/// checked so symlink targets cannot hide unsafe permissions.
#[cfg(unix)]
#[must_use]
pub fn collect_unsafe_ancestors(target: &Path) -> Vec<(PathBuf, String)> {
    let mut visited = HashSet::new();
    let mut findings = Vec::new();

    let mut inspect_chain = |start: &Path| {
        for ancestor in start.ancestors() {
            if ancestor.as_os_str().is_empty() {
                continue;
            }
            if !visited.insert(ancestor.to_path_buf()) {
                continue;
            }
            if let Some(reason) = single_path_unsafe_reason(ancestor) {
                findings.push((ancestor.to_path_buf(), reason));
            }
        }
    };

    inspect_chain(target);

    // Also inspect canonicalized chain of the deepest existing path to catch unsafe symlink targets.
    for ancestor in target.ancestors() {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        if let Ok(canon) = std::fs::canonicalize(ancestor) {
            inspect_chain(&canon);
            break;
        }
    }

    findings
}

/// Returns `true` if `path` or any of its existing ancestors can be modified by a
/// non-root user on Unix.
///
/// On non-Unix platforms, returns `false`.
#[must_use]
pub fn unsafe_for_root(path: &Path) -> bool {
    #[cfg(unix)]
    {
        !collect_unsafe_ancestors(path).is_empty()
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

/// Emit Windows advisory reminding the administrator to keep the service executable
/// in an Administrators/SYSTEM-only directory.
pub fn windows_install_safety_advisory(sp: &Spec, out: &mut dyn Write) {
    let _ = writeln!(
        out,
        "WARNING: FerrumGate runs as LocalSystem on Windows. Ensure executable '{}' is placed in a directory writable only by SYSTEM and Administrators (for example, C:\\Program Files\\FerrumGate). Configuration directory '{}' will be restricted with SDDL {}.",
        sp.exe.display(),
        sp.config_dir.display(),
        PROTECTED_DIR_SDDL
    );
}

/// Perform pre-installation safety checks and write any warnings to `out`.
///
/// - On Unix: skips when `sp.user == true` (LaunchAgent runs as the current user, not root).
///   Otherwise inspects `sp.exe`, `sp.config_dir`, and all of their ancestor directories,
///   warning specifically which path is unsafe and why. Never blocks installation.
/// - On Windows: writes [`windows_install_safety_advisory`].
pub fn check_install_safety(sp: &Spec, out: &mut dyn Write) {
    #[cfg(unix)]
    {
        if sp.user {
            return;
        }

        let mut reported = HashSet::new();
        let mut any_warning = false;

        for (label, target) in [
            ("executable", sp.exe.as_path()),
            ("config directory", sp.config_dir.as_path()),
        ] {
            for (unsafe_path, reason) in collect_unsafe_ancestors(target) {
                if !reported.insert(unsafe_path.clone()) {
                    continue;
                }
                any_warning = true;
                let _ = writeln!(
                    out,
                    "WARNING: {label} path '{}' is unsafe for a root service ({reason}); a non-root user could replace files and escalate privileges.",
                    unsafe_path.display()
                );
            }
        }

        if any_warning {
            let _ = writeln!(
                out,
                "HINT: Move the binary and config directory into root-owned directories (e.g. /usr/local/bin owned by root, or /opt/ferrumgate, and /etc/ferrumgate)."
            );
        }
    }

    #[cfg(windows)]
    {
        windows_install_safety_advisory(sp, out);
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = (sp, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_unsafe_reason_evaluates_uid_sticky_and_gid() {
        // Root-owned 0755 is safe.
        assert_eq!(mode_unsafe_reason(0, 0, 0o755, true, false), None);

        // Non-root owner is always unsafe.
        let r = mode_unsafe_reason(501, 20, 0o755, true, true).unwrap();
        assert!(r.contains("uid 501"));

        // World-writable directory WITHOUT sticky bit is unsafe.
        let r = mode_unsafe_reason(0, 0, 0o777, true, false).unwrap();
        assert!(r.contains("world-writable"));

        // World-writable directory WITH sticky bit (e.g. /tmp 01777) is safe.
        assert_eq!(mode_unsafe_reason(0, 0, 0o1777, true, false), None);

        // World-writable regular file even WITH sticky bit is still unsafe.
        assert!(mode_unsafe_reason(0, 0, 0o1777, false, false).is_some());

        // Group-writable by gid 0 (root/wheel) is safe.
        assert_eq!(mode_unsafe_reason(0, 0, 0o775, true, false), None);

        // Group-writable by macOS admin (gid 80): safe on macOS, unsafe on Linux.
        assert_eq!(
            mode_unsafe_reason(0, MACOS_ADMIN_GID, 0o775, true, true),
            None
        );
        assert!(mode_unsafe_reason(0, MACOS_ADMIN_GID, 0o775, true, false).is_some());

        // Group-writable by regular group (gid 1000) is unsafe everywhere.
        let r = mode_unsafe_reason(0, 1000, 0o775, true, true).unwrap();
        assert!(r.contains("gid 1000"));
    }

    #[cfg(unix)]
    #[test]
    fn install_warns_about_unsafe_paths_except_for_user_services() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir()?;
        let exe = dir.path().join("fgate");
        std::fs::write(&exe, b"fixture")?;
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o666))?;
        let mut spec = Spec {
            exe,
            config_dir: dir.path().join("config"),
            listen: None,
            user: false,
            no_start: true,
        };
        let mut warnings = Vec::new();
        check_install_safety(&spec, &mut warnings);
        let warnings = String::from_utf8(warnings)?;
        assert!(warnings.contains(spec.exe.to_str().unwrap()));
        assert!(warnings.contains("root-owned directories"));
        assert!(unsafe_for_root(&spec.exe));

        spec.user = true;
        let mut warnings = Vec::new();
        check_install_safety(&spec, &mut warnings);
        assert!(warnings.is_empty());
        Ok(())
    }
}
