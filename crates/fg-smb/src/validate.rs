//! Pure normalization, SMB name & password validation, shared-user
//! compatibility resolution (local-wins precedence), and secret masking
//! for SMB (`smb.json`, WP-65).

use std::{
    collections::{HashMap, HashSet},
    path::Path,
};

use fg_files::{
    Mount, SharedUser, check_smb_compatibility, is_bcrypt_hash, is_exposable, mask_password,
};
use serde::Serialize;

use crate::model::{LocalUser, Settings, limits};

/// Validation problem identifying an offending field and reason.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Problem {
    pub field: String,
    pub reason: String,
}

/// Warning entry describing why a shared user was skipped by SMB.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SharedUserIssue {
    pub username: String,
    pub reasons: Vec<String>,
}

/// Origin of an effective SMB account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AccountSource {
    Local,
    Shared,
}

/// Resolved, SMB-compatible account ready for share & `smb.conf` generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectiveAccount {
    pub name: String,
    /// Plaintext password required for NTLM / Samba passdb sync.
    pub password: String,
    pub root: String,
    pub read_only: bool,
    pub mounts: Vec<Mount>,
    pub source: AccountSource,
}

/// Output of merging local SMB users with compatible shared users.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResolvedAccounts {
    pub accounts: Vec<EffectiveAccount>,
    pub warnings: Vec<SharedUserIssue>,
}

/// Validates an SMB username or share name (WP-65 §3.2 & `fg_files` rules).
///
/// Rules:
/// - non-empty and <= 80 bytes
/// - no leading or trailing whitespace
/// - must not start or end with `.`
/// - must not contain control characters
/// - must not contain any of `" / \ [ ] : ; | = , + * ? < >`
pub fn valid_name(name: &str) -> bool {
    if name.is_empty() || name.len() > limits::MAX_SHARE_NAME_LEN {
        return false;
    }
    if name.trim() != name {
        return false;
    }
    if name.starts_with('.') || name.ends_with('.') {
        return false;
    }
    !name
        .chars()
        .any(|c| c.is_control() || limits::INVALID_NAME_CHARS.contains(c))
}

/// Normalizes SMB settings in place (e.g. trims `smbdPath`, empties become `None`).
pub fn normalize_settings(settings: &mut Settings) {
    if let Some(path) = &settings.smbd_path {
        let trimmed = path.trim();
        if trimmed.is_empty() {
            settings.smbd_path = None;
        } else if trimmed != path {
            settings.smbd_path = Some(trimmed.to_string());
        }
    }
}

/// Returns a copy of `settings` with all non-empty local user passwords masked
/// as `********`.
pub fn mask_settings(settings: &Settings) -> Settings {
    let mut masked = settings.clone();
    masked.smbd_sha256 = None;
    for user in &mut masked.users {
        user.password = mask_password(&user.password);
    }
    masked
}

/// Merges masked (`********`) or empty passwords in `submitted` from `existing`
/// local users (case-insensitive username match) while preserving plaintext
/// passwords required by NTLM/Samba.
///
/// Rejects bcrypt hashes (`$2a$` / `$2b$` / `$2y$`) because NTLM authentication
/// requires a plaintext password to derive the NT hash (`MD4(UTF-16LE(pw))`).
pub fn merge_passwords(submitted: &mut Settings, existing: &Settings) -> Result<(), Vec<Problem>> {
    let existing_by_name: HashMap<String, &LocalUser> = existing
        .users
        .iter()
        .map(|u| (u.name.to_lowercase(), u))
        .collect();
    let mut problems = Vec::new();

    for (idx, user) in submitted.users.iter_mut().enumerate() {
        let field = format!("users[{idx}].password");
        if user.password.is_empty() || user.password == limits::SECRET_MASK {
            let lower = user.name.to_lowercase();
            if let Some(prev) = existing_by_name.get(&lower)
                && !prev.password.is_empty()
                && prev.password != limits::SECRET_MASK
            {
                if is_bcrypt_like(&prev.password) {
                    problems.push(Problem {
                        field,
                        reason:
                            "SMB requires a plaintext password for NTLM authentication; reset password"
                                .to_string(),
                    });
                } else {
                    user.password = prev.password.clone();
                }
            } else {
                problems.push(Problem {
                    field,
                    reason: "password is required for new user".to_string(),
                });
            }
        } else if is_bcrypt_like(&user.password) {
            problems.push(Problem {
                field,
                reason: "SMB requires a plaintext password for NTLM authentication; bcrypt hashes are not supported"
                    .to_string(),
            });
        } else if user.password.chars().any(char::is_control) {
            problems.push(Problem {
                field,
                reason: "password cannot contain control characters".to_string(),
            });
        }
    }

    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}

/// Checks whether a shared user is usable by SMB, returning all compatibility
/// warnings (empty means compatible).
///
/// Combines `fg_files::users::check_smb_compatibility` with SMB-specific checks:
/// - plaintext password required (bcrypt hashes cannot be used for NTLM)
/// - leading `.` rejected on username and mount names
/// - duplicate mount names (case-insensitive)
/// - exposable directory validation when `check_dirs` is true
pub fn check_shared_user_compatibility(user: &SharedUser, check_dirs: bool) -> Vec<String> {
    let mut reasons = check_smb_compatibility(user);

    if user.name.starts_with('.') {
        reasons.push(format!(
            "username {:?} cannot start with '.' for SMB",
            user.name
        ));
    }

    if user.password.is_empty() {
        reasons.push("password is empty".to_string());
    } else if is_bcrypt_like(&user.password) {
        reasons.push(
            "password is stored as a bcrypt hash; reset password to plaintext to enable SMB"
                .to_string(),
        );
    } else if user.password.chars().any(char::is_control) {
        reasons.push("password contains control characters unsupported by SMB".to_string());
    }

    if user.mounts.is_empty() {
        if !user.root.is_empty() {
            let p = Path::new(&user.root);
            if !p.is_absolute() {
                reasons.push("root directory must be an absolute path".to_string());
            } else if user.root.chars().any(char::is_control) {
                reasons.push("root directory contains control characters".to_string());
            } else if check_dirs && let Err(err) = is_exposable(p) {
                reasons.push(err.to_string());
            }
        }
    } else {
        let mut seen_mounts = HashSet::new();
        for mount in &user.mounts {
            if mount.name.starts_with('.') {
                reasons.push(format!(
                    "mount name {:?} cannot start with '.' for SMB",
                    mount.name
                ));
            }
            if !seen_mounts.insert(mount.name.to_lowercase()) {
                reasons.push(format!("duplicate mount name {:?}", mount.name));
            }
            let path_str = mount.path.to_string_lossy();
            if !mount.path.is_absolute() {
                reasons.push(format!("mount {:?} path must be absolute", mount.name));
            } else if path_str.chars().any(char::is_control) {
                reasons.push(format!(
                    "mount {:?} path contains control characters",
                    mount.name
                ));
            } else if check_dirs && let Err(err) = is_exposable(&mount.path) {
                reasons.push(format!("mount {:?}: {err}", mount.name));
            }
        }
    }

    reasons
}

/// Resolves active SMB accounts by combining local users and compatible shared
/// users with strict local-wins precedence (case-insensitive username match).
///
/// Incompatible shared users (e.g., bcrypt-only passwords, invalid SMB names,
/// or protected directories) are reported in `warnings` and skipped without
/// failing configuration save.
pub fn resolve_accounts(
    settings: &Settings,
    shared_users: &[SharedUser],
    check_dirs: bool,
) -> ResolvedAccounts {
    let mut accounts = Vec::new();
    let mut warnings = Vec::new();
    let mut local_names = HashSet::new();

    for user in &settings.users {
        local_names.insert(user.name.to_lowercase());
        accounts.push(EffectiveAccount {
            name: user.name.clone(),
            password: user.password.clone(),
            root: user.root.clone(),
            read_only: user.read_only,
            mounts: user.mounts.clone(),
            source: AccountSource::Local,
        });
    }

    if settings.shared_users {
        for shared in shared_users {
            if local_names.contains(&shared.name.to_lowercase()) {
                // Local user shadows same-named shared user.
                continue;
            }
            let reasons = check_shared_user_compatibility(shared, check_dirs);
            if !reasons.is_empty() {
                warnings.push(SharedUserIssue {
                    username: shared.name.clone(),
                    reasons,
                });
                continue;
            }
            accounts.push(EffectiveAccount {
                name: shared.name.clone(),
                password: shared.password.clone(),
                root: shared.root.clone(),
                read_only: shared.read_only,
                mounts: shared.mounts.clone(),
                source: AccountSource::Shared,
            });
        }
    }

    ResolvedAccounts { accounts, warnings }
}

/// Validates `settings` against the current shared users list.
///
/// - `port` must be `1..=65535`.
/// - `smbdPath`, if set, must not contain control characters.
/// - Local users: valid SMB username, case-insensitive uniqueness, non-empty
///   plaintext password (no bcrypt, no control chars), valid absolute exposable
///   root or valid SMB mount names + absolute exposable mount paths.
/// - When `enable` is `true`, requires at least one SMB-compatible effective
///   user (local or compatible shared user when `sharedUsers` is true).
/// - Incompatible shared users are NOT validation errors (they are reported via
///   [`resolve_accounts`] warnings and skipped), unless skipping them leaves
///   zero usable SMB users while `enable == true`.
pub fn validate_settings(
    settings: &Settings,
    shared_users: &[SharedUser],
    check_dirs: bool,
) -> Vec<Problem> {
    let mut problems = Vec::new();

    if settings.port == 0 {
        problems.push(Problem {
            field: "port".to_string(),
            reason: "port must be between 1 and 65535".to_string(),
        });
    }

    if let Some(smbd_path) = &settings.smbd_path
        && smbd_path.chars().any(char::is_control)
    {
        problems.push(Problem {
            field: "smbdPath".to_string(),
            reason: "smbdPath cannot contain control characters".to_string(),
        });
    }
    if let Some(digest) = &settings.smbd_sha256 {
        if digest.len() != 64 || !digest.as_bytes().iter().all(u8::is_ascii_hexdigit) {
            problems.push(Problem {
                field: "smbdSha256".to_string(),
                reason: "smbdSha256 must contain 64 hexadecimal characters".to_string(),
            });
        }
        if !settings
            .smbd_path
            .as_deref()
            .is_some_and(|path| Path::new(path).is_absolute())
        {
            problems.push(Problem {
                field: "smbdPath".to_string(),
                reason: "smbdSha256 requires an explicit absolute smbdPath".to_string(),
            });
        }
    }

    let mut seen_names = HashSet::new();
    for (idx, user) in settings.users.iter().enumerate() {
        let prefix = format!("users[{idx}]");
        if user.name.trim().is_empty() {
            problems.push(Problem {
                field: format!("{prefix}.name"),
                reason: "username cannot be empty".to_string(),
            });
        } else {
            if !valid_name(&user.name) {
                problems.push(Problem {
                    field: format!("{prefix}.name"),
                    reason: format!(
                        "username {:?} is not a valid SMB name (cannot contain {:?}, control chars, or start/end with '.' or whitespace)",
                        user.name,
                        limits::INVALID_NAME_CHARS
                    ),
                });
            }
            if !seen_names.insert(user.name.to_lowercase()) {
                problems.push(Problem {
                    field: format!("{prefix}.name"),
                    reason: format!("duplicate username {:?}", user.name),
                });
            }
        }

        if user.password.is_empty() {
            problems.push(Problem {
                field: format!("{prefix}.password"),
                reason: "password cannot be empty".to_string(),
            });
        } else if is_bcrypt_like(&user.password) {
            problems.push(Problem {
                field: format!("{prefix}.password"),
                reason: "SMB requires a plaintext password for NTLM authentication; bcrypt hashes are not supported"
                    .to_string(),
            });
        } else if user.password.chars().any(char::is_control) {
            problems.push(Problem {
                field: format!("{prefix}.password"),
                reason: "password cannot contain control characters".to_string(),
            });
        }

        if user.mounts.is_empty() {
            if user.root.is_empty() {
                problems.push(Problem {
                    field: format!("{prefix}.root"),
                    reason: "root directory or mounts must be specified".to_string(),
                });
            } else if user.root.chars().any(char::is_control) {
                problems.push(Problem {
                    field: format!("{prefix}.root"),
                    reason: "root directory cannot contain control characters".to_string(),
                });
            } else {
                let path = Path::new(&user.root);
                if !path.is_absolute() {
                    problems.push(Problem {
                        field: format!("{prefix}.root"),
                        reason: "root directory must be an absolute path".to_string(),
                    });
                } else if check_dirs && let Err(err) = is_exposable(path) {
                    problems.push(Problem {
                        field: format!("{prefix}.root"),
                        reason: err.to_string(),
                    });
                }
            }
        } else {
            let mut seen_mounts = HashSet::new();
            for (m_idx, mount) in user.mounts.iter().enumerate() {
                let m_prefix = format!("{prefix}.mounts[{m_idx}]");
                if !valid_name(&mount.name) {
                    problems.push(Problem {
                        field: format!("{m_prefix}.name"),
                        reason: format!(
                            "mount name {:?} is not a valid SMB share name",
                            mount.name
                        ),
                    });
                } else if !seen_mounts.insert(mount.name.to_lowercase()) {
                    problems.push(Problem {
                        field: format!("{m_prefix}.name"),
                        reason: format!("duplicate mount name {:?}", mount.name),
                    });
                }

                let path_str = mount.path.to_string_lossy();
                if path_str.chars().any(char::is_control) {
                    problems.push(Problem {
                        field: format!("{m_prefix}.path"),
                        reason: "mount path cannot contain control characters".to_string(),
                    });
                } else if !mount.path.is_absolute() {
                    problems.push(Problem {
                        field: format!("{m_prefix}.path"),
                        reason: "mount path must be an absolute path".to_string(),
                    });
                } else if check_dirs && let Err(err) = is_exposable(&mount.path) {
                    problems.push(Problem {
                        field: format!("{m_prefix}.path"),
                        reason: err.to_string(),
                    });
                }
            }
        }
    }

    if settings.enable {
        let resolved = resolve_accounts(settings, shared_users, check_dirs);
        if resolved.accounts.is_empty() {
            problems.push(Problem {
                field: "users".to_string(),
                reason:
                    "at least one SMB-compatible local or shared user is required when SMB is enabled"
                        .to_string(),
            });
        }
    }

    problems
}

/// Returns advisory notices for SMB configuration (e.g. non-445 port warning
/// for Windows clients, WP-65 §6 `validate_port_445_note_for_windows`).
pub fn advisory_notes(settings: &Settings) -> Vec<String> {
    let mut notes = Vec::new();
    if settings.port != limits::DEFAULT_PORT {
        notes.push(format!(
            "SMB port is set to {}; Windows SMB clients can only connect to port 445",
            settings.port
        ));
    }
    notes
}

fn is_bcrypt_like(value: &str) -> bool {
    is_bcrypt_hash(value)
        || value.starts_with("$2a$")
        || value.starts_with("$2b$")
        || value.starts_with("$2y$")
}

#[cfg(test)]
mod tests {
    use super::*;
    use fg_files::hash_password;
    use std::path::PathBuf;

    #[test]
    fn valid_name_rules() {
        assert!(valid_name("alice"));
        assert!(valid_name("Media_2026-01"));
        assert!(valid_name("share.name"));
        assert!(valid_name("My Photos"));

        assert!(!valid_name(""));
        assert!(!valid_name(" leading"));
        assert!(!valid_name("trailing "));
        assert!(!valid_name(".hidden"));
        assert!(!valid_name("dot."));
        assert!(!valid_name("."));
        assert!(!valid_name(".."));
        assert!(!valid_name("line\nbreak"));
        assert!(!valid_name("tab\there"));
        assert!(!valid_name("null\0byte"));
        assert!(!valid_name(&"a".repeat(81)));
        assert!(valid_name(&"a".repeat(80)));

        for bad in limits::INVALID_NAME_CHARS.chars() {
            let candidate = format!("foo{bad}bar");
            assert!(
                !valid_name(&candidate),
                "expected {candidate:?} with {bad:?} to be invalid"
            );
        }
    }

    #[test]
    fn validate_requires_user_when_enabled() {
        let mut s = Settings {
            enable: true,
            ..Settings::default()
        };
        let probs = validate_settings(&s, &[], false);
        assert!(probs.iter().any(|p| p.field == "users"));

        // Shared user with only bcrypt hash does not satisfy SMB requirement.
        s.shared_users = true;
        let bcrypt_only = vec![SharedUser {
            name: "bob".to_string(),
            password: hash_password("secret", 4).unwrap(),
            root: "/srv/bob".to_string(),
            ..SharedUser::default()
        }];
        let probs = validate_settings(&s, &bcrypt_only, false);
        assert!(probs.iter().any(|p| p.field == "users"));

        // Plaintext compatible shared user satisfies it.
        let plain_shared = vec![SharedUser {
            name: "bob".to_string(),
            password: "plain-password".to_string(),
            root: "/srv/bob".to_string(),
            ..SharedUser::default()
        }];
        assert!(validate_settings(&s, &plain_shared, false).is_empty());
    }

    #[test]
    fn validate_port_445_note_for_windows() {
        let mut s = Settings::default();
        assert!(advisory_notes(&s).is_empty());

        s.port = 4445;
        let notes = advisory_notes(&s);
        assert_eq!(notes.len(), 1);
        assert!(notes[0].contains("445"));
        assert!(notes[0].contains("Windows"));
    }

    #[test]
    fn bcrypt_only_shared_user_skipped_with_report() {
        let settings = Settings {
            enable: true,
            shared_users: true,
            users: vec![LocalUser {
                name: "local1".to_string(),
                password: "local-pw".to_string(),
                root: "/srv/local1".to_string(),
                ..LocalUser::default()
            }],
            ..Settings::default()
        };
        let shared = vec![
            SharedUser {
                name: "hashed".to_string(),
                password: hash_password("secret", 4).unwrap(),
                root: "/srv/hashed".to_string(),
                ..SharedUser::default()
            },
            SharedUser {
                name: "bad*name".to_string(),
                password: "plain".to_string(),
                root: "/srv/bad".to_string(),
                ..SharedUser::default()
            },
            SharedUser {
                name: "LOCAL1".to_string(),
                password: "shadowed-shared-pw".to_string(),
                root: "/srv/shadowed".to_string(),
                ..SharedUser::default()
            },
            SharedUser {
                name: "good".to_string(),
                password: "good-pw".to_string(),
                root: "/srv/good".to_string(),
                ..SharedUser::default()
            },
        ];

        let resolved = resolve_accounts(&settings, &shared, false);
        assert_eq!(resolved.accounts.len(), 2);
        assert_eq!(resolved.accounts[0].name, "local1");
        assert_eq!(resolved.accounts[0].source, AccountSource::Local);
        assert_eq!(resolved.accounts[0].password, "local-pw");
        assert_eq!(resolved.accounts[1].name, "good");
        assert_eq!(resolved.accounts[1].source, AccountSource::Shared);

        assert_eq!(resolved.warnings.len(), 2);
        assert_eq!(resolved.warnings[0].username, "hashed");
        assert!(
            resolved.warnings[0]
                .reasons
                .iter()
                .any(|r| r.contains("bcrypt"))
        );
        assert_eq!(resolved.warnings[1].username, "bad*name");
    }

    #[test]
    fn mask_and_merge_preserves_plaintext_and_rejects_bcrypt() {
        let existing = Settings {
            enable: true,
            users: vec![LocalUser {
                name: "Alice".to_string(),
                password: "plain-secret".to_string(),
                root: "/srv/alice".to_string(),
                ..LocalUser::default()
            }],
            ..Settings::default()
        };

        let masked = mask_settings(&existing);
        assert_eq!(masked.users[0].password, limits::SECRET_MASK);

        // Saving masked password back preserves plaintext (case-insensitive username lookup).
        let mut submitted = masked.clone();
        submitted.users[0].name = "alice".to_string();
        merge_passwords(&mut submitted, &existing).expect("merge ok");
        assert_eq!(submitted.users[0].password, "plain-secret");

        // Submitting a bcrypt hash is rejected.
        let mut bad = existing.clone();
        bad.users[0].password = hash_password("plain-secret", 4).unwrap();
        let errs = merge_passwords(&mut bad, &existing).unwrap_err();
        assert!(errs.iter().any(|p| p.field == "users[0].password"));
    }

    #[test]
    fn duplicate_usernames_and_mount_names_rejected_case_insensitively() {
        let settings = Settings {
            enable: true,
            users: vec![
                LocalUser {
                    name: "Alice".to_string(),
                    password: "pw1".to_string(),
                    mounts: vec![
                        Mount {
                            name: "Docs".to_string(),
                            path: PathBuf::from("/srv/docs1"),
                            read_only: false,
                        },
                        Mount {
                            name: "docs".to_string(),
                            path: PathBuf::from("/srv/docs2"),
                            read_only: true,
                        },
                    ],
                    ..LocalUser::default()
                },
                LocalUser {
                    name: "alice".to_string(),
                    password: "pw2".to_string(),
                    root: "/srv/alice".to_string(),
                    ..LocalUser::default()
                },
            ],
            ..Settings::default()
        };

        let probs = validate_settings(&settings, &[], false);
        assert!(probs.iter().any(|p| p.field == "users[0].mounts[1].name"));
        assert!(probs.iter().any(|p| p.field == "users[1].name"));
    }
}
