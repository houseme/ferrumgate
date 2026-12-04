//! Pure normalization, validation, password merge/hashing, and secret masking
//! for FTP settings (`ftp.json`, WP-64).

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr},
    path::Path,
};

use anyhow::ensure;
use fg_files::{FileUsersStore, hash_password, is_bcrypt_hash, is_exposable, mask_password};
use serde::Serialize;

use crate::model::{LocalUser, Settings, TlsMode, limits};

/// Validation problem identifying the offending field and reason.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Problem {
    pub field: String,
    pub reason: String,
}

/// Normalizes zero-valued defaults in place (e.g. `idleTimeout = 0 -> 900`,
/// `connectionTimeout = 0 -> 30`).
pub fn normalize_settings(settings: &mut Settings) {
    if settings.idle_timeout == 0 {
        settings.idle_timeout = limits::DEFAULT_IDLE_TIMEOUT_SECS;
    }
    if settings.connection_timeout == 0 {
        settings.connection_timeout = limits::DEFAULT_CONNECTION_TIMEOUT_SECS;
    }
}

/// Validates the persisted configuration supported by directory-mode FTP.
pub(crate) fn validate_managed_settings(
    settings: &Settings,
    users: &FileUsersStore,
    has_certificate_source: bool,
) -> anyhow::Result<()> {
    if settings.enable {
        ensure!(
            !settings.tls_mode.requires_tls() || has_certificate_source,
            "FTPS requires the live gateway certificate provider"
        );
        validate_managed_listener(settings)?;
        ensure!(
            !settings.shared_users || !users.is_broken(),
            "invalid shared users configuration for FTP"
        );
    }
    let problems = validate_settings(
        settings,
        users.usable_user_count(),
        has_certificate_source,
        true,
    );
    ensure!(
        problems.is_empty(),
        "invalid FTP configuration fields: {}",
        problems
            .into_iter()
            .map(|problem| problem.field)
            .collect::<Vec<_>>()
            .join(", ")
    );
    ensure!(
        !settings
            .users
            .iter()
            .any(|user| user.password == limits::SECRET_MASK)
            && (!settings.shared_users
                || !users
                    .snapshot()
                    .users
                    .iter()
                    .any(|user| user.password == limits::SECRET_MASK)),
        "FTP configuration contains a masked password instead of a stored credential"
    );
    Ok(())
}

fn concrete_ipv4(address: IpAddr) -> bool {
    matches!(address, IpAddr::V4(ip) if !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast())
}

/// Returns whether the literal can be used as a directory-mode FTP listener address.
pub fn is_managed_listen_address(address: IpAddr) -> bool {
    address.is_loopback() || concrete_ipv4(address)
}

/// Validates topology for a managed listener, including a staged, disabled listener.
///
/// # Errors
/// Rejects unsupported addresses and non-loopback listeners without mandatory TLS
/// or a dedicated bounded passive range.
pub fn validate_managed_listener(settings: &Settings) -> anyhow::Result<()> {
    let listen = settings.listen_ip.unwrap_or(Ipv4Addr::LOCALHOST.into());
    ensure!(
        is_managed_listen_address(listen),
        "FTP listenIp must be loopback or a concrete IPv4 address"
    );

    if listen.is_loopback() {
        ensure!(
            settings.public_host.is_none_or(|address| address == listen),
            "FTP publicHost must match its loopback listener"
        );
        return Ok(());
    }

    ensure!(
        settings.tls_mode.requires_tls(),
        "non-loopback FTP listeners require mandatory FTPS"
    );
    ensure!(
        settings
            .public_host
            .is_none_or(|address| { concrete_ipv4(address) && !address.is_loopback() }),
        "non-loopback FTP publicHost must be a concrete non-loopback IPv4 address"
    );
    let (start, end) = settings
        .passive_range()
        .ok_or_else(|| anyhow::anyhow!("non-loopback FTPS requires a fixed passive port range"))?;
    let port_count = u32::from(end) - u32::from(start) + 1;
    ensure!(
        port_count <= limits::MAX_MANAGED_PASSIVE_PORTS,
        "non-loopback FTPS passive range must contain at most {} ports",
        limits::MAX_MANAGED_PASSIVE_PORTS
    );
    ensure!(
        !(start..=end).contains(&settings.port),
        "FTP control port must be outside the passive port range"
    );
    Ok(())
}

/// Returns a copy of `settings` with all non-empty local user passwords masked
/// as `********`.
pub fn mask_settings(settings: &Settings) -> Settings {
    let mut masked = settings.clone();
    for user in &mut masked.users {
        user.password = mask_password(&user.password);
    }
    masked
}

/// Resolves masked/empty passwords in `submitted` against `existing` and hashes
/// new plaintext passwords with bcrypt.
pub fn merge_and_hash_passwords(
    submitted: &mut Settings,
    existing: &Settings,
    bcrypt_cost: u32,
) -> Result<(), Vec<Problem>> {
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
                user.password = prev.password.clone();
            } else {
                problems.push(Problem {
                    field,
                    reason: "password is required for new user".to_string(),
                });
            }
        } else if user.password.starts_with("$2a$")
            || user.password.starts_with("$2b$")
            || user.password.starts_with("$2y$")
        {
            if !is_bcrypt_hash(&user.password) {
                problems.push(Problem {
                    field,
                    reason: "invalid bcrypt password hash".to_string(),
                });
            }
        } else {
            match hash_password(&user.password, bcrypt_cost) {
                Ok(hashed) => user.password = hashed,
                Err(err) => problems.push(Problem {
                    field,
                    reason: format!("failed to hash password: {err}"),
                }),
            }
        }
    }

    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}

/// Validates a raw `publicHost` string (must be empty or a valid IP address,
/// never a hostname).
pub fn parse_public_host(raw: &str) -> Result<Option<IpAddr>, Problem> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    trimmed.parse::<IpAddr>().map(Some).map_err(|_| Problem {
        field: "publicHost".to_string(),
        reason: format!("publicHost must be a valid IP address, got {raw:?}"),
    })
}

/// Validates a numeric `tlsMode` value (`0`, `1`, or `2`).
pub fn parse_tls_mode(raw: u8) -> Result<TlsMode, Problem> {
    TlsMode::try_from(raw).map_err(|reason| Problem {
        field: "tlsMode".to_string(),
        reason,
    })
}

/// Validates `settings` given the current count of usable shared users and
/// whether a TLS certificate resolver is available.
///
/// - `port` must be `1..=65535`.
/// - `maxConnections` must be between 1 and the listener's hard limit.
/// - `passiveStart` / `passiveEnd` must either both be `0` or satisfy
///   `1 <= passiveStart <= passiveEnd <= 65535`.
/// - When `enable` is `true`, requires at least one local user or usable shared
///   user (when `sharedUsers` is enabled).
/// - When `enable` is `true` and `tlsMode` is `1` (explicit) or `2` (implicit),
///   requires `has_cert_resolver == true`.
/// - When `check_dirs` is `true`, enforces `fg_files::is_exposable` (rejecting
///   protected configuration directories).
pub fn validate_settings(
    settings: &Settings,
    usable_shared_users: usize,
    has_cert_resolver: bool,
    check_dirs: bool,
) -> Vec<Problem> {
    let mut problems = Vec::new();

    if settings.port == 0 {
        problems.push(Problem {
            field: "port".to_string(),
            reason: "port must be between 1 and 65535".to_string(),
        });
    }
    if !(1..=limits::MAX_CONNECTIONS).contains(&settings.max_connections) {
        problems.push(Problem {
            field: "maxConnections".to_string(),
            reason: format!(
                "maxConnections must be between 1 and {}",
                limits::MAX_CONNECTIONS
            ),
        });
    }

    match (settings.passive_start, settings.passive_end) {
        (0, 0) => {}
        (0, _) | (_, 0) => {
            problems.push(Problem {
                field: "passiveStart".to_string(),
                reason: "passiveStart and passiveEnd must both be 0 or both be between 1 and 65535"
                    .to_string(),
            });
        }
        (start, end) if start > end => {
            problems.push(Problem {
                field: "passiveStart".to_string(),
                reason: format!("passiveStart ({start}) must be <= passiveEnd ({end})"),
            });
        }
        _ => {}
    }

    if settings.enable {
        let has_local = !settings.users.is_empty();
        let has_shared = settings.shared_users && usable_shared_users > 0;
        if !has_local && !has_shared {
            problems.push(Problem {
                field: "users".to_string(),
                reason: "at least one local or shared user is required when FTP is enabled"
                    .to_string(),
            });
        }

        if settings.tls_mode.requires_tls() && !has_cert_resolver {
            problems.push(Problem {
                field: "tlsMode".to_string(),
                reason: "TLS certificate provider is required for explicit or implicit FTPS"
                    .to_string(),
            });
        }
    }

    let mut seen_names = HashSet::new();
    for (idx, user) in settings.users.iter().enumerate() {
        let prefix = format!("users[{idx}]");
        let trimmed = user.name.trim();
        if trimmed.is_empty() {
            problems.push(Problem {
                field: format!("{prefix}.name"),
                reason: "username cannot be empty".to_string(),
            });
        } else {
            if trimmed != user.name {
                problems.push(Problem {
                    field: format!("{prefix}.name"),
                    reason: "username cannot have leading or trailing whitespace".to_string(),
                });
            }
            if user.name.contains(':') {
                problems.push(Problem {
                    field: format!("{prefix}.name"),
                    reason: "username cannot contain ':'".to_string(),
                });
            }
            if user.name.chars().any(char::is_control) {
                problems.push(Problem {
                    field: format!("{prefix}.name"),
                    reason: "username cannot contain control characters".to_string(),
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
        } else if (user.password.starts_with("$2a$")
            || user.password.starts_with("$2b$")
            || user.password.starts_with("$2y$"))
            && !is_bcrypt_hash(&user.password)
        {
            problems.push(Problem {
                field: format!("{prefix}.password"),
                reason: "invalid bcrypt password hash".to_string(),
            });
        }

        if user.mounts.is_empty() {
            if user.root.is_empty() {
                problems.push(Problem {
                    field: format!("{prefix}.root"),
                    reason: "root directory or mounts must be specified".to_string(),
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
                if mount.name.is_empty()
                    || mount.name == "."
                    || mount.name == ".."
                    || mount.name.contains('/')
                    || mount.name.contains('\\')
                    || mount.name.chars().any(char::is_control)
                {
                    problems.push(Problem {
                        field: format!("{m_prefix}.name"),
                        reason: "mount name must be non-empty and cannot contain '/'".to_string(),
                    });
                } else if !seen_mounts.insert(mount.name.to_lowercase()) {
                    problems.push(Problem {
                        field: format!("{m_prefix}.name"),
                        reason: format!("duplicate mount name {:?}", mount.name),
                    });
                }
                if !mount.path.is_absolute() {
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

    problems
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_non_loopback_requires_mandatory_ftps_and_bounded_ipv4_passive_topology() {
        let config = |raw| serde_json::from_str::<Settings>(raw).expect("fixture settings");
        let managed = config(
            r#"{"listenIp":"192.0.2.10","publicHost":"198.51.100.10","tlsMode":1,
                 "passiveStart":50000,"passiveEnd":50511}"#,
        );
        assert!(validate_managed_listener(&managed).is_ok());
        for rejected in [
            Settings {
                tls_mode: TlsMode::Optional,
                ..managed.clone()
            },
            Settings {
                listen_ip: Some(Ipv4Addr::UNSPECIFIED.into()),
                ..managed.clone()
            },
            Settings {
                passive_start: 0,
                passive_end: 0,
                ..managed.clone()
            },
            Settings {
                passive_end: 50512,
                ..managed.clone()
            },
            Settings {
                port: 50000,
                ..managed.clone()
            },
            Settings {
                public_host: Some(Ipv4Addr::LOCALHOST.into()),
                ..managed.clone()
            },
            Settings {
                public_host: Some(Ipv4Addr::BROADCAST.into()),
                ..managed.clone()
            },
            Settings {
                public_host: Some("2001:db8::1".parse().unwrap()),
                ..managed.clone()
            },
        ] {
            assert!(
                validate_managed_listener(&rejected).is_err(),
                "{rejected:?}"
            );
        }
        assert!(validate_managed_listener(&Settings::default()).is_ok());
        assert!(
            validate_managed_listener(&config(r#"{"listenIp":"::1","publicHost":"::1"}"#)).is_ok()
        );
        assert!(validate_managed_listener(&config(r#"{"publicHost":"192.0.2.10"}"#)).is_err());
    }

    #[test]
    fn validate_passive_range() {
        let mut s = Settings::default();
        // (0, 0) -> random system port, valid.
        assert!(validate_settings(&s, 0, true, false).is_empty());

        // Only start set -> invalid.
        s.passive_start = 50000;
        s.passive_end = 0;
        assert!(
            validate_settings(&s, 0, true, false)
                .iter()
                .any(|p| p.field == "passiveStart")
        );

        // Only end set -> invalid.
        s.passive_start = 0;
        s.passive_end = 50100;
        assert!(
            validate_settings(&s, 0, true, false)
                .iter()
                .any(|p| p.field == "passiveStart")
        );

        // start > end -> invalid.
        s.passive_start = 50200;
        s.passive_end = 50100;
        assert!(
            validate_settings(&s, 0, true, false)
                .iter()
                .any(|p| p.field == "passiveStart")
        );

        // start == end >= 1 -> valid.
        s.passive_start = 50000;
        s.passive_end = 50000;
        assert!(validate_settings(&s, 0, true, false).is_empty());

        // 1 <= start < end <= 65535 -> valid.
        s.passive_start = 1;
        s.passive_end = 65535;
        assert!(validate_settings(&s, 0, true, false).is_empty());
    }

    #[test]
    fn validate_public_host_is_ip() {
        assert_eq!(parse_public_host("").unwrap(), None);
        assert_eq!(
            parse_public_host("203.0.113.10").unwrap(),
            Some("203.0.113.10".parse().unwrap())
        );
        assert_eq!(
            parse_public_host("2001:db8::1").unwrap(),
            Some("2001:db8::1".parse().unwrap())
        );
        assert!(parse_public_host("ftp.example.com").is_err());

        // JSON deserialization also rejects hostnames.
        let err = serde_json::from_str::<Settings>(r#"{"publicHost":"ftp.example.com"}"#);
        assert!(err.is_err());
        let ok = serde_json::from_str::<Settings>(r#"{"publicHost":"198.51.100.5"}"#).unwrap();
        assert_eq!(ok.public_host, Some("198.51.100.5".parse().unwrap()));
    }

    #[test]
    fn validate_tls_mode() {
        assert_eq!(parse_tls_mode(0).unwrap(), TlsMode::Optional);
        assert_eq!(parse_tls_mode(1).unwrap(), TlsMode::MandatoryExplicit);
        assert_eq!(parse_tls_mode(2).unwrap(), TlsMode::Implicit);
        assert!(parse_tls_mode(3).is_err());

        // JSON roundtrip uses 0 / 1 / 2 and rejects 3.
        assert_eq!(
            serde_json::from_str::<Settings>(r#"{"tlsMode":0}"#)
                .unwrap()
                .tls_mode,
            TlsMode::Optional
        );
        assert_eq!(
            serde_json::from_str::<Settings>(r#"{"tlsMode":1}"#)
                .unwrap()
                .tls_mode,
            TlsMode::MandatoryExplicit
        );
        assert_eq!(
            serde_json::from_str::<Settings>(r#"{"tlsMode":2}"#)
                .unwrap()
                .tls_mode,
            TlsMode::Implicit
        );
        assert!(serde_json::from_str::<Settings>(r#"{"tlsMode":3}"#).is_err());

        // Enabled with tlsMode 1 or 2 requires cert resolver.
        let mut s = Settings {
            enable: true,
            shared_users: true,
            tls_mode: TlsMode::MandatoryExplicit,
            ..Settings::default()
        };
        assert!(
            validate_settings(&s, 1, false, false)
                .iter()
                .any(|p| p.field == "tlsMode")
        );
        assert!(validate_settings(&s, 1, true, false).is_empty());

        s.tls_mode = TlsMode::Implicit;
        assert!(
            validate_settings(&s, 1, false, false)
                .iter()
                .any(|p| p.field == "tlsMode")
        );
        assert!(validate_settings(&s, 1, true, false).is_empty());
    }

    #[test]
    fn validate_enabled_requires_user_and_normalizes_timeouts() {
        let mut s = Settings {
            enable: true,
            idle_timeout: 0,
            connection_timeout: 0,
            ..Settings::default()
        };
        normalize_settings(&mut s);
        assert_eq!(s.idle_timeout, 900);
        assert_eq!(s.connection_timeout, 30);

        let probs = validate_settings(&s, 0, true, false);
        assert!(probs.iter().any(|p| p.field == "users"));

        s.shared_users = true;
        assert!(validate_settings(&s, 1, true, false).is_empty());
    }

    #[test]
    fn mask_and_merge_preserves_existing_hash() {
        let tmp = tempfile::tempdir().unwrap();
        let existing = Settings {
            enable: true,
            users: vec![LocalUser {
                name: "alice".to_string(),
                password: hash_password("secret-1", 4).unwrap(),
                root: tmp.path().to_string_lossy().into_owned(),
                ..LocalUser::default()
            }],
            ..Settings::default()
        };
        let masked = mask_settings(&existing);
        assert_eq!(masked.users[0].password, limits::SECRET_MASK);

        let mut submitted = masked;
        merge_and_hash_passwords(&mut submitted, &existing, 4).unwrap();
        assert_eq!(submitted.users[0].password, existing.users[0].password);
    }
}
