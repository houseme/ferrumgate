//! FTP authentication against local users and `fg_files::FileUsersStore`,
//! with local-user-wins precedence, bcrypt verification on a bounded blocking
//! pool, per-source login throttling (15 min / 10 failures, IPv6 `/64`), and
//! `fileauth.failed` event reporting (5s cooldown).

use std::{net::IpAddr, sync::Arc};

use fg_files::{
    AuthError, DirError, FileUsersStore, MultiRoot, ResolvedAuth, SharedUser,
    authenticate_local_or_shared, verify_password,
};
use tokio::sync::Semaphore;

use crate::model::{LocalUser, Settings, limits};

/// An authenticated FTP user (local or shared).
#[derive(Clone, Debug)]
pub enum AuthenticatedUser {
    Local(LocalUser),
    Shared(SharedUser),
}

impl AuthenticatedUser {
    /// Returns the user's configured display username.
    pub fn name(&self) -> &str {
        match self {
            Self::Local(u) => &u.name,
            Self::Shared(u) => &u.name,
        }
    }

    /// Opens this user's confined virtual filesystem root (`cap-std` confined).
    pub fn open_multi_root(&self) -> Result<MultiRoot, DirError> {
        match self {
            Self::Local(u) => u.open_multi_root(),
            Self::Shared(u) => u.open_multi_root(),
        }
    }
}

/// Authentication failure modes returned to the FTP session state machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FtpAuthError {
    /// Source IP (or IPv6 `/64`) is currently rate-limited after 10 failures.
    Throttled,
    /// Username or password is invalid.
    InvalidCredentials,
    /// Shared users file on disk is corrupted and blocks shared logins.
    StoreBroken(String),
}

/// Authenticator shared by all FTP sessions in a runtime.
pub struct FtpAuth {
    shared_users: Arc<FileUsersStore>,
    auth_sem: Arc<Semaphore>,
}

impl FtpAuth {
    pub fn new(shared_users: Arc<FileUsersStore>) -> Self {
        Self {
            shared_users,
            auth_sem: Arc::new(Semaphore::new(limits::MAX_AUTH_CONCURRENCY)),
        }
    }

    /// Access to the backing shared users store.
    pub fn shared_users(&self) -> &Arc<FileUsersStore> {
        &self.shared_users
    }

    /// Authenticates `username`/`password` from `client_ip` against `settings`.
    ///
    /// Rules (WP-63 & WP-64 §3.3):
    /// 1. Check `fg_files::Throttle` before attempting verification.
    /// 2. If a local user with the same case-insensitive username exists, ONLY
    ///    the local user is checked (never falls back to a shared user).
    /// 3. Otherwise, if `settings.shared_users` is enabled, check
    ///    `FileUsersStore`.
    /// 4. On invalid credentials, record the failure in the throttle and emit
    ///    a rate-limited `fileauth.failed` event (`service = "ftp"`).
    pub async fn authenticate(
        &self,
        username: &str,
        password: &str,
        client_ip: IpAddr,
        settings: &Settings,
    ) -> Result<AuthenticatedUser, FtpAuthError> {
        let throttle = self.shared_users.throttle();
        if !throttle.allows_now(client_ip) {
            return Err(FtpAuthError::Throttled);
        }

        let permit = self
            .auth_sem
            .clone()
            .acquire_owned()
            .await
            .expect("auth semaphore closed");
        if !throttle.allows_now(client_ip) {
            return Err(FtpAuthError::Throttled);
        }

        let lower = username.to_lowercase();
        let local = settings
            .users
            .iter()
            .find(|user| user.name.to_lowercase() == lower)
            .cloned();
        let allow_shared = settings.shared_users;
        let shared = Arc::clone(&self.shared_users);
        let uname = username.to_string();
        let pw = password.to_string();

        let result = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let shared_ref = allow_shared.then_some(shared.as_ref());
            let outcome = authenticate_local_or_shared(
                &uname,
                &pw,
                |_| local,
                |local, candidate| verify_password(candidate, &local.password),
                shared_ref,
            );
            if matches!(&outcome, Err(AuthError::InvalidCredentials)) {
                shared.throttle().record_failure_now(client_ip);
                if !uname.is_empty() && !pw.is_empty() {
                    shared.reporter().report_now("ftp", client_ip, Some(&uname));
                }
            }
            outcome
        })
        .await;

        match result {
            Ok(Ok(ResolvedAuth::Local(u))) => Ok(AuthenticatedUser::Local(u)),
            Ok(Ok(ResolvedAuth::Shared(u))) => Ok(AuthenticatedUser::Shared(u)),
            Ok(Err(AuthError::InvalidCredentials)) => Err(FtpAuthError::InvalidCredentials),
            Ok(Err(AuthError::StoreBroken(msg))) => {
                tracing::warn!(error = %msg, "FTP shared user store is broken");
                Err(FtpAuthError::StoreBroken(msg))
            }
            Err(_) => Err(FtpAuthError::InvalidCredentials),
        }
    }

    pub(crate) async fn open_root(
        &self,
        user: &AuthenticatedUser,
    ) -> Result<Result<MultiRoot, DirError>, tokio::task::JoinError> {
        let permit = self
            .auth_sem
            .clone()
            .acquire_owned()
            .await
            .expect("auth semaphore closed");
        let user = user.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            user.open_multi_root()
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use std::{net::Ipv4Addr, time::SystemTime};

    use fg_config::ConfigStore;
    use fg_files::{FailureReporter, Throttle, hash_password};

    use super::*;

    #[tokio::test]
    async fn auth_local_then_shared_same_name_local_wins() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = ConfigStore::open(&tmp.path().join("cfg")).unwrap();
        let local_dir = tmp.path().join("local");
        let shared_dir = tmp.path().join("shared");
        std::fs::create_dir_all(&local_dir).unwrap();
        std::fs::create_dir_all(&shared_dir).unwrap();

        let shared = FileUsersStore::load_with_options(
            cfg,
            Arc::new(Throttle::new()),
            Arc::new(FailureReporter::new(None)),
            4,
            Arc::new(SystemTime::now),
        )
        .unwrap();

        shared
            .save(vec![
                SharedUser {
                    name: "alice".to_string(),
                    password: "shared-alice-pw".to_string(),
                    root: shared_dir.to_string_lossy().into_owned(),
                    read_only: false,
                    mounts: Vec::new(),
                    remark: String::new(),
                },
                SharedUser {
                    name: "bob".to_string(),
                    password: "shared-bob-pw".to_string(),
                    root: shared_dir.to_string_lossy().into_owned(),
                    read_only: true,
                    mounts: Vec::new(),
                    remark: String::new(),
                },
            ])
            .unwrap();

        let settings = Settings {
            enable: true,
            shared_users: true,
            users: vec![LocalUser {
                name: "Alice".to_string(),
                password: hash_password("local-alice-pw", 4).unwrap(),
                root: local_dir.to_string_lossy().into_owned(),
                ..LocalUser::default()
            }],
            ..Settings::default()
        };

        let auth = FtpAuth::new(shared);
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));

        // Local user matches with local password (case-insensitive username).
        let ok_local = auth
            .authenticate("alice", "local-alice-pw", ip, &settings)
            .await
            .unwrap();
        assert!(matches!(ok_local, AuthenticatedUser::Local(_)));

        // Same username with shared password MUST fail (local wins, no fallback).
        let err_shadowed = auth
            .authenticate("alice", "shared-alice-pw", ip, &settings)
            .await
            .unwrap_err();
        assert_eq!(err_shadowed, FtpAuthError::InvalidCredentials);

        // Distinct shared user succeeds.
        let ok_shared = auth
            .authenticate("bob", "shared-bob-pw", ip, &settings)
            .await
            .unwrap();
        assert!(matches!(ok_shared, AuthenticatedUser::Shared(_)));
    }
}
