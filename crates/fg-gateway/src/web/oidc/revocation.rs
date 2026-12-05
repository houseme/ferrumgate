//! In-memory state and immediate revocation index for OIDC authorization codes,
//! refresh tokens, and access tokens (WP-56).
//!
//! Revocation triggers (password/TOTP change, username rename, user deletion,
//! allow-list or group removal, client deletion) immediately invalidate:
//! - unredeemed authorization codes,
//! - active refresh tokens, and
//! - already-issued access tokens (checked on every `/userinfo` call).

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::web::auth::shared::{AuthUser, cred_fingerprint};

use super::jwt::Claims;
use super::model::{CODE_TTL_SECS, OidcClient, REFRESH_TOKEN_TTL_SECS, random_token};

const MAX_LIVE_ENTRIES: usize = 4096;

/// Stored authorization code (single-use, 2-minute TTL).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthCode {
    pub code: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub user_id: String,
    pub username: String,
    pub cred_fingerprint: String,
    pub groups: Vec<String>,
    pub scopes: Vec<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub auth_time: i64,
    pub issued_at: i64,
    pub expires_at: i64,
    pub seq: u64,
}

/// Parameters for issuing a new authorization code.
#[derive(Clone, Debug)]
pub struct NewAuthCode {
    pub client_id: String,
    pub redirect_uri: String,
    pub user_id: String,
    pub username: String,
    pub cred_fingerprint: String,
    pub groups: Vec<String>,
    pub scopes: Vec<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub auth_time: i64,
}

/// Stored refresh token (30-day fixed TTL from initial issuance).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefreshToken {
    pub token: String,
    pub client_id: String,
    pub user_id: String,
    pub username: String,
    pub cred_fingerprint: String,
    pub groups: Vec<String>,
    pub scopes: Vec<String>,
    pub auth_time: i64,
    pub issued_at: i64,
    pub expires_at: i64,
    pub seq: u64,
}

/// Parameters for issuing a new refresh token.
#[derive(Clone, Debug)]
pub struct NewRefreshToken {
    pub client_id: String,
    pub user_id: String,
    pub username: String,
    pub cred_fingerprint: String,
    pub groups: Vec<String>,
    pub scopes: Vec<String>,
    pub auth_time: i64,
}

/// Tracked access token metadata indexed by `jti`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessTokenRecord {
    pub jti: String,
    pub client_id: String,
    pub user_id: String,
    pub username: String,
    pub cred_fingerprint: String,
    pub groups: Vec<String>,
    pub issued_at: i64,
    pub expires_at: i64,
    pub seq: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RevokeMark {
    at_secs: i64,
    seq: u64,
}

#[derive(Default)]
struct RevocationInner {
    next_seq: u64,
    last_capacity_sweep: Option<i64>,
    codes: HashMap<String, AuthCode>,
    refresh_tokens: HashMap<String, RefreshToken>,
    access_tokens: HashMap<String, AccessTokenRecord>,
    revoked_users: HashMap<String, RevokeMark>,
    revoked_clients: HashMap<String, RevokeMark>,
    revoked_user_client: HashMap<(String, String), RevokeMark>,
    revoked_group_client: HashMap<(String, String), RevokeMark>,
}

impl RevocationInner {
    fn active_refresh_token(&self, token: &str, now: i64) -> Option<&RefreshToken> {
        self.refresh_tokens.get(token).filter(|entry| {
            entry.expires_at > now
                && !self.is_revoked_by_seq(
                    &entry.user_id,
                    &entry.client_id,
                    &entry.groups,
                    entry.seq,
                )
        })
    }

    fn sweep(&mut self, now: i64) {
        self.codes.retain(|_, entry| entry.expires_at > now);
        self.refresh_tokens
            .retain(|_, entry| entry.expires_at > now);
        self.access_tokens.retain(|_, entry| entry.expires_at > now);
    }

    fn sweep_at_capacity(&mut self, now: i64) {
        if self.last_capacity_sweep != Some(now) {
            self.sweep(now);
            self.last_capacity_sweep = Some(now);
        }
    }

    fn bump_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.saturating_add(1);
        self.next_seq
    }

    fn is_revoked_by_seq(
        &self,
        user_id: &str,
        client_id: &str,
        groups: &[String],
        seq: u64,
    ) -> bool {
        if self
            .revoked_users
            .get(user_id)
            .is_some_and(|mark| mark.seq > seq)
        {
            return true;
        }
        if self
            .revoked_clients
            .get(client_id)
            .is_some_and(|mark| mark.seq > seq)
        {
            return true;
        }
        if self
            .revoked_user_client
            .get(&(user_id.to_owned(), client_id.to_owned()))
            .is_some_and(|mark| mark.seq > seq)
        {
            return true;
        }
        groups.iter().any(|g| {
            self.revoked_group_client
                .get(&(g.clone(), client_id.to_owned()))
                .is_some_and(|mark| mark.seq > seq)
        })
    }

    fn is_revoked_by_iat(&self, claims: &Claims) -> bool {
        let client_id = claims.client_id();
        if self
            .revoked_users
            .get(&claims.sub)
            .is_some_and(|mark| claims.iat <= mark.at_secs)
        {
            return true;
        }
        if !client_id.is_empty()
            && self
                .revoked_clients
                .get(client_id)
                .is_some_and(|mark| claims.iat <= mark.at_secs)
        {
            return true;
        }
        if !client_id.is_empty()
            && self
                .revoked_user_client
                .get(&(claims.sub.clone(), client_id.to_owned()))
                .is_some_and(|mark| claims.iat <= mark.at_secs)
        {
            return true;
        }
        if !client_id.is_empty()
            && let Some(groups) = claims.groups.as_ref()
            && groups.iter().any(|g| {
                self.revoked_group_client
                    .get(&(g.clone(), client_id.to_owned()))
                    .is_some_and(|mark| claims.iat <= mark.at_secs)
            })
        {
            return true;
        }
        false
    }
}

/// Thread-safe OIDC token store and immediate revocation index.
#[derive(Default)]
pub struct Revocation {
    inner: Mutex<RevocationInner>,
}

impl Revocation {
    pub fn new() -> Self {
        Self::default()
    }

    /// Issues a single-use authorization code valid for [`CODE_TTL_SECS`] (2 minutes).
    pub fn issue_code(&self, params: NewAuthCode, now_secs: i64) -> Option<AuthCode> {
        let mut guard = self.lock();
        if guard.codes.len() >= MAX_LIVE_ENTRIES {
            guard.sweep_at_capacity(now_secs);
            if guard.codes.len() >= MAX_LIVE_ENTRIES {
                return None;
            }
        }
        let seq = guard.bump_seq();
        let code = random_token();
        let record = AuthCode {
            code: code.clone(),
            client_id: params.client_id,
            redirect_uri: params.redirect_uri,
            user_id: params.user_id,
            username: params.username,
            cred_fingerprint: params.cred_fingerprint,
            groups: params.groups,
            scopes: params.scopes,
            nonce: params.nonce,
            code_challenge: params.code_challenge,
            code_challenge_method: params.code_challenge_method,
            auth_time: params.auth_time,
            issued_at: now_secs,
            expires_at: now_secs.saturating_add(CODE_TTL_SECS as i64),
            seq,
        };
        guard.codes.insert(code, record.clone());
        Some(record)
    }

    /// Atomically consumes an authorization code (single-use).
    /// Returns `None` if unknown, already consumed, expired, or revoked.
    pub fn consume_code(&self, code: &str, now_secs: i64) -> Option<AuthCode> {
        let mut guard = self.lock();
        let record = guard.codes.remove(code)?;
        if record.expires_at <= now_secs {
            return None;
        }
        if guard.is_revoked_by_seq(
            &record.user_id,
            &record.client_id,
            &record.groups,
            record.seq,
        ) {
            return None;
        }
        Some(record)
    }

    /// Issues a refresh token with a fixed [`REFRESH_TOKEN_TTL_SECS`] lifetime from issuance.
    pub fn issue_refresh_token(
        &self,
        params: NewRefreshToken,
        now_secs: i64,
    ) -> Option<RefreshToken> {
        let mut guard = self.lock();
        if guard.refresh_tokens.len() >= MAX_LIVE_ENTRIES {
            guard.sweep_at_capacity(now_secs);
            if guard.refresh_tokens.len() >= MAX_LIVE_ENTRIES {
                return None;
            }
        }
        let seq = guard.bump_seq();
        let token = random_token();
        let record = RefreshToken {
            token: token.clone(),
            client_id: params.client_id,
            user_id: params.user_id,
            username: params.username,
            cred_fingerprint: params.cred_fingerprint,
            groups: params.groups,
            scopes: params.scopes,
            auth_time: params.auth_time,
            issued_at: now_secs,
            expires_at: now_secs.saturating_add(REFRESH_TOKEN_TTL_SECS as i64),
            seq,
        };
        guard.refresh_tokens.insert(token, record.clone());
        Some(record)
    }

    pub(crate) fn discard_refresh_token(&self, token: &str) {
        self.lock().refresh_tokens.remove(token);
    }

    /// Invalidates only a refresh token issued to the authenticated client.
    pub(super) fn revoke_refresh_token(&self, client_id: &str, token: &str) {
        let mut guard = self.lock();
        if guard
            .refresh_tokens
            .get(token)
            .is_some_and(|record| record.client_id == client_id)
        {
            guard.refresh_tokens.remove(token);
        }
    }

    /// Looks up a refresh token without rotating it or sliding its expiry.
    /// Returns `None` if unknown, expired, or revoked.
    pub fn lookup_refresh_token(&self, token: &str, now_secs: i64) -> Option<RefreshToken> {
        let mut guard = self.lock();
        let active = guard.active_refresh_token(token, now_secs).cloned();
        if active.is_none() {
            guard.refresh_tokens.remove(token);
        }
        active
    }

    /// Atomically replaces a validated token after a successful exchange. Its original
    /// authorization grant and expiry carry over to the replacement.
    pub(super) fn rotate_refresh_token(
        &self,
        original: &RefreshToken,
        now_secs: i64,
    ) -> Option<String> {
        let mut guard = self.lock();
        if guard.active_refresh_token(&original.token, now_secs) != Some(original) {
            return None;
        }
        let replacement = random_token();
        if guard.refresh_tokens.contains_key(&replacement) {
            return None;
        }
        let mut record = guard.refresh_tokens.remove(&original.token)?;
        record.token.clone_from(&replacement);
        guard.refresh_tokens.insert(replacement.clone(), record);
        Some(replacement)
    }

    /// Registers a newly issued access token (returns its generated `jti`).
    #[allow(clippy::too_many_arguments)]
    pub fn register_access_token(
        &self,
        client_id: &str,
        user_id: &str,
        username: &str,
        cred_fingerprint: &str,
        groups: Vec<String>,
        issued_at: i64,
        expires_at: i64,
    ) -> Option<String> {
        let mut guard = self.lock();
        if guard.access_tokens.len() >= MAX_LIVE_ENTRIES {
            guard.sweep_at_capacity(issued_at);
            if guard.access_tokens.len() >= MAX_LIVE_ENTRIES {
                return None;
            }
        }
        let seq = guard.bump_seq();
        let jti = random_token();
        let record = AccessTokenRecord {
            jti: jti.clone(),
            client_id: client_id.to_owned(),
            user_id: user_id.to_owned(),
            username: username.to_owned(),
            cred_fingerprint: cred_fingerprint.to_owned(),
            groups,
            issued_at,
            expires_at,
            seq,
        };
        guard.access_tokens.insert(jti.clone(), record);
        Some(jti)
    }

    /// Looks up a tracked access token record by `jti`.
    pub fn access_token_record(&self, jti: &str) -> Option<AccessTokenRecord> {
        self.lock().access_tokens.get(jti).cloned()
    }

    pub(super) fn discard_access_token(&self, jti: &str) {
        self.lock().access_tokens.remove(jti);
    }

    /// Removes the live issuance record for these verified access-token claims.
    pub(super) fn revoke_access_token(&self, claims: &Claims) {
        let Some(jti) = claims.jti.as_deref() else {
            return;
        };
        let mut guard = self.lock();
        if guard.access_tokens.get(jti).is_some_and(|record| {
            record.client_id == claims.client_id()
                && record.user_id == claims.sub
                && record.issued_at == claims.iat
                && record.expires_at == claims.exp
        }) {
            guard.access_tokens.remove(jti);
        }
    }

    /// Revokes all authorization codes, refresh tokens, and access tokens for
    /// `user_id` (password/TOTP change, username rename, or user deletion).
    pub fn revoke_user(&self, user_id: &str) {
        self.revoke_user_at(user_id, unix_now());
    }

    /// Like [`Self::revoke_user`] at an explicit timestamp.
    pub fn revoke_user_at(&self, user_id: &str, now_secs: i64) {
        let mut guard = self.lock();
        let seq = guard.bump_seq();
        guard.revoked_users.insert(
            user_id.to_owned(),
            RevokeMark {
                at_secs: now_secs,
                seq,
            },
        );
        guard.codes.retain(|_, c| c.user_id != user_id);
        guard.refresh_tokens.retain(|_, r| r.user_id != user_id);
    }

    /// Revokes all tokens/codes for `user_id` on a specific `client_id`
    /// (e.g. removed from `client.allow`).
    pub fn revoke_user_from_client(&self, user_id: &str, client_id: &str) {
        self.revoke_user_from_client_at(user_id, client_id, unix_now());
    }

    /// Like [`Self::revoke_user_from_client`] at an explicit timestamp.
    pub fn revoke_user_from_client_at(&self, user_id: &str, client_id: &str, now_secs: i64) {
        let mut guard = self.lock();
        let seq = guard.bump_seq();
        guard.revoked_user_client.insert(
            (user_id.to_owned(), client_id.to_owned()),
            RevokeMark {
                at_secs: now_secs,
                seq,
            },
        );
        guard
            .codes
            .retain(|_, c| !(c.user_id == user_id && c.client_id == client_id));
        guard
            .refresh_tokens
            .retain(|_, r| !(r.user_id == user_id && r.client_id == client_id));
    }

    /// Revokes all tokens/codes granted through `group` on a specific `client_id`.
    pub fn revoke_group_from_client(&self, group: &str, client_id: &str) {
        self.revoke_group_from_client_at(group, client_id, unix_now());
    }

    /// Like [`Self::revoke_group_from_client`] at an explicit timestamp.
    pub fn revoke_group_from_client_at(&self, group: &str, client_id: &str, now_secs: i64) {
        let mut guard = self.lock();
        let seq = guard.bump_seq();
        guard.revoked_group_client.insert(
            (group.to_owned(), client_id.to_owned()),
            RevokeMark {
                at_secs: now_secs,
                seq,
            },
        );
        guard
            .codes
            .retain(|_, c| !(c.client_id == client_id && c.groups.iter().any(|g| g == group)));
        guard
            .refresh_tokens
            .retain(|_, r| !(r.client_id == client_id && r.groups.iter().any(|g| g == group)));
    }

    /// Revokes all tokens/codes issued for a deleted `client_id`.
    pub fn revoke_client(&self, client_id: &str) {
        self.revoke_client_at(client_id, unix_now());
    }

    /// Like [`Self::revoke_client`] at an explicit timestamp.
    pub fn revoke_client_at(&self, client_id: &str, now_secs: i64) {
        let mut guard = self.lock();
        let seq = guard.bump_seq();
        guard.revoked_clients.insert(
            client_id.to_owned(),
            RevokeMark {
                at_secs: now_secs,
                seq,
            },
        );
        guard.codes.retain(|_, c| c.client_id != client_id);
        guard.refresh_tokens.retain(|_, r| r.client_id != client_id);
    }

    /// Checks whether an access token's verified JWT [`Claims`] are still valid
    /// (not individually revoked or revoked by user, client, user+client, or group+client).
    pub fn is_access_token_valid(&self, claims: &Claims) -> bool {
        let guard = self.lock();
        if let Some(jti) = claims.jti.as_deref() {
            return guard.access_tokens.get(jti).is_some_and(|record| {
                !guard.is_revoked_by_seq(
                    &record.user_id,
                    &record.client_id,
                    &record.groups,
                    record.seq,
                )
            });
        }
        !guard.is_revoked_by_iat(claims)
    }

    /// Reconciles configuration changes between `(old_users, old_clients)` and
    /// `(new_users, new_clients)`, triggering immediate revocation for:
    /// - user deletion, rename, password change, or TOTP change;
    /// - client deletion;
    /// - user losing access via `client.allow` or group membership changes.
    pub fn sync_config_diff(
        &self,
        old_users: &[AuthUser],
        new_users: &[AuthUser],
        old_clients: &[OidcClient],
        new_clients: &[OidcClient],
        auth_secret: &[u8],
        now_secs: i64,
    ) {
        let new_user_map: HashMap<&str, &AuthUser> =
            new_users.iter().map(|u| (u.id.as_str(), u)).collect();
        let new_client_map: HashMap<&str, &OidcClient> =
            new_clients.iter().map(|c| (c.id.as_str(), c)).collect();

        // 1. User deletions, renames, password or TOTP changes.
        for old_user in old_users {
            match new_user_map.get(old_user.id.as_str()) {
                None => self.revoke_user_at(&old_user.id, now_secs),
                Some(new_user) => {
                    let renamed = old_user.name != new_user.name;
                    let creds_changed = cred_fingerprint(auth_secret, old_user)
                        != cred_fingerprint(auth_secret, new_user);
                    if renamed || creds_changed {
                        self.revoke_user_at(&old_user.id, now_secs);
                    }
                }
            }
        }

        // 2. Client deletions and allow-list / group removals.
        for old_client in old_clients {
            match new_client_map.get(old_client.id.as_str()) {
                None => self.revoke_client_at(&old_client.id, now_secs),
                Some(new_client) => {
                    // Any group explicitly removed from `allow`.
                    let new_groups: HashSet<&str> = new_client
                        .allow
                        .iter()
                        .filter_map(|e| e.strip_prefix("group:"))
                        .collect();
                    for old_group in old_client
                        .allow
                        .iter()
                        .filter_map(|e| e.strip_prefix("group:"))
                    {
                        if !new_client.allow.is_empty() && !new_groups.contains(old_group) {
                            self.revoke_group_from_client_at(old_group, &old_client.id, now_secs);
                        }
                    }

                    // Any existing user who was previously allowed but is no longer allowed
                    // (including users removed from a group).
                    for old_user in old_users {
                        if let Some(new_user) = new_user_map.get(old_user.id.as_str())
                            && old_client.allows_user(old_user)
                            && !new_client.allows_user(new_user)
                        {
                            self.revoke_user_from_client_at(&old_user.id, &old_client.id, now_secs);
                        }
                    }
                }
            }
        }
    }

    /// Sweeps expired codes, refresh tokens, and access token records.
    pub fn gc(&self, now_secs: i64) {
        self.lock().sweep(now_secs);
    }

    fn lock(&self) -> MutexGuard<'_, RevocationInner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_admission_is_bounded_and_reclaims_expiry() {
        let rev = Revocation::new();
        let register =
            |at| rev.register_access_token("app", "user", "alice", "fp", vec![], at, at + 1);
        for _ in 0..MAX_LIVE_ENTRIES {
            assert!(register(100).is_some());
        }
        assert!(register(100).is_none());
        assert!(register(101).is_some());
    }

    #[test]
    fn refresh_replacement_keeps_initial_expiry_and_authorization() {
        let rev = Revocation::new();
        let original = rev
            .issue_refresh_token(
                NewRefreshToken {
                    client_id: "app".to_owned(),
                    user_id: "u1".to_owned(),
                    username: "alice".to_owned(),
                    cred_fingerprint: "fp1".to_owned(),
                    groups: vec!["devs".to_owned()],
                    scopes: vec!["openid".to_owned(), "offline_access".to_owned()],
                    auth_time: 90,
                },
                100,
            )
            .unwrap();
        let just_before_expiry = original.expires_at - 1;
        let replacement = rev
            .rotate_refresh_token(&original, just_before_expiry)
            .unwrap();
        assert_ne!(replacement, original.token);
        assert!(
            rev.rotate_refresh_token(&original, just_before_expiry)
                .is_none()
        );
        let mut record = rev
            .lookup_refresh_token(&replacement, just_before_expiry)
            .unwrap();
        assert_eq!(record.token, replacement);
        record.token.clone_from(&original.token);
        assert_eq!(record, original);
        assert!(
            rev.lookup_refresh_token(&replacement, original.expires_at)
                .is_none()
        );
    }

    #[test]
    fn code_single_use_and_ttl() {
        let rev = Revocation::new();
        let now = 1_700_000_000;
        let code = rev
            .issue_code(
                NewAuthCode {
                    client_id: "app".to_owned(),
                    redirect_uri: "https://app.example.com/cb".to_owned(),
                    user_id: "u1".to_owned(),
                    username: "alice".to_owned(),
                    cred_fingerprint: "fp1".to_owned(),
                    groups: vec!["devs".to_owned()],
                    scopes: vec!["openid".to_owned()],
                    nonce: None,
                    code_challenge: None,
                    code_challenge_method: None,
                    auth_time: now,
                },
                now,
            )
            .unwrap();

        // Consumed once successfully.
        assert!(rev.consume_code(&code.code, now + 60).is_some());
        // Replay fails.
        assert!(rev.consume_code(&code.code, now + 61).is_none());

        // Expiry at 2 minutes (120s).
        let code2 = rev
            .issue_code(
                NewAuthCode {
                    client_id: "app".to_owned(),
                    redirect_uri: "https://app.example.com/cb".to_owned(),
                    user_id: "u1".to_owned(),
                    username: "alice".to_owned(),
                    cred_fingerprint: "fp1".to_owned(),
                    groups: vec![],
                    scopes: vec!["openid".to_owned()],
                    nonce: None,
                    code_challenge: None,
                    code_challenge_method: None,
                    auth_time: now,
                },
                now,
            )
            .unwrap();
        assert!(
            rev.consume_code(&code2.code, now + CODE_TTL_SECS as i64)
                .is_none()
        );
    }

    #[test]
    fn same_second_revocation_and_reissue() {
        let rev = Revocation::new();
        let now = 1_700_000_000;

        let jti1 = rev
            .register_access_token(
                "app",
                "u1",
                "alice",
                "fp1",
                vec!["devs".to_owned()],
                now,
                now + 3600,
            )
            .unwrap();
        let c1 = Claims {
            sub: "u1".to_owned(),
            aud: "app".to_owned(),
            azp: "app".to_owned(),
            iat: now,
            exp: now + 3600,
            jti: Some(jti1),
            ..Claims::default()
        };
        assert!(rev.is_access_token_valid(&c1));

        // Revoke at the exact same timestamp.
        rev.revoke_user_at("u1", now);
        assert!(!rev.is_access_token_valid(&c1));

        // Re-issuing in the same second yields a higher sequence number -> valid.
        let jti2 = rev
            .register_access_token(
                "app",
                "u1",
                "alice",
                "fp2",
                vec!["devs".to_owned()],
                now,
                now + 3600,
            )
            .unwrap();
        let c2 = Claims {
            sub: "u1".to_owned(),
            aud: "app".to_owned(),
            azp: "app".to_owned(),
            iat: now,
            exp: now + 3600,
            jti: Some(jti2),
            ..Claims::default()
        };
        assert!(rev.is_access_token_valid(&c2));
    }

    #[test]
    fn access_revocation_removes_only_the_matching_issuance_record() {
        let revocation = Revocation::new();
        let now = 1_700_000_000;
        let expires_at = now + 3600;
        let issue = || Claims {
            sub: "u1".to_owned(),
            aud: "app".to_owned(),
            iat: now,
            exp: expires_at,
            jti: revocation.register_access_token(
                "app",
                "u1",
                "alice",
                "fingerprint",
                Vec::new(),
                now,
                expires_at,
            ),
            ..Claims::default()
        };

        let first = issue();
        let second = issue();
        let mut mismatched = first.clone();
        mismatched.sub = "u2".to_owned();
        revocation.revoke_access_token(&mismatched);
        assert!(revocation.is_access_token_valid(&first));

        revocation.revoke_access_token(&first);
        revocation.revoke_access_token(&first);
        assert!(!revocation.is_access_token_valid(&first));
        assert!(
            revocation
                .access_token_record(first.jti.as_deref().unwrap())
                .is_none()
        );
        assert!(revocation.is_access_token_valid(&second));
    }

    #[test]
    fn group_and_client_revocation() {
        let rev = Revocation::new();
        let now = 1_700_000_000;
        let jti = rev
            .register_access_token(
                "app1",
                "u1",
                "alice",
                "fp",
                vec!["ops".to_owned()],
                now,
                now + 3600,
            )
            .unwrap();
        let claims = Claims {
            sub: "u1".to_owned(),
            aud: "app1".to_owned(),
            azp: "app1".to_owned(),
            iat: now,
            exp: now + 3600,
            jti: Some(jti),
            ..Claims::default()
        };
        assert!(rev.is_access_token_valid(&claims));
        rev.revoke_group_from_client_at("ops", "app1", now);
        assert!(!rev.is_access_token_valid(&claims));
    }
}
