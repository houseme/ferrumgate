//! Shared-user passkeys (WP-25): registration and login through the
//! reserved auth path, resident credentials (discoverable), ES256, one
//! user at most 10 credentials. Credentials live in a runtime store —
//! the durable save rides the settings path, the same pattern as the
//! password overrides.
#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use url::Url;
use webauthn_rs::prelude::{
    AuthenticationResult, CreationChallengeResponse, Passkey, PasskeyAuthentication,
    PasskeyRegistration, PublicKeyCredential, RegisterPublicKeyCredential,
    RequestChallengeResponse, Uuid, Webauthn, WebauthnBuilder,
};

/// Credentials per user (§3.4: 每用户最多 10 个).
pub const MAX_PER_USER: usize = 10;
/// Challenge lifetime.
pub const CHALLENGE_TTL: Duration = Duration::from_secs(2 * 60);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasskeyError {
    /// The user's credentials did not verify (password/code), or the
    /// passkey proof failed.
    Rejected,
    /// No passkey registered for the user.
    NotFound,
    /// The per-user credential cap is reached.
    LimitReached,
    /// The origin/rp configuration is unusable.
    Config(String),
}

impl std::fmt::Display for PasskeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rejected => write!(f, "凭据被拒绝"),
            Self::NotFound => write!(f, "没有已注册的 Passkey"),
            Self::LimitReached => write!(f, "Passkey 数量已达上限"),
            Self::Config(text) => write!(f, "Passkey 配置无效：{text}"),
        }
    }
}

impl std::error::Error for PasskeyError {}

/// One stored credential (serialized Passkey from webauthn-rs, which
/// keeps the public key and the signing counter).
#[derive(Clone)]
struct Stored {
    credential: Passkey,
}

/// The shared-user passkey manager.
pub struct SharedPasskeys {
    webauthn: Webauthn,
    rp_id: String,
    /// user name → live credentials.
    credentials: Mutex<HashMap<String, Vec<Stored>>>,
    registration: Challenges<String, PasskeyRegistration>,
    login: Challenges<String, PasskeyAuthentication>,
}

struct Challenges<K, T>(Mutex<HashMap<K, Vec<Pending<T>>>>);

impl<K: Eq + std::hash::Hash, T> Challenges<K, T> {
    fn new() -> Self {
        Self(Mutex::new(HashMap::new()))
    }
}

struct Pending<T> {
    challenge: String,
    expires: Instant,
    state: T,
}

impl<K: Eq + std::hash::Hash, T> Challenges<K, T> {
    fn insert(&self, key: K, challenge: &[u8], state: T) {
        let mut table = self.0.lock().expect("challenges");
        let entries = table.entry(key).or_default();
        entries.retain(|pending| pending.expires > Instant::now());
        entries.push(Pending {
            challenge: base64_of(challenge),
            expires: Instant::now() + CHALLENGE_TTL,
            state,
        });
    }

    fn take(&self, key: K, challenge: &str) -> Option<T> {
        let mut table = self.0.lock().expect("challenges");
        let entries = table.get_mut(&key)?;
        let index = entries.iter().position(|pending| {
            pending.challenge == challenge && pending.expires > Instant::now()
        })?;
        Some(entries.remove(index).state)
    }
}

fn base64_of(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

impl SharedPasskeys {
    /// Builds the manager for an HTTPS (or localhost HTTP) origin; the
    /// rp_id is the origin's domain (the SSO domain when the site lives
    /// under one, otherwise the site domain).
    pub fn new(origin: &Url) -> Result<Self> {
        let rp_id = origin.domain().context("Passkey origin 必须使用域名")?;
        anyhow::ensure!(
            (origin.scheme() == "https" || (origin.scheme() == "http" && rp_id == "localhost"))
                && origin.path() == "/"
                && origin.query().is_none()
                && origin.fragment().is_none(),
            "Passkey origin 必须是 HTTPS 或 localhost 的 HTTP"
        );
        let webauthn = WebauthnBuilder::new(rp_id, origin)?
            .rp_name("FerrumGate")
            .timeout(CHALLENGE_TTL)
            .build()?;
        Ok(Self {
            webauthn,
            rp_id: rp_id.to_owned(),
            credentials: Mutex::new(HashMap::new()),
            registration: Challenges::new(),
            login: Challenges::new(),
        })
    }

    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    /// Starts credential registration for a user whose password (and
    /// TOTP when enabled) verified; the existing credentials are
    /// excluded so re-registering picks a fresh authenticator.
    pub fn begin_registration(
        &self,
        user: &str,
        _existing: &[(String, Vec<u8>)],
    ) -> Result<CreationChallengeResponse, PasskeyError> {
        let table = self.credentials.lock().expect("passkey store");
        let owned = table.get(user);
        if owned.is_some_and(|creds| creds.len() >= MAX_PER_USER) {
            return Err(PasskeyError::LimitReached);
        }
        let excluded: Vec<_> = owned
            .map(|creds| {
                creds
                    .iter()
                    .map(|stored| stored.credential.cred_id().clone())
                    .collect()
            })
            .unwrap_or_default();
        // The user handle must be stable across registrations; the name
        // doubles as it (the store keys credentials by name).
        let (request, state) = self
            .webauthn
            .start_passkey_registration(
                stable_user_uuid(user),
                user,
                user,
                (!excluded.is_empty()).then_some(excluded),
            )
            .map_err(|_| PasskeyError::Rejected)?;
        self.registration.insert(
            user.to_owned(),
            request.public_key.challenge.as_slice(),
            state,
        );
        Ok(request)
    }

    /// Finishes registration: the proof verifies and the credential
    /// joins the user's store.
    pub fn finish_registration(
        &self,
        user: &str,
        challenge: &str,
        proof: &RegisterPublicKeyCredential,
    ) -> Result<(), PasskeyError> {
        let state = self
            .registration
            .take(user.to_owned(), challenge)
            .ok_or(PasskeyError::Rejected)?;
        let credential = self
            .webauthn
            .finish_passkey_registration(proof, &state)
            .map_err(|_| PasskeyError::Rejected)?;
        let mut table = self.credentials.lock().expect("passkey store");
        let creds = table.entry(user.to_owned()).or_default();
        if creds.len() >= MAX_PER_USER {
            return Err(PasskeyError::LimitReached);
        }
        creds.push(Stored { credential });
        Ok(())
    }

    /// Starts login: the user's stored credentials are the allow set for
    /// the assertion.
    pub fn begin_login(&self, user: &str) -> Result<RequestChallengeResponse, PasskeyError> {
        let table = self.credentials.lock().expect("passkey store");
        let creds = table.get(user).ok_or(PasskeyError::NotFound)?;
        if creds.is_empty() {
            return Err(PasskeyError::NotFound);
        }
        let keys: Vec<Passkey> = creds
            .iter()
            .map(|stored| stored.credential.clone())
            .collect();
        let (request, state) = self
            .webauthn
            .start_passkey_authentication(&keys)
            .map_err(|_| PasskeyError::Rejected)?;
        let challenge = base64_of(request.public_key.challenge.as_slice());
        self.login.0.lock().expect("login challenges").insert(
            user.to_owned(),
            vec![Pending {
                challenge: challenge.clone(),
                expires: Instant::now() + CHALLENGE_TTL,
                state,
            }],
        );
        drop(table);
        // Reuse the challenge field for the take(); the state carries the
        // user so the finish cannot cross users.
        let _ = challenge;
        Ok(request)
    }

    /// Finishes login: the proof verifies against one of the user's
    /// stored credentials (counter checked); returns the user name for
    /// session issuance.
    pub fn finish_login(
        &self,
        user: &str,
        challenge: &str,
        proof: &PublicKeyCredential,
    ) -> Result<String, PasskeyError> {
        let state = self
            .login
            .take(user.to_owned(), challenge)
            .ok_or(PasskeyError::Rejected)?;
        let proof = self
            .webauthn
            .finish_passkey_authentication(proof, &state)
            .map_err(|_| PasskeyError::Rejected)?;
        let mut table = self.credentials.lock().expect("passkey store");
        let creds = table.get_mut(user).ok_or(PasskeyError::NotFound)?;
        let Some(record) = creds
            .iter_mut()
            .find(|stored| stored.credential.cred_id() == proof.cred_id())
        else {
            return Err(PasskeyError::NotFound);
        };
        // The webauthn wrapper tracks the counter and backup state —
        // needs_update() catches a cloned authenticator moving backwards.
        let _ = record.credential.update_credential(&proof);
        Ok(user.to_owned())
    }

    /// Removes one credential after the password verified.
    pub fn remove(&self, user: &str, credential_id: &[u8]) -> bool {
        let mut table = self.credentials.lock().expect("passkey store");
        let Some(creds) = table.get_mut(user) else {
            return false;
        };
        let before = creds.len();
        creds.retain(|stored| stored.credential.cred_id().as_slice() != credential_id);
        before != creds.len()
    }

    /// The serialized credentials of a user for durable persistence
    /// (ssl.json's authUsers passkeys array).
    pub fn export(&self, user: &str) -> Vec<serde_json::Value> {
        let table = self.credentials.lock().expect("passkey store");
        table
            .get(user)
            .map(|creds| {
                creds
                    .iter()
                    .filter_map(|stored| serde_json::to_value(&stored.credential).ok())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Restores persisted credentials (startup or settings save path).
    pub fn import(&self, user: &str, values: &[serde_json::Value]) {
        let mut table = self.credentials.lock().expect("passkey store");
        let creds = table.entry(user.to_owned()).or_default();
        for value in values {
            if let Ok(credential) = serde_json::from_value::<Passkey>(value.clone())
                && creds
                    .iter()
                    .all(|stored| stored.credential.cred_id() != credential.cred_id())
            {
                creds.push(Stored { credential });
            }
        }
    }

    /// Drops every credential of a user (password or TOTP changed by an
    /// administrator).
    pub fn remove_all(&self, user: &str) -> usize {
        let mut table = self.credentials.lock().expect("passkey store");
        let Some(creds) = table.get_mut(user) else {
            return 0;
        };
        std::mem::take(creds).len()
    }
}

/// A stable user handle derived from the name (SHA-256 prefix); the
/// webauthn user handle must be stable across registrations.
fn stable_user_uuid(user: &str) -> Uuid {
    use aws_lc_rs::digest;
    let digest = digest::digest(&digest::SHA256, user.as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest.as_ref()[..16]);
    Uuid::from_slice(&bytes).expect("16 bytes")
}
