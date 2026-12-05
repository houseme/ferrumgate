use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use anyhow::{Result, anyhow, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};
use fg_config::ConfigStore;
use fg_core::settings::Settings as GlobalSettings;
use russh::keys::{Algorithm, PrivateKey, PrivateKeyWithHashAlg};
use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::sync::{Semaphore, watch};

use crate::{
    CONFIG_NAME,
    model::{Auth, AuthKind, ConnKind, Connection, FileConfig, HostKey, Preset, Settings, limits},
    ssh::{SftpAuth, configured_sftp, verify_host_key},
    validate::{
        is_secret_placeholder, normalize_settings, valid_fingerprint, valid_sftp_directory,
    },
};

const MAX_INVENTORY_CONFIG_BYTES: usize = 1024 * 1024;
const MAX_INVENTORY_ENTRIES: usize = 500;
const MAX_HOST_KEY_CHECKS: usize = 4;
const HOST_KEY_CHECK_DEADLINE: Duration = Duration::from_secs(5);
const MAX_INLINE_SFTP_KEY_BYTES: usize = 4 * 1024;

/// Static Web Terminal configuration projections and pinned SSH probe targets.
/// Credentials for explicit SFTP checks are loaded on demand.
#[derive(Clone)]
pub struct WebTerminalInventory {
    pub connections: Vec<ConnectionEntry>,
    pub credentials: Vec<CredentialEntry>,
    pub settings: Settings,
    outbound: Option<watch::Receiver<Arc<GlobalSettings>>>,
    host_key_checks: Arc<Semaphore>,
    store: Arc<ConfigStore>,
    startup_digest: [u8; 32],
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionEntry {
    key: String,
    name: String,
    kind: ConnKind,
    group: String,
    enable: bool,
    host: Option<String>,
    port: Option<u16>,
    auth_kind: AuthKind,
    trusted: bool,
    sftp_directory_configured: bool,
    ssh_prerequisites: SshPrerequisites,
    #[serde(skip)]
    host_key_target: Option<HostKeyTarget>,
}

#[derive(Clone)]
struct HostKeyTarget {
    address: SocketAddr,
    host_key: HostKey,
    timeout: Duration,
}

/// Bounded, redacted outcomes for the production handshake check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostKeyCheckError {
    NotConfigured,
    Restricted,
    Busy,
    TimedOut,
    Mismatch,
    HandshakeFailed,
}

/// Redacted outcomes for a request to a configured SFTP target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SftpCheckError {
    HostKey(HostKeyCheckError),
    ConfigurationChanged,
    ModuleTwoFaRequired,
    AuthenticationFailed,
    SubsystemFailed,
    DirectoryNotConfigured,
    DirectoryUnverified,
    DirectoryListingFailed,
    DirectoryListingLimit,
    InvalidFileName,
    FileNotFound,
    FileUnverified,
}

impl From<HostKeyCheckError> for SftpCheckError {
    fn from(error: HostKeyCheckError) -> Self {
        Self::HostKey(error)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SftpOperation<'a> {
    Initialize,
    CheckDirectory,
    ListDirectory,
    StatFile(&'a str),
}

pub(crate) enum SftpOutcome {
    Verified,
    Directory(Vec<SftpDirectoryEntry>),
    File(SftpFileMetadata),
}

/// Redacted metadata for a regular file in the configured SFTP directory.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct SftpFileMetadata {
    pub name: String,
    pub kind: SftpDirectoryEntryKind,
    pub size: u64,
}

/// The basename and kind of one immediate member of the configured directory.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct SftpDirectoryEntry {
    pub name: String,
    pub kind: SftpDirectoryEntryKind,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum SftpDirectoryEntryKind {
    Directory,
    File,
    Symlink,
    Other,
}

/// The first unmet offline prerequisite for the configured SSH target.
/// Configured means only that the required settings are present.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
enum SshPrerequisites {
    Configured,
    Disabled,
    UnsupportedProtocol,
    InvalidTarget,
    InvalidProxy,
    MissingHostKey,
    InvalidHostKey,
    InvalidPreset,
    MissingUsername,
    IncompleteCredential,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialEntry {
    key: String,
    name: String,
    kind: AuthKind,
}

impl WebTerminalInventory {
    /// Loads an explicit startup inventory and rejects configurations larger
    /// than 1 MiB or collections above 500 entries.
    pub fn configured(store: &Arc<ConfigStore>) -> Result<Option<Self>> {
        let Some(bytes) = store.load_raw(CONFIG_NAME)? else {
            return Ok(None);
        };
        ensure!(
            bytes.len() <= MAX_INVENTORY_CONFIG_BYTES,
            "webterminal.json exceeds the 1 MiB inventory limit"
        );
        let FileConfig {
            mut settings,
            connections,
            credentials,
            security,
            ..
        } = serde_json::from_slice(&bytes).map_err(|error| {
            anyhow!(
                "invalid webterminal.json at line {}, column {}",
                error.line(),
                error.column()
            )
        })?;
        ensure!(
            connections.len() <= MAX_INVENTORY_ENTRIES
                && credentials.len() <= MAX_INVENTORY_ENTRIES,
            "webterminal.json exceeds the 500-entry per-collection inventory limit"
        );
        normalize_settings(&mut settings);
        settings.allow_local_shell = false;
        Ok(Some(Self {
            connections: connections
                .iter()
                .map(|connection| {
                    ConnectionEntry::new(connection, &credentials, security.two_fa_enabled)
                })
                .collect(),
            credentials: credentials
                .iter()
                .map(|preset| CredentialEntry {
                    key: label(&preset.key, limits::NAME_MAX_CHARS),
                    name: label(&preset.name, limits::NAME_MAX_CHARS),
                    kind: preset.kind,
                })
                .collect(),
            settings,
            outbound: None,
            host_key_checks: Arc::new(Semaphore::new(MAX_HOST_KEY_CHECKS)),
            store: Arc::clone(store),
            startup_digest: Sha256::digest(&bytes).into(),
        }))
    }

    /// Attaches the live outbound policy. Missing or closed policy disables checks.
    pub fn with_outbound_policy(mut self, outbound: watch::Receiver<Arc<GlobalSettings>>) -> Self {
        self.outbound = Some(outbound);
        self
    }

    /// Checks the pinned host identity of one configured direct numeric SSH target.
    pub async fn check_host_key(&self, key: &str) -> Result<(), HostKeyCheckError> {
        let target = self.host_key_target(key)?;
        let mut policy = self.outbound.clone().ok_or(HostKeyCheckError::Restricted)?;
        let _permit = self
            .host_key_checks
            .try_acquire()
            .map_err(|_| HostKeyCheckError::Busy)?;
        tokio::select! {
            biased;
            _ = policy.wait_for(outbound_restricted) => Err(HostKeyCheckError::Restricted),
            result = tokio::time::timeout(target.timeout, verify_host_key(target.address, &target.host_key)) => {
                result.map_err(|_| HostKeyCheckError::TimedOut)?
            }
        }
    }

    /// Authenticates a configured password or inline Ed25519 target and initializes SFTP once.
    /// The check shares the handshake limit and cannot retain a remote session.
    pub async fn check_sftp(&self, key: &str) -> Result<(), SftpCheckError> {
        self.run_sftp(key, SftpOperation::Initialize)
            .await
            .map(drop)
    }

    /// Checks the current SFTP metadata for the one configured directory path.
    /// Its result describes only the metadata observed during this request.
    pub async fn check_sftp_directory(&self, key: &str) -> Result<(), SftpCheckError> {
        self.run_sftp(key, SftpOperation::CheckDirectory)
            .await
            .map(drop)
    }

    /// Lists the bounded immediate members of the single configured directory.
    pub async fn list_sftp_directory(
        &self,
        key: &str,
    ) -> Result<Vec<SftpDirectoryEntry>, SftpCheckError> {
        match self.run_sftp(key, SftpOperation::ListDirectory).await? {
            SftpOutcome::Directory(entries) => Ok(entries),
            _ => Err(SftpCheckError::DirectoryListingFailed),
        }
    }

    /// Observes one regular file without opening it or reading its contents.
    pub async fn stat_sftp_file(
        &self,
        key: &str,
        name: &str,
    ) -> Result<SftpFileMetadata, SftpCheckError> {
        if !crate::ssh::valid_sftp_file_name(name) {
            return Err(SftpCheckError::InvalidFileName);
        }
        match self.run_sftp(key, SftpOperation::StatFile(name)).await? {
            SftpOutcome::File(metadata) => Ok(metadata),
            _ => Err(SftpCheckError::FileUnverified),
        }
    }

    async fn run_sftp(
        &self,
        key: &str,
        operation: SftpOperation<'_>,
    ) -> Result<SftpOutcome, SftpCheckError> {
        let target = self.host_key_target(key)?;
        let mut policy = self.outbound.clone().ok_or(HostKeyCheckError::Restricted)?;
        let permit = Arc::clone(&self.host_key_checks)
            .try_acquire_owned()
            .map_err(|_| HostKeyCheckError::Busy)?;
        let store = Arc::clone(&self.store);
        let digest = self.startup_digest;
        let key = key.to_owned();
        let requires_directory = operation != SftpOperation::Initialize;
        let check = async move {
            // Keep the permit in the worker until any blocking config read
            // finishes, even if the request times out or is cancelled.
            let (_permit, (username, auth, directory)) = tokio::task::spawn_blocking(move || {
                let config = sftp_config(&store, &digest, &key, requires_directory)?;
                Ok::<_, SftpCheckError>((permit, config))
            })
            .await
            .map_err(|_| SftpCheckError::ConfigurationChanged)??;
            configured_sftp(
                target.address,
                &target.host_key,
                &username,
                auth,
                directory.as_deref(),
                operation,
            )
            .await
        };
        tokio::select! {
            biased;
            _ = policy.wait_for(outbound_restricted) => Err(HostKeyCheckError::Restricted.into()),
            result = tokio::time::timeout(target.timeout, check) => {
                result.map_err(|_| HostKeyCheckError::TimedOut)?
            }
        }
    }

    fn host_key_target(&self, key: &str) -> Result<&HostKeyTarget, HostKeyCheckError> {
        let mut matching = self.connections.iter().filter(|entry| entry.key == key);
        let target = matching
            .next()
            .and_then(|entry| entry.host_key_target.as_ref())
            .ok_or(HostKeyCheckError::NotConfigured)?;
        if matching.next().is_some() {
            return Err(HostKeyCheckError::NotConfigured);
        }
        Ok(target)
    }
}

fn outbound_restricted(settings: &Arc<GlobalSettings>) -> bool {
    settings.restrict_outbound
        || settings
            .disabled_modules
            .iter()
            .any(|id| id == "webterminal")
}

fn sftp_config(
    store: &ConfigStore,
    digest: &[u8; 32],
    key: &str,
    directory_check: bool,
) -> Result<(String, SftpAuth, Option<String>), SftpCheckError> {
    let bytes = store
        .load_raw(CONFIG_NAME)
        .map_err(|_| SftpCheckError::ConfigurationChanged)?
        .filter(|bytes| bytes.len() <= MAX_INVENTORY_CONFIG_BYTES)
        .ok_or(SftpCheckError::ConfigurationChanged)?;
    if &<[u8; 32]>::from(Sha256::digest(&bytes)) != digest {
        return Err(SftpCheckError::ConfigurationChanged);
    }
    let config: FileConfig =
        serde_json::from_slice(&bytes).map_err(|_| SftpCheckError::ConfigurationChanged)?;
    if config.security.two_fa_enabled {
        return Err(SftpCheckError::ModuleTwoFaRequired);
    }
    let connection = config
        .connections
        .into_iter()
        .find(|connection| connection.key == key)
        .ok_or(HostKeyCheckError::NotConfigured)?;
    let username = sftp_username(&connection)
        .ok_or(HostKeyCheckError::NotConfigured)?
        .to_owned();
    let auth = match connection.auth.kind {
        AuthKind::Password if !is_secret_placeholder(connection.auth.password.trim()) => {
            SftpAuth::Password(connection.auth.password)
        }
        AuthKind::Key => SftpAuth::PublicKey(PrivateKeyWithHashAlg::new(
            Arc::new(inline_sftp_key(&connection.auth).ok_or(HostKeyCheckError::NotConfigured)?),
            None,
        )),
        _ => return Err(HostKeyCheckError::NotConfigured.into()),
    };
    let directory = if directory_check {
        Some(
            connection
                .sftp_directory
                .filter(|path| valid_sftp_directory(path))
                .ok_or(SftpCheckError::DirectoryNotConfigured)?,
        )
    } else {
        None
    };
    Ok((username, auth, directory))
}

fn sftp_username(connection: &Connection) -> Option<&str> {
    let username = connection.username.trim();
    (!username.is_empty()
        && username
            .chars()
            .take(limits::USERNAME_MAX_CHARS + 1)
            .count()
            <= limits::USERNAME_MAX_CHARS
        && !username.chars().any(char::is_control))
    .then_some(username)
}

fn inline_sftp_key(auth: &Auth) -> Option<PrivateKey> {
    if auth.pasted.len() > MAX_INLINE_SFTP_KEY_BYTES || !auth.passphrase.is_empty() {
        return None;
    }
    // This path only parses locally supplied PEM and never reads a key file
    // or runs password-based decryption on the management request path.
    let key = PrivateKey::from_openssh(auth.pasted.trim()).ok()?;
    (!key.is_encrypted() && key.algorithm() == Algorithm::Ed25519).then_some(key)
}

impl ConnectionEntry {
    fn new(connection: &Connection, presets: &[Preset], two_fa_enabled: bool) -> Self {
        let host = connection.host.trim();
        let host_is_address = !host.is_empty()
            && host.len() <= limits::HOST_MAX_CHARS
            && (host.parse::<IpAddr>().is_ok()
                || host.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
                }));
        let key = label(&connection.key, limits::NAME_MAX_CHARS);
        let host_key_target = (key == connection.key)
            .then(|| HostKeyTarget::of(connection))
            .flatten();
        let sftp_directory_configured = !two_fa_enabled
            && host_key_target.is_some()
            && sftp_username(connection).is_some()
            && connection
                .sftp_directory
                .as_deref()
                .is_some_and(valid_sftp_directory)
            && match connection.auth.kind {
                AuthKind::Password => !is_secret_placeholder(connection.auth.password.trim()),
                AuthKind::Key => inline_sftp_key(&connection.auth).is_some(),
                AuthKind::Preset => false,
            };
        Self {
            key,
            name: label(&connection.name, limits::NAME_MAX_CHARS),
            kind: connection.kind,
            group: label(&connection.group, limits::GROUP_MAX_CHARS),
            enable: connection.enable,
            host: (connection.uses_host() && host_is_address).then(|| host.to_owned()),
            port: connection.effective_port(),
            auth_kind: connection.auth.kind,
            trusted: connection.kind == ConnKind::Ssh
                && connection
                    .host_key
                    .as_ref()
                    .is_some_and(|key| valid_fingerprint(&key.fingerprint)),
            ssh_prerequisites: SshPrerequisites::of(connection, presets),
            sftp_directory_configured,
            host_key_target,
        }
    }
}

impl HostKeyTarget {
    fn of(connection: &Connection) -> Option<Self> {
        if !connection.enable || connection.kind != ConnKind::Ssh || connection.proxy.is_some() {
            return None;
        }
        let address: IpAddr = connection.host.trim().parse().ok()?;
        let canonical = address.to_canonical();
        if canonical.is_unspecified()
            || canonical.is_multicast()
            || canonical == IpAddr::V4(Ipv4Addr::BROADCAST)
        {
            return None;
        }
        let host_key = connection.host_key.as_ref()?;
        if !is_canonical_fingerprint(&host_key.fingerprint) {
            return None;
        }
        Some(Self {
            address: SocketAddr::new(address, connection.effective_port()?),
            host_key: host_key.clone(),
            timeout: connection.effective_timeout().min(HOST_KEY_CHECK_DEADLINE),
        })
    }
}

impl SshPrerequisites {
    fn of(connection: &Connection, presets: &[Preset]) -> Self {
        if !connection.enable {
            return Self::Disabled;
        }
        if connection.kind != ConnKind::Ssh {
            return Self::UnsupportedProtocol;
        }
        if !valid_ssh_host(&connection.host) {
            return Self::InvalidTarget;
        }
        if connection
            .proxy
            .as_ref()
            .is_some_and(|proxy| !valid_ssh_host(&proxy.host))
        {
            return Self::InvalidProxy;
        }
        let Some(key) = &connection.host_key else {
            return Self::MissingHostKey;
        };
        if !is_canonical_fingerprint(&key.fingerprint) {
            return Self::InvalidHostKey;
        }

        let auth = &connection.auth;
        let mut username = connection.username.trim();
        let credential_configured = match auth.kind {
            AuthKind::Password => !is_secret_placeholder(&auth.password),
            AuthKind::Key if auth.pasted.trim().is_empty() => {
                !is_secret_placeholder(auth.key_file.trim())
            }
            AuthKind::Key => configured_pasted_key(&auth.pasted),
            AuthKind::Preset => {
                let mut matched = presets.iter().filter(|preset| preset.key == auth.preset);
                let Some(preset) = matched.next() else {
                    return Self::InvalidPreset;
                };
                if auth.preset.is_empty() || matched.next().is_some() {
                    return Self::InvalidPreset;
                }
                if username.is_empty() {
                    username = preset.username.trim();
                }
                match preset.kind {
                    AuthKind::Password => !is_secret_placeholder(&preset.password),
                    AuthKind::Key => configured_pasted_key(&preset.pasted),
                    AuthKind::Preset => return Self::InvalidPreset,
                }
            }
        };
        if username.is_empty() {
            Self::MissingUsername
        } else if !credential_configured {
            Self::IncompleteCredential
        } else {
            Self::Configured
        }
    }
}

fn is_canonical_fingerprint(fingerprint: &str) -> bool {
    // The SSH transport compares the canonical, unpadded fingerprint.
    let mut decoded = [0; 32];
    fingerprint.strip_prefix("SHA256:").is_some_and(|digest| {
        digest.len() == 43 && STANDARD_NO_PAD.decode_slice(digest, &mut decoded) == Ok(32)
    })
}

fn configured_pasted_key(key: &str) -> bool {
    key.len() <= limits::PASTED_KEY_MAX_BYTES && !is_secret_placeholder(key.trim())
}

fn valid_ssh_host(host: &str) -> bool {
    let host = host.trim();
    if host.len() > limits::HOST_MAX_CHARS {
        return false;
    }
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    host.strip_suffix('.')
        .unwrap_or(host)
        .split('.')
        .all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        })
}

fn label(value: &str, limit: usize) -> String {
    value.trim().chars().take(limit).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn inventory_requires_explicit_bounded_configuration() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        assert!(WebTerminalInventory::configured(&store)?.is_none());
        store.write_raw(CONFIG_NAME, b"{")?;
        assert!(WebTerminalInventory::configured(&store).is_err());
        store.write_raw(CONFIG_NAME, &vec![b' '; MAX_INVENTORY_CONFIG_BYTES + 1])?;
        assert!(WebTerminalInventory::configured(&store).is_err());
        store.save(
            CONFIG_NAME,
            &json!({"connections": vec![json!({}); MAX_INVENTORY_ENTRIES + 1]}),
        )?;
        assert!(WebTerminalInventory::configured(&store).is_err());
        Ok(())
    }

    #[test]
    fn inventory_only_retains_allowlisted_fields() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let store = ConfigStore::open(directory.path())?;
        let config = json!({
            "settings": {"allowLocalShell":true, "maxSessions":0},
            "connections": [{
                "key":"lab",
                "name":"Example",
                "kind":"ssh",
                "host":"example.test",
                "auth":{"password":"fixture-secret"},
                "env":[["TOKEN","fixture-secret"]],
                "shortcuts":[{"name":"fixture","command":"fixture-secret"}],
                "hostKey":{"fingerprint":"fixture-secret"}
            }, {"host":"user:fixture-secret@example.test"}],
            "credentials":[{"key":"a", "name":"Fixture", "password":"fixture-secret"}],
            "security":{"twoFaSecret":"fixture-secret"}
        });
        store.save(CONFIG_NAME, &config)?;
        let inventory = WebTerminalInventory::configured(&store)?
            .ok_or_else(|| anyhow!("inventory should be configured"))?;
        let connections = serde_json::to_value(&inventory.connections)?;
        assert_eq!(connections[0]["name"], "Example");
        assert_eq!(connections[0]["host"], "example.test");
        assert_eq!(connections[0]["port"], 22);
        assert_eq!(connections[0]["trusted"], false);
        assert_eq!(connections[0]["sshPrerequisites"], "invalidHostKey");
        assert!(connections[1]["host"].is_null());
        assert_eq!(connections[1]["sshPrerequisites"], "invalidTarget");
        assert!(!connections.to_string().contains("fixture-secret"));
        assert!(!serde_json::to_string(&inventory.credentials)?.contains("fixture-secret"));
        assert!(!inventory.settings.allow_local_shell);
        assert_eq!(
            inventory.settings.max_sessions,
            limits::MAX_SESSIONS_DEFAULT
        );
        assert_eq!(
            store.load_raw(CONFIG_NAME)?.as_deref(),
            Some(format!("{}\n", serde_json::to_string_pretty(&config)?).as_bytes())
        );
        Ok(())
    }

    #[test]
    fn ssh_prerequisites_require_a_proxy_address_and_usable_credentials() {
        let mut connection = Connection {
            host: "fe80::1".into(),
            host_key: Some(crate::model::HostKey {
                fingerprint: format!("SHA256:{}", "A".repeat(43)),
                ..Default::default()
            }),
            proxy: Some(crate::model::Proxy::default()),
            ..Connection::default()
        };
        assert_eq!(
            SshPrerequisites::of(&connection, &[]),
            SshPrerequisites::InvalidProxy
        );
        connection.proxy = None;
        assert_eq!(
            SshPrerequisites::of(&connection, &[]),
            SshPrerequisites::MissingUsername
        );
        connection.username = "fixture-user".into();
        connection.auth.password = limits::SECRET_MASK.into();
        assert_eq!(
            SshPrerequisites::of(&connection, &[]),
            SshPrerequisites::IncompleteCredential
        );
        connection.auth.password = "fixture-password".into();
        assert_eq!(
            SshPrerequisites::of(&connection, &[]),
            SshPrerequisites::Configured
        );
    }
}
