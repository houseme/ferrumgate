//! Validation and normalization for `OidcSettings` and `OidcClient` (WP-56).

use std::collections::HashSet;
use std::fmt;

use super::keys::KeyPair;
use super::model::{
    MAX_CLIENT_SECRET_BYTES, MIN_CLIENT_SECRET_LEN, OidcClient, OidcSettings, SECRET_MASK,
    split_host_port,
};

/// Parsed and normalized OIDC issuer URL (`scheme://host[:port]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedIssuer {
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
    pub canonical: String,
}

impl ParsedIssuer {
    /// Returns whether the issuer uses `https`.
    pub fn is_https(&self) -> bool {
        self.scheme == "https"
    }

    /// Returns whether an HTTP `Host` header targets this issuer's hostname.
    /// Compares hostnames case-insensitively after stripping any port from
    /// the `Host` header so HTTP→HTTPS redirects on another port still route
    /// to the OIDC provider.
    pub fn matches_host_header(&self, host_header: &str) -> bool {
        let trimmed = host_header.trim();
        let Some((req_host, _)) = split_host_port(trimmed) else {
            return false;
        };
        req_host.eq_ignore_ascii_case(&self.host)
    }

    /// Effective port (explicit port or 443/80 default).
    pub fn effective_port(&self) -> u16 {
        self.port
            .unwrap_or(if self.scheme == "https" { 443 } else { 80 })
    }
}

/// Validation errors for OIDC configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValidationError {
    EmptyIssuer,
    InvalidIssuer(String),
    InvalidClientId(String),
    DuplicateClientId(String),
    InvalidClientSecret { client_id: String, reason: String },
    PublicClientHasSecret(String),
    PublicClientRefreshRotation(String),
    EmptyRedirectUris(String),
    InvalidRedirectUri { client_id: String, uri: String },
    InvalidAllowEntry { client_id: String, entry: String },
    InvalidSigningKey(String),
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyIssuer => write!(f, "OIDC 签发者地址不能为空"),
            Self::InvalidIssuer(v) => {
                write!(f, "OIDC 签发者地址无效（仅允许协议、域名和可选端口）：{v}")
            }
            Self::InvalidClientId(id) => {
                write!(f, "OIDC 客户端 ID 无效（仅允许字母、数字和 -._~）：{id}")
            }
            Self::DuplicateClientId(id) => write!(f, "OIDC 客户端 ID 重复：{id}"),
            Self::InvalidClientSecret { client_id, reason } => {
                write!(f, "OIDC 客户端 {client_id} 密钥无效：{reason}")
            }
            Self::PublicClientHasSecret(id) => {
                write!(f, "公共 OIDC 客户端不能配置密钥：{id}")
            }
            Self::PublicClientRefreshRotation(id) => {
                write!(f, "公共 OIDC 客户端不能启用刷新令牌轮换：{id}")
            }
            Self::EmptyRedirectUris(id) => {
                write!(f, "OIDC 客户端 {id} 至少需要一个回调地址")
            }
            Self::InvalidRedirectUri { client_id, uri } => {
                write!(f, "OIDC 客户端 {client_id} 回调地址无效：{uri}")
            }
            Self::InvalidAllowEntry { client_id, entry } => {
                write!(f, "OIDC 客户端 {client_id} 允许列表条目无效：{entry}")
            }
            Self::InvalidSigningKey(msg) => write!(f, "OIDC 签名私钥无效：{msg}"),
        }
    }
}

impl std::error::Error for ValidationError {}

/// Parses and validates an OIDC issuer URL.
///
/// Only `http://host[:port]` or `https://host[:port]` is accepted: no path,
/// no query string, no fragment, and no userinfo (`@`).
pub fn parse_issuer(raw: &str) -> Result<ParsedIssuer, ValidationError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ValidationError::EmptyIssuer);
    }
    if trimmed
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(ValidationError::InvalidIssuer(raw.to_owned()));
    }
    let Some((scheme_raw, authority)) = trimmed.split_once("://") else {
        return Err(ValidationError::InvalidIssuer(raw.to_owned()));
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(ValidationError::InvalidIssuer(raw.to_owned()));
    }
    if authority.is_empty()
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('@')
        || authority.contains('\\')
    {
        return Err(ValidationError::InvalidIssuer(raw.to_owned()));
    }
    let Some((host_raw, port)) = split_host_port(authority) else {
        return Err(ValidationError::InvalidIssuer(raw.to_owned()));
    };
    if !is_valid_host(host_raw) {
        return Err(ValidationError::InvalidIssuer(raw.to_owned()));
    }
    let host = host_raw.to_ascii_lowercase();
    let canonical = match port {
        Some(p) => format!("{scheme}://{host}:{p}"),
        None => format!("{scheme}://{host}"),
    };
    Ok(ParsedIssuer {
        scheme,
        host,
        port,
        canonical,
    })
}

pub(crate) fn issuer_for_listeners(
    settings: &crate::web::model::Settings,
    listeners: &[crate::web::model::Listener],
) -> anyhow::Result<Option<ParsedIssuer>> {
    let Some(oidc) = settings
        .oidc
        .as_ref()
        .filter(|oidc| settings.enable && oidc.enable)
    else {
        return Ok(None);
    };
    let issuer =
        parse_issuer(&oidc.issuer).map_err(|_| anyhow::anyhow!("invalid OIDC issuer authority"))?;
    anyhow::ensure!(
        issuer.is_https()
            && listeners.iter().any(|listener| {
                listener.enable && listener.tls && listener.port == issuer.effective_port()
            }),
        "OIDC requires an active TLS listener on the HTTPS issuer port"
    );
    Ok(Some(issuer))
}

/// Validates an OIDC `client_id`: non-empty, <= 128 chars, `[A-Za-z0-9._~-]`.
pub fn validate_client_id(id: &str) -> Result<(), ValidationError> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
    {
        return Err(ValidationError::InvalidClientId(id.to_owned()));
    }
    Ok(())
}

/// Validates a registered `redirect_uri`.
///
/// Must have a valid scheme (`http://`, `https://`, or RFC 8252 custom scheme
/// such as `myapp://callback`), no fragment (`#`), and no whitespace/control
/// characters. `http`/`https` URIs must include a valid non-empty host.
pub fn validate_redirect_uri(uri: &str) -> bool {
    if uri.is_empty()
        || uri.len() > 2048
        || uri
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        || uri.contains('#')
    {
        return false;
    }
    let Some((scheme, rest)) = uri.split_once("://") else {
        return false;
    };
    if !is_valid_uri_scheme(scheme) || rest.is_empty() {
        return false;
    }
    if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") {
        let authority = rest.split(['/', '?']).next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') {
            return false;
        }
        let Some((host, _)) = split_host_port(authority) else {
            return false;
        };
        return is_valid_host(host);
    }
    true
}

/// Validates a `client.allow` entry (`<username>` or `group:<name>`).
pub fn validate_allow_entry(entry: &str) -> bool {
    if entry.is_empty()
        || entry
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return false;
    }
    if let Some(group) = entry.strip_prefix("group:") {
        !group.is_empty()
    } else {
        true
    }
}

/// Checks whether `value` is a valid `$2a$`/`$2b$`/`$2y$` bcrypt hash string.
pub fn is_bcrypt_hash(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 60 {
        return false;
    }
    if !(bytes.starts_with(b"$2a$") || bytes.starts_with(b"$2b$") || bytes.starts_with(b"$2y$")) {
        return false;
    }
    value.parse::<bcrypt::HashParts>().is_ok()
}

/// Normalizes, validates, hashes plaintext client secrets, resolves masked
/// `********` secrets against `existing`, and generates the RSA signing key on
/// first enable. Uses `bcrypt::DEFAULT_COST`.
pub fn normalize_and_prepare(
    submitted: &OidcSettings,
    existing: Option<&OidcSettings>,
) -> Result<OidcSettings, ValidationError> {
    prepare_settings_with_cost(submitted, existing, bcrypt::DEFAULT_COST)
}

/// Like [`normalize_and_prepare`] with an explicit bcrypt cost (useful in tests).
pub fn prepare_settings_with_cost(
    submitted: &OidcSettings,
    existing: Option<&OidcSettings>,
    bcrypt_cost: u32,
) -> Result<OidcSettings, ValidationError> {
    let issuer_trimmed = submitted.issuer.trim();
    let issuer = if submitted.enable || !issuer_trimmed.is_empty() {
        parse_issuer(issuer_trimmed)?.canonical
    } else {
        String::new()
    };

    let signing_key = resolve_signing_key(submitted, existing)?;

    let mut seen_ids = HashSet::with_capacity(submitted.clients.len());
    let mut clients = Vec::with_capacity(submitted.clients.len());

    let existing_clients: &[OidcClient] = existing.map_or(&[], |e| e.clients.as_slice());

    for (idx, raw_client) in submitted.clients.iter().enumerate() {
        let id = raw_client.id.trim().to_owned();
        validate_client_id(&id)?;
        if !seen_ids.insert(id.clone()) {
            return Err(ValidationError::DuplicateClientId(id));
        }
        if raw_client.public && raw_client.rotate_refresh_tokens {
            return Err(ValidationError::PublicClientRefreshRotation(id));
        }

        let name = raw_client.name.trim().to_owned();
        let remark = raw_client.remark.trim().to_owned();

        let redirect_uris: Vec<String> = raw_client
            .redirect_uris
            .iter()
            .map(|u| u.trim().to_owned())
            .filter(|u| !u.is_empty())
            .collect();
        if redirect_uris.is_empty() {
            return Err(ValidationError::EmptyRedirectUris(id));
        }
        for uri in &redirect_uris {
            if !validate_redirect_uri(uri) {
                return Err(ValidationError::InvalidRedirectUri {
                    client_id: id,
                    uri: uri.clone(),
                });
            }
        }

        let allow: Vec<String> = raw_client
            .allow
            .iter()
            .map(|a| a.trim().to_owned())
            .filter(|a| !a.is_empty())
            .collect();
        for entry in &allow {
            if !validate_allow_entry(entry) {
                return Err(ValidationError::InvalidAllowEntry {
                    client_id: id,
                    entry: entry.clone(),
                });
            }
        }

        let secret = resolve_client_secret(
            &id,
            raw_client,
            idx,
            &submitted.clients,
            existing_clients,
            bcrypt_cost,
        )?;

        clients.push(OidcClient {
            id,
            name,
            secret,
            public: raw_client.public,
            rotate_refresh_tokens: raw_client.rotate_refresh_tokens,
            redirect_uris,
            allow,
            remark,
        });
    }

    Ok(OidcSettings {
        enable: submitted.enable,
        issuer,
        clients,
        signing_key,
    })
}

fn resolve_signing_key(
    submitted: &OidcSettings,
    existing: Option<&OidcSettings>,
) -> Result<String, ValidationError> {
    let trimmed = submitted.signing_key.trim();
    if trimmed.is_empty() || trimmed == SECRET_MASK {
        if let Some(prev) = existing
            && !prev.signing_key.trim().is_empty()
        {
            return Ok(prev.signing_key.clone());
        }
        if submitted.enable {
            let pair = KeyPair::generate()
                .map_err(|err| ValidationError::InvalidSigningKey(err.to_string()))?;
            return Ok(pair.to_pem());
        }
        return Ok(String::new());
    }
    KeyPair::from_pem(trimmed)
        .map_err(|err| ValidationError::InvalidSigningKey(err.to_string()))?;
    Ok(trimmed.to_owned())
}

fn resolve_client_secret(
    id: &str,
    client: &OidcClient,
    index: usize,
    submitted_clients: &[OidcClient],
    existing_clients: &[OidcClient],
    bcrypt_cost: u32,
) -> Result<String, ValidationError> {
    if client.public {
        if !client.secret.is_empty() {
            return Err(ValidationError::PublicClientHasSecret(id.to_owned()));
        }
        return Ok(String::new());
    }

    let raw = client.secret.as_str();
    let candidate = if raw.is_empty() || raw == SECRET_MASK {
        keep_existing_secret(id, index, submitted_clients, existing_clients).ok_or_else(|| {
            ValidationError::InvalidClientSecret {
                client_id: id.to_owned(),
                reason: "机密客户端必须提供密钥（掩码或空值无原密钥可沿用）".to_owned(),
            }
        })?
    } else {
        raw
    };

    if candidate.starts_with("$2") {
        if !is_bcrypt_hash(candidate) {
            return Err(ValidationError::InvalidClientSecret {
                client_id: id.to_owned(),
                reason: "无效的 bcrypt 哈希".to_owned(),
            });
        }
        return Ok(candidate.to_owned());
    }

    if candidate.len() < MIN_CLIENT_SECRET_LEN {
        return Err(ValidationError::InvalidClientSecret {
            client_id: id.to_owned(),
            reason: format!("密钥长度至少为 {MIN_CLIENT_SECRET_LEN} 个字符"),
        });
    }
    if candidate.len() > MAX_CLIENT_SECRET_BYTES {
        return Err(ValidationError::InvalidClientSecret {
            client_id: id.to_owned(),
            reason: format!("密钥长度不能超过 {MAX_CLIENT_SECRET_BYTES} 字节"),
        });
    }

    bcrypt::hash(candidate, bcrypt_cost).map_err(|err| ValidationError::InvalidClientSecret {
        client_id: id.to_owned(),
        reason: err.to_string(),
    })
}

/// Resolves a masked/empty client secret from `existing_clients`: first by exact
/// `client_id`, then by position when a single client was renamed (same list
/// length and previous ID absent from `submitted_clients`).
fn keep_existing_secret<'a>(
    id: &str,
    index: usize,
    submitted_clients: &[OidcClient],
    existing_clients: &'a [OidcClient],
) -> Option<&'a str> {
    if let Some(prev) = existing_clients
        .iter()
        .find(|c| c.id == id && !c.public && !c.secret.is_empty() && c.secret != SECRET_MASK)
    {
        return Some(prev.secret.as_str());
    }
    if existing_clients.len() == submitted_clients.len()
        && let Some(prev) = existing_clients.get(index)
        && !prev.public
        && !prev.secret.is_empty()
        && prev.secret != SECRET_MASK
        && !submitted_clients.iter().any(|c| c.id.trim() == prev.id)
    {
        return Some(prev.secret.as_str());
    }
    None
}

fn is_valid_host(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    if host.starts_with('[') && host.ends_with(']') {
        let inner = &host[1..host.len() - 1];
        return inner.parse::<std::net::Ipv6Addr>().is_ok();
    }
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return true;
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn is_valid_uri_scheme(scheme: &str) -> bool {
    let mut bytes = scheme.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web::oidc::model::generate_client_secret;

    #[test]
    fn validate_issuer_shape() {
        let ok = parse_issuer("https://Auth.Example.COM").unwrap();
        assert_eq!(ok.scheme, "https");
        assert_eq!(ok.host, "auth.example.com");
        assert_eq!(ok.port, None);
        assert_eq!(ok.canonical, "https://auth.example.com");
        assert!(ok.is_https());

        let with_port = parse_issuer("https://auth.example.com:8443").unwrap();
        assert_eq!(with_port.port, Some(8443));
        assert_eq!(with_port.canonical, "https://auth.example.com:8443");

        let http_local = parse_issuer("http://127.0.0.1:8080").unwrap();
        assert!(!http_local.is_https());
        assert_eq!(http_local.canonical, "http://127.0.0.1:8080");

        let ipv6 = parse_issuer("https://[::1]:8443").unwrap();
        assert_eq!(ipv6.host, "[::1]");
        assert_eq!(ipv6.port, Some(8443));

        // Paths, trailing slashes, queries, fragments, userinfo, unknown schemes rejected.
        for bad in [
            "",
            "auth.example.com",
            "ftp://auth.example.com",
            "https://auth.example.com/",
            "https://auth.example.com/oidc",
            "https://auth.example.com?foo=bar",
            "https://auth.example.com#frag",
            "https://user@auth.example.com",
            "https://auth.example.com:0",
            "https://auth.example.com:99999",
            "https://bad host.example.com",
        ] {
            assert!(parse_issuer(bad).is_err(), "expected error for: {bad}");
        }
    }

    #[test]
    fn validate_client_id_charset() {
        for good in ["gitea", "Grafana_01", "app-1.2~beta", "A.B_C-D~9"] {
            assert!(validate_client_id(good).is_ok(), "should accept {good}");
        }
        for bad in ["", "has space", "bad/slash", "bad:colon", "中文", "a@b"] {
            assert!(validate_client_id(bad).is_err(), "should reject {bad}");
        }
        assert!(validate_client_id(&"a".repeat(129)).is_err());
    }

    #[test]
    fn validate_client_secret_min_length_and_bcrypt() {
        let generated = generate_client_secret();
        assert_eq!(generated.len(), 43);

        let base = OidcSettings {
            enable: false,
            issuer: "https://auth.example.com".to_owned(),
            clients: vec![OidcClient {
                id: "app1".to_owned(),
                name: "App 1".to_owned(),
                secret: "short-secret-15".to_owned(),
                public: false,
                rotate_refresh_tokens: false,
                redirect_uris: vec!["https://app.example.com/callback".to_owned()],
                allow: vec![],
                remark: String::new(),
            }],
            signing_key: String::new(),
        };
        let mut public = base.clone();
        public.clients[0].public = true;
        public.clients[0].secret.clear();
        public.clients[0].rotate_refresh_tokens = true;
        assert!(matches!(
            prepare_settings_with_cost(&public, None, 4),
            Err(ValidationError::PublicClientRefreshRotation(id)) if id == "app1"
        ));
        assert!(matches!(
            prepare_settings_with_cost(&base, None, 4),
            Err(ValidationError::InvalidClientSecret { .. })
        ));

        // Valid 16+ char secret gets bcrypt hashed.
        let mut valid = base.clone();
        valid.clients[0].secret = "super-secret-16c".to_owned();
        let saved = prepare_settings_with_cost(&valid, None, 4).unwrap();
        assert!(is_bcrypt_hash(&saved.clients[0].secret));
        assert!(saved.clients[0].verify_secret("super-secret-16c"));
        assert!(!saved.clients[0].verify_secret("wrong-secret-16c"));

        // Existing bcrypt hash is kept verbatim.
        let resaved = prepare_settings_with_cost(&saved, Some(&saved), 4).unwrap();
        assert_eq!(resaved.clients[0].secret, saved.clients[0].secret);

        // Masked placeholder keeps original hash.
        let mut masked = saved.redacted();
        assert_eq!(masked.clients[0].secret, SECRET_MASK);
        let kept = prepare_settings_with_cost(&masked, Some(&saved), 4).unwrap();
        assert_eq!(kept.clients[0].secret, saved.clients[0].secret);

        // Renaming client ID keeps original secret by position.
        masked.clients[0].id = "app1-renamed".to_owned();
        let renamed = prepare_settings_with_cost(&masked, Some(&saved), 4).unwrap();
        assert_eq!(renamed.clients[0].id, "app1-renamed");
        assert_eq!(renamed.clients[0].secret, saved.clients[0].secret);

        // Public client must not carry a secret.
        let mut pub_bad = base.clone();
        pub_bad.clients[0].public = true;
        pub_bad.clients[0].secret = "super-secret-16c".to_owned();
        assert!(matches!(
            prepare_settings_with_cost(&pub_bad, None, 4),
            Err(ValidationError::PublicClientHasSecret(_))
        ));

        // Corrupted `$2` hash is rejected, never hashed as plaintext.
        let mut bad_hash = base;
        bad_hash.clients[0].secret = "$2b$10$not-a-valid-bcrypt-hash".to_owned();
        assert!(matches!(
            prepare_settings_with_cost(&bad_hash, None, 4),
            Err(ValidationError::InvalidClientSecret { .. })
        ));
    }
}
