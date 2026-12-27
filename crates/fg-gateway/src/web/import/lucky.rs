//! Lucky import (WP-30): parses Lucky's .lkcf configuration (the 2.x
//! AES-256-CBC and 3.0 AES-256-GCM formats, plaintext JSON, or the zip a
//! full-site backup exports) and maps its reverse-proxy rules to listeners
//! and site drafts. Everything imports disabled by default; the report lists
//! what is unsupported and what needs the administrator's confirmation.
//!
//! Field names follow the upstream mapper (`internal/modules/webservice/lucky.go`).
//! Lucky spells acronyms in caps (`TLSMinVersion`, `ListenIP`,
//! `CorazaWAFInstance`), which serde's `rename_all = "PascalCase"` cannot
//! produce, so every acronym key carries an explicit rename and a test checks
//! the keys one by one.

use std::{
    collections::{BTreeMap, HashMap},
    io::{Cursor, Read as _},
};

use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::web::{
    auth::users::{MASK, MAX_PASSWORD_BYTES, is_hash},
    import::nginx::{
        ConvertOptions, ImportError, ImportPlan, ImportedSiteExtras, ListenerPlan,
        NginxImportReport, SiteDraft, SiteKind, SitePlan, build_site_summary, cert_domains_cover,
        same_listener_socket,
    },
    model::{CorsSite, FileConfig, Listener, Site},
    validate::validate,
};

/// Upper bound for a decrypted document, against compression bombs.
pub const MAX_PLAIN_SIZE: usize = 64 * 1024 * 1024;
/// Most listener rules one document may hold.
pub const MAX_IMPORT_RULES: usize = 500;
/// Most files one upload may carry.
pub const MAX_UPLOAD_FILES: usize = 64;
/// Archive limits: entry count, one entry (also one uploaded file), inflated total.
pub const MAX_ARCHIVE_ENTRIES: usize = 256;
pub const MAX_ENTRY_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_ARCHIVE_TOTAL_BYTES: usize = 128 * 1024 * 1024;
/// Longest file name kept in a report.
const MAX_NAME_CHARS: usize = 240;

// ---------------------------------------------------------------------------
// lkcf decryption
// ---------------------------------------------------------------------------

/// Decrypts .lkcf contents into the JSON document; input that already is JSON is
/// returned as is.
pub fn decrypt_lkcf(data: &[u8]) -> Result<Vec<u8>, ImportError> {
    let trimmed = slice_trim(data);
    if trimmed.first() == Some(&b'{') {
        return Ok(trimmed.to_vec());
    }
    if data.starts_with(b"LKCF") {
        return decrypt_v2(data);
    }
    decrypt_v1(data)
}

fn slice_trim(data: &[u8]) -> &[u8] {
    let Some(start) = data.iter().position(|byte| !byte.is_ascii_whitespace()) else {
        return &[];
    };
    let end = data
        .iter()
        .rposition(|byte| !byte.is_ascii_whitespace())
        .expect("non-empty tail");
    &data[start..=end]
}

/// The 2.x layout: `[0]` version 0x01, `[1:33]` AES-256 key, `[33:49]` CBC IV,
/// `[49:]` AES-256-CBC ciphertext (PKCS#7; the JSON plaintext may be gzipped).
fn decrypt_v1(data: &[u8]) -> Result<Vec<u8>, ImportError> {
    const HEADER: usize = 49;
    if data.len() < HEADER + 16 {
        return Err(ImportError::InvalidInput(
            "文件太短，不是有效的 lkcf".to_owned(),
        ));
    }
    if data[0] != 0x01 {
        return Err(ImportError::InvalidInput(format!(
            "不支持的 lkcf 版本 {}",
            data[0]
        )));
    }
    let key: [u8; 32] = data[1..33].try_into().expect("32 bytes");
    let iv: [u8; 16] = data[33..49].try_into().expect("16 bytes");
    let mut plain = aes_cbc_decrypt(&key, &iv, &data[HEADER..])
        .ok_or_else(|| ImportError::InvalidInput("密文长度不是分组大小的整数倍".to_owned()))?;
    plain = pkcs7_unpad(plain)?;
    maybe_gunzip(plain)
}

/// Hand-rolled AES-256-CBC decryption (the same construction as fg-knock).
fn aes_cbc_decrypt(key: &[u8; 32], iv: &[u8; 16], ct: &[u8]) -> Option<Vec<u8>> {
    use aes::cipher::{BlockCipherDecrypt, KeyInit};
    if ct.is_empty() || !ct.len().is_multiple_of(16) {
        return None;
    }
    let cipher = aes::Aes256::new(key.into());
    let mut plain = vec![0u8; ct.len()];
    let mut previous = *iv;
    let (cipher_blocks, plain_blocks) = (ct.as_chunks::<16>().0, plain.as_chunks_mut::<16>().0);
    for (index, block) in plain_blocks.iter_mut().enumerate() {
        let mut cipher_block = cipher_blocks[index];
        cipher.decrypt_block((&mut cipher_block).into());
        for (byte, prev) in cipher_block.iter_mut().zip(&previous) {
            *byte ^= prev;
        }
        *block = cipher_block;
        previous = cipher_blocks[index];
    }
    Some(plain)
}

/// The 3.0 layout: `LKCF` magic, a CRC-guarded header, an AES-256-GCM payload;
/// trailing data (the signature) is ignored. The zstd flag is not supported
/// (export plaintext JSON or a 2.x file instead).
fn decrypt_v2(data: &[u8]) -> Result<Vec<u8>, ImportError> {
    use aes_gcm::aead::{Aead, KeyInit};
    const HEADER: usize = 24;
    const KEY: usize = 32;
    const NONCE: usize = 12;
    const TAG: usize = 16;
    const MIN_FILE: usize = HEADER + KEY + NONCE + TAG;
    const FLAG_ZSTD: u8 = 0x01;
    if data.len() < MIN_FILE {
        return Err(ImportError::InvalidInput(
            "文件太短，不是有效的 lkcf".to_owned(),
        ));
    }
    if crc16_ccitt(&data[..16]) != u16::from_be_bytes([data[16], data[17]]) {
        return Err(ImportError::InvalidInput(
            "lkcf 头部校验失败，文件可能已损坏".to_owned(),
        ));
    }
    if data[4] != 0x02 {
        return Err(ImportError::InvalidInput(format!(
            "不支持的 lkcf 版本 {}",
            data[4]
        )));
    }
    let n = u32::from_be_bytes([data[8], data[9], data[10], data[11]]) as usize;
    if n < KEY + NONCE + TAG || n > data.len() - HEADER {
        return Err(ImportError::InvalidInput("lkcf 载荷长度无效".to_owned()));
    }
    let payload = &data[HEADER..HEADER + n];
    if crc32_ieee(payload) != u32::from_be_bytes([data[18], data[19], data[20], data[21]]) {
        return Err(ImportError::InvalidInput(
            "lkcf 载荷校验失败，文件可能已损坏".to_owned(),
        ));
    }
    if data[6] & FLAG_ZSTD != 0 {
        return Err(ImportError::InvalidInput(
            "zstd 压缩的 lkcf v2 暂不支持；请导出 JSON 明文".to_owned(),
        ));
    }
    let key = <&aes_gcm::Key<aes_gcm::Aes256Gcm>>::try_from(&payload[..KEY]).expect("32 key bytes");
    let cipher = aes_gcm::Aes256Gcm::new(key);
    let nonce = aes_gcm::Nonce::try_from(&payload[KEY..KEY + NONCE]).expect("12 nonce bytes");
    cipher
        .decrypt(
            &nonce,
            aes_gcm::aead::Payload {
                msg: &payload[KEY + NONCE..],
                aad: &[],
            },
        )
        .map_err(|_| ImportError::InvalidInput("lkcf 解密失败".to_owned()))
}

/// CRC-16 with polynomial 0x1021 and initial value 0 (the XMODEM variant).
fn crc16_ccitt(bytes: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for byte in bytes {
        crc ^= u16::from(*byte) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                crc << 1 ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

/// CRC32-IEEE。
fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFF_u32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                crc >> 1 ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn pkcs7_unpad(mut plain: Vec<u8>) -> Result<Vec<u8>, ImportError> {
    let Some(pad) = plain.last().copied() else {
        return Err(ImportError::InvalidInput("明文为空".to_owned()));
    };
    if pad == 0 || usize::from(pad) > 16 || usize::from(pad) > plain.len() {
        return Err(ImportError::InvalidInput("PKCS#7 填充无效".to_owned()));
    }
    if plain[plain.len() - usize::from(pad)..]
        .iter()
        .any(|byte| *byte != pad)
    {
        return Err(ImportError::InvalidInput("PKCS#7 填充无效".to_owned()));
    }
    plain.truncate(plain.len() - usize::from(pad));
    Ok(plain)
}

fn maybe_gunzip(plain: Vec<u8>) -> Result<Vec<u8>, ImportError> {
    if !plain.starts_with(&[0x1f, 0x8b]) {
        return Ok(plain);
    }
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(&plain[..])
        .take(MAX_PLAIN_SIZE as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|error| ImportError::InvalidInput(format!("解压失败：{error}")))?;
    if out.len() > MAX_PLAIN_SIZE {
        return Err(ImportError::TooLarge {
            size: out.len(),
            limit: MAX_PLAIN_SIZE,
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Uploaded files: decoding and archive expansion
// ---------------------------------------------------------------------------

/// One uploaded Lucky file. `data` is the file content — base64, or the
/// plaintext JSON document itself when it starts with `{`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LuckyUpload {
    pub name: String,
    pub data: String,
}

/// Request payload for `POST /api/import/lucky`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct LuckyImportRequest {
    pub files: Vec<LuckyUpload>,
    pub apply: bool,
    pub enable: bool,
}

impl LuckyUpload {
    /// Decodes `data` and checks it against [`MAX_ENTRY_BYTES`].
    pub fn decode(&self) -> Result<Vec<u8>, ImportError> {
        let decoded = if self.data.trim_start().starts_with('{') {
            self.data.trim().as_bytes().to_vec()
        } else {
            let compact: String = self
                .data
                .chars()
                .filter(|character| !character.is_ascii_whitespace())
                .collect();
            base64::engine::general_purpose::STANDARD
                .decode(compact)
                .map_err(|_| {
                    ImportError::InvalidInput(format!(
                        "{}：内容既不是 JSON 文档也不是 base64",
                        self.name
                    ))
                })?
        };
        if decoded.is_empty() {
            return Err(ImportError::InvalidInput(format!(
                "{}：文件内容为空",
                self.name
            )));
        }
        if decoded.len() > MAX_ENTRY_BYTES {
            return Err(ImportError::TooLarge {
                size: decoded.len(),
                limit: MAX_ENTRY_BYTES,
            });
        }
        Ok(decoded)
    }
}

/// One configuration file awaiting parsing. Entries taken from a zip carry
/// `archive/entry` as their name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LuckyEntry {
    pub name: String,
    pub data: Vec<u8>,
}

/// Expands one uploaded file into the entries to parse: a zip yields its
/// `.lkcf` / `.json` members, anything else is a single entry.
pub fn expand_upload(name: &str, data: Vec<u8>) -> Result<Vec<LuckyEntry>, ImportError> {
    if !data.starts_with(b"PK\x03\x04") {
        return Ok(vec![LuckyEntry {
            name: clip(name),
            data,
        }]);
    }
    expand_archive(name, &data)
}

fn expand_archive(name: &str, data: &[u8]) -> Result<Vec<LuckyEntry>, ImportError> {
    let invalid = |text: String| ImportError::InvalidInput(text);
    let zip_error = |error: zip::result::ZipError| invalid(format!("解析压缩包失败：{error}"));
    let mut archive = zip::ZipArchive::new(Cursor::new(data)).map_err(zip_error)?;
    if archive.len() > MAX_ARCHIVE_ENTRIES {
        return Err(invalid(format!("压缩包内文件过多（{} 个）", archive.len())));
    }
    let mut entries = Vec::new();
    let mut total = 0usize;
    for index in 0..archive.len() {
        let file = archive.by_index(index).map_err(zip_error)?;
        if file.is_dir() {
            continue;
        }
        let raw_name = file
            .name()
            .map_err(|error| invalid(format!("解析压缩包失败：{error}")))?
            .into_owned();
        // Skip the metadata macOS writes; only configuration files are read.
        let base = raw_name.rsplit('/').next().unwrap_or(raw_name.as_str());
        if raw_name.starts_with("__MACOSX/") || base.starts_with("._") {
            continue;
        }
        let lower = base.to_ascii_lowercase();
        if !(lower.ends_with(".lkcf") || lower.ends_with(".json")) {
            continue;
        }
        if file.size() > MAX_ENTRY_BYTES as u64 {
            return Err(invalid(format!("{raw_name}：文件过大")));
        }
        let mut bytes = Vec::new();
        file.take(MAX_ENTRY_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| invalid(format!("{raw_name}：无法读取（{error}）")))?;
        if bytes.len() > MAX_ENTRY_BYTES {
            return Err(invalid(format!("{raw_name}：文件过大")));
        }
        total += bytes.len();
        if total > MAX_ARCHIVE_TOTAL_BYTES {
            return Err(invalid("压缩包解压后过大".to_owned()));
        }
        entries.push(LuckyEntry {
            name: clip(&format!("{name}/{raw_name}")),
            data: bytes,
        });
    }
    if entries.is_empty() {
        return Err(invalid(
            "压缩包中没有找到 Lucky 配置文件（.lkcf）".to_owned(),
        ));
    }
    Ok(entries)
}

fn clip(text: &str) -> String {
    text.chars().take(MAX_NAME_CHARS).collect()
}

/// Decrypts and parses one configuration file.
pub fn parse_document(entry: &LuckyEntry) -> Result<LuckyDocument, ImportError> {
    let plain = decrypt_lkcf(&entry.data)?;
    serde_json::from_slice(&plain).map_err(|error| {
        ImportError::InvalidInput(format!("{}：不是有效的 Lucky 配置（{error}）", entry.name))
    })
}

// ---------------------------------------------------------------------------
// The Lucky JSON model (PascalCase keys; a "flex string" is a string or a char array)
// ---------------------------------------------------------------------------

fn de_flex_strings<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Flex {
        Str(String),
        Chars(Vec<String>),
    }
    match Flex::deserialize(deserializer)? {
        Flex::Str(text) if text.is_empty() => Ok(Vec::new()),
        Flex::Str(text) => Ok(vec![text]),
        Flex::Chars(chars) => Ok(chars),
    }
}

/// One Lucky sub-rule (a `ProxyList` element) or a rule's default site.
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
struct LuckySite {
    key: String,
    enable: bool,
    remark: String,
    domains: Vec<String>,
    locations: Vec<String>,
    web_service_type: String,
    location_insecure_skip_verify: bool,
    use_target_host: bool,
    disable_keep_alives: bool,
    #[serde(rename = "AddRemoteIPToHeader")]
    add_remote_ip_to_header: bool,
    add_proto_to_header: bool,
    enable_basic_auth: bool,
    basic_auth_user: String,
    basic_auth_passwd: String,
    #[serde(deserialize_with = "de_flex_strings")]
    basic_auth_user_list: Vec<String>,
    #[serde(rename = "SafeIPMode")]
    safe_ip_mode: String,
    enable_access_log: bool,
    enable_cross_domain: bool,
    #[serde(rename = "CorazaWAFInstance")]
    coraza_waf_instance: String,
    custom_output_text: String,
    other_params: HashMap<String, serde_json::Value>,
}

/// One Lucky reverse-proxy listener rule (a `ReverseProxyRuleList` element).
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
struct LuckyListener {
    rule_name: String,
    enable: bool,
    #[serde(rename = "ListenIP")]
    listen_ip: String,
    listen_port: i64,
    auto_options_firewall: bool,
    network: String,
    #[serde(rename = "EnableTLS")]
    enable_tls: bool,
    http3: bool,
    #[serde(rename = "TLSMinVersion")]
    tls_min_version: i64,
    default_proxy: LuckySite,
    proxy_list: Vec<LuckySite>,
    /// The rule's WAF instance; a sub-rule naming `main` inherits it.
    #[serde(rename = "CorazaWAFInstance")]
    coraza_waf_instance: String,
}

/// A decrypted Lucky document: only the top-level fields the Web service
/// import recognises are modelled; the rest belong to other modules' importers
/// (their key names are kept for the report).
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct LuckyDocument {
    #[serde(rename = "ReverseProxyRuleList")]
    reverse_proxy_rule_list: Vec<LuckyListener>,
    /// PROXY protocol trusted sources from the base settings (`lucky_base.lkcf`).
    #[serde(
        rename = "ProxyProtocolTrustedCIDRs",
        deserialize_with = "de_flex_strings"
    )]
    proxy_protocol_trusted_cidrs: Vec<String>,
    #[serde(flatten)]
    unhandled: BTreeMap<String, serde::de::IgnoredAny>,
}

impl LuckyDocument {
    pub fn is_empty(&self) -> bool {
        self.reverse_proxy_rule_list.is_empty()
    }

    /// The reverse-proxy listener rules in the document.
    pub fn rule_count(&self) -> usize {
        self.reverse_proxy_rule_list.len()
    }

    /// Top-level keys this importer leaves to other modules.
    pub fn unhandled_keys(&self) -> Vec<String> {
        self.unhandled.keys().cloned().collect()
    }

    /// The PROXY protocol trusted sources named in the base settings.
    pub fn proxy_trusted_sources(&self) -> Vec<String> {
        self.proxy_protocol_trusted_cidrs
            .iter()
            .flat_map(|text| text.split(['\n', ',']))
            .map(str::trim)
            .filter(|source| !source.is_empty())
            .map(str::to_owned)
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Mapping
// ---------------------------------------------------------------------------

/// The sub-rule value meaning "use the listener rule's WAF instance".
const WAF_INHERIT: &str = "main";
const WAF_NOTE: &str = "站点引用的 WAF 实例（lucky_coraza.lkcf）需另行导入或手动创建；子规则的 WAF 为 main 时已改为监听规则使用的实例";
const DISABLED_NOTE: &str = "导入的监听规则默认停用：请先停止 Lucky 中对应的规则，再在 FerrumGate 中启用；HTTPS 站点需要先在证书模块中启用对应证书";

/// A note attached to a site that needs the administrator's attention.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Note {
    /// The Lucky site type has no FerrumGate equivalent (site skipped).
    UnsupportedType(String),
    ThirdPartyLogin,
    ThirdPartyMissing,
    /// The authentication could not be migrated (imported disabled).
    AuthDisabled,
    GlobalIpWhitelist,
}

impl Note {
    /// The per-site line shown in the report.
    fn short(&self) -> String {
        match self {
            Self::UnsupportedType(kind) => format!("站点类型 {kind:?} 暂不支持"),
            Self::ThirdPartyLogin => "使用第三方登录".to_owned(),
            Self::ThirdPartyMissing => "第三方身份无法随配置迁移".to_owned(),
            Self::AuthDisabled => "认证无法迁移，站点停用".to_owned(),
            Self::GlobalIpWhitelist => "原规则使用全局 IP 白名单".to_owned(),
        }
    }

    /// The listener-level explanation with the follow-up action.
    fn guidance(&self) -> &str {
        match self {
            Self::UnsupportedType(_) => "暂不支持的站点类型",
            Self::ThirdPartyLogin => {
                "第三方登录原本经过 Lucky 官方中转服务器；请先在「Web 服务 → 全局设置」填写你自己的 OAuth 提供方与回调地址，并把允许的第三方身份（提供方:标识）填进站点的第三方登录允许列表，在此之前仅能使用站点用户登录"
            }
            Self::ThirdPartyMissing => {
                "引用的第三方身份无法随配置迁移（FerrumGate 不导入 Lucky 第三方身份表 lucky_thirdPartyAuthManager.lkcf），请手动填写到站点的第三方登录允许列表"
            }
            Self::AuthDisabled => {
                "这些站点的认证无法迁移（没有站点用户与可解析的第三方身份，或只有代理站点支持站点认证），为避免去掉认证后暴露，不会以启用状态导入（添加站点用户或改用代理站点后再启用）"
            }
            Self::GlobalIpWhitelist => {
                "原规则使用全局 IP 白名单，迁移后未启用访问控制，请注意暴露面"
            }
        }
    }
}

fn resolve_waf(site: &str, listener: &str) -> String {
    if site == WAF_INHERIT {
        listener.to_owned()
    } else {
        site.to_owned()
    }
}

/// A flag from the other parameters (`OtherParams`).
fn other_flag(site: &LuckySite, name: &str) -> bool {
    site.other_params
        .get(name)
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
}

/// A string list from the other parameters; empty items are dropped.
fn other_strings(site: &LuckySite, name: &str) -> Vec<String> {
    site.other_params
        .get(name)
        .and_then(serde_json::Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(serde_json::Value::as_str)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Whether a `name:password` line can be saved as a FerrumGate site user:
/// bcrypt's input limit applies, and a `$2` value is kept only when it is
/// a well-formed hash.
fn usable_user_line(line: &str) -> bool {
    let Some((name, pass)) = line.split_once(':') else {
        return false;
    };
    !name.is_empty()
        && !pass.is_empty()
        && pass != MASK
        && pass.len() <= MAX_PASSWORD_BYTES
        && (!pass.starts_with("$2") || is_hash(line))
}

/// Site user lines (`name:password`). Some Lucky versions store the whole
/// `user:pass` text as an array of single characters; it is joined back first.
fn lucky_users(site: &LuckySite) -> Vec<String> {
    let mut list = site.basic_auth_user_list.clone();
    if list.len() > 1 && list.iter().all(|item| item.chars().count() == 1) {
        list = vec![list.join("")];
    }
    let mut users = Vec::new();
    for item in &list {
        for piece in item.split(['\n', ',']) {
            let piece = piece.trim();
            if usable_user_line(piece) {
                users.push(piece.to_owned());
            }
        }
    }
    if !site.basic_auth_user.is_empty() && !site.basic_auth_passwd.is_empty() {
        let line = format!("{}:{}", site.basic_auth_user, site.basic_auth_passwd);
        if usable_user_line(&line) {
            users.push(line);
        }
    }
    users
}

/// Splits domains into accepted and rejected ones.
fn split_domains(domains: &[String]) -> (Vec<String>, Vec<String>) {
    let mut good = Vec::new();
    let mut bad = Vec::new();
    for domain in domains {
        let trimmed = domain.trim();
        if !trimmed.is_empty()
            && !trimmed.contains(char::is_whitespace)
            && !trimmed.contains('/')
            && trimmed.contains('.')
        {
            good.push(trimmed.to_owned());
        } else {
            bad.push(domain.clone());
        }
    }
    (good, bad)
}

fn sanitize_key(key: &str) -> String {
    key.trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .collect()
}

/// Lucky's TLS minimum value to a FerrumGate version string.
fn min_tls_version(version: i64) -> &'static str {
    match version {
        0 => "1.0",
        1 => "1.1",
        2 => "1.2",
        3 => "1.3",
        _ => "1.2",
    }
}

/// Maps one sub-rule to a site; `notes` lists what needs confirmation. With
/// `opts.enable`, the rule's and the site's own enabled state are kept.
fn convert_site(
    source: &LuckySite,
    opts: &ConvertOptions,
    listener_enabled: bool,
) -> (Site, Vec<Note>) {
    let mut notes = Vec::new();
    let mut site = Site {
        key: sanitize_key(&source.key),
        name: source.remark.clone(),
        enable: opts.enable && source.enable && listener_enabled,
        domains: source.domains.clone(),
        site_type: SiteKind::Proxy.as_str().to_owned(),
        targets: source.locations.clone(),
        use_target_host: source.use_target_host,
        forwarded_headers: source.add_remote_ip_to_header || source.add_proto_to_header,
        insecure_skip_verify: source.location_insecure_skip_verify,
        disable_keep_alives: source.disable_keep_alives,
        access_log: source.enable_access_log,
        waf: source.coraza_waf_instance.clone(),
        // Cross-origin allowed: any origin.
        cors: if source.enable_cross_domain {
            CorsSite {
                allow_origins: vec!["*".to_owned()],
                ..CorsSite::default()
            }
        } else {
            CorsSite::default()
        },
        ..Site::default()
    };
    // PROXY protocol only applies to Lucky's SNI routing type; a reverse-proxy
    // site never sends a PROXY header (backends without support answer 400).
    if source.web_service_type == "SNIRouting" {
        site.send_proxy_protocol = other_flag(source, "ProxyProtocolV2");
    }
    site.web_auth = other_flag(source, "WebAuth");
    site.basic_auth = source.enable_basic_auth;
    if site.web_auth
        && (other_flag(source, "AllowAllThirdUsers")
            || !other_strings(source, "AllowThirdUserList").is_empty())
    {
        notes.push(Note::ThirdPartyLogin);
        notes.push(Note::ThirdPartyMissing);
    }
    let kind = match source.web_service_type.as_str() {
        "reverseproxy" | "" => SiteKind::Proxy,
        "redirect" | "url" => {
            site.site_type = SiteKind::Redirect.as_str().to_owned();
            site.redirect_to = source.locations.first().cloned().unwrap_or_default();
            site.keep_path = true;
            site.targets.clear();
            SiteKind::Redirect
        }
        "textoutput" => {
            site.site_type = SiteKind::Text.as_str().to_owned();
            site.text_body = source.custom_output_text.clone();
            site.targets.clear();
            SiteKind::Text
        }
        other => {
            notes.push(Note::UnsupportedType(other.to_owned()));
            return (site, notes);
        }
    };
    if site.web_auth || site.basic_auth {
        site.users = lucky_users(source);
        // Without a migratable authentication (or with authentication on a
        // site type that has none) the site is imported disabled, so it is not
        // exposed unprotected.
        let unmigratable = kind != SiteKind::Proxy
            || (site.basic_auth && site.users.is_empty())
            || (site.web_auth && site.users.is_empty());
        if unmigratable {
            site.web_auth = false;
            site.basic_auth = false;
            site.enable = false;
            site.users.clear();
            notes.push(Note::AuthDisabled);
        }
    }
    if source.safe_ip_mode == "whitelist" {
        notes.push(Note::GlobalIpWhitelist);
    }
    (site, notes)
}

/// The site's name in the report: its remark, else its first domain, else its position.
fn display_name(site: &Site, fallback: String) -> String {
    if !site.name.trim().is_empty() {
        site.name.trim().to_owned()
    } else if let Some(domain) = site.domains.first() {
        domain.clone()
    } else {
        fallback
    }
}

fn entry_label(listener_label: &str, site_name: &str) -> String {
    format!("{listener_label}/{site_name}")
}

/// Runs the configuration validator on one drafted listener and splits the
/// problems into listener-level ones and per-site ones (by site index).
fn probe_problems(shell: &Listener, sites: &[Site]) -> (Vec<String>, Vec<Vec<String>>) {
    let config = FileConfig {
        listeners: vec![Listener {
            sites: sites.to_vec(),
            ..shell.clone()
        }],
        ..FileConfig::default()
    };
    const SITE_PREFIX: &str = "listeners[0].sites[";
    let mut shell_problems = Vec::new();
    let mut site_problems = vec![Vec::new(); sites.len()];
    for problem in validate(&config) {
        let Some(rest) = problem.field.strip_prefix(SITE_PREFIX) else {
            shell_problems.push(format!(
                "{}：{}",
                problem
                    .field
                    .strip_prefix("listeners[0].")
                    .unwrap_or(&problem.field),
                problem.reason
            ));
            continue;
        };
        match rest.split_once(']') {
            Some((index, field)) if field.starts_with('.') => match index.parse::<usize>() {
                Ok(index) if index < sites.len() => {
                    site_problems[index].push(format!("{}：{}", &field[1..], problem.reason))
                }
                _ => shell_problems.push(format!("{}：{}", problem.field, problem.reason)),
            },
            _ => shell_problems.push(format!("{}：{}", problem.field, problem.reason)),
        }
    }
    (shell_problems, site_problems)
}

/// One configuration file after parsing: `result` is the document, or the
/// reason the file could not be decoded, expanded or parsed.
#[derive(Clone, Debug)]
pub struct ParsedEntry {
    pub name: String,
    pub result: Result<LuckyDocument, ImportError>,
}

/// Decodes and parses every uploaded file. A file that cannot be read is
/// reported in place (the administrator fixes that file and uploads again);
/// only a request that is empty or over the file limit fails as a whole.
/// The inflated size of all archives together is capped at
/// [`MAX_ARCHIVE_TOTAL_BYTES`].
pub fn parse_uploads(files: &[LuckyUpload]) -> Result<Vec<ParsedEntry>, ImportError> {
    if files.is_empty() || files.len() > MAX_UPLOAD_FILES {
        return Err(ImportError::InvalidInput(format!(
            "一次上传 1..={MAX_UPLOAD_FILES} 个文件"
        )));
    }
    let mut parsed = Vec::new();
    let mut inflated = 0usize;
    for upload in files {
        let expanded = upload
            .decode()
            .and_then(|data| expand_upload(&upload.name, data));
        match expanded {
            Ok(entries) => {
                inflated += entries.iter().map(|entry| entry.data.len()).sum::<usize>();
                if inflated > MAX_ARCHIVE_TOTAL_BYTES {
                    return Err(ImportError::TooLarge {
                        size: inflated,
                        limit: MAX_ARCHIVE_TOTAL_BYTES,
                    });
                }
                parsed.extend(entries.into_iter().map(|entry| ParsedEntry {
                    result: parse_document(&entry),
                    name: entry.name,
                }));
            }
            Err(error) => parsed.push(ParsedEntry {
                name: clip(&upload.name),
                result: Err(error),
            }),
        }
    }
    Ok(parsed)
}

/// What a drafted site needs to know about its listener rule.
struct SiteContext<'a> {
    label: &'a str,
    rule: &'a LuckyListener,
    known_certs: &'a [String],
    /// Whether the import was asked to keep Lucky's enabled state.
    enable: bool,
}

/// Maps one Lucky site onto its report entry and draft. Returns the
/// human-readable warnings for this site (domain problems, skip reasons).
fn draft_site(
    site: Site,
    notes: &[Note],
    default: bool,
    fallback: &str,
    ctx: &SiteContext<'_>,
) -> (SitePlan, Site, Vec<String>) {
    let mut site = site;
    let mut warnings = Vec::new();
    let unsupported = notes.iter().find_map(|note| match note {
        Note::UnsupportedType(kind) => Some(format!("站点类型 {kind:?} 暂不支持")),
        _ => None,
    });
    let mut name = site.name.trim().to_owned();
    if name.is_empty() {
        name = site.domains.first().cloned().unwrap_or_default();
    }
    if name.is_empty() {
        name = fallback.to_owned();
    }
    let label = entry_label(ctx.label, &name);
    if default {
        // The default rule takes every request no site matches: the catch-all.
        site.domains = vec!["*".to_owned()];
    } else {
        let (domains, bad) = split_domains(&site.domains);
        if !bad.is_empty() {
            warnings.push(format!(
                "{label}: 域名 {} 格式不正确，已忽略",
                bad.join("、")
            ));
        }
        site.domains = domains;
    }
    site.name.clone_from(&name);
    let mut skipped = unsupported.clone();
    if skipped.is_none() && site.domains.is_empty() {
        warnings.push(format!("{label}: 没有可用的域名，已跳过"));
        skipped = Some("没有可用的域名".to_owned());
    }
    if let Some(reason) = &unsupported {
        warnings.push(format!("{label}: {reason}，已跳过"));
    }
    let mut site_warnings: Vec<String> = notes
        .iter()
        .filter(|note| !matches!(note, Note::UnsupportedType(_)))
        .map(Note::short)
        .collect();
    if ctx.enable
        && ctx.rule.enable
        && !site.enable
        && skipped.is_none()
        && !notes.contains(&Note::AuthDisabled)
    {
        site_warnings.push("在 Lucky 中处于停用状态，导入后保持停用".to_owned());
    }
    let kind = match site.site_type.as_str() {
        "redirect" => SiteKind::Redirect,
        "text" => SiteKind::Text,
        _ => SiteKind::Proxy,
    };
    let extras = ImportedSiteExtras::default();
    let plan = SitePlan {
        name,
        domains: site.domains.clone(),
        kind,
        summary: build_site_summary(kind, &site, &extras),
        source: format!("lucky:{}", ctx.label),
        default,
        skipped,
        warnings: site_warnings,
        ignored: Vec::new(),
        cert_missing: if ctx.rule.enable_tls {
            site.domains
                .iter()
                .filter(|domain| !cert_domains_cover(ctx.known_certs, domain))
                .cloned()
                .collect()
        } else {
            Vec::new()
        },
        cert_files: Vec::new(),
        locations: Vec::new(),
    };
    (plan, site, warnings)
}

/// Records which sites share a feature note, for the listener-level summary.
fn note_feature(features: &mut Vec<(Note, Vec<String>)>, notes: &[Note], name: &str) {
    for note in notes {
        match features.iter_mut().find(|(known, _)| known == note) {
            Some((_, names)) => names.push(name.to_owned()),
            None => features.push((note.clone(), vec![name.to_owned()])),
        }
    }
}

/// One listener rule's conversion output.
struct RuleDraft {
    plan: ListenerPlan,
    shell: Listener,
    warnings: Vec<String>,
    drafts: Vec<(usize, SiteDraft)>,
}

/// Converts one listener rule into its report entry, listener shell,
/// rule-level warnings and site drafts. `listener_index` tags the drafts so
/// the planner pairs them with the report entry. Invalid listener shells
/// and sites that fail configuration validation are reported as skipped.
fn convert_listener(
    rule: &LuckyListener,
    label: &str,
    existing: &[Listener],
    known_certs: &[String],
    opts: &ConvertOptions,
    listener_index: usize,
) -> RuleDraft {
    let listen_ip = if rule.listen_ip.trim().is_empty() {
        "0.0.0.0"
    } else {
        rule.listen_ip.trim()
    };
    // An out-of-range port stays 0 so the validator reports it.
    let port = u16::try_from(rule.listen_port).unwrap_or(0);
    let matched = existing
        .iter()
        .find(|candidate| same_listener_socket(candidate, listen_ip, port, rule.enable_tls));
    let mut warnings = Vec::new();
    let plan = ListenerPlan {
        port,
        tls: rule.enable_tls,
        listen_ip: listen_ip.to_owned(),
        plain_http: false,
        http2: rule.enable_tls,
        // HTTP/3 runs on the same-numbered UDP port and needs HTTPS.
        http3: rule.http3 && rule.enable_tls,
        proxy_protocol: false,
        existing: matched.map(|listener| listener.name.clone()),
        existing_key: matched.map(|listener| listener.key.clone()),
        sites: Vec::new(),
    };
    if rule.http3 && !rule.enable_tls {
        warnings.push(format!("{label}: HTTP/3 需要开启 HTTPS，已忽略"));
    }
    if opts.enable && !rule.enable {
        warnings.push(format!("{label}: 在 Lucky 中处于停用状态，导入后保持停用"));
    }
    let shell = Listener {
        key: sanitize_key(&rule.rule_name),
        name: if rule.rule_name.trim().is_empty() {
            format!("lucky {listen_ip}:{port}")
        } else {
            rule.rule_name.trim().to_owned()
        },
        network: rule.network.trim().to_owned(),
        listen_ip: listen_ip.to_owned(),
        port,
        tls: rule.enable_tls,
        min_tls: min_tls_version(rule.tls_min_version).to_owned(),
        auto_firewall: rule.auto_options_firewall,
        ..Listener::default()
    };
    let ctx = SiteContext {
        label,
        rule,
        known_certs,
        enable: opts.enable,
    };
    let mut drafted: Vec<(SitePlan, Site)> = Vec::new();
    let mut features: Vec<(Note, Vec<String>)> = Vec::new();
    for (position, source) in rule.proxy_list.iter().enumerate() {
        let (site, notes) = convert_site(source, opts, rule.enable);
        let site = Site {
            waf: resolve_waf(&site.waf, &rule.coraza_waf_instance),
            ..site
        };
        let (entry, site, site_warnings) =
            draft_site(site, &notes, false, &format!("站点 {}", position + 1), &ctx);
        note_feature(&mut features, &notes, &entry.name);
        warnings.extend(site_warnings);
        drafted.push((entry, site));
    }
    // A default rule without a backend (or of a non-proxy type) is only the
    // placeholder Lucky fills in; it carries nothing to import.
    let (site, notes) = convert_site(&rule.default_proxy, opts, rule.enable);
    if !site.targets.is_empty() || site.site_type != SiteKind::Proxy.as_str() {
        let site = Site {
            waf: resolve_waf(&site.waf, &rule.coraza_waf_instance),
            ..site
        };
        let (entry, site, site_warnings) = draft_site(site, &notes, true, "默认站点", &ctx);
        note_feature(&mut features, &notes, "默认站点");
        warnings.extend(site_warnings);
        drafted.push((entry, site));
    }
    for (note, names) in &features {
        warnings.push(format!(
            "{label}: {}：{}",
            note.guidance(),
            names.join("、")
        ));
    }
    let (mut entries, sites): (Vec<SitePlan>, Vec<Site>) = drafted.into_iter().unzip();
    let (shell_problems, site_problems) = probe_problems(&shell, &sites);
    if shell_problems.is_empty() {
        for (entry, problems) in entries.iter_mut().zip(&site_problems) {
            if entry.skipped.is_none() && !problems.is_empty() {
                entry.skipped = Some(format!("站点配置无效：{}", problems.join("；")));
            }
        }
    } else {
        let reason = format!("监听规则无效：{}", shell_problems.join("；"));
        warnings.push(format!("{label}: 跳过，{reason}"));
        for entry in &mut entries {
            entry.skipped = Some(reason.clone());
        }
    }
    let drafts = entries
        .iter()
        .zip(sites)
        .filter(|(entry, _)| entry.skipped.is_none())
        .map(|(entry, site)| {
            (
                listener_index,
                SiteDraft {
                    site,
                    extras: ImportedSiteExtras::default(),
                    is_default: entry.default,
                },
            )
        })
        .collect();
    RuleDraft {
        plan: ListenerPlan {
            sites: entries,
            ..plan
        },
        shell,
        warnings,
        drafts,
    }
}

/// The Web service part of a Lucky document: the user-facing report with
/// its site drafts, one listener shell per report entry, and the parts of
/// the document this importer leaves alone.
#[derive(Clone, Debug, PartialEq)]
pub struct LuckyPlan {
    pub plan: ImportPlan,
    /// Listener shells in report order (network, TLS minimum, auto firewall).
    pub shells: Vec<Listener>,
    /// Top-level keys the other modules' importers own.
    pub unhandled: Vec<String>,
    /// PROXY protocol trusted sources; FerrumGate has no setting for them.
    pub proxy_trusted_sources: Vec<String>,
}

/// Converts the reverse-proxy rules of a Lucky document into an import
/// plan. `existing` and `known_certs` describe the saved configuration;
/// `opts.enable` keeps Lucky's own enabled state instead of importing
/// everything disabled.
pub fn convert_lucky(
    document: &LuckyDocument,
    existing: &[Listener],
    known_certs: &[String],
    opts: &ConvertOptions,
) -> Result<LuckyPlan, ImportError> {
    let rules = &document.reverse_proxy_rule_list;
    if rules.is_empty() {
        return Err(ImportError::InvalidInput(
            "Lucky 配置中没有反向代理监听规则".to_owned(),
        ));
    }
    if rules.len() > MAX_IMPORT_RULES {
        return Err(ImportError::InvalidInput(format!(
            "Lucky 配置包含 {} 条监听规则，超过上限 {MAX_IMPORT_RULES}",
            rules.len()
        )));
    }
    let mut listener_plans = Vec::with_capacity(rules.len());
    let mut shells = Vec::with_capacity(rules.len());
    let mut drafts = Vec::new();
    let mut warnings = Vec::new();
    let mut skipped = 0;
    let mut waf_referenced = false;
    for (index, rule) in rules.iter().enumerate() {
        let label = if rule.rule_name.trim().is_empty() {
            format!("第 {} 个监听规则", index + 1)
        } else {
            rule.rule_name.trim().to_owned()
        };
        let drafted = convert_listener(rule, &label, existing, known_certs, opts, index);
        skipped += drafted.plan.sites.len() - drafted.drafts.len();
        waf_referenced |= drafted
            .drafts
            .iter()
            .any(|(_, draft)| !draft.site.waf.is_empty());
        if drafted.drafts.is_empty() {
            warnings.push(format!("{label}: 没有可导入的站点，已跳过"));
        }
        warnings.extend(drafted.warnings);
        drafts.extend(drafted.drafts);
        listener_plans.push(drafted.plan);
        shells.push(drafted.shell);
    }
    if waf_referenced {
        warnings.push(WAF_NOTE.to_owned());
    }
    if !drafts.is_empty() && !opts.enable {
        warnings.push(DISABLED_NOTE.to_owned());
    }
    Ok(LuckyPlan {
        plan: ImportPlan {
            report: NginxImportReport {
                listeners: listener_plans,
                warnings,
                sites: drafts.len(),
                skipped,
                applied: false,
            },
            drafts,
        },
        shells,
        unhandled: document.unhandled_keys(),
        proxy_trusted_sources: document.proxy_trusted_sources(),
    })
}

/// Encryptors mirroring Lucky's writers, so the decoders are checked
/// against independently built files (the shared fixture covers a real one).
#[cfg(test)]
pub(crate) mod test_support {
    use std::io::Write as _;

    use super::*;

    pub fn encrypt_v1(plain: &[u8]) -> Vec<u8> {
        use aes::cipher::{BlockCipherEncrypt, KeyInit};
        let (key, iv) = ([7u8; 32], [9u8; 16]);
        let pad = 16 - plain.len() % 16;
        let mut padded = plain.to_vec();
        padded.resize(padded.len() + pad, u8::try_from(pad).expect("pad"));
        let cipher = aes::Aes256::new((&key).into());
        let mut out = vec![0x01];
        out.extend_from_slice(&key);
        out.extend_from_slice(&iv);
        let mut previous = iv;
        for mut block in padded.as_chunks::<16>().0.iter().copied() {
            for (byte, prev) in block.iter_mut().zip(&previous) {
                *byte ^= prev;
            }
            cipher.encrypt_block((&mut block).into());
            previous = block;
            out.extend_from_slice(&block);
        }
        out
    }

    pub fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(bytes).expect("gzip write");
        encoder.finish().expect("gzip finish")
    }

    pub fn encrypt_v2(plain: &[u8]) -> Vec<u8> {
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        let (key, nonce) = ([11u8; 32], [13u8; 12]);
        let cipher = aes_gcm::Aes256Gcm::new((&key).into());
        let sealed = cipher
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: plain,
                    aad: &[],
                },
            )
            .expect("seal");
        let mut payload = key.to_vec();
        payload.extend_from_slice(&nonce);
        payload.extend_from_slice(&sealed);
        let mut head = [0u8; 24];
        head[..4].copy_from_slice(b"LKCF");
        head[4] = 0x02;
        head[5] = 1;
        head[8..12].copy_from_slice(&u32::try_from(payload.len()).expect("len").to_be_bytes());
        head[12..16].copy_from_slice(&u32::try_from(plain.len()).expect("len").to_be_bytes());
        let header_checksum = crc16_ccitt(&head[..16]).to_be_bytes();
        head[16..18].copy_from_slice(&header_checksum);
        head[18..22].copy_from_slice(&crc32_ieee(&payload).to_be_bytes());
        let mut out = head.to_vec();
        out.extend_from_slice(&payload);
        // Stands in for the signature data Lucky appends after the payload.
        out.extend(std::iter::repeat_n(0xab, 256));
        out
    }

    pub fn zip_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data) in entries {
            writer
                .start_file(
                    *name,
                    zip::write::SimpleFileOptions::default()
                        .compression_method(zip::CompressionMethod::Stored),
                )
                .expect("zip entry");
            writer.write_all(data).expect("zip write");
        }
        writer.finish().expect("zip finish").into_inner()
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use serde_json::json;

    use super::test_support::{encrypt_v1, encrypt_v2, gzip, zip_of};
    use super::*;

    /// Lucky 3.0.0's default DDNS configuration, as the application wrote it.
    const REAL_V2: &[u8] =
        include_bytes!("../../../../../tests/fixtures/lucky/lucky3_ddns_default.lkcf");
    /// What a test tampers with, and how.
    type Tamper = (&'static str, fn(&mut [u8]));

    fn document(data: Vec<u8>) -> Result<LuckyDocument, ImportError> {
        parse_document(&LuckyEntry {
            name: "lucky_reverseproxy.lkcf".to_owned(),
            data,
        })
    }

    fn text(value: serde_json::Value) -> Result<LuckyDocument, ImportError> {
        document(value.to_string().into_bytes())
    }

    fn upload(name: &str, data: &str) -> LuckyUpload {
        LuckyUpload {
            name: name.to_owned(),
            data: data.to_owned(),
        }
    }

    #[test]
    fn checksums_match_the_reference_values() {
        assert_eq!(crc16_ccitt(b"123456789"), 0x31C3);
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn v1_round_trip_through_the_wire_format() {
        let plain = br#"{"ReverseProxyRuleList":[]}"#;
        assert_eq!(decrypt_lkcf(&encrypt_v1(plain)).expect("decrypt"), plain);
        assert_eq!(
            decrypt_lkcf(&encrypt_v1(&gzip(plain))).expect("gunzip"),
            plain
        );
    }

    #[test]
    fn v2_round_trip_ignores_trailing_signature_and_rejects_tampering() {
        let plain = br#"{"ReverseProxyRuleList":[]}"#;
        assert_eq!(decrypt_lkcf(&encrypt_v2(plain)).expect("decrypt"), plain);
        let cases: [Tamper; 3] = [
            ("header", |data| data[6] ^= 1),
            ("payload", |data| data[64] ^= 1),
            ("version", |data| {
                data[4] = 3;
                let checksum = crc16_ccitt(&data[..16]).to_be_bytes();
                data[16..18].copy_from_slice(&checksum);
            }),
        ];
        for (what, mutate) in cases {
            let mut tampered = encrypt_v2(plain);
            mutate(&mut tampered);
            assert!(
                decrypt_lkcf(&tampered).is_err(),
                "a tampered {what} must fail"
            );
        }
        assert!(
            decrypt_lkcf(&encrypt_v2(plain)[..30]).is_err(),
            "a truncated file must fail"
        );
    }

    #[test]
    fn v2_real_lucky3_sample_decrypts() {
        let parsed = document(REAL_V2.to_vec()).expect("real sample");
        assert!(
            parsed.is_empty(),
            "DDNS settings carry no reverse-proxy rules"
        );
        assert!(
            parsed
                .unhandled_keys()
                .iter()
                .any(|key| key == "DDNSConfigure"),
            "{:?}",
            parsed.unhandled_keys()
        );
    }

    #[test]
    fn plain_json_and_garbage_are_classified() {
        let plain = br#"{"ReverseProxyRuleList":[]}"#;
        assert_eq!(
            decrypt_lkcf(b"  {\"ReverseProxyRuleList\":[]}\n").expect("plain"),
            plain
        );
        assert!(decrypt_lkcf(b"too short").is_err());
        assert!(decrypt_lkcf(&[0x01; 48]).is_err());
        let mut unknown = encrypt_v1(plain);
        unknown[0] = 2;
        assert_eq!(
            decrypt_lkcf(&unknown).unwrap_err().to_string(),
            "invalid import input: 不支持的 lkcf 版本 2"
        );
        let mut tampered = encrypt_v1(plain);
        tampered[5] ^= 0xff;
        assert!(document(tampered).is_err(), "a tampered key must fail");
        assert!(
            document(encrypt_v1(b"not json at all")).is_err(),
            "decrypted bytes must be JSON"
        );
    }

    #[test]
    fn every_upstream_field_name_is_recognised() {
        // Keys exactly as the upstream mapper (internal/modules/webservice/lucky.go) declares them.
        let site_keys: [(&str, serde_json::Value); 21] = [
            ("Key", json!("k")),
            ("Enable", json!(true)),
            ("Remark", json!("r")),
            ("Domains", json!(["a.test"])),
            ("Locations", json!(["http://127.0.0.1:1"])),
            ("WebServiceType", json!("textoutput")),
            ("LocationInsecureSkipVerify", json!(true)),
            ("UseTargetHost", json!(true)),
            ("DisableKeepAlives", json!(true)),
            ("AddRemoteIPToHeader", json!(true)),
            ("AddProtoToHeader", json!(true)),
            ("EnableBasicAuth", json!(true)),
            ("BasicAuthUser", json!("u")),
            ("BasicAuthPasswd", json!("p")),
            ("BasicAuthUserList", json!(["u:p"])),
            ("SafeIPMode", json!("whitelist")),
            ("EnableAccessLog", json!(true)),
            ("EnableCrossDomain", json!(true)),
            ("CorazaWAFInstance", json!("waf")),
            ("CustomOutputText", json!("hello")),
            ("OtherParams", json!({"WebAuth": true})),
        ];
        for (key, value) in site_keys {
            let parsed: LuckySite = serde_json::from_value(json!({ key: value }))
                .unwrap_or_else(|error| panic!("{key}: {error}"));
            assert_ne!(parsed, LuckySite::default(), "{key} is not recognised");
        }
        let listener_keys: [(&str, serde_json::Value); 12] = [
            ("RuleName", json!("r")),
            ("Enable", json!(true)),
            ("ListenIP", json!("127.0.0.1")),
            ("ListenPort", json!(1)),
            ("AutoOptionsFirewall", json!(true)),
            ("Network", json!("tcp6")),
            ("EnableTLS", json!(true)),
            ("Http3", json!(true)),
            ("TLSMinVersion", json!(3)),
            ("DefaultProxy", json!({"Remark": "d"})),
            ("ProxyList", json!([{}])),
            ("CorazaWAFInstance", json!("waf")),
        ];
        for (key, value) in listener_keys {
            let parsed: LuckyListener = serde_json::from_value(json!({ key: value }))
                .unwrap_or_else(|error| panic!("{key}: {error}"));
            assert_ne!(parsed, LuckyListener::default(), "{key} is not recognised");
        }
    }

    #[test]
    fn listener_mapping_covers_the_documented_fields() {
        let parsed = text(json!({"ReverseProxyRuleList": [{
            "RuleName": "edge", "Enable": true, "ListenIP": "127.0.0.1", "ListenPort": 8443,
            "Network": "tcp4", "EnableTLS": true, "Http3": true, "TLSMinVersion": 3,
            "AutoOptionsFirewall": true, "CorazaWAFInstance": "coraza-main",
            "ProxyList": [{
                "Key": "rule-a", "Enable": true, "Remark": "应用",
                "Domains": ["app.test"], "Locations": ["http://127.0.0.1:9000"],
                "WebServiceType": "reverseproxy", "LocationInsecureSkipVerify": true,
                "UseTargetHost": true, "DisableKeepAlives": true,
                "AddRemoteIPToHeader": true, "AddProtoToHeader": false,
                "EnableAccessLog": true, "EnableCrossDomain": true,
                "SafeIPMode": "whitelist", "CorazaWAFInstance": "main",
                "OtherParams": {"WebAuth": false, "ProxyProtocolV2": true}
            }]
        }]}))
        .expect("parse");
        let plan =
            convert_lucky(&parsed, &[], &[], &ConvertOptions { enable: false }).expect("convert");

        assert_eq!(plan.shells.len(), 1);
        let shell = &plan.shells[0];
        assert_eq!(
            (
                shell.key.as_str(),
                shell.name.as_str(),
                shell.listen_ip.as_str(),
                shell.network.as_str(),
                shell.min_tls.as_str()
            ),
            ("edge", "edge", "127.0.0.1", "tcp4", "1.3")
        );
        assert_eq!(
            (shell.port, shell.tls, shell.auto_firewall, shell.enable),
            (8443, true, true, false)
        );

        let listener = &plan.plan.report.listeners[0];
        assert!(listener.http3, "HTTP/3 follows HTTPS");
        assert_eq!(listener.existing_key, None);
        assert_eq!((plan.plan.report.sites, plan.plan.report.skipped), (1, 0));
        assert_eq!(plan.plan.drafts.len(), 1);
        let SiteDraft {
            site, is_default, ..
        } = &plan.plan.drafts[0].1;
        assert!(!is_default);
        assert_eq!(
            (
                site.key.as_str(),
                site.name.as_str(),
                site.site_type.as_str(),
                site.waf.as_str()
            ),
            ("rule-a", "应用", "proxy", "coraza-main")
        );
        assert_eq!(site.domains, vec!["app.test".to_owned()]);
        assert_eq!(site.targets, vec!["http://127.0.0.1:9000".to_owned()]);
        assert!(
            site.insecure_skip_verify
                && site.use_target_host
                && site.disable_keep_alives
                && site.access_log
                && site.forwarded_headers
        );
        assert!(
            !site.send_proxy_protocol,
            "a reverse-proxy site never sends PROXY to its backend"
        );
        assert_eq!(site.cors.allow_origins, vec!["*".to_owned()]);

        let entry = &listener.sites[0];
        assert_eq!(entry.cert_missing, vec!["app.test".to_owned()]);
        assert!(
            entry.warnings.iter().any(|note| note.contains("IP 白名单")),
            "{:?}",
            entry.warnings
        );
        let warnings = plan.plan.report.warnings.join("\n");
        assert!(warnings.contains("默认停用"), "{warnings}");
    }

    #[test]
    fn default_proxy_becomes_the_catch_all_site() {
        // The shape of an address-only rule: no sub-rules, the default
        // rule carries the backend.
        let parsed = text(json!({"ReverseProxyRuleList": [{
            "RuleName": "plain", "Enable": true, "ListenPort": 8080, "Network": "tcp", "Http3": true,
            "DefaultProxy": {
                "Locations": ["http://192.168.1.8:80"], "WebServiceType": "reverseproxy"
            }
        }]}))
        .expect("parse");
        let plan =
            convert_lucky(&parsed, &[], &[], &ConvertOptions { enable: false }).expect("convert");
        let listener = &plan.plan.report.listeners[0];
        assert!(!listener.http3, "HTTP/3 without HTTPS is dropped");
        assert!(!plan.shells[0].tls);
        assert_eq!(plan.shells[0].min_tls, "1.0");
        assert!(
            plan.plan
                .report
                .warnings
                .iter()
                .any(|warning| warning.contains("HTTP/3 需要开启 HTTPS"))
        );
        assert_eq!(plan.plan.drafts.len(), 1);
        let (_, draft) = &plan.plan.drafts[0];
        assert!(draft.is_default);
        assert_eq!(draft.site.domains, vec!["*".to_owned()]);
        assert_eq!(draft.site.targets, vec!["http://192.168.1.8:80".to_owned()]);
        assert_eq!(draft.site.name, "默认站点");
        assert!(listener.sites[0].default);
        assert_eq!(listener.sites[0].domains, vec!["*".to_owned()]);

        // With sub-rules present the default rule comes last, so the named
        // sites keep winning on their domains.
        let both = text(json!({"ReverseProxyRuleList": [{
            "RuleName": "both", "ListenPort": 8080,
            "ProxyList": [{"Domains": ["app.test"], "Locations": ["http://127.0.0.1:1"]}],
            "DefaultProxy": {"Locations": ["http://127.0.0.1:2"], "Remark": "fallback"}
        }]}))
        .expect("parse");
        let plan =
            convert_lucky(&both, &[], &[], &ConvertOptions { enable: false }).expect("convert");
        let names: Vec<&str> = plan
            .plan
            .drafts
            .iter()
            .map(|(_, draft)| draft.site.name.as_str())
            .collect();
        assert_eq!(names, ["app.test", "fallback"]);
        assert!(plan.plan.drafts[1].1.is_default);
    }

    #[test]
    fn auth_without_migratable_users_disables_the_site() {
        let parsed = text(json!({"ReverseProxyRuleList": [{
            "RuleName": "edge", "Enable": true, "ListenPort": 80,
            "ProxyList": [
                {"Enable": true, "Domains": ["a.test"], "Locations": ["http://127.0.0.1:1"],
                 "OtherParams": {"WebAuth": true}},
                {"Enable": true, "Domains": ["b.test"], "Locations": ["http://127.0.0.1:1"],
                 "EnableBasicAuth": true},
                {"Enable": true, "Domains": ["c.test"], "Locations": ["http://127.0.0.1:1"],
                 "EnableBasicAuth": true,
                 "BasicAuthUserList": ["a", "l", "i", "c", "e", ":", "s", "3", "c", "r", "e", "t"],
                 "BasicAuthUser": "bob", "BasicAuthPasswd": "builder"},
                {"Enable": true, "Domains": ["d.test"], "Locations": ["http://127.0.0.1:1"],
                 "EnableBasicAuth": true,
                 "BasicAuthUserList": [format!("carol:{}", "x".repeat(73)), ":nopass", "eve:"]},
                {"Enable": false, "Domains": ["off.test"], "Locations": ["http://127.0.0.1:1"]}
            ]
        }]}))
        .expect("parse");
        let plan =
            convert_lucky(&parsed, &[], &[], &ConvertOptions { enable: true }).expect("convert");
        let sites: Vec<&Site> = plan
            .plan
            .drafts
            .iter()
            .map(|(_, draft)| &draft.site)
            .collect();
        assert_eq!(sites.len(), 5);
        // Web auth without users or third-party identities.
        assert!(!sites[0].web_auth && !sites[0].enable);
        // Basic auth without users.
        assert!(!sites[1].basic_auth && !sites[1].enable);
        // The character array is restored and the user/pass pair appended.
        assert!(sites[2].basic_auth && sites[2].enable);
        assert_eq!(
            sites[2].users,
            vec!["alice:s3cret".to_owned(), "bob:builder".to_owned()]
        );
        // Every line was unusable, so the site cannot keep its protection.
        assert!(!sites[3].basic_auth && !sites[3].enable);
        assert!(sites[3].users.is_empty());
        // A site Lucky had switched off stays off even when asked to keep states.
        assert!(!sites[4].enable);
        let warnings = plan.plan.report.warnings.join("\n");
        assert!(warnings.contains("认证无法迁移"), "{warnings}");
        assert!(warnings.contains("a.test、b.test、d.test"), "{warnings}");
        assert!(
            plan.plan.report.listeners[0].sites[4]
                .warnings
                .iter()
                .any(|note| note.contains("处于停用状态"))
        );
    }

    #[test]
    fn third_party_login_is_reported_for_manual_follow_up() {
        let parsed = text(json!({"ReverseProxyRuleList": [{
            "RuleName": "edge", "Enable": true, "ListenPort": 80,
            "ProxyList": [{
                "Enable": true,
                "Domains": ["app.test"], "Locations": ["http://127.0.0.1:1"],
                "EnableBasicAuth": true, "BasicAuthUserList": ["alice:s3cret"],
                "OtherParams": {"WebAuth": true, "AllowAllThirdUsers": true}
            }]
        }]}))
        .expect("parse");
        let plan =
            convert_lucky(&parsed, &[], &[], &ConvertOptions { enable: true }).expect("convert");
        assert_eq!(plan.plan.drafts.len(), 1);
        // Site users still log in; the third-party identities need the
        // administrator's own OAuth application first.
        let site = &plan.plan.drafts[0].1.site;
        assert!(site.web_auth && site.basic_auth && site.enable);
        let warnings = plan.plan.report.warnings.join("\n");
        assert!(warnings.contains("第三方登录"), "{warnings}");
        assert!(warnings.contains("第三方身份"), "{warnings}");
        assert!(
            plan.plan.report.listeners[0].sites[0]
                .warnings
                .iter()
                .any(|note| note == "使用第三方登录")
        );
    }

    #[test]
    fn unsupported_types_and_unusable_sites_are_skipped_with_a_reason() {
        let parsed = text(json!({"ReverseProxyRuleList": [{
            "RuleName": "edge", "ListenPort": 80,
            "ProxyList": [
                {"Domains": ["jump.test"], "Locations": ["https://example.com/"], "WebServiceType": "url"},
                {"Domains": ["note.test"], "Locations": [], "WebServiceType": "textoutput",
                 "CustomOutputText": "maintenance"},
                {"Domains": ["sni.test"], "Locations": ["http://127.0.0.1:1"],
                 "WebServiceType": "SNIRouting", "OtherParams": {"ProxyProtocolV2": true}},
                {"Domains": ["ok.test", "bad host", "http://x.test"], "Locations": ["http://127.0.0.1:1"]},
                {"Domains": [], "Locations": ["http://127.0.0.1:1"]},
                {"Domains": ["empty.test"], "Locations": [], "WebServiceType": "textoutput"}
            ]
        }]}))
        .expect("parse");
        let plan =
            convert_lucky(&parsed, &[], &[], &ConvertOptions { enable: false }).expect("convert");
        let listener = &plan.plan.report.listeners[0];
        let reason = |index: usize| listener.sites[index].skipped.as_deref();
        assert_eq!(reason(0), None);
        assert_eq!(listener.sites[0].kind, SiteKind::Redirect);
        assert_eq!(reason(1), None);
        assert_eq!(listener.sites[1].kind, SiteKind::Text);
        assert!(reason(2).is_some_and(|reason| reason.contains("SNIRouting")));
        assert_eq!(reason(3), None);
        assert_eq!(listener.sites[3].domains, vec!["ok.test".to_owned()]);
        assert!(reason(4).is_some_and(|reason| reason.contains("没有可用的域名")));
        assert!(reason(5).is_some_and(|reason| reason.contains("站点配置无效")));
        assert_eq!((plan.plan.report.sites, plan.plan.report.skipped), (3, 3));
        let site = &plan.plan.drafts[0].1.site;
        assert_eq!(
            (site.redirect_to.as_str(), site.keep_path),
            ("https://example.com/", true)
        );
        assert!(site.targets.is_empty());
        assert_eq!(plan.plan.drafts[1].1.site.text_body, "maintenance");
        let warnings = plan.plan.report.warnings.join("\n");
        assert!(
            warnings.contains("域名 bad host、http://x.test 格式不正确，已忽略"),
            "{warnings}"
        );
    }

    #[test]
    fn invalid_listener_rules_are_skipped_whole() {
        let parsed = text(json!({"ReverseProxyRuleList": [
            {"RuleName": "zero", "ListenPort": 70000,
             "ProxyList": [{"Domains": ["a.test"], "Locations": ["http://127.0.0.1:1"]}]},
            {"RuleName": "ok", "ListenPort": 80,
             "ProxyList": [{"Domains": ["b.test"], "Locations": ["http://127.0.0.1:1"]}]}
        ]}))
        .expect("parse");
        let plan =
            convert_lucky(&parsed, &[], &[], &ConvertOptions { enable: false }).expect("convert");
        let skipped = |index: usize| {
            plan.plan.report.listeners[index].sites[0]
                .skipped
                .clone()
                .unwrap_or_default()
        };
        assert!(skipped(0).contains("监听端口不能为 0"), "{}", skipped(0));
        assert_eq!(skipped(1), "");
        assert_eq!((plan.plan.report.sites, plan.plan.report.skipped), (1, 1));
        let warnings = plan.plan.report.warnings.join("\n");
        assert!(
            warnings.contains("zero: 没有可导入的站点，已跳过"),
            "{warnings}"
        );
    }

    #[test]
    fn rules_on_an_existing_socket_merge_into_that_listener() {
        let existing = vec![Listener {
            key: "edge".to_owned(),
            name: "Existing".to_owned(),
            listen_ip: "0.0.0.0".to_owned(),
            port: 443,
            tls: true,
            ..Listener::default()
        }];
        let parsed = text(json!({"ReverseProxyRuleList": [
            {"RuleName": "same", "ListenPort": 443, "EnableTLS": true,
             "ProxyList": [{"Domains": ["a.test"], "Locations": ["http://127.0.0.1:1"]}]},
            {"RuleName": "plain", "ListenPort": 443,
             "ProxyList": [{"Domains": ["b.test"], "Locations": ["http://127.0.0.1:1"]}]}
        ]}))
        .expect("parse");
        let plan = convert_lucky(&parsed, &existing, &[], &ConvertOptions { enable: false })
            .expect("convert");
        let listeners = &plan.plan.report.listeners;
        assert_eq!(listeners[0].existing.as_deref(), Some("Existing"));
        assert_eq!(listeners[0].existing_key.as_deref(), Some("edge"));
        assert_eq!(listeners[1].existing_key, None, "the TLS mode differs");
    }

    #[test]
    fn upload_decoding_and_archive_expansion() {
        let plain = br#"{"ReverseProxyRuleList":[]}"#;
        assert_eq!(
            upload("a.json", "  {\"ReverseProxyRuleList\":[]} \n")
                .decode()
                .expect("json"),
            plain
        );
        let encoded = base64::engine::general_purpose::STANDARD.encode(encrypt_v1(plain));
        assert_eq!(
            upload("a.lkcf", &encoded).decode().expect("base64"),
            encrypt_v1(plain)
        );
        let (head, tail) = encoded.split_at(encoded.len() / 2);
        assert!(
            upload("a.lkcf", &format!("{head}\n{tail}"))
                .decode()
                .is_ok(),
            "line-wrapped base64 is accepted"
        );
        assert!(upload("a.lkcf", "not base64!").decode().is_err());
        assert!(upload("a.lkcf", "").decode().is_err());

        // Only .lkcf / .json members are read; directories and macOS
        // metadata are skipped.
        let archive = zip_of(&[
            ("backup/", b""),
            ("__MACOSX/._lucky_base.lkcf", b"junk"),
            ("lucky_base.lkcf", &encrypt_v2(plain)),
            ("notes.txt", b"ignored"),
            ("sub/._lucky_stun.lkcf", b"junk"),
            ("lucky_reverseproxy.json", plain),
        ]);
        let entries = expand_upload("backup.zip", archive).expect("zip");
        let names: Vec<&str> = entries.iter().map(|entry| entry.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "backup.zip/lucky_base.lkcf",
                "backup.zip/lucky_reverseproxy.json"
            ]
        );
        assert!(entries.iter().all(|entry| parse_document(entry).is_ok()));
        assert!(expand_upload("empty.zip", zip_of(&[("readme.txt", b"x")])).is_err());
        assert!(expand_upload("broken.zip", b"PK\x03\x04broken".to_vec()).is_err());
        assert_eq!(
            expand_upload("single.lkcf", plain.to_vec())
                .expect("single")
                .len(),
            1
        );
    }

    #[test]
    fn uploads_are_parsed_file_by_file() {
        let plain = br#"{"ReverseProxyRuleList":[]}"#.to_vec();
        let archive = zip_of(&[
            ("lucky_base.lkcf", plain.as_slice()),
            ("broken.lkcf", b"{not json"),
        ]);
        let files = vec![
            upload("good.json", "{\"DDNSConfigure\":{}}"),
            upload("bad.lkcf", "%%%"),
            LuckyUpload {
                name: "mixed.zip".to_owned(),
                data: base64::engine::general_purpose::STANDARD.encode(archive),
            },
        ];
        let parsed = parse_uploads(&files).expect("request");
        let outline: Vec<(&str, bool)> = parsed
            .iter()
            .map(|entry| (entry.name.as_str(), entry.result.is_ok()))
            .collect();
        assert_eq!(
            outline,
            [
                ("good.json", true),
                ("bad.lkcf", false),
                ("mixed.zip/lucky_base.lkcf", true),
                ("mixed.zip/broken.lkcf", false),
            ]
        );
        assert!(parse_uploads(&[]).is_err(), "an empty upload is rejected");
        let too_many = vec![upload("a.json", "{}"); MAX_UPLOAD_FILES + 1];
        assert!(parse_uploads(&too_many).is_err());
    }
}
