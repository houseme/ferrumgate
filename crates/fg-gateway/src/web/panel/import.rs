//! Navigation panel import & auto-discovery helpers (WP-29 §3.3 & §6):
//!
//! - Sun-Panel 1.x (`icons[]` with `children[]`) and 2.x (`config.json` +
//!   optional ZIP with image assets) import into a **new disabled panel**
//!   (`enable = false`).
//! - Safe pure-Rust ZIP extractor enforcing entry count (≤ 4096), extracted
//!   JSON size (≤ 4 MiB), total upload size (≤ 16 MiB), per-icon/total inline
//!   icon caps (96 KiB / 3 MiB), and strict path-traversal rejection.
//! - Browser Netscape HTML bookmark file import.
//! - Auto-discovered Web Service site link builder (`build_auto_sites`).

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::Read;

use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
use flate2::read::DeflateDecoder;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::model::{Panel, PanelAlt, PanelLink, limits, lookup_builtin_icon, sniff_image_mime};
use super::validate::{
    normalize_panel, validate_css_color, validate_data_image_uri, validate_safe_url,
};
use crate::web::model::{Listener, Site};

/// Result of importing a panel from Sun-Panel, HTML bookmarks, or Web sites.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportReport {
    pub panel: Panel,
    pub imported_links: usize,
    pub imported_groups: usize,
    pub warnings: Vec<String>,
    pub unmapped_fields: Vec<String>,
}

/// Errors returned by panel import routines.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImportError {
    PayloadTooLarge { size: usize, max: usize },
    JsonTooLarge { size: usize, max: usize },
    TooManyZipEntries { count: usize, max: usize },
    PathTraversal(String),
    InvalidZip(String),
    InvalidFormat(String),
    TooManyLinks { count: usize, max: usize },
}

impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PayloadTooLarge { size, max } => {
                write!(f, "import payload {size} bytes exceeds maximum {max} bytes")
            }
            Self::JsonTooLarge { size, max } => {
                write!(f, "extracted JSON {size} bytes exceeds maximum {max} bytes")
            }
            Self::TooManyZipEntries { count, max } => {
                write!(f, "ZIP archive has {count} entries (maximum {max})")
            }
            Self::PathTraversal(name) => {
                write!(f, "ZIP entry contains unsafe path traversal: '{name}'")
            }
            Self::InvalidZip(msg) => write!(f, "invalid ZIP archive: {msg}"),
            Self::InvalidFormat(msg) => write!(f, "unsupported or malformed import data: {msg}"),
            Self::TooManyLinks { count, max } => {
                write!(f, "imported link count {count} exceeds maximum {max}")
            }
        }
    }
}

impl std::error::Error for ImportError {}

// ---------------------------------------------------------------------------
// Safe pure-Rust ZIP reader (Stored + Deflate, EOCD + Central Directory)
// ---------------------------------------------------------------------------

const ZIP_LOCAL_MAGIC: [u8; 4] = [0x50, 0x4b, 0x03, 0x04];
const ZIP_CD_MAGIC: [u8; 4] = [0x50, 0x4b, 0x01, 0x02];
const ZIP_EOCD_MAGIC: [u8; 4] = [0x50, 0x4b, 0x05, 0x06];

#[derive(Debug)]
struct ZipEntry {
    name: String,
    compression_method: u16,
    compressed_size: usize,
    uncompressed_size: usize,
    local_header_offset: usize,
}

/// Validates a ZIP entry path against directory traversal and absolute paths.
pub fn validate_zip_entry_name(name: &str) -> Result<String, ImportError> {
    if name.is_empty() || name.contains('\0') || name.contains('\\') {
        return Err(ImportError::PathTraversal(name.to_owned()));
    }
    if name.starts_with('/') {
        return Err(ImportError::PathTraversal(name.to_owned()));
    }
    if name.len() >= 2 && name.as_bytes()[0].is_ascii_alphabetic() && name.as_bytes()[1] == b':' {
        return Err(ImportError::PathTraversal(name.to_owned()));
    }
    for segment in name.split('/') {
        if segment == ".." {
            return Err(ImportError::PathTraversal(name.to_owned()));
        }
    }
    Ok(name.trim_start_matches("./").to_owned())
}

fn read_u16_le(buf: &[u8], offset: usize) -> Option<u16> {
    let slice = buf.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(buf: &[u8], offset: usize) -> Option<u32> {
    let slice = buf.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn parse_zip_directory(data: &[u8]) -> Result<Vec<ZipEntry>, ImportError> {
    if data.len() < 22 {
        return Err(ImportError::InvalidZip("archive truncated".into()));
    }
    let min_eocd = data.len().saturating_sub(22 + 65_535);
    let mut eocd_pos = None;
    let mut pos = data.len() - 22;
    loop {
        if data.get(pos..pos + 4) == Some(&ZIP_EOCD_MAGIC) {
            let comment_len = read_u16_le(data, pos + 20).unwrap_or(0) as usize;
            if pos + 22 + comment_len == data.len() {
                eocd_pos = Some(pos);
                break;
            }
        }
        if pos == min_eocd {
            break;
        }
        pos -= 1;
    }
    let eocd = eocd_pos
        .ok_or_else(|| ImportError::InvalidZip("missing end-of-central-directory record".into()))?;

    let entry_count = read_u16_le(data, eocd + 10)
        .ok_or_else(|| ImportError::InvalidZip("truncated EOCD".into()))?
        as usize;
    if entry_count > limits::MAX_SUNPANEL_ZIP_ENTRIES {
        return Err(ImportError::TooManyZipEntries {
            count: entry_count,
            max: limits::MAX_SUNPANEL_ZIP_ENTRIES,
        });
    }

    let cd_size = read_u32_le(data, eocd + 12)
        .ok_or_else(|| ImportError::InvalidZip("truncated EOCD".into()))?
        as usize;
    let cd_offset = read_u32_le(data, eocd + 16)
        .ok_or_else(|| ImportError::InvalidZip("truncated EOCD".into()))?
        as usize;
    let cd_end = cd_offset
        .checked_add(cd_size)
        .filter(|&end| end <= eocd)
        .ok_or_else(|| ImportError::InvalidZip("central directory out of bounds".into()))?;

    let mut entries = Vec::with_capacity(entry_count.min(256));
    let mut cursor = cd_offset;
    while cursor < cd_end {
        if entries.len() >= limits::MAX_SUNPANEL_ZIP_ENTRIES {
            return Err(ImportError::TooManyZipEntries {
                count: entries.len() + 1,
                max: limits::MAX_SUNPANEL_ZIP_ENTRIES,
            });
        }
        if data.get(cursor..cursor + 4) != Some(&ZIP_CD_MAGIC) {
            return Err(ImportError::InvalidZip(
                "invalid central directory header".into(),
            ));
        }
        let method = read_u16_le(data, cursor + 10)
            .ok_or_else(|| ImportError::InvalidZip("truncated central directory".into()))?;
        let comp_size = read_u32_le(data, cursor + 20)
            .ok_or_else(|| ImportError::InvalidZip("truncated central directory".into()))?
            as usize;
        let uncomp_size = read_u32_le(data, cursor + 24)
            .ok_or_else(|| ImportError::InvalidZip("truncated central directory".into()))?
            as usize;
        let name_len = read_u16_le(data, cursor + 28)
            .ok_or_else(|| ImportError::InvalidZip("truncated central directory".into()))?
            as usize;
        let extra_len = read_u16_le(data, cursor + 30)
            .ok_or_else(|| ImportError::InvalidZip("truncated central directory".into()))?
            as usize;
        let comment_len = read_u16_le(data, cursor + 32)
            .ok_or_else(|| ImportError::InvalidZip("truncated central directory".into()))?
            as usize;
        let local_offset = read_u32_le(data, cursor + 42)
            .ok_or_else(|| ImportError::InvalidZip("truncated central directory".into()))?
            as usize;

        let name_start = cursor + 46;
        let name_end = name_start
            .checked_add(name_len)
            .filter(|&e| e <= cd_end)
            .ok_or_else(|| ImportError::InvalidZip("entry filename out of bounds".into()))?;
        let raw_name = std::str::from_utf8(&data[name_start..name_end])
            .map_err(|_| ImportError::InvalidZip("non-UTF-8 ZIP entry filename".into()))?;
        let clean_name = validate_zip_entry_name(raw_name)?;

        cursor = name_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
            .filter(|&e| e <= cd_end)
            .ok_or_else(|| ImportError::InvalidZip("central directory record overflow".into()))?;

        if clean_name.ends_with('/') {
            continue;
        }

        entries.push(ZipEntry {
            name: clean_name,
            compression_method: method,
            compressed_size: comp_size,
            uncompressed_size: uncomp_size,
            local_header_offset: local_offset,
        });
    }

    Ok(entries)
}

fn extract_zip_entry(
    data: &[u8],
    entry: &ZipEntry,
    max_bytes: usize,
) -> Result<Vec<u8>, ImportError> {
    if entry.uncompressed_size > max_bytes {
        return Err(ImportError::JsonTooLarge {
            size: entry.uncompressed_size,
            max: max_bytes,
        });
    }
    let off = entry.local_header_offset;
    if data.get(off..off + 4) != Some(&ZIP_LOCAL_MAGIC) {
        return Err(ImportError::InvalidZip(format!(
            "invalid local file header for '{}'",
            entry.name
        )));
    }
    let name_len = read_u16_le(data, off + 26)
        .ok_or_else(|| ImportError::InvalidZip("truncated local header".into()))?
        as usize;
    let extra_len = read_u16_le(data, off + 28)
        .ok_or_else(|| ImportError::InvalidZip("truncated local header".into()))?
        as usize;
    let payload_start = off
        .checked_add(30)
        .and_then(|v| v.checked_add(name_len))
        .and_then(|v| v.checked_add(extra_len))
        .ok_or_else(|| ImportError::InvalidZip("local header offset overflow".into()))?;
    let payload_end = payload_start
        .checked_add(entry.compressed_size)
        .filter(|&end| end <= data.len())
        .ok_or_else(|| ImportError::InvalidZip("compressed payload out of bounds".into()))?;
    let payload = &data[payload_start..payload_end];

    match entry.compression_method {
        0 => {
            if payload.len() > max_bytes {
                return Err(ImportError::JsonTooLarge {
                    size: payload.len(),
                    max: max_bytes,
                });
            }
            Ok(payload.to_vec())
        }
        8 => {
            let mut decoder = DeflateDecoder::new(payload).take((max_bytes as u64) + 1);
            let mut out = Vec::with_capacity(entry.uncompressed_size.min(max_bytes));
            decoder
                .read_to_end(&mut out)
                .map_err(|e| ImportError::InvalidZip(format!("deflate failed: {e}")))?;
            if out.len() > max_bytes {
                return Err(ImportError::JsonTooLarge {
                    size: out.len(),
                    max: max_bytes,
                });
            }
            Ok(out)
        }
        method => Err(ImportError::InvalidZip(format!(
            "unsupported ZIP compression method {method}"
        ))),
    }
}

// ---------------------------------------------------------------------------
// Sun-Panel 1.x & 2.x importer (WP-29 §3.3 & §6)
// ---------------------------------------------------------------------------

/// Imports a Sun-Panel 1.x or 2.x export from raw JSON or a ZIP archive.
///
/// Format differences between Sun-Panel versions:
/// - **Sun-Panel 1.x** (e.g. `1.3`): standalone JSON (`appName: "Sun-Panel-Config"`,
///   `version: 1` or `"1.x"`) with top-level `icons` array of groups; each group
///   has `title` and `children[]` where items hold `title`, `url`, `lanUrl`,
///   `description`, `openMethod`, and `icon: { itemType, src, text, backgroundColor }`.
/// - **Sun-Panel 2.x** (e.g. `2.0`): either standalone `config.json` or a ZIP
///   archive containing `config.json` (or `sun-panel*.json`) plus image assets
///   under `uploads/` / `assets/` / `images/`. Top-level uses `version: 2` / `"2.x"`
///   and `groups` (or `navs` / `icons`) with nested `items` / `children` / `links`.
///
/// The imported panel is ALWAYS created with `enable = false` and a `(Sun-Panel)`
/// suffix on its name so the operator can review it before enabling.
pub fn import_sunpanel_bytes(
    bytes: &[u8],
    filename: Option<&str>,
) -> Result<ImportReport, ImportError> {
    if bytes.len() > limits::MAX_SUNPANEL_UPLOAD_BYTES {
        return Err(ImportError::PayloadTooLarge {
            size: bytes.len(),
            max: limits::MAX_SUNPANEL_UPLOAD_BYTES,
        });
    }
    if bytes.is_empty() {
        return Err(ImportError::InvalidFormat("empty upload".into()));
    }

    let (json_bytes, zip_assets) = if bytes.starts_with(&ZIP_LOCAL_MAGIC) {
        extract_sunpanel_zip(bytes)?
    } else {
        if bytes.len() > limits::MAX_SUNPANEL_JSON_BYTES {
            return Err(ImportError::JsonTooLarge {
                size: bytes.len(),
                max: limits::MAX_SUNPANEL_JSON_BYTES,
            });
        }
        (bytes.to_vec(), HashMap::new())
    };

    let json_text = std::str::from_utf8(&json_bytes)
        .map_err(|_| ImportError::InvalidFormat("Sun-Panel config is not valid UTF-8".into()))?;
    let trimmed = json_text.trim_start_matches('\u{feff}').trim();
    let root: Value = serde_json::from_str(trimmed)
        .map_err(|e| ImportError::InvalidFormat(format!("invalid JSON: {e}")))?;

    let obj = root
        .as_object()
        .ok_or_else(|| ImportError::InvalidFormat("expected top-level JSON object".into()))?;

    parse_sunpanel_object(obj, &zip_assets, filename)
}

type ExtractedSunPanel = (Vec<u8>, HashMap<String, Vec<u8>>);

fn extract_sunpanel_zip(bytes: &[u8]) -> Result<ExtractedSunPanel, ImportError> {
    let entries = parse_zip_directory(bytes)?;
    let mut json_entry_idx: Option<usize> = None;

    for (idx, entry) in entries.iter().enumerate() {
        let lower = entry.name.to_ascii_lowercase();
        let basename = lower.rsplit('/').next().unwrap_or(&lower);
        if basename == "config.json" || basename.ends_with(".sun-panel.json") {
            json_entry_idx = Some(idx);
            break;
        }
        if lower.ends_with(".json") && json_entry_idx.is_none() {
            json_entry_idx = Some(idx);
        }
    }

    let Some(json_idx) = json_entry_idx else {
        return Err(ImportError::InvalidFormat(
            "ZIP archive does not contain a Sun-Panel JSON config file".into(),
        ));
    };

    let json_bytes = extract_zip_entry(bytes, &entries[json_idx], limits::MAX_SUNPANEL_JSON_BYTES)?;

    let mut assets = HashMap::new();
    let mut total_asset_bytes = 0usize;
    for (idx, entry) in entries.iter().enumerate() {
        if idx == json_idx {
            continue;
        }
        if !is_image_filename(&entry.name) {
            continue;
        }
        if entry.uncompressed_size > limits::MAX_INLINE_ICON_BYTES {
            continue;
        }
        if total_asset_bytes.saturating_add(entry.uncompressed_size)
            > limits::MAX_TOTAL_INLINE_ICON_BYTES
        {
            continue;
        }
        if let Ok(img) = extract_zip_entry(bytes, entry, limits::MAX_INLINE_ICON_BYTES) {
            total_asset_bytes = total_asset_bytes.saturating_add(img.len());
            assets.insert(entry.name.clone(), img);
        }
    }

    Ok((json_bytes, assets))
}

fn is_image_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".png")
        || lower.ends_with(".jpg")
        || lower.ends_with(".jpeg")
        || lower.ends_with(".gif")
        || lower.ends_with(".webp")
        || lower.ends_with(".svg")
        || lower.ends_with(".ico")
}

fn parse_sunpanel_object(
    obj: &serde_json::Map<String, Value>,
    assets: &HashMap<String, Vec<u8>>,
    filename: Option<&str>,
) -> Result<ImportReport, ImportError> {
    let has_v1_icons = obj.get("icons").and_then(Value::as_array).is_some();
    let has_v2_groups = obj.get("groups").and_then(Value::as_array).is_some()
        || obj.get("navs").and_then(Value::as_array).is_some()
        || obj
            .get("data")
            .and_then(Value::as_object)
            .is_some_and(|d| d.contains_key("groups") || d.contains_key("icons"));

    if !has_v1_icons && !has_v2_groups {
        return Err(ImportError::InvalidFormat(
            "JSON does not look like a Sun-Panel 1.x or 2.x export".into(),
        ));
    }

    let mut warnings = Vec::new();
    let mut unmapped_fields = Vec::new();

    const KNOWN_TOP: &[&str] = &[
        "appName",
        "version",
        "exportTime",
        "title",
        "name",
        "description",
        "subtitle",
        "icon",
        "logo",
        "baseUrl",
        "icons",
        "groups",
        "navs",
        "data",
        "panel",
        "config",
    ];
    for key in obj.keys() {
        if !KNOWN_TOP.contains(&key.as_str()) {
            unmapped_fields.push(key.clone());
        }
    }

    let data_obj = obj.get("data").and_then(Value::as_object).unwrap_or(obj);
    let base_url = obj
        .get("baseUrl")
        .or_else(|| data_obj.get("baseUrl"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .trim_end_matches('/');

    let raw_title = str_field(obj, &["title", "name"])
        .or_else(|| str_field(data_obj, &["title", "name"]))
        .or_else(|| {
            filename.map(|f| {
                f.rsplit('/')
                    .next()
                    .unwrap_or(f)
                    .trim_end_matches(".zip")
                    .trim_end_matches(".json")
            })
        })
        .unwrap_or("Sun-Panel");

    let panel_title: String = raw_title
        .trim()
        .chars()
        .take(limits::MAX_TITLE_CHARS)
        .collect();
    let base_name: String = raw_title
        .trim()
        .chars()
        .take(limits::MAX_NAME_CHARS.saturating_sub(12))
        .collect();
    let panel_name = if base_name.is_empty() {
        "Sun-Panel Import".to_owned()
    } else {
        format!("{base_name} (Sun-Panel)")
    };

    let description: String = str_field(obj, &["description", "subtitle"])
        .or_else(|| str_field(data_obj, &["description", "subtitle"]))
        .unwrap_or("")
        .trim()
        .chars()
        .take(limits::MAX_TEXT_CHARS)
        .collect();

    let groups_val = data_obj
        .get("groups")
        .or_else(|| data_obj.get("icons"))
        .or_else(|| data_obj.get("navs"))
        .and_then(Value::as_array)
        .ok_or_else(|| ImportError::InvalidFormat("missing groups/icons array".into()))?;

    let mut links = Vec::new();
    let mut group_names = HashSet::new();
    let mut total_inline_bytes = 0usize;

    let panel_icon = obj
        .get("icon")
        .or_else(|| data_obj.get("icon"))
        .map(|v| map_sunpanel_icon(v, assets, base_url, &mut total_inline_bytes, &mut warnings).0)
        .unwrap_or_default();

    for group_val in groups_val {
        let Some(gobj) = group_val.as_object() else {
            continue;
        };
        let group_title: String = str_field(gobj, &["title", "name", "groupName"])
            .unwrap_or("Default")
            .trim()
            .chars()
            .take(limits::MAX_GROUP_CHARS)
            .collect();

        let children = gobj
            .get("children")
            .or_else(|| gobj.get("items"))
            .or_else(|| gobj.get("links"))
            .and_then(Value::as_array);

        let Some(children) = children else {
            // Some Sun-Panel 1.x exports put link objects directly inside `icons[]`.
            if (gobj.contains_key("url") || gobj.contains_key("lanUrl"))
                && let Some(link) = parse_sunpanel_link(
                    gobj,
                    "",
                    assets,
                    base_url,
                    &mut total_inline_bytes,
                    &mut warnings,
                )
            {
                links.push(link);
            }
            continue;
        };

        let mut added_in_group = false;
        for item_val in children {
            let Some(iobj) = item_val.as_object() else {
                continue;
            };
            if let Some(link) = parse_sunpanel_link(
                iobj,
                &group_title,
                assets,
                base_url,
                &mut total_inline_bytes,
                &mut warnings,
            ) {
                if links.len() >= limits::MAX_LINKS_PER_PANEL {
                    return Err(ImportError::TooManyLinks {
                        count: links.len() + 1,
                        max: limits::MAX_LINKS_PER_PANEL,
                    });
                }
                links.push(link);
                added_in_group = true;
            }
        }
        if added_in_group && !group_title.is_empty() {
            group_names.insert(group_title);
        }
    }

    let imported_links = links.len();
    let imported_groups = group_names.len();

    let panel = normalize_panel(Panel {
        name: panel_name,
        enable: false, // WP-29 §3.3: always imported as a disabled panel
        title: panel_title,
        icon: panel_icon,
        description,
        links,
        remark: "Imported from Sun-Panel".to_owned(),
        ..Panel::default()
    });

    Ok(ImportReport {
        panel,
        imported_links,
        imported_groups,
        warnings,
        unmapped_fields,
    })
}

fn parse_sunpanel_link(
    obj: &serde_json::Map<String, Value>,
    group: &str,
    assets: &HashMap<String, Vec<u8>>,
    base_url: &str,
    total_inline_bytes: &mut usize,
    warnings: &mut Vec<String>,
) -> Option<PanelLink> {
    let raw_name = str_field(obj, &["title", "name", "cardName"]).unwrap_or("");
    let raw_url = str_field(obj, &["url", "href"]).unwrap_or("");
    let raw_lan = str_field(obj, &["lanUrl", "lan_url", "internalUrl"]).unwrap_or("");
    let raw_desc = str_field(obj, &["description", "desc"]).unwrap_or("");

    let url = resolve_sunpanel_url(raw_url, base_url);
    let lan_url = resolve_sunpanel_url(raw_lan, base_url);

    let url_ok = !url.is_empty() && validate_safe_url(&url, true).is_ok();
    let lan_ok = !lan_url.is_empty() && validate_safe_url(&lan_url, true).is_ok();

    if !url.is_empty() && !url_ok {
        warnings.push(format!(
            "skipped unsafe URL for '{}': {}",
            raw_name, raw_url
        ));
    }
    if !lan_url.is_empty() && !lan_ok {
        warnings.push(format!(
            "skipped unsafe LAN URL for '{}': {}",
            raw_name, raw_lan
        ));
    }

    if !url_ok && !lan_ok {
        return None;
    }

    let name: String = if raw_name.trim().is_empty() {
        url.chars().take(limits::MAX_NAME_CHARS).collect()
    } else {
        raw_name
            .trim()
            .chars()
            .take(limits::MAX_NAME_CHARS)
            .collect()
    };

    let (icon, icon_bg) = obj
        .get("icon")
        .or_else(|| obj.get("iconJson"))
        .map(|v| map_sunpanel_icon(v, assets, base_url, total_inline_bytes, warnings))
        .unwrap_or_default();

    let color_candidate = str_field(obj, &["color", "backgroundColor"])
        .unwrap_or(icon_bg.as_str())
        .trim()
        .to_owned();
    let color = if !color_candidate.is_empty() && validate_css_color(&color_candidate).is_ok() {
        color_candidate
    } else {
        String::new()
    };

    let same_tab = obj
        .get("openMethod")
        .and_then(Value::as_i64)
        .is_some_and(|m| m == 1)
        || obj.get("sameTab").and_then(Value::as_bool).unwrap_or(false);

    let mut alts = Vec::new();
    if let Some(arr) = obj.get("alts").and_then(Value::as_array) {
        for alt in arr.iter().take(limits::MAX_ALTS_PER_LINK) {
            if let Some(aobj) = alt.as_object() {
                let aname = str_field(aobj, &["name", "title"]).unwrap_or("Alt");
                let aurl = resolve_sunpanel_url(str_field(aobj, &["url"]).unwrap_or(""), base_url);
                if validate_safe_url(&aurl, true).is_ok() {
                    alts.push(PanelAlt {
                        name: aname
                            .trim()
                            .chars()
                            .take(limits::MAX_ALT_NAME_CHARS)
                            .collect(),
                        url: aurl,
                    });
                }
            }
        }
    }

    Some(PanelLink {
        name,
        group: group.chars().take(limits::MAX_GROUP_CHARS).collect(),
        description: raw_desc
            .trim()
            .chars()
            .take(limits::MAX_TEXT_CHARS)
            .collect(),
        url: if url_ok { url } else { String::new() },
        lan_url: if lan_ok { lan_url } else { String::new() },
        alts,
        icon,
        color,
        same_tab,
        ..PanelLink::default()
    })
}

fn map_sunpanel_icon(
    val: &Value,
    assets: &HashMap<String, Vec<u8>>,
    base_url: &str,
    total_inline_bytes: &mut usize,
    warnings: &mut Vec<String>,
) -> (String, String) {
    if let Some(s) = val.as_str() {
        return (
            resolve_sunpanel_icon_str(s, assets, base_url, total_inline_bytes, warnings),
            String::new(),
        );
    }
    let Some(obj) = val.as_object() else {
        return (String::new(), String::new());
    };
    let bg = str_field(obj, &["backgroundColor", "bgColor"])
        .unwrap_or("")
        .trim()
        .to_owned();
    let item_type = obj.get("itemType").and_then(Value::as_i64).unwrap_or(0);

    // Sun-Panel itemType == 1: text icon; itemType == 2: image src; itemType == 3: iconify/svg.
    if item_type == 1
        && let Some(text) = str_field(obj, &["text"])
    {
        let clipped: String = text
            .trim()
            .chars()
            .take(limits::MAX_TEXT_ICON_CHARS)
            .collect();
        if !clipped.is_empty() && clipped.len() <= limits::MAX_TEXT_ICON_BYTES {
            return (format!("text:{clipped}"), bg);
        }
    }
    if let Some(src) = str_field(obj, &["src", "url", "image", "icon"])
        && !src.trim().is_empty()
    {
        let mapped = resolve_sunpanel_icon_str(src, assets, base_url, total_inline_bytes, warnings);
        if !mapped.is_empty() {
            return (mapped, bg);
        }
    }
    if let Some(text) = str_field(obj, &["text"]) {
        let clipped: String = text
            .trim()
            .chars()
            .take(limits::MAX_TEXT_ICON_CHARS)
            .collect();
        if !clipped.is_empty() && clipped.len() <= limits::MAX_TEXT_ICON_BYTES {
            return (format!("text:{clipped}"), bg);
        }
    }
    (String::new(), bg)
}

fn resolve_sunpanel_icon_str(
    raw: &str,
    assets: &HashMap<String, Vec<u8>>,
    base_url: &str,
    total_inline_bytes: &mut usize,
    warnings: &mut Vec<String>,
) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    // Inline data URI
    if trimmed.to_ascii_lowercase().starts_with("data:") {
        match validate_data_image_uri(trimmed, limits::MAX_INLINE_ICON_BYTES) {
            Ok(size) => {
                if total_inline_bytes.saturating_add(size) <= limits::MAX_TOTAL_INLINE_ICON_BYTES {
                    *total_inline_bytes += size;
                    return trimmed.to_owned();
                }
                warnings.push("inline icon total limit (3 MiB) reached; skipping icon".into());
                return String::new();
            }
            Err(err) => {
                warnings.push(format!("skipped invalid inline icon: {err}"));
                return String::new();
            }
        }
    }

    // Iconify name (e.g. "mdi:home" -> try matching built-in icon "home")
    if let Some((_, short_name)) = trimmed.split_once(':')
        && !trimmed.contains("://")
    {
        if lookup_builtin_icon(short_name).is_some() {
            return short_name.to_ascii_lowercase();
        }
        return String::new();
    }

    if lookup_builtin_icon(trimmed).is_some() {
        return trimmed.to_ascii_lowercase();
    }

    // Look up relative asset inside ZIP
    let normalized_path = trimmed.trim_start_matches('/').trim_start_matches("./");
    if let Some(img_bytes) = assets.get(normalized_path).or_else(|| {
        assets
            .iter()
            .find(|(k, _)| k.ends_with(normalized_path))
            .map(|(_, v)| v)
    }) {
        if img_bytes.len() > limits::MAX_INLINE_ICON_BYTES {
            warnings.push(format!(
                "ZIP icon '{normalized_path}' exceeds 96 KiB limit; skipped"
            ));
            return String::new();
        }
        if total_inline_bytes.saturating_add(img_bytes.len()) > limits::MAX_TOTAL_INLINE_ICON_BYTES
        {
            warnings.push("inline icon total limit (3 MiB) reached; skipping ZIP icon".into());
            return String::new();
        }
        let mime = sniff_image_mime(img_bytes);
        let uri = format!("data:{mime};base64,{}", BASE64_STANDARD.encode(img_bytes));
        if validate_data_image_uri(&uri, limits::MAX_INLINE_ICON_BYTES).is_ok() {
            *total_inline_bytes += img_bytes.len();
            return uri;
        }
    }

    let resolved = resolve_sunpanel_url(trimmed, base_url);
    if validate_safe_url(&resolved, true).is_ok() {
        resolved
    } else {
        String::new()
    }
}

fn resolve_sunpanel_url(raw: &str, base_url: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.starts_with('/') && !trimmed.starts_with("//") && !base_url.is_empty() {
        return format!("{base_url}{trimmed}");
    }
    trimmed.to_owned()
}

fn str_field<'a>(obj: &'a serde_json::Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    for key in keys {
        if let Some(val) = obj.get(*key).and_then(Value::as_str)
            && !val.trim().is_empty()
        {
            return Some(val);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Netscape HTML Bookmarks importer
// ---------------------------------------------------------------------------

/// Imports browser-exported Netscape HTML bookmarks (`<H3>`, `<A HREF=...>`)
/// into a new disabled [`Panel`].
pub fn import_html_bookmarks(html: &str, panel_name: &str) -> Result<ImportReport, ImportError> {
    if html.len() > limits::MAX_SUNPANEL_JSON_BYTES {
        return Err(ImportError::PayloadTooLarge {
            size: html.len(),
            max: limits::MAX_SUNPANEL_JSON_BYTES,
        });
    }

    let mut links = Vec::new();
    let mut warnings = Vec::new();
    let mut groups = HashSet::new();
    let mut current_group = String::new();
    let mut total_inline_bytes = 0usize;

    let lower = html.to_ascii_lowercase();
    let mut pos = 0usize;

    while let Some(lt) = lower[pos..].find('<') {
        let start = pos + lt;
        let Some(gt_rel) = lower[start..].find('>') else {
            break;
        };
        let tag_end = start + gt_rel;
        let tag_lower = &lower[start..=tag_end];
        pos = tag_end + 1;

        if tag_lower.starts_with("<h3") {
            if let Some(close_rel) = lower[pos..].find("</h3>") {
                let raw_group = &html[pos..pos + close_rel];
                current_group = unescape_html_basic(raw_group.trim())
                    .chars()
                    .take(limits::MAX_GROUP_CHARS)
                    .collect();
                pos += close_rel + 5;
            }
        } else if tag_lower.starts_with("<a ") || tag_lower == "<a>" {
            let raw_tag = &html[start..=tag_end];
            let Some(close_rel) = lower[pos..].find("</a>") else {
                continue;
            };
            let raw_title = &html[pos..pos + close_rel];
            pos += close_rel + 4;

            let href = extract_attr(raw_tag, "href")
                .map(|s| unescape_html_basic(&s))
                .unwrap_or_default();
            let title = unescape_html_basic(raw_title.trim());

            if validate_safe_url(&href, true).is_err() {
                warnings.push(format!("skipped bookmark with unsafe URL: '{href}'"));
                continue;
            }

            if links.len() >= limits::MAX_LINKS_PER_PANEL {
                return Err(ImportError::TooManyLinks {
                    count: links.len() + 1,
                    max: limits::MAX_LINKS_PER_PANEL,
                });
            }

            let icon = extract_attr(raw_tag, "icon")
                .map(|raw_icon| {
                    let unescaped = unescape_html_basic(&raw_icon);
                    if unescaped.to_ascii_lowercase().starts_with("data:") {
                        if let Ok(sz) =
                            validate_data_image_uri(&unescaped, limits::MAX_INLINE_ICON_BYTES)
                            && total_inline_bytes.saturating_add(sz)
                                <= limits::MAX_TOTAL_INLINE_ICON_BYTES
                        {
                            total_inline_bytes += sz;
                            return unescaped;
                        }
                        String::new()
                    } else if validate_safe_url(&unescaped, true).is_ok() {
                        unescaped
                    } else {
                        String::new()
                    }
                })
                .unwrap_or_default();

            let name: String = if title.is_empty() {
                href.chars().take(limits::MAX_NAME_CHARS).collect()
            } else {
                title.chars().take(limits::MAX_NAME_CHARS).collect()
            };

            if !current_group.is_empty() {
                groups.insert(current_group.clone());
            }

            links.push(PanelLink {
                name,
                group: current_group.clone(),
                url: href,
                icon,
                ..PanelLink::default()
            });
        }
    }

    let imported_links = links.len();
    let imported_groups = groups.len();
    let clean_name: String = if panel_name.trim().is_empty() {
        "Bookmarks (Imported)".to_owned()
    } else {
        panel_name
            .trim()
            .chars()
            .take(limits::MAX_NAME_CHARS)
            .collect()
    };

    let panel = normalize_panel(Panel {
        name: clean_name.clone(),
        enable: false,
        title: clean_name,
        links,
        remark: "Imported from HTML bookmarks".to_owned(),
        ..Panel::default()
    });

    Ok(ImportReport {
        panel,
        imported_links,
        imported_groups,
        warnings,
        unmapped_fields: Vec::new(),
    })
}

fn extract_attr(tag: &str, name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let needle = format!("{name}=");
    let mut from = 0;
    while let Some(pos) = lower[from..].find(&needle) {
        let abs = from + pos;
        let prev_ok = abs == 0 || tag.as_bytes()[abs - 1].is_ascii_whitespace();
        from = abs + needle.len();
        if !prev_ok {
            continue;
        }
        let rest = tag[from..].trim_start();
        if let Some(q) = rest.strip_prefix('"') {
            return q.split_once('"').map(|(v, _)| v.to_owned());
        }
        if let Some(q) = rest.strip_prefix('\'') {
            return q.split_once('\'').map(|(v, _)| v.to_owned());
        }
        let end = rest
            .find(|c: char| c.is_ascii_whitespace() || c == '>')
            .unwrap_or(rest.len());
        return Some(rest[..end].to_owned());
    }
    None
}

fn unescape_html_basic(input: &str) -> String {
    input
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
}

// ---------------------------------------------------------------------------
// Auto-discovered Web Service sites builder
// ---------------------------------------------------------------------------

/// Builds clickable [`PanelLink`] entries from configured Web Service
/// [`Listener`]s and their embedded [`Site`]s.
///
/// - Skips disabled listeners, disabled sites, and `siteType == "panel"` sites.
/// - Skips wildcard domain patterns containing `*` (non-clickable).
/// - Uses `listener.access_scheme` (falling back to `https` when `listener.tls`,
///   else `http`) and `listener.access_port` (falling back to `listener.port`,
///   omitting standard ports 80/443).
pub fn build_auto_sites(listeners: &[Listener]) -> Vec<PanelLink> {
    let mut links = Vec::new();
    let mut seen_urls = HashSet::new();

    for listener in listeners {
        if !listener.enable {
            continue;
        }
        let scheme = match listener.access_scheme.trim().to_ascii_lowercase().as_str() {
            "http" => "http",
            "https" => "https",
            _ => {
                if listener.tls {
                    "https"
                } else {
                    "http"
                }
            }
        };
        let port = if listener.access_port != 0 {
            listener.access_port
        } else {
            listener.port
        };

        for site in &listener.sites {
            if links.len() >= limits::MAX_LINKS_PER_PANEL {
                return links;
            }
            if !site.enable || site.site_type.eq_ignore_ascii_case("panel") {
                continue;
            }
            let Some(domain) = first_clickable_domain(site) else {
                continue;
            };
            let url = format_site_url(scheme, domain, port);
            if !seen_urls.insert(url.clone()) {
                continue;
            }

            let name: String = if !site.name.trim().is_empty() {
                site.name
                    .trim()
                    .chars()
                    .take(limits::MAX_NAME_CHARS)
                    .collect()
            } else {
                domain.chars().take(limits::MAX_NAME_CHARS).collect()
            };

            let group: String = if !site.group.trim().is_empty() {
                site.group
                    .trim()
                    .chars()
                    .take(limits::MAX_GROUP_CHARS)
                    .collect()
            } else if !listener.name.trim().is_empty() {
                listener
                    .name
                    .trim()
                    .chars()
                    .take(limits::MAX_GROUP_CHARS)
                    .collect()
            } else {
                "Sites".to_owned()
            };

            let icon = match site.site_type.trim().to_ascii_lowercase().as_str() {
                "proxy" => "server",
                "static" => "folder",
                "redirect" => "link",
                "text" => "code",
                _ => "globe",
            };

            let auth_only = site.basic_auth || site.web_auth || site.forward_auth.is_some();

            links.push(PanelLink {
                name,
                group,
                description: site
                    .remark
                    .trim()
                    .chars()
                    .take(limits::MAX_TEXT_CHARS)
                    .collect(),
                url,
                icon: icon.to_owned(),
                auth_only,
                ..PanelLink::default()
            });
        }
    }

    links
}

/// Imports auto-discovered Web Service sites into a new disabled [`Panel`].
pub fn import_auto_sites(listeners: &[Listener], panel_name: &str) -> ImportReport {
    let links = build_auto_sites(listeners);
    let groups: HashSet<&str> = links
        .iter()
        .map(|l| l.group.as_str())
        .filter(|g| !g.is_empty())
        .collect();
    let imported_links = links.len();
    let imported_groups = groups.len();
    let name: String = if panel_name.trim().is_empty() {
        "Auto Sites".to_owned()
    } else {
        panel_name
            .trim()
            .chars()
            .take(limits::MAX_NAME_CHARS)
            .collect()
    };

    let panel = normalize_panel(Panel {
        name: name.clone(),
        enable: false,
        title: name,
        links,
        remark: "Generated from Web Service sites".to_owned(),
        ..Panel::default()
    });

    ImportReport {
        panel,
        imported_links,
        imported_groups,
        warnings: Vec::new(),
        unmapped_fields: Vec::new(),
    }
}

fn first_clickable_domain(site: &Site) -> Option<&str> {
    site.domains.iter().map(String::as_str).find(|d| {
        let trimmed = d.trim();
        !trimmed.is_empty() && !trimmed.contains('*')
    })
}

fn format_site_url(scheme: &str, domain: &str, port: u16) -> String {
    let host = if domain.contains(':') && !domain.starts_with('[') {
        format!("[{domain}]")
    } else {
        domain.to_owned()
    };
    let is_default_port =
        port == 0 || (scheme == "http" && port == 80) || (scheme == "https" && port == 443);
    if is_default_port {
        format!("{scheme}://{host}")
    } else {
        format!("{scheme}://{host}:{port}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Helper building a minimal uncompressed (Stored) ZIP archive in memory.
    fn make_stored_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();

        for (name, data) in files {
            let offset = out.len() as u32;
            let name_bytes = name.as_bytes();
            let size = data.len() as u32;

            // Local file header
            out.extend_from_slice(&ZIP_LOCAL_MAGIC);
            out.extend_from_slice(&20u16.to_le_bytes()); // version
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&0u16.to_le_bytes()); // stored
            out.extend_from_slice(&0u16.to_le_bytes()); // mod time
            out.extend_from_slice(&0u16.to_le_bytes()); // mod date
            out.extend_from_slice(&0u32.to_le_bytes()); // crc32 (unused by reader)
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(data);

            // Central directory record
            central.extend_from_slice(&ZIP_CD_MAGIC);
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&size.to_le_bytes());
            central.extend_from_slice(&size.to_le_bytes());
            central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name_bytes);
        }

        let cd_offset = out.len() as u32;
        let cd_size = central.len() as u32;
        out.extend_from_slice(&central);

        // EOCD
        out.extend_from_slice(&ZIP_EOCD_MAGIC);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn zip_traversal_and_entry_limits_enforced() {
        let traversal = make_stored_zip(&[("../evil.json", b"{}")]);
        assert!(matches!(
            import_sunpanel_bytes(&traversal, None),
            Err(ImportError::PathTraversal(_))
        ));

        let abs = make_stored_zip(&[("/etc/passwd", b"root")]);
        assert!(matches!(
            import_sunpanel_bytes(&abs, None),
            Err(ImportError::PathTraversal(_))
        ));

        // More than MAX_SUNPANEL_ZIP_ENTRIES entries
        let names: Vec<String> = (0..=limits::MAX_SUNPANEL_ZIP_ENTRIES)
            .map(|i| format!("f{i}.txt"))
            .collect();
        let pairs: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &b""[..])).collect();
        let too_many = make_stored_zip(&pairs);
        assert!(matches!(
            import_sunpanel_bytes(&too_many, None),
            Err(ImportError::TooManyZipEntries { .. })
        ));
    }

    #[test]
    fn html_bookmarks_import_skips_javascript_and_preserves_groups() {
        let html = r#"
        <!DOCTYPE NETSCAPE-Bookmark-file-1>
        <DL><p>
          <DT><H3>Homelab &amp; Ops</H3>
          <DL><p>
            <DT><A HREF="https://grafana.example.com">Grafana</A>
            <DT><A HREF="javascript:alert(1)">Evil</A>
          </DL><p>
        </DL><p>
        "#;
        let report = import_html_bookmarks(html, "My Bookmarks").expect("import ok");
        assert!(!report.panel.enable);
        assert_eq!(report.imported_links, 1);
        assert_eq!(report.imported_groups, 1);
        assert_eq!(report.panel.links[0].group, "Homelab & Ops");
        assert_eq!(report.panel.links[0].name, "Grafana");
        assert_eq!(report.warnings.len(), 1);
    }

    #[test]
    fn auto_sites_builds_clickable_urls_from_listeners() {
        let listeners = vec![Listener {
            key: "web".into(),
            name: "Public Web".into(),
            enable: true,
            port: 8443,
            tls: true,
            access_scheme: "https".into(),
            access_port: 443,
            sites: vec![
                Site {
                    key: "app".into(),
                    name: "My App".into(),
                    enable: true,
                    domains: vec!["*.wild.example.com".into(), "app.example.com".into()],
                    site_type: "proxy".into(),
                    remark: "Primary app".into(),
                    ..Site::default()
                },
                Site {
                    key: "nav".into(),
                    name: "Nav".into(),
                    enable: true,
                    domains: vec!["nav.example.com".into()],
                    site_type: "panel".into(),
                    ..Site::default()
                },
            ],
            ..Listener::default()
        }];
        let links = build_auto_sites(&listeners);
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].url, "https://app.example.com");
        assert_eq!(links[0].icon, "server");
        assert_eq!(links[0].group, "Public Web");
    }
}
