//! Pure-Rust ZIP archive builder and hardened extractor for WP-70 configuration backups.

use std::{
    collections::HashSet,
    fmt, fs,
    io::{Cursor, Read, Write},
    path::Path,
};

use fg_config::ConfigStore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use zip::{
    CompressionMethod, DateTime as ZipDateTime, ZipArchive, ZipWriter, write::SimpleFileOptions,
};

use crate::model::limits;

/// Directories and non-config state files explicitly excluded from backups.
pub const EXCLUDED_NAMES: &[&str] = &[
    "audit.log",
    "logs",
    "visitors",
    "history",
    "backups",
    "bin",
    "pending-confirm.state",
    "rollback-request.state",
];

/// A single top-level `<name>.json` configuration entry inside a backup archive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveEntry {
    /// Filename such as `"account.json"` or `"ferrumgate.json"`.
    pub name: String,
    /// Raw UTF-8 JSON bytes.
    pub data: Vec<u8>,
}

impl ArchiveEntry {
    /// Returns the configuration stem without the `.json` suffix.
    pub fn stem(&self) -> Option<&str> {
        self.name.strip_suffix(".json")
    }
}

/// Metadata written to `.manifest.json` inside generated backup archives.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArchiveManifest {
    pub version: u32,
    pub created_at: String,
    pub file_count: usize,
    pub files: Vec<ManifestFile>,
}

/// Per-file digest entry inside [`ArchiveManifest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestFile {
    pub name: String,
    pub size: u64,
    pub sha256: String,
}

/// Validated entries and optional manifest extracted from a backup zip archive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractedArchive {
    pub entries: Vec<ArchiveEntry>,
    pub manifest: Option<ArchiveManifest>,
}

/// Metadata for an accepted top-level JSON file in a backup archive.
#[derive(Debug, Serialize)]
pub struct ArchiveFileMetadata {
    /// Validated configuration filename.
    pub name: String,
    /// Length of the uncompressed JSON document in bytes.
    pub size: usize,
}

/// Errors returned while packing or safely unpacking a backup archive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArchiveError {
    Io(String),
    Zip(String),
    PathTraversal(String),
    SymlinkEntry(String),
    EntryCountExceeded { max: usize },
    SingleFileTooLarge { name: String, max: usize },
    TotalSizeTooLarge { max: usize },
    InvalidJson { name: String, reason: String },
    InvalidConfigName(String),
    DuplicateEntry(String),
    EmptyArchive,
}

impl fmt::Display for ArchiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "archive I/O error: {msg}"),
            Self::Zip(msg) => write!(f, "invalid zip archive: {msg}"),
            Self::PathTraversal(name) => write!(f, "unsafe path in backup archive: {name}"),
            Self::SymlinkEntry(name) => {
                write!(f, "symlink entry rejected in backup archive: {name}")
            }
            Self::EntryCountExceeded { max } => {
                write!(f, "backup archive exceeds maximum file count ({max})")
            }
            Self::SingleFileTooLarge { name, max } => {
                write!(
                    f,
                    "backup entry '{name}' exceeds single-file limit ({max} bytes)"
                )
            }
            Self::TotalSizeTooLarge { max } => {
                write!(
                    f,
                    "backup archive uncompressed size exceeds limit ({max} bytes)"
                )
            }
            Self::InvalidJson { name, reason } => {
                write!(f, "backup entry '{name}' is not valid JSON: {reason}")
            }
            Self::InvalidConfigName(name) => {
                write!(f, "invalid configuration filename in archive: {name}")
            }
            Self::DuplicateEntry(name) => {
                write!(f, "duplicate configuration entry in archive: {name}")
            }
            Self::EmptyArchive => write!(f, "backup archive contains no configuration files"),
        }
    }
}

impl std::error::Error for ArchiveError {}

/// Computes lowercase hex SHA-256 of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    encode_hex(&digest)
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}

/// Formats a backup artifact filename in UTC: `ferrumgate-backup-YYYYMMDD-HHMMSS.zip[.enc]`.
pub fn format_backup_filename(now: OffsetDateTime, encrypted: bool) -> String {
    let utc = now.to_offset(time::UtcOffset::UTC);
    let ext = if encrypted { ".zip.enc" } else { ".zip" };
    format!(
        "{}{:04}{:02}{:02}-{:02}{:02}{:02}{}",
        limits::BACKUP_PREFIX,
        utc.year(),
        u8::from(utc.month()),
        utc.day(),
        utc.hour(),
        utc.minute(),
        utc.second(),
        ext
    )
}

/// Returns `true` iff `name` is a single-segment backup filename created with FerrumGate's prefix.
///
/// Retention pruning only touches files matching this predicate (upstream `gately-backup-*`
/// and user files are left untouched).
pub fn is_own_backup_name(name: &str) -> bool {
    !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
        && name.starts_with(limits::BACKUP_PREFIX)
        && (name.ends_with(".zip") || name.ends_with(".zip.enc"))
}

/// Checks whether a filename is a valid top-level configuration file `<stem>.json`,
/// matching `ConfigStore`'s naming rule `^[a-z0-9][a-z0-9_-]*$` (max 64-byte stem).
pub fn is_valid_config_filename(name: &str) -> bool {
    if EXCLUDED_NAMES.contains(&name) || name.starts_with('.') {
        return false;
    }
    let Some(stem) = name.strip_suffix(".json") else {
        return false;
    };
    is_valid_config_stem(stem)
}

fn is_valid_config_stem(stem: &str) -> bool {
    let mut bytes = stem.bytes();
    let is_alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    stem.len() <= 64
        && bytes.next().is_some_and(is_alnum)
        && bytes.all(|b| is_alnum(b) || matches!(b, b'_' | b'-'))
}

/// Collects all top-level regular `*.json` configuration files from `config_dir`.
///
/// Explicitly excludes subdirectories (`logs/`, `visitors/`, `history/`, `backups/`, `bin/`,
/// `backup-*`, etc.), non-regular files, symlinks, hidden files, `audit.log`,
/// `pending-confirm.state`, and `rollback-request.state`.
pub fn collect_config_entries(config_dir: &Path) -> Result<Vec<ArchiveEntry>, ArchiveError> {
    collect_entries(config_dir, |_, path| {
        let file = fs::File::open(path).map_err(|err| ArchiveError::Io(err.to_string()))?;
        let mut data = Vec::new();
        file.take(limits::MAX_SINGLE_FILE_BYTES as u64 + 1)
            .read_to_end(&mut data)
            .map_err(|err| ArchiveError::Io(err.to_string()))?;
        Ok(Some(data))
    })
}

fn collect_entries(
    config_dir: &Path,
    read_entry: impl Fn(&str, &Path) -> Result<Option<Vec<u8>>, ArchiveError>,
) -> Result<Vec<ArchiveEntry>, ArchiveError> {
    let read_dir = fs::read_dir(config_dir).map_err(|err| ArchiveError::Io(err.to_string()))?;
    let mut entries = Vec::new();
    let mut total_bytes: usize = 0;

    for item in read_dir {
        let dir_entry = item.map_err(|err| ArchiveError::Io(err.to_string()))?;
        let file_name_os = dir_entry.file_name();
        let Some(name) = file_name_os.to_str() else {
            continue;
        };
        if EXCLUDED_NAMES.contains(&name) || !is_valid_config_filename(name) {
            continue;
        }

        let path = dir_entry.path();
        // Use symlink_metadata so symlinks are never followed.
        let meta = fs::symlink_metadata(&path).map_err(|err| ArchiveError::Io(err.to_string()))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        if meta.len() > limits::MAX_SINGLE_FILE_BYTES as u64 {
            return Err(ArchiveError::SingleFileTooLarge {
                name: name.to_string(),
                max: limits::MAX_SINGLE_FILE_BYTES,
            });
        }

        if entries.len() >= limits::MAX_ARCHIVE_ENTRIES {
            return Err(ArchiveError::EntryCountExceeded {
                max: limits::MAX_ARCHIVE_ENTRIES,
            });
        }

        let Some(data) = read_entry(name.trim_end_matches(".json"), &path)? else {
            continue;
        };
        if data.len() > limits::MAX_SINGLE_FILE_BYTES {
            return Err(ArchiveError::SingleFileTooLarge {
                name: name.to_string(),
                max: limits::MAX_SINGLE_FILE_BYTES,
            });
        }

        total_bytes = total_bytes.saturating_add(data.len());
        if total_bytes > limits::MAX_ARCHIVE_BYTES {
            return Err(ArchiveError::TotalSizeTooLarge {
                max: limits::MAX_ARCHIVE_BYTES,
            });
        }

        entries.push(ArchiveEntry {
            name: name.to_string(),
            data,
        });
    }

    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(entries)
}

/// Packs `config_dir`'s top-level `*.json` files into a deterministic UTC zip archive with manifest.
pub fn pack_config_dir(config_dir: &Path, now: OffsetDateTime) -> Result<Vec<u8>, ArchiveError> {
    let entries = collect_config_entries(config_dir)?;
    pack_entries(&entries, now)
}

pub(crate) fn pack_config_store(
    store: &ConfigStore,
    now: OffsetDateTime,
) -> Result<Vec<u8>, ArchiveError> {
    let entries = collect_entries(store.dir(), |stem, _| {
        store
            .load_raw(stem)
            .map_err(|err| ArchiveError::Io(err.to_string()))
    })?;
    pack_entries(&entries, now)
}

/// Packs an explicit slice of [`ArchiveEntry`] values into a deterministic UTC zip archive
/// containing a `.manifest.json` summary.
pub fn pack_entries(
    entries: &[ArchiveEntry],
    now: OffsetDateTime,
) -> Result<Vec<u8>, ArchiveError> {
    if entries.len() > limits::MAX_ARCHIVE_ENTRIES {
        return Err(ArchiveError::EntryCountExceeded {
            max: limits::MAX_ARCHIVE_ENTRIES,
        });
    }

    let mut sorted: Vec<&ArchiveEntry> = entries.iter().collect();
    sorted.sort_by(|a, b| a.name.cmp(&b.name));

    let mut seen = HashSet::with_capacity(sorted.len());
    let mut total_bytes: usize = 0;
    for entry in &sorted {
        if !is_valid_config_filename(&entry.name) {
            return Err(ArchiveError::InvalidConfigName(entry.name.clone()));
        }
        if !seen.insert(entry.name.as_str()) {
            return Err(ArchiveError::DuplicateEntry(entry.name.clone()));
        }
        if entry.data.len() > limits::MAX_SINGLE_FILE_BYTES {
            return Err(ArchiveError::SingleFileTooLarge {
                name: entry.name.clone(),
                max: limits::MAX_SINGLE_FILE_BYTES,
            });
        }
        total_bytes = total_bytes.saturating_add(entry.data.len());
        if total_bytes > limits::MAX_ARCHIVE_BYTES {
            return Err(ArchiveError::TotalSizeTooLarge {
                max: limits::MAX_ARCHIVE_BYTES,
            });
        }
    }

    let utc = now.to_offset(time::UtcOffset::UTC);
    let zip_dt = to_zip_datetime(utc);
    let options = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .last_modified_time(zip_dt)
        .unix_permissions(0o600);

    let cursor = Cursor::new(Vec::new());
    let mut writer = ZipWriter::new(cursor);

    let mut manifest_files = Vec::with_capacity(sorted.len());
    for entry in &sorted {
        writer
            .start_file(&entry.name, options)
            .map_err(|err| ArchiveError::Zip(err.to_string()))?;
        writer
            .write_all(&entry.data)
            .map_err(|err| ArchiveError::Io(err.to_string()))?;
        manifest_files.push(ManifestFile {
            name: entry.name.clone(),
            size: entry.data.len() as u64,
            sha256: sha256_hex(&entry.data),
        });
    }

    let created_at = utc
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());
    let manifest = ArchiveManifest {
        version: 1,
        created_at,
        file_count: manifest_files.len(),
        files: manifest_files,
    };
    let manifest_bytes =
        serde_json::to_vec_pretty(&manifest).map_err(|err| ArchiveError::Io(err.to_string()))?;
    writer
        .start_file(limits::MANIFEST_ENTRY, options)
        .map_err(|err| ArchiveError::Zip(err.to_string()))?;
    writer
        .write_all(&manifest_bytes)
        .map_err(|err| ArchiveError::Io(err.to_string()))?;

    let cursor = writer
        .finish()
        .map_err(|err| ArchiveError::Zip(err.to_string()))?;
    Ok(cursor.into_inner())
}

/// Safely extracts and validates a backup zip archive.
///
/// Security invariants enforced on EVERY entry before returning:
/// - Rejects path traversal (`..`, absolute paths, Windows drive prefixes, backslashes, NUL bytes).
/// - Rejects symlink entries (`S_IFLNK` mode bits).
/// - Enforces entry count, per-file size, and total uncompressed size caps (zip-bomb defense).
/// - Validates every accepted top-level `*.json` entry as well-formed JSON.
pub fn unpack_and_validate(zip_bytes: &[u8]) -> Result<ExtractedArchive, ArchiveError> {
    let mut entries = Vec::new();
    let manifest = visit_validated_entries(zip_bytes, |entry| {
        entries.push(entry);
        Ok::<_, ArchiveError>(())
    })?;
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(ExtractedArchive { entries, manifest })
}

/// Lists validated configuration entries without retaining decompressed documents.
///
/// # Errors
/// Returns the same archive validation errors as [`unpack_and_validate`].
pub fn inspect_and_validate(zip_bytes: &[u8]) -> Result<Vec<ArchiveFileMetadata>, ArchiveError> {
    let mut files = Vec::new();
    visit_validated_entries(zip_bytes, |entry| {
        files.push(ArchiveFileMetadata {
            name: entry.name,
            size: entry.data.len(),
        });
        Ok::<_, ArchiveError>(())
    })?;
    files.sort_unstable_by(|left, right| left.name.cmp(&right.name));
    Ok(files)
}

pub(crate) fn visit_validated_entries<E: From<ArchiveError>>(
    zip_bytes: &[u8],
    mut visit: impl FnMut(ArchiveEntry) -> Result<(), E>,
) -> Result<Option<ArchiveManifest>, E> {
    let cursor = Cursor::new(zip_bytes);
    let mut archive = ZipArchive::new(cursor).map_err(|err| ArchiveError::Zip(err.to_string()))?;

    // Allow +1 for the optional manifest file.
    if archive.len() > limits::MAX_ARCHIVE_ENTRIES + 1 {
        return Err(ArchiveError::EntryCountExceeded {
            max: limits::MAX_ARCHIVE_ENTRIES,
        }
        .into());
    }

    let mut seen = HashSet::new();
    let mut manifest: Option<ArchiveManifest> = None;
    let mut total_bytes: usize = 0;

    for i in 0..archive.len() {
        let file = archive
            .by_index(i)
            .map_err(|err| ArchiveError::Zip(err.to_string()))?;
        let raw_name = file
            .name()
            .map_err(|err| ArchiveError::Zip(err.to_string()))?
            .into_owned();

        // 1. Validate path safety on every entry (never silently ignore traversal or symlinks).
        validate_zip_entry_path(&raw_name)?;
        if is_zip_symlink(&file) {
            return Err(ArchiveError::SymlinkEntry(raw_name).into());
        }
        if file.is_dir() {
            continue;
        }

        // 2. Parse optional hidden manifest entry.
        if raw_name == limits::MANIFEST_ENTRY {
            let data = read_entry_bounded(file, &raw_name, limits::MAX_SINGLE_FILE_BYTES)?;
            let parsed: ArchiveManifest =
                serde_json::from_slice(&data).map_err(|err| ArchiveError::InvalidJson {
                    name: raw_name,
                    reason: err.to_string(),
                })?;
            manifest = Some(parsed);
            continue;
        }

        // 3. Ignore non-root, hidden, or non-JSON auxiliary files (WP-70 §3.3).
        if raw_name.contains('/') || raw_name.starts_with('.') || !raw_name.ends_with(".json") {
            continue;
        }

        if !is_valid_config_filename(&raw_name) {
            return Err(ArchiveError::InvalidConfigName(raw_name).into());
        }

        if !seen.insert(raw_name.clone()) {
            return Err(ArchiveError::DuplicateEntry(raw_name).into());
        }

        if seen.len() > limits::MAX_ARCHIVE_ENTRIES {
            return Err(ArchiveError::EntryCountExceeded {
                max: limits::MAX_ARCHIVE_ENTRIES,
            }
            .into());
        }

        if file.size() > limits::MAX_SINGLE_FILE_BYTES as u64 {
            return Err(ArchiveError::SingleFileTooLarge {
                name: raw_name,
                max: limits::MAX_SINGLE_FILE_BYTES,
            }
            .into());
        }

        let remaining = limits::MAX_ARCHIVE_BYTES.saturating_sub(total_bytes);
        let cap = limits::MAX_SINGLE_FILE_BYTES.min(remaining);
        let data = read_entry_bounded(file, &raw_name, cap).map_err(|err| {
            if matches!(err, ArchiveError::SingleFileTooLarge { .. })
                && remaining < limits::MAX_SINGLE_FILE_BYTES
            {
                ArchiveError::TotalSizeTooLarge {
                    max: limits::MAX_ARCHIVE_BYTES,
                }
            } else {
                err
            }
        })?;

        total_bytes = total_bytes.saturating_add(data.len());
        if total_bytes > limits::MAX_ARCHIVE_BYTES {
            return Err(ArchiveError::TotalSizeTooLarge {
                max: limits::MAX_ARCHIVE_BYTES,
            }
            .into());
        }

        // 4. Validate JSON syntax strictly before allowing restore.
        serde_json::from_slice::<serde_json::Value>(&data).map_err(|err| {
            ArchiveError::InvalidJson {
                name: raw_name.clone(),
                reason: err.to_string(),
            }
        })?;

        visit(ArchiveEntry {
            name: raw_name,
            data,
        })?;
    }

    if seen.is_empty() {
        return Err(ArchiveError::EmptyArchive.into());
    }

    Ok(manifest)
}

fn validate_zip_entry_path(raw: &str) -> Result<(), ArchiveError> {
    if raw.is_empty()
        || raw.starts_with('/')
        || raw.starts_with('\\')
        || raw.contains('\\')
        || raw.contains('\0')
    {
        return Err(ArchiveError::PathTraversal(raw.to_string()));
    }
    // Reject Windows drive-letter paths like "C:foo" or "C:/foo".
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(ArchiveError::PathTraversal(raw.to_string()));
    }
    for segment in raw.split('/') {
        if segment == ".." {
            return Err(ArchiveError::PathTraversal(raw.to_string()));
        }
    }
    Ok(())
}

fn is_zip_symlink<R: Read>(file: &zip::read::ZipFile<'_, R>) -> bool {
    file.is_symlink()
        || file
            .unix_mode()
            .is_some_and(|mode| (mode & 0o170_000) == 0o120_000)
}

fn read_entry_bounded<R: Read>(
    file: zip::read::ZipFile<'_, R>,
    name: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, ArchiveError> {
    let mut buf = Vec::new();
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|err| ArchiveError::Zip(err.to_string()))?;
    if buf.len() > max_bytes {
        return Err(ArchiveError::SingleFileTooLarge {
            name: name.to_string(),
            max: max_bytes,
        });
    }
    Ok(buf)
}

fn to_zip_datetime(utc: OffsetDateTime) -> ZipDateTime {
    let year = utc.year().clamp(1980, 2107) as u16;
    ZipDateTime::from_date_and_time(
        year,
        u8::from(utc.month()),
        utc.day(),
        utc.hour(),
        utc.minute(),
        utc.second(),
    )
    .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::{Date, Month, Time};

    fn fixed_time() -> OffsetDateTime {
        OffsetDateTime::new_utc(
            Date::from_calendar_date(2026, Month::November, 29).unwrap(),
            Time::from_hms(12, 34, 56).unwrap(),
        )
    }

    #[test]
    fn filename_format_and_own_prefix_only() {
        assert_eq!(
            format_backup_filename(fixed_time(), false),
            "ferrumgate-backup-20261129-123456.zip"
        );
        assert_eq!(
            format_backup_filename(fixed_time(), true),
            "ferrumgate-backup-20261129-123456.zip.enc"
        );

        assert!(is_own_backup_name("ferrumgate-backup-20261129-123456.zip"));
        assert!(is_own_backup_name(
            "ferrumgate-backup-20261129-123456.zip.enc"
        ));
        assert!(!is_own_backup_name("gately-backup-20261129-123456.zip"));
        assert!(!is_own_backup_name("custom.zip"));
        assert!(!is_own_backup_name(
            "../ferrumgate-backup-20261129-123456.zip"
        ));
    }

    #[test]
    fn pack_only_root_json_files_and_exclude_runtime_artifacts() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("ferrumgate.json"), r#"{"port":8080}"#).unwrap();
        fs::write(dir.path().join("account.json"), r#"{"user":"admin"}"#).unwrap();
        fs::write(dir.path().join("audit.log"), "audit line\n").unwrap();
        fs::write(dir.path().join("pending-confirm.state"), "{}").unwrap();
        fs::write(dir.path().join("rollback-request.state"), "{}").unwrap();
        fs::write(dir.path().join(".hidden.json"), "{}").unwrap();
        fs::write(dir.path().join("notes.txt"), "hello").unwrap();

        for sub in ["logs", "visitors", "history", "backups", "bin"] {
            fs::create_dir_all(dir.path().join(sub)).unwrap();
            fs::write(dir.path().join(sub).join("ignored.json"), "{}").unwrap();
        }

        #[cfg(unix)]
        {
            let outside = tempfile::tempdir().unwrap();
            let secret = outside.path().join("outside.json");
            fs::write(&secret, r#"{"leaked":true}"#).unwrap();
            std::os::unix::fs::symlink(&secret, dir.path().join("symlink.json")).unwrap();
        }

        let zip = pack_config_dir(dir.path(), fixed_time()).unwrap();
        let extracted = unpack_and_validate(&zip).unwrap();
        let names: Vec<&str> = extracted.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["account.json", "ferrumgate.json"]);
        let manifest = extracted.manifest.expect("manifest present");
        assert_eq!(manifest.file_count, 2);
        assert_eq!(manifest.version, 1);
    }

    #[test]
    fn pack_is_deterministic_for_same_timestamp() {
        let entries = vec![
            ArchiveEntry {
                name: "b.json".into(),
                data: br#"{"b":2}"#.to_vec(),
            },
            ArchiveEntry {
                name: "a.json".into(),
                data: br#"{"a":1}"#.to_vec(),
            },
        ];
        let z1 = pack_entries(&entries, fixed_time()).unwrap();
        let z2 = pack_entries(&entries, fixed_time()).unwrap();
        assert_eq!(z1, z2);
    }

    #[test]
    fn unpack_rejects_traversal_symlinks_and_invalid_json() {
        // Path traversal (..).
        let mut buf = Cursor::new(Vec::new());
        {
            let mut w = ZipWriter::new(&mut buf);
            w.start_file("../evil.json", SimpleFileOptions::default())
                .unwrap();
            w.write_all(b"{}").unwrap();
            w.finish().unwrap();
        }
        assert!(matches!(
            unpack_and_validate(buf.get_ref()),
            Err(ArchiveError::PathTraversal(_))
        ));

        // Absolute path.
        let mut buf_abs = Cursor::new(Vec::new());
        {
            let mut w = ZipWriter::new(&mut buf_abs);
            w.start_file("/etc/evil.json", SimpleFileOptions::default())
                .unwrap();
            w.write_all(b"{}").unwrap();
            w.finish().unwrap();
        }
        assert!(matches!(
            unpack_and_validate(buf_abs.get_ref()),
            Err(ArchiveError::PathTraversal(_))
        ));

        // Symlink entry.
        let mut buf_sym = Cursor::new(Vec::new());
        {
            let mut w = ZipWriter::new(&mut buf_sym);
            w.add_symlink("link.json", "/etc/passwd", SimpleFileOptions::default())
                .unwrap();
            w.finish().unwrap();
        }
        assert!(matches!(
            unpack_and_validate(buf_sym.get_ref()),
            Err(ArchiveError::SymlinkEntry(_))
        ));

        // Invalid JSON.
        let mut buf_json = Cursor::new(Vec::new());
        {
            let mut w = ZipWriter::new(&mut buf_json);
            w.start_file("broken.json", SimpleFileOptions::default())
                .unwrap();
            w.write_all(b"{not valid json").unwrap();
            w.finish().unwrap();
        }
        assert!(matches!(
            unpack_and_validate(buf_json.get_ref()),
            Err(ArchiveError::InvalidJson { .. })
        ));
    }

    #[test]
    fn pack_and_unpack_enforce_entry_count_limit() {
        let too_many: Vec<ArchiveEntry> = (0..=limits::MAX_ARCHIVE_ENTRIES)
            .map(|i| ArchiveEntry {
                name: format!("cfg{i}.json"),
                data: b"{}".to_vec(),
            })
            .collect();
        assert_eq!(
            pack_entries(&too_many, fixed_time()),
            Err(ArchiveError::EntryCountExceeded {
                max: limits::MAX_ARCHIVE_ENTRIES
            })
        );
    }
}
