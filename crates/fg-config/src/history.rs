use std::{
    collections::HashSet,
    fmt,
    fs::{self, File},
    io::{self, Read, Seek},
    path::{Path, PathBuf},
    str::FromStr,
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use time::{
    Duration, OffsetDateTime, PrimitiveDateTime, format_description::BorrowedFormatItem,
    macros::format_description,
};

use crate::{
    ConfigStore, MAX_BYTES, open_config, read_limited, stage, sync_directory, validate_name,
};

pub const DEFAULT_HISTORY_KEEP: usize = 30;
const MAX_METADATA_ENTRIES: usize = 4_096;
const MAX_CATALOG_CONFIGS: usize = 256;
const MAX_COMPARISON_BYTES: usize = 1024 * 1024;
const SKIP: &[&str] = &[
    "account",
    "account-reset",
    "third-login",
    "tokens",
    "migrations",
    "update-check",
    "login-ips",
    "gateway-origins",
    "onboarding",
];
const VERSION_FORMAT: &[BorrowedFormatItem<'_>] =
    format_description!("[year][month][day]T[hour][minute][second].[subsecond digits:9]Z");

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct VersionId(String);

impl VersionId {
    fn timestamp(&self) -> Result<OffsetDateTime> {
        Ok(PrimitiveDateTime::parse(&self.0, VERSION_FORMAT)?.assume_utc())
    }

    fn filename(&self) -> String {
        format!("{}.json", self.0)
    }
}

impl FromStr for VersionId {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        let bytes = value.as_bytes();
        ensure!(
            bytes.len() == 26
                && bytes[8] == b'T'
                && bytes[15] == b'.'
                && bytes[25] == b'Z'
                && bytes[..8].iter().all(u8::is_ascii_digit)
                && bytes[9..15].iter().all(u8::is_ascii_digit)
                && bytes[16..25].iter().all(u8::is_ascii_digit),
            "invalid history version ID"
        );
        let id = Self(value.to_owned());
        id.timestamp().context("invalid history version ID")?;
        Ok(id)
    }
}

impl TryFrom<String> for VersionId {
    type Error = anyhow::Error;

    fn try_from(value: String) -> Result<Self> {
        value.parse()
    }
}

impl fmt::Display for VersionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Debug)]
pub struct Version {
    pub id: VersionId,
    pub time: OffsetDateTime,
    pub size: u64,
}

/// Bounded inputs captured together for an administrator's history comparison.
pub struct HistoryComparisonInputs {
    pub archived: Vec<u8>,
    pub current: Option<Vec<u8>>,
}

#[derive(Default)]
pub(super) struct History {
    keep: usize,
    skip: HashSet<String>,
    last: Option<OffsetDateTime>,
}

impl History {
    pub fn records(&self, name: &str) -> bool {
        self.keep > 0 && !SKIP.contains(&name) && !self.skip.contains(name)
    }

    pub fn prune(&self, snapshot: Option<&Path>) -> Result<()> {
        let Some(dir) = snapshot.and_then(Path::parent) else {
            return Ok(());
        };
        let ids = version_ids(dir)?;
        let excess = ids.len().saturating_sub(self.keep);
        if excess > 0 {
            for id in &ids[..excess] {
                fs::remove_file(dir.join(id.filename())).context("prune history version")?;
            }
            sync_directory(dir).context("sync history directory after pruning")?;
        }
        Ok(())
    }
}

impl ConfigStore {
    pub fn enable_history(&self, keep: usize, skip: &[&str]) {
        let mut history = self.lock.lock().expect("config store lock poisoned");
        history.keep = keep;
        history.skip = skip.iter().map(|&name| name.to_owned()).collect();
    }

    pub fn history_names(&self) -> Result<Vec<String>> {
        let _history = self.lock.lock().expect("config store lock poisoned");
        let mut names = self.history_dirs()?;
        // Keep empty directories out of the public history listing.
        let mut populated = Vec::new();
        for name in names.drain(..) {
            if !version_ids(&self.version_dir(&name))?.is_empty() {
                populated.push(name);
            }
        }
        Ok(populated)
    }

    pub fn versions(&self, name: &str) -> Result<Vec<Version>> {
        validate_name(name)?;
        if SKIP.contains(&name) {
            return Ok(Vec::new());
        }
        let _history = self.lock.lock().expect("config store lock poisoned");
        if !check_dir(&self.dir.join("history"))? {
            return Ok(Vec::new());
        }
        let dir = self.version_dir(name);
        version_ids(&dir)?
            .into_iter()
            .rev()
            .map(|id| {
                let size = fs::symlink_metadata(dir.join(id.filename()))?.len();
                Ok(Version {
                    time: id.timestamp()?,
                    id,
                    size,
                })
            })
            .collect()
    }

    /// Finds the newest ID using the same eligibility and metadata checks as
    /// `versions`, retaining only one candidate per configuration.
    pub fn newest_version_id(&self, name: &str) -> Result<Option<VersionId>> {
        validate_name(name)?;
        if SKIP.contains(&name) {
            return Ok(None);
        }
        let _history = self.lock.lock().expect("config store lock poisoned");
        if !check_dir(&self.dir.join("history"))? {
            return Ok(None);
        }
        let dir = self.version_dir(name);
        let mut newest = None;
        for id in scan_version_ids(&dir)? {
            let id = id?;
            // `versions` requires file metadata even on versions that a
            // caller ultimately doesn't choose.
            fs::symlink_metadata(dir.join(id.filename()))?;
            if newest.as_ref().is_none_or(|current| id > *current) {
                newest = Some(id);
            }
        }
        Ok(newest)
    }

    /// Checks an explicitly named snapshot without enumerating or reading history.
    pub fn history_version_exists(&self, name: &str, id: &VersionId) -> Result<bool> {
        validate_name(name)?;
        if SKIP.contains(&name) {
            return Ok(false);
        }
        let _history = self.lock.lock().expect("config store lock poisoned");
        let dir = self.version_dir(name);
        if !check_dir(&self.dir.join("history"))? || !check_dir(&dir)? {
            return Ok(false);
        }
        match fs::symlink_metadata(dir.join(id.filename())) {
            Ok(metadata) => Ok(metadata.is_file()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error).context("inspect history version"),
        }
    }

    /// Lists configuration names with history within the management read budget.
    pub fn history_catalog(&self) -> Result<Vec<String>> {
        let history = self.lock.lock().expect("config store lock poisoned");
        let root = self.dir.join("history");
        let mut remaining = MAX_METADATA_ENTRIES;
        let mut names = Vec::new();
        if !check_dir(&root)? {
            return Ok(names);
        }
        for entry in fs::read_dir(root).context("list configuration history metadata")? {
            spend_metadata_entry(&mut remaining)?;
            let entry = entry?;
            if entry.file_type()?.is_dir()
                && let Ok(name) = entry.file_name().into_string()
                && validate_history_name(&name).is_ok()
                && !history.skip.contains(&name)
                && history_file_metadata(&entry.path(), &mut remaining)?
                    .next()
                    .transpose()?
                    .is_some()
            {
                ensure!(
                    names.len() < MAX_CATALOG_CONFIGS,
                    "configuration history catalog exceeds its limit"
                );
                names.push(name);
            }
        }
        names.sort_unstable();
        Ok(names)
    }

    /// Returns up to thirty newest records and whether older records exist.
    /// This reads directory entries and file sizes, without opening snapshots.
    pub fn recent_history_versions(&self, name: &str) -> Result<(Vec<Version>, bool)> {
        validate_name(name)?;
        let history = self.lock.lock().expect("config store lock poisoned");
        if history.skip.contains(name) {
            return Ok((Vec::new(), false));
        }
        Self::recent_history_metadata(&self.dir, name)
    }

    /// Reads retained history metadata in an existing directory without opening
    /// a writable store or changing the directory's permissions.
    pub fn recent_history_versions_at(dir: &Path, name: &str) -> Result<(Vec<Version>, bool)> {
        validate_name(name)?;
        Self::recent_history_metadata(dir, name)
    }

    fn recent_history_metadata(dir: &Path, name: &str) -> Result<(Vec<Version>, bool)> {
        let history_dir = dir.join("history");
        if SKIP.contains(&name) || !check_dir(&history_dir)? {
            return Ok((Vec::new(), false));
        }
        let mut remaining = MAX_METADATA_ENTRIES;
        let mut versions = history_file_metadata(&history_dir.join(name), &mut remaining)?
            .collect::<Result<Vec<_>>>()?;
        versions.sort_unstable_by(|left, right| right.id.cmp(&left.id));
        let truncated = versions.len() > DEFAULT_HISTORY_KEEP;
        versions.truncate(DEFAULT_HISTORY_KEEP);
        Ok((versions, truncated))
    }

    pub fn read_version(&self, name: &str, id: &VersionId) -> Result<Vec<u8>> {
        let _history = self.lock.lock().expect("config store lock poisoned");
        self.read_version_locked(name, id)
    }

    /// Pins both inputs under the same configuration lock. Excluded names
    /// and missing versions have the same result. Each file is limited to 1 MiB.
    pub fn history_comparison_inputs(
        &self,
        name: &str,
        id: &VersionId,
    ) -> Result<Option<HistoryComparisonInputs>> {
        let current_path = self.path(name)?;
        let history = self.lock.lock().expect("config store lock poisoned");
        if SKIP.contains(&name) || history.skip.contains(name) {
            return Ok(None);
        }
        let Some((archived, current)) = comparison_files(&self.dir, name, id, &current_path)?
        else {
            return Ok(None);
        };
        Ok(Some(HistoryComparisonInputs {
            archived: read_limited(archived, MAX_COMPARISON_BYTES)?,
            current: current
                .map(|file| read_limited(file, MAX_COMPARISON_BYTES))
                .transpose()?,
        }))
    }

    pub fn restore_version(&self, name: &str, id: &VersionId) -> Result<()> {
        let mut history = self.lock.lock().expect("config store lock poisoned");
        self.restore_locked(name, id, &mut history)
    }

    pub(super) fn restore_locked(
        &self,
        name: &str,
        id: &VersionId,
        history: &mut History,
    ) -> Result<()> {
        let bytes = self.read_version_locked(name, id)?;
        self.write_locked(name, &self.path(name)?, &bytes, history)?;
        Ok(())
    }

    pub(super) fn newest_version(&self) -> Result<Option<(String, VersionId)>> {
        let mut latest: Option<(String, VersionId)> = None;
        for name in self.history_dirs()? {
            let newest = scan_version_ids(&self.version_dir(&name))?
                .try_fold(None, |latest: Option<VersionId>, id| {
                    id.map(|id| latest.max(Some(id)))
                })?;
            if let Some(id) = newest
                && latest.as_ref().is_none_or(|(_, old)| id > *old)
            {
                latest = Some((name, id));
            }
        }
        Ok(latest)
    }

    pub(super) fn snapshot(
        &self,
        name: &str,
        history: &mut History,
        previous: Option<File>,
    ) -> Result<Option<PathBuf>> {
        let Some(mut previous) = previous.filter(|_| history.records(name)) else {
            return Ok(None);
        };
        ensure!(
            previous.metadata()?.len() <= MAX_BYTES as u64,
            "configuration history exceeds 64 MiB"
        );
        let dir = self.version_dir(name);
        create_history_dir(&self.dir.join("history"))?;
        create_history_dir(&dir)?;
        previous.rewind()?;
        let mut temp = stage(&dir, name, |file| {
            let bytes = io::copy(&mut previous.take(MAX_BYTES as u64 + 1), file)?;
            if bytes > MAX_BYTES as u64 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "file exceeds size limit",
                ));
            }
            Ok(())
        })
        .context("stage configuration history")?;
        let now = OffsetDateTime::now_utc();
        let mut time = history
            .last
            .map_or(now, |last| now.max(last + Duration::NANOSECOND));
        loop {
            let id = VersionId(time.format(VERSION_FORMAT)?);
            let path = dir.join(id.filename());
            match temp.persist_noclobber(&path) {
                Ok(()) => {
                    sync_directory(&dir).context("sync configuration history")?;
                    history.last = Some(time);
                    return Ok(Some(path));
                }
                Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
                    temp = error.path;
                    time += Duration::NANOSECOND;
                }
                Err(error) => return Err(error.error).context("publish configuration history"),
            }
        }
    }

    fn version_dir(&self, name: &str) -> PathBuf {
        self.dir.join("history").join(name)
    }

    fn history_dirs(&self) -> Result<Vec<String>> {
        let dir = self.dir.join("history");
        if !check_dir(&dir)? {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        for entry in fs::read_dir(dir).context("list configuration history")? {
            let entry = entry?;
            if entry.file_type()?.is_dir()
                && let Ok(name) = entry.file_name().into_string()
                && validate_history_name(&name).is_ok()
            {
                names.push(name);
            }
        }
        names.sort_unstable();
        Ok(names)
    }

    fn read_version_locked(&self, name: &str, id: &VersionId) -> Result<Vec<u8>> {
        validate_history_name(name)?;
        let dir = self.version_dir(name);
        ensure!(
            check_dir(&self.dir.join("history"))? && check_dir(&dir)?,
            "history version not found"
        );
        let path = dir.join(id.filename());
        let metadata = fs::symlink_metadata(&path).context("open history version")?;
        ensure!(metadata.is_file(), "expected a regular history file");
        let file = open_config(&path)?.context("history version not found")?;
        read_limited(file, MAX_BYTES).context("read history version (limit 64 MiB)")
    }
}

fn validate_history_name(name: &str) -> Result<()> {
    validate_name(name)?;
    ensure!(
        !SKIP.contains(&name),
        "history is unavailable for this configuration"
    );
    Ok(())
}

#[cfg(unix)]
fn comparison_files(
    root: &Path,
    name: &str,
    id: &VersionId,
    current_path: &Path,
) -> Result<Option<(File, Option<File>)>> {
    use rustix::{
        fd::AsFd,
        fs::{Mode, OFlags, open, openat},
        io::Errno,
    };

    fn open_optional(directory: impl AsFd, leaf: &Path, flags: OFlags) -> io::Result<Option<File>> {
        match openat(directory, leaf, flags, Mode::empty()) {
            Ok(fd) => Ok(Some(File::from(fd))),
            Err(Errno::NOENT) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    let common = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let directory = common | OFlags::DIRECTORY;
    let root = open(root, directory, Mode::empty())?;
    let Some(history) = open_optional(&root, Path::new("history"), directory)? else {
        return Ok(None);
    };
    let Some(versions) = open_optional(&history, Path::new(name), directory)? else {
        return Ok(None);
    };
    let files = common | OFlags::NONBLOCK;
    let Some(archived) = open_optional(&versions, Path::new(&id.filename()), files)? else {
        return Ok(None);
    };
    let leaf = current_path
        .file_name()
        .context("missing configuration filename")?;
    let current = open_optional(&root, Path::new(leaf), files)?;
    ensure!(
        archived.metadata()?.is_file()
            && current
                .as_ref()
                .map(File::metadata)
                .transpose()?
                .is_none_or(|meta| meta.is_file()),
        "expected regular configuration comparison files"
    );
    Ok(Some((archived, current)))
}

#[cfg(not(unix))]
fn comparison_files(
    root: &Path,
    name: &str,
    id: &VersionId,
    current_path: &Path,
) -> Result<Option<(File, Option<File>)>> {
    fn open_regular(path: &Path) -> Result<Option<File>> {
        match fs::symlink_metadata(path) {
            Ok(meta) => ensure!(meta.is_file(), "expected a regular comparison file"),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        }
        Ok(open_config(path)?)
    }

    let history = root.join("history");
    let versions = history.join(name);
    if !check_dir(&history)? || !check_dir(&versions)? {
        return Ok(None);
    }
    let Some(archived) = open_regular(&versions.join(id.filename()))? else {
        return Ok(None);
    };
    Ok(Some((archived, open_regular(current_path)?)))
}

fn spend_metadata_entry(remaining: &mut usize) -> Result<()> {
    *remaining = remaining
        .checked_sub(1)
        .context("configuration history metadata exceeds its scan budget")?;
    Ok(())
}

fn history_file_metadata(
    dir: &Path,
    remaining: &mut usize,
) -> Result<impl Iterator<Item = Result<Version>>> {
    let entries = check_dir(dir)?
        .then(|| fs::read_dir(dir))
        .transpose()
        .context("list history version metadata")?;
    Ok(entries.into_iter().flatten().filter_map(move |entry| {
        let inspect = || -> Result<Option<Version>> {
            spend_metadata_entry(remaining)?;
            let entry = entry?;
            let Some(id) = entry
                .file_name()
                .to_str()
                .and_then(|file| file.strip_suffix(".json"))
                .and_then(|id| id.parse::<VersionId>().ok())
            else {
                return Ok(None);
            };
            let metadata = entry.metadata()?;
            if !metadata.is_file() || metadata.len() > MAX_BYTES as u64 {
                return Ok(None);
            }
            Ok(Some(Version {
                time: id.timestamp()?,
                id,
                size: metadata.len(),
            }))
        };
        inspect().transpose()
    }))
}

fn version_ids(dir: &Path) -> Result<Vec<VersionId>> {
    let mut versions = scan_version_ids(dir)?.collect::<Result<Vec<_>>>()?;
    versions.sort_unstable();
    Ok(versions)
}

fn scan_version_ids(dir: &Path) -> Result<impl Iterator<Item = Result<VersionId>>> {
    let entries = check_dir(dir)?
        .then(|| fs::read_dir(dir))
        .transpose()
        .context("list history versions")?;
    Ok(entries.into_iter().flatten().filter_map(|entry| {
        let inspect = || -> Result<_> {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                return Ok(None);
            }
            Ok(entry
                .file_name()
                .to_str()
                .and_then(|name| name.strip_suffix(".json"))
                .and_then(|id| id.parse::<VersionId>().ok()))
        };
        inspect().transpose()
    }))
}

fn check_dir(dir: &Path) -> Result<bool> {
    match fs::symlink_metadata(dir) {
        Ok(metadata) => {
            ensure!(metadata.is_dir(), "expected a regular history directory");
            Ok(true)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).context("inspect history directory"),
    }
}

fn create_history_dir(dir: &Path) -> Result<()> {
    if !check_dir(dir)? {
        fg_core::fsperm::mkdir_all(dir, 0o700).context("create history directory")?;
        sync_directory(dir.parent().expect("history directory parent"))
            .context("sync new history directory's parent")?;
    }
    Ok(())
}

pub(super) fn discard_snapshot(path: Option<&Path>) {
    if let Some(path) = path
        && fs::remove_file(path).is_ok()
    {
        let _ = sync_directory(path.parent().expect("history snapshot parent"));
    }
}
