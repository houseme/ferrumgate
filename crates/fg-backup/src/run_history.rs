use std::{
    collections::VecDeque,
    fs::File,
    io::{Read, Write},
    os::unix::fs::MetadataExt,
};

use anyhow::{Context, Result, anyhow, ensure};
use rustix::{
    fs::{self, AtFlags, Mode, OFlags},
    io::Errno,
};
use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::{
    model::{BackupRunResult, limits},
    retention::parse_backup_timestamp,
};

const STATE_FILE: &str = "backup_runs.state";
const VERSION: u8 = 1;
const MAX_STATE_BYTES: u64 = 32 * 1024;

#[derive(Deserialize, Serialize)]
struct RunHistory {
    version: u8,
    runs: Vec<BackupRunResult>,
}

pub(super) fn load(dir: &File) -> Result<VecDeque<BackupRunResult>> {
    let flags =
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    let file = match fs::openat(dir, STATE_FILE, flags, Mode::empty()) {
        Ok(fd) => File::from(fd),
        Err(Errno::NOENT) => return Ok(VecDeque::new()),
        Err(error) => return Err(error).context("open backup history"),
    };
    let meta = file.metadata()?;
    let root = dir.metadata()?;
    ensure!(
        meta.is_file()
            && meta.uid() == root.uid()
            && meta.nlink() == 1
            && meta.mode() & 0o7177 == 0,
        "backup history is not a private regular file"
    );
    ensure!(meta.len() <= MAX_STATE_BYTES, "backup history is too large");
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_STATE_BYTES + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_STATE_BYTES,
        "backup history is too large"
    );
    let history: RunHistory =
        serde_json::from_slice(&bytes).map_err(|_| anyhow!("invalid backup history encoding"))?;
    ensure!(
        history.version == VERSION,
        "unsupported backup history format"
    );
    ensure!(
        history.runs.len() <= limits::MAX_RECENT_RUNS && history.runs.iter().all(valid_run),
        "invalid backup history entries"
    );
    Ok(history
        .runs
        .into_iter()
        .map(BackupRunResult::redact_error)
        .collect())
}

fn valid_run(run: &BackupRunResult) -> bool {
    run.run_id.as_deref().is_some_and(|id| lower_hex(id, 32))
        && timestamp(&run.started_at)
        && timestamp(&run.finished_at)
        && match &run.entry {
            Some(entry) => {
                run.ok
                    && parse_backup_timestamp(&entry.name).is_some()
                    && timestamp(&entry.created_at)
                    && lower_hex(&entry.sha256, 64)
                    && entry.archive_revision.is_none()
            }
            None => !run.ok && run.pruned == 0,
        }
}

fn lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn timestamp(value: &str) -> bool {
    OffsetDateTime::parse(value, &Rfc3339).is_ok()
}

pub(super) fn persist(dir: &File, runs: Vec<BackupRunResult>) -> Result<()> {
    let bytes = serde_json::to_vec(&RunHistory {
        version: VERSION,
        runs,
    })?;
    ensure!(
        bytes.len() as u64 <= MAX_STATE_BYTES,
        "backup history is too large"
    );
    let mut random = [0; 8];
    getrandom::fill(&mut random).map_err(|_| anyhow!("backup history staging name unavailable"))?;
    let temp = format!(".{STATE_FILE}.{:016x}.tmp", u64::from_be_bytes(random));
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mode = Mode::RUSR | Mode::WUSR;
    let mut file = File::from(fs::openat(dir, &temp, flags, mode).context("stage backup history")?);
    let result = (|| -> Result<()> {
        fs::fchmod(&file, mode)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::renameat(dir, &temp, dir, STATE_FILE).context("publish backup history")?;
        dir.sync_all().context("sync backup history directory")
    })();
    if result.is_err() {
        let _ = fs::unlinkat(dir, &temp, AtFlags::empty());
    }
    result
}
