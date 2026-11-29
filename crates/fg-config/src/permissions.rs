use std::path::Path;

use anyhow::{Context, Result};
use rustix::{
    fs::{self, AtFlags, Dir, FileType, Mode, OFlags, Stat},
    io::Errno,
    process::geteuid,
};

use crate::{confirm, rollback, validate_name};

pub(super) fn tighten_startup(path: &Path) -> Result<usize> {
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let root = fs::open(path, flags | OFlags::DIRECTORY, Mode::empty())?;
    let root_stat = fs::fstat(&root)?;
    if root_stat.st_uid != geteuid().as_raw() {
        return Ok(0);
    }

    let mut changed = 0;
    for entry in Dir::read_from(&root)? {
        let entry = entry?;
        let Ok(name) = entry.file_name().to_str() else {
            continue;
        };
        let history = name == "history";
        if !history
            && !matches!(name, confirm::STATE_FILE | rollback::REQUEST)
            && !name
                .strip_suffix(".json")
                .is_some_and(|stem| validate_name(stem).is_ok())
        {
            continue;
        }

        let before = match fs::statat(&root, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(Errno::NOENT) => continue,
            Err(error) => return Err(error).with_context(|| format!("inspect {name}")),
        };
        if private_mode(&before, &root_stat, history).is_none() {
            continue;
        }
        let open_flags = flags
            | if history {
                OFlags::DIRECTORY
            } else {
                OFlags::NOCTTY
            };
        let file = match fs::openat(&root, name, open_flags, Mode::empty()) {
            Ok(file) => file,
            Err(Errno::NOENT | Errno::LOOP | Errno::NOTDIR) => continue,
            Err(error) => return Err(error).with_context(|| format!("open {name}")),
        };
        let current = fs::fstat(&file).with_context(|| format!("inspect opened {name}"))?;
        if (current.st_dev, current.st_ino) == (before.st_dev, before.st_ino)
            && let Some(mode) = private_mode(&current, &root_stat, history)
        {
            fs::fchmod(&file, mode).with_context(|| format!("secure {name}"))?;
            changed += 1;
        }
    }
    Ok(changed)
}

fn private_mode(stat: &Stat, root: &Stat, history: bool) -> Option<Mode> {
    if stat.st_uid != root.st_uid || stat.st_dev != root.st_dev {
        return None;
    }

    let file_type = FileType::from_raw_mode(stat.st_mode);
    let mode = Mode::from_raw_mode(stat.st_mode);
    let allowed = if history && file_type == FileType::Directory {
        Mode::RWXU
    } else if !history
        && file_type == FileType::RegularFile
        && stat.st_nlink == 1
        && !mode.intersects(Mode::XUSR | Mode::XGRP | Mode::XOTH)
    {
        Mode::RUSR | Mode::WUSR
    } else {
        return None;
    };
    let private = mode & allowed;
    (private != mode).then_some(private)
}
