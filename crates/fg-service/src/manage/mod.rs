//! Platform-specific service manager drivers and manual fallback guidance.

use std::{fs, io, io::Write, path::Path};

use anyhow::{Context, Result, ensure};

use crate::{runner::CommandRunner, unit::Spec};

#[cfg(unix)]
pub mod launchd;
pub(crate) mod openwrt;
pub mod other;
pub mod systemd;
pub mod windows;

fn checked(runner: &impl CommandRunner, program: &str, args: &[&str]) -> Result<()> {
    let output = runner.run(program, args)?;
    ensure!(
        output.success(),
        "{program} {}: {}",
        args.join(" "),
        output.detail()
    );
    Ok(())
}

fn write_registration(path: &Path, contents: &str) -> Result<()> {
    let parent = path.parent().context("registration path has no parent")?;
    fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    temp.write_all(contents.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o644))?;
    }
    temp.as_file().sync_all()?;
    temp.persist(path)
        .map_err(|error| error.error)
        .with_context(|| format!("write {}", path.display()))?;
    Ok(())
}

#[cfg(unix)]
pub(crate) fn check_registration_file(
    path: &Path,
    expected: &[u8],
    json: bool,
    out: &mut dyn Write,
) -> Result<()> {
    let state = registration_status(path, expected)?;
    let drift: &[&str] = if state == "drifted" {
        &["descriptor"]
    } else {
        &[]
    };
    write_registration_check(out, state, drift, json)
}

#[cfg(any(unix, windows, test))]
pub(crate) fn write_registration_check(
    out: &mut dyn Write,
    state: &str,
    drift: &[&str],
    json: bool,
) -> Result<()> {
    if json {
        writeln!(
            out,
            "{}",
            serde_json::json!({ "state": state, "drift": drift })
        )?;
    } else {
        writeln!(out, "{state}")?;
    }
    Ok(())
}

#[cfg(unix)]
fn registration_status(path: &Path, expected: &[u8]) -> Result<&'static str> {
    use std::{io::Read, os::unix::fs::OpenOptionsExt};

    const MAX_REGISTRATION_BYTES: u64 = 64 * 1024;
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok("missing"),
        Err(error) => return Err(error).context("inspect service registration file"),
    };
    ensure!(
        metadata.is_file(),
        "service registration must be a regular file"
    );
    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok("missing"),
        Err(error) => return Err(error).context("open service registration file"),
    };
    ensure!(
        file.metadata()?.is_file(),
        "service registration must be a regular file"
    );
    let mut bytes = Vec::new();
    file.take(MAX_REGISTRATION_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("read service registration file")?;
    ensure!(
        bytes.len() as u64 <= MAX_REGISTRATION_BYTES,
        "service registration exceeds 64 KiB"
    );
    Ok(if bytes == expected {
        "current"
    } else {
        "drifted"
    })
}

fn remove_registration(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("remove {}", path.display())),
    }
}

fn report_install(spec: &Spec, name: &str, out: &mut dyn Write) -> Result<()> {
    let result = if spec.no_start {
        "Registered"
    } else {
        "Installed and started"
    };
    tracing::info!(
        service = name,
        exe = %spec.exe.display(),
        config_dir = %spec.config_dir.display(),
        started = !spec.no_start,
        "system service registered"
    );
    writeln!(out, "{result} {name} to run automatically.")?;
    writeln!(out, "Executable: {}", spec.exe.display())?;
    writeln!(
        out,
        "Configuration directory: {}",
        spec.config_dir.display()
    )?;
    writeln!(
        out,
        "Find the initial administrator password in the first startup log. To reset it, run `fgate reset-password --admin-dir <configuration-directory>`."
    )?;
    Ok(())
}

#[cfg(all(test, unix))]
mod tests;
