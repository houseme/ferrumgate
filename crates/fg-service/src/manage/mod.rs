//! Platform-specific service manager drivers (`systemd`, `launchd`, Windows `sc.exe`,
//! and manual fallback guidance for unsupported platforms).

use std::{fs, io, io::Write, path::Path};

use anyhow::{Context, Result, ensure};

use crate::{runner::CommandRunner, unit::Spec};

#[cfg(unix)]
pub mod launchd;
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
