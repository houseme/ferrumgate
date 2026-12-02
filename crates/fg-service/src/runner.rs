//! Injectable external command runner abstraction.
//!
//! All service manager invocations (`systemctl`, `launchctl`, `sc.exe`, `icacls`)
//! go through [`CommandRunner`] using explicit argument arrays — never shell
//! string interpolation.

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, ensure};

/// Captured result of running an external command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub status_code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl CommandOutput {
    /// Construct a successful output with exit code 0.
    #[must_use]
    pub fn ok(stdout: impl Into<String>) -> Self {
        Self {
            status_code: 0,
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    /// Construct a failing output with a non-zero exit code.
    #[must_use]
    pub fn err(status_code: i32, stderr: impl Into<String>) -> Self {
        Self {
            status_code,
            stdout: String::new(),
            stderr: stderr.into(),
        }
    }

    /// Returns `true` when the command exited with status 0.
    #[must_use]
    pub const fn success(&self) -> bool {
        self.status_code == 0
    }

    /// Combined trimmed diagnostic output (prefers `stderr`, falls back to `stdout`).
    #[must_use]
    pub fn detail(&self) -> String {
        let err = self.stderr.trim();
        let out = self.stdout.trim();
        match (err.is_empty(), out.is_empty()) {
            (false, true) => err.to_owned(),
            (true, false) => out.to_owned(),
            (false, false) => format!("{err} ({out})"),
            (true, true) => format!("exit status {}", self.status_code),
        }
    }
}

/// Trait abstracting OS command execution, privilege inspection, and polling sleep.
pub trait CommandRunner {
    /// Execute `program` with exact argument array `args` (never invokes a shell).
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput>;

    /// Capture bounded stdout for a read-only query. Production Unix runs also
    /// enforce the total deadline and suppress stderr from the child.
    fn run_bounded(
        &self,
        program: &str,
        args: &[&str],
        max_bytes: usize,
        _timeout: Duration,
    ) -> Result<CommandOutput> {
        let output = self.run(program, args)?;
        ensure!(
            output.stdout.len() <= max_bytes,
            "service manager response exceeds size limit"
        );
        Ok(output)
    }

    /// Check whether `program` is available on the system.
    fn has_command(&self, program: &str) -> bool;

    /// Returns `true` if the current process holds root / administrator privileges.
    fn is_root(&self) -> bool;

    /// Sleep for `dur` (overridden by fake runners in tests to avoid real wall-clock waits).
    fn sleep(&self, dur: Duration) {
        std::thread::sleep(dur);
    }
}

/// Production [`CommandRunner`] backed by [`std::process::Command`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemRunner;

impl CommandRunner for SystemRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
        let output = Command::new(program)
            .args(args)
            .output()
            .with_context(|| format!("failed to execute `{program}`"))?;

        Ok(CommandOutput {
            status_code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }

    #[cfg(unix)]
    fn run_bounded(
        &self,
        program: &str,
        args: &[&str],
        max_bytes: usize,
        timeout: Duration,
    ) -> Result<CommandOutput> {
        use std::{
            io::{ErrorKind, Read},
            os::{fd::OwnedFd, unix::net::UnixStream},
            process::Stdio,
            time::Instant,
        };

        let deadline = Instant::now()
            .checked_add(timeout)
            .context("invalid service manager deadline")?;
        let (mut reader, writer) = UnixStream::pair()?;
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::from(OwnedFd::from(writer)))
            .stderr(Stdio::null())
            .spawn()
            .with_context(|| format!("failed to execute `{program}`"))?;
        let result = (|| {
            let mut stdout = Vec::new();
            let mut buffer = [0; 4096];
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                ensure!(!remaining.is_zero(), "service manager query timed out");
                reader.set_read_timeout(Some(remaining))?;
                let read_limit = (max_bytes - stdout.len())
                    .saturating_add(1)
                    .min(buffer.len());
                let count = match reader.read(&mut buffer[..read_limit]) {
                    Ok(count) => count,
                    Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                    Err(error)
                        if matches!(error.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) =>
                    {
                        anyhow::bail!("service manager query timed out")
                    }
                    Err(error) => return Err(error).context("read service manager response"),
                };
                if count == 0 {
                    break;
                }
                ensure!(
                    count <= max_bytes - stdout.len(),
                    "service manager response exceeds size limit"
                );
                stdout.extend_from_slice(&buffer[..count]);
            }
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                ensure!(!remaining.is_zero(), "service manager query timed out");
                if let Some(status) = child.try_wait()? {
                    return Ok(CommandOutput {
                        status_code: status.code().unwrap_or(-1),
                        stdout: String::from_utf8_lossy(&stdout).into_owned(),
                        stderr: String::new(),
                    });
                }
                std::thread::sleep(remaining.min(Duration::from_millis(10)));
            }
        })();
        if result.is_err() {
            let _ = child.kill();
            let _ = child.wait();
        }
        result
    }

    fn has_command(&self, program: &str) -> bool {
        let candidate = Path::new(program);
        if candidate.components().count() > 1 {
            return candidate.is_file();
        }
        let Some(path_var) = std::env::var_os("PATH") else {
            return false;
        };
        for dir in std::env::split_paths(&path_var) {
            let full = dir.join(program);
            if full.is_file() {
                return true;
            }
            #[cfg(windows)]
            {
                if !program.ends_with(".exe") {
                    let with_exe = dir.join(format!("{program}.exe"));
                    if with_exe.is_file() {
                        return true;
                    }
                }
            }
        }
        false
    }

    fn is_root(&self) -> bool {
        #[cfg(unix)]
        {
            current_euid().is_some_and(|uid| uid == 0)
        }
        #[cfg(windows)]
        {
            is_windows_admin()
        }
        #[cfg(not(any(unix, windows)))]
        {
            false
        }
    }
}

/// Check whether the current Windows process holds elevated Administrator or LocalSystem
/// privileges without any `unsafe` Win32 FFI.
///
/// Inspects `whoami /groups` for High Mandatory Level (`S-1-16-12288`) or System Mandatory
/// Level (`S-1-16-16384`), falling back to `fltmc` exit status.
#[cfg(windows)]
#[must_use]
fn is_windows_admin() -> bool {
    if let Ok(out) = Command::new("whoami").arg("/groups").output()
        && out.status.success()
    {
        let stdout = String::from_utf8_lossy(&out.stdout);
        return stdout.contains("S-1-16-12288") || stdout.contains("S-1-16-16384");
    }
    Command::new("fltmc")
        .output()
        .is_ok_and(|out| out.status.success())
}

/// Query the current effective user ID on Unix without any `unsafe` code.
///
/// - On Linux: parses `Uid:` from `/proc/self/status` (2nd field = effective UID),
///   falling back to `id -u`.
/// - On macOS and other Unix: runs `id -u`.
/// - On non-Unix (Windows): returns `None`.
#[must_use]
pub fn current_euid() -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("Uid:") {
                    // Format: Uid:\t<real>\t<effective>\t<saved>\t<fs>
                    if let Some(euid) = rest.split_whitespace().nth(1)
                        && let Ok(val) = euid.parse::<u32>()
                    {
                        return Some(val);
                    }
                }
            }
        }
    }

    #[cfg(unix)]
    {
        if let Ok(out) = Command::new("/usr/bin/id").arg("-u").output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            if let Ok(val) = text.trim().parse::<u32>() {
                return Some(val);
            }
        }
        None
    }

    #[cfg(not(unix))]
    {
        None
    }
}
