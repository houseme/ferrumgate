//! Service specification, validation, and platform descriptor generation
//! (systemd unit file, macOS launchd plist, default config directories).

use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

/// Canonical service name used by systemd and Windows SCM.
pub const NAME: &str = "ferrumgate";

/// macOS launchd reverse-DNS service label.
pub const LABEL: &str = "cn.ferrumgate.ferrumgate";

/// Human-readable display name (Windows SCM).
pub const DISPLAY_NAME: &str = "FerrumGate";

/// Human-readable service description (systemd & Windows SCM).
pub const DESCRIPTION: &str = "FerrumGate Reverse Proxy and Network Gateway";

/// Protected DACL SDDL string for the Windows configuration directory:
/// disables inheritance (`P`) and grants full access (`FA`) with object/container
/// inheritance (`OICI`) exclusively to LocalSystem (`SY`) and Built-in Administrators (`BA`).
pub const PROTECTED_DIR_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// Default systemd unit file path on Linux.
pub const SYSTEMD_UNIT_PATH: &str = "/etc/systemd/system/ferrumgate.service";

/// Target operating system family for service path/template resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    Linux,
    OpenWrt,
    Darwin,
    Windows,
    Other,
}

impl Platform {
    /// Detect the compile-time target platform.
    #[must_use]
    pub const fn current() -> Self {
        #[cfg(target_os = "linux")]
        {
            Self::Linux
        }
        #[cfg(target_os = "macos")]
        {
            Self::Darwin
        }
        #[cfg(target_os = "windows")]
        {
            Self::Windows
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            Self::Other
        }
    }

    /// Detect the service platform. OpenWrt uses procd on the Linux target.
    #[must_use]
    pub fn detect() -> Self {
        #[cfg(target_os = "linux")]
        {
            linux_service_platform(Path::new("/"))
        }
        #[cfg(not(target_os = "linux"))]
        {
            Self::current()
        }
    }

    /// Short display name for diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::OpenWrt => "openwrt",
            Self::Darwin => "macos",
            Self::Windows => "windows",
            Self::Other => "other",
        }
    }
}

#[cfg(any(target_os = "linux", test))]
fn linux_service_platform(root: &Path) -> Platform {
    if root.join("etc/openwrt_release").is_file() {
        Platform::OpenWrt
    } else {
        Platform::Linux
    }
}

#[cfg(test)]
#[test]
fn recognizes_openwrt_release_file_without_consulting_the_host() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    assert_eq!(linux_service_platform(root.path()), Platform::Linux);
    let release = root.path().join("etc/openwrt_release");
    std::fs::create_dir_all(&release)?;
    assert_eq!(linux_service_platform(root.path()), Platform::Linux);
    std::fs::remove_dir(&release)?;
    std::fs::write(release, "DISTRIB_ID='OpenWrt'\n")?;
    assert_eq!(linux_service_platform(root.path()), Platform::OpenWrt);
    Ok(())
}

/// Specification describing how FerrumGate should be registered as a system service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Spec {
    /// Final resolved path to the `fgate` executable (after following symlinks).
    pub exe: PathBuf,
    /// Absolute path to the configuration directory.
    pub config_dir: PathBuf,
    /// Optional management listen address override.
    pub listen: Option<String>,
    /// macOS only: install as current user's LaunchAgent instead of system LaunchDaemon.
    pub user: bool,
    /// Register the service without starting it immediately.
    pub no_start: bool,
}

impl Spec {
    /// Build the argument vector passed to the FerrumGate binary by the service manager:
    /// `["run", "-c", <config_dir>]` plus optional `["--admin-listen", <addr>]`.
    #[must_use]
    pub fn args(&self) -> Vec<String> {
        let mut out = Vec::with_capacity(5);
        out.push("run".to_owned());
        out.push("-c".to_owned());
        out.push(self.config_dir.to_string_lossy().into_owned());
        if let Some(listen) = self.listen.as_deref()
            && !listen.is_empty()
        {
            out.push("--admin-listen".to_owned());
            out.push(listen.to_owned());
        }
        out
    }
}

/// Returns `true` if `s` contains any ASCII control character (`< 0x20` or `0x7f`),
/// including `\n`, `\r`, `\t`, `\0`, and `DEL`.
#[must_use]
pub fn contains_control_char(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// Validate a [`Spec`] before generating unit files, plists, or SCM command lines.
///
/// Rejects empty `exe`/`config_dir`, non-UTF-8 paths, and any ASCII control characters
/// (`< 0x20` or `0x7f`) in `exe`, `config_dir`, or `listen` to prevent directive injection
/// in systemd units, launchd plists, and service command lines.
pub fn validate_spec(sp: &Spec) -> Result<()> {
    let exe = sp
        .exe
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("executable path is not valid UTF-8"))?;
    if exe.is_empty() {
        bail!("executable path must not be empty");
    }
    if contains_control_char(exe) {
        bail!("executable path contains forbidden control characters");
    }

    let config_dir = sp
        .config_dir
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("config directory path is not valid UTF-8"))?;
    if config_dir.is_empty() {
        bail!("config directory path must not be empty");
    }
    if contains_control_char(config_dir) {
        bail!("config directory path contains forbidden control characters");
    }

    if let Some(listen) = sp.listen.as_deref()
        && contains_control_char(listen)
    {
        bail!("listen address contains forbidden control characters");
    }

    Ok(())
}

/// Quote and escape a single argument for a systemd `ExecStart=` directive.
///
/// - Escapes `%` -> `%%` (prevents systemd specifier expansion).
/// - Escapes `$` -> `$$` (prevents systemd environment variable expansion).
/// - Wraps in double quotes `"..."` when empty or containing whitespace, quotes (`"`, `'`),
///   or backslashes (`\`), escaping `\` -> `\\` and `"` -> `\"` inside quotes.
#[must_use]
pub fn systemd_quote(s: &str) -> String {
    let needs_quotes = s.is_empty()
        || s.chars()
            .any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '\\'));

    let mut out = String::with_capacity(s.len() + if needs_quotes { 4 } else { 0 });
    if needs_quotes {
        out.push('"');
    }
    for ch in s.chars() {
        match ch {
            '%' => out.push_str("%%"),
            '$' => out.push_str("$$"),
            '\\' if needs_quotes => out.push_str("\\\\"),
            '"' if needs_quotes => out.push_str("\\\""),
            other => out.push(other),
        }
    }
    if needs_quotes {
        out.push('"');
    }
    out
}

/// Render a systemd `.service` unit file for the given [`Spec`].
///
/// Callers should validate `sp` with [`validate_spec`] before persisting the output.
#[must_use]
pub fn systemd_unit(sp: &Spec) -> String {
    let exe_str = sp.exe.to_string_lossy();
    let mut exec_parts = Vec::with_capacity(5);
    exec_parts.push(systemd_quote(&exe_str));
    for arg in sp.args() {
        exec_parts.push(systemd_quote(&arg));
    }
    let exec_start = exec_parts.join(" ");

    format!(
        "[Unit]\n\
         Description={DESCRIPTION}\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={exec_start}\n\
         Restart=on-failure\n\
         RestartSec=3\n\
         AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_RAW CAP_NET_ADMIN\n\
         LimitNOFILE=1048576\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    )
}

/// Quote a single command-line argument according to Windows `CommandLineToArgvW` rules.
///
/// Arguments without spaces, tabs, or double quotes are returned unchanged (when non-empty).
/// Otherwise the argument is enclosed in `"..."`, doubling backslashes that immediately
/// precede a `"` or the closing quote and escaping `"` as `\"`.
#[must_use]
pub fn windows_quote(s: &str) -> String {
    let needs_quotes = s.is_empty() || s.chars().any(|c| matches!(c, ' ' | '\t' | '"'));
    if !needs_quotes {
        return s.to_owned();
    }

    let mut out = String::with_capacity(s.len() + 4);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in s.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                backslashes = 0;
                out.push('"');
            }
            other => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(other);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Render the Windows SCM `binPath=` command line (`ImagePath`) for `sp`.
///
/// The executable path is always enclosed in double quotes (via [`windows_quote`] or explicit
/// quoting when needed; always quoting paths with spaces prevents Windows Unquoted Service Path
/// privilege escalation), followed by quoted [`Spec::args`].
#[must_use]
pub fn windows_bin_path(sp: &Spec) -> String {
    let exe_str = sp.exe.to_string_lossy();
    let quoted_exe = if exe_str.contains([' ', '\t', '"']) {
        windows_quote(&exe_str)
    } else {
        // Always wrap executable path in quotes to harden against unquoted service path audits,
        // doubling any trailing backslashes so the closing quote is not escaped.
        let trailing_bs = exe_str.chars().rev().take_while(|&c| c == '\\').count();
        let mut s = String::with_capacity(exe_str.len() + trailing_bs + 2);
        s.push('"');
        s.push_str(&exe_str);
        for _ in 0..trailing_bs {
            s.push('\\');
        }
        s.push('"');
        s
    };

    let mut parts = Vec::with_capacity(6);
    parts.push(quoted_exe);
    for arg in sp.args() {
        parts.push(windows_quote(&arg));
    }
    parts.join(" ")
}

/// Escape XML special characters for safe embedding in a macOS launchd `.plist` file.
#[must_use]
pub fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

/// Render a macOS launchd `.plist` property list for the given [`Spec`] and log path.
///
/// Sets `RunAtLoad = true`, `KeepAlive.SuccessfulExit = false` (so graceful `stop` is not
/// restarted, while crash/non-zero exit is restarted), and `ThrottleInterval = 3`.
#[must_use]
pub fn launchd_plist(sp: &Spec, log_path: &Path) -> String {
    let mut prog_args = String::new();
    prog_args.push_str("\t\t<string>");
    prog_args.push_str(&xml_escape(&sp.exe.to_string_lossy()));
    prog_args.push_str("</string>\n");
    for arg in sp.args() {
        prog_args.push_str("\t\t<string>");
        prog_args.push_str(&xml_escape(&arg));
        prog_args.push_str("</string>\n");
    }

    let label = xml_escape(LABEL);
    let log = xml_escape(&log_path.to_string_lossy());

    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
         \t<key>Label</key>\n\
         \t<string>{label}</string>\n\
         \t<key>ProgramArguments</key>\n\
         \t<array>\n\
         {prog_args}\
         \t</array>\n\
         \t<key>RunAtLoad</key>\n\
         \t<true/>\n\
         \t<key>KeepAlive</key>\n\
         \t<dict>\n\
         \t\t<key>SuccessfulExit</key>\n\
         \t\t<false/>\n\
         \t</dict>\n\
         \t<key>ThrottleInterval</key>\n\
         \t<integer>3</integer>\n\
         \t<key>StandardOutPath</key>\n\
         \t<string>{log}</string>\n\
         \t<key>StandardErrorPath</key>\n\
         \t<string>{log}</string>\n\
         </dict>\n\
         </plist>\n"
    )
}

/// Compute the default configuration directory for an explicit platform and environment.
///
/// - Linux / OpenWrt / Other: `/etc/ferrumgate`
/// - macOS system: `/usr/local/etc/ferrumgate`
/// - macOS user (`user = true`): `<home>/Library/Application Support/FerrumGate`
/// - Windows: `<program_data>\FerrumGate` (fallback `C:\ProgramData\FerrumGate`)
#[must_use]
pub fn default_config_dir_for(
    platform: Platform,
    user: bool,
    home: Option<&Path>,
    program_data: Option<&str>,
) -> PathBuf {
    match platform {
        Platform::Linux | Platform::OpenWrt | Platform::Other => PathBuf::from("/etc/ferrumgate"),
        Platform::Darwin => {
            if user {
                match home.filter(|p| !p.as_os_str().is_empty()) {
                    Some(h) => h
                        .join("Library")
                        .join("Application Support")
                        .join("FerrumGate"),
                    None => PathBuf::from("Library/Application Support/FerrumGate"),
                }
            } else {
                PathBuf::from("/usr/local/etc/ferrumgate")
            }
        }
        Platform::Windows => {
            let base = program_data
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(r"C:\ProgramData");
            if base.ends_with('\\') || base.ends_with('/') {
                PathBuf::from(format!("{base}FerrumGate"))
            } else if base.contains('\\') || base.as_bytes().get(1) == Some(&b':') {
                PathBuf::from(format!(r"{base}\FerrumGate"))
            } else {
                PathBuf::from(base).join("FerrumGate")
            }
        }
    }
}

/// Compute the default configuration directory for the current platform using process environment.
#[must_use]
pub fn default_config_dir(user: bool) -> PathBuf {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let program_data = std::env::var("ProgramData").ok();
    default_config_dir_for(
        Platform::current(),
        user,
        home.as_deref(),
        program_data.as_deref(),
    )
}

/// Create a private configuration directory without changing existing directory permissions.
pub fn ensure_config_dir(dir: &Path) -> Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> Spec {
        Spec {
            exe: PathBuf::from("/usr/local/bin/fgate"),
            config_dir: PathBuf::from("/etc/ferrumgate"),
            listen: None,
            user: false,
            no_start: false,
        }
    }

    #[test]
    fn systemd_unit_matches_deployment_snapshot() {
        assert_eq!(
            systemd_unit(&spec()),
            include_str!("../../../deploy/systemd/ferrumgate.service")
        );
    }

    #[test]
    fn launchd_plist_keeps_crash_recovery_and_escapes_paths() {
        let spec = Spec {
            config_dir: PathBuf::from("/Library/Application Support/FG & Co"),
            listen: Some("127.0.0.1:16680".into()),
            ..spec()
        };
        let plist = launchd_plist(&spec, Path::new("/var/log/fgate.log"));
        for expected in [
            "<string>cn.ferrumgate.ferrumgate</string>",
            "<string>/usr/local/bin/fgate</string>",
            "<string>run</string>",
            "<string>-c</string>",
            "<string>/Library/Application Support/FG &amp; Co</string>",
            "<string>--admin-listen</string>",
            "<string>127.0.0.1:16680</string>",
            "<key>RunAtLoad</key>\n\t<true/>",
            "<key>SuccessfulExit</key>\n\t\t<false/>",
            "<string>/var/log/fgate.log</string>",
        ] {
            assert!(plist.contains(expected), "missing {expected}");
        }
    }

    #[test]
    fn run_args_include_config_directory_and_management_override() {
        let mut spec = spec();
        assert_eq!(spec.args(), ["run", "-c", "/etc/ferrumgate"]);
        spec.listen = Some("[::1]:16680".into());
        assert_eq!(
            spec.args(),
            [
                "run",
                "-c",
                "/etc/ferrumgate",
                "--admin-listen",
                "[::1]:16680"
            ],
        );
    }

    #[test]
    fn validates_control_characters_before_rendering() {
        assert!(validate_spec(&spec()).is_ok());
        for invalid in [
            Spec {
                exe: "/tmp/a\t".into(),
                ..spec()
            },
            Spec {
                config_dir: "/tmp/a\n".into(),
                ..spec()
            },
            Spec {
                listen: Some("127.0.0.1:16680\x7f".into()),
                ..spec()
            },
        ] {
            assert!(validate_spec(&invalid).is_err());
        }
    }

    #[test]
    fn systemd_quotes_specifiers_variables_and_special_characters() {
        let spec = Spec {
            exe: PathBuf::from("/opt/fg%20ate"),
            config_dir: PathBuf::from(r#"/data/$HOME/a'b\"c"#),
            ..spec()
        };
        assert!(
            systemd_unit(&spec)
                .contains(r#"ExecStart=/opt/fg%%20ate run -c "/data/$$HOME/a'b\\\"c""#)
        );
    }

    #[test]
    fn xml_escape_handles_all_special_entities() {
        assert_eq!(
            xml_escape(r#"a&b<c>d"e'f"#),
            "a&amp;b&lt;c&gt;d&quot;e&apos;f"
        );
    }

    #[test]
    fn systemd_quote_empty_string_is_quoted() {
        assert_eq!(systemd_quote(""), "\"\"");
    }

    #[test]
    fn systemd_quote_plain_path_unquoted() {
        assert_eq!(
            systemd_quote("/usr/local/bin/fgate"),
            "/usr/local/bin/fgate"
        );
    }
}
