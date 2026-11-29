//! Fallback handler for platforms without built-in automatic service registration
//! (such as containers, OpenWrt `procd`, or BSD init systems).

use std::io::Write;
use std::path::Path;

use anyhow::{Result, bail};

use crate::Action;
use crate::unit::Platform;

/// Report that automatic service registration is unavailable on `platform` and suggest
/// manual invocation via `fgate run -c <dir>`, OpenWrt `procd`, or a manual init script.
pub fn run(platform: Platform, action: &Action, out: &mut dyn Write) -> Result<()> {
    let _ = out;
    let config_dir = match action {
        Action::Install {
            config_dir: Some(dir),
            ..
        } => dir.as_path(),
        _ => Path::new("/etc/ferrumgate"),
    };

    bail!(
        "automatic service registration is unavailable on '{}' (e.g. container, OpenWrt, or BSD environments); \
         run `fgate run -c {}` directly via your container entrypoint, OpenWrt procd init script (`/etc/init.d/ferrumgate`), \
         or a manual system init script",
        platform.as_str(),
        config_dir.display()
    )
}
