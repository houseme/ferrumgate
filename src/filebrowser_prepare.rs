use std::path::PathBuf;

use anyhow::Result;
use clap::Args;
use fg_filebrowser::{Settings, model::limits::PROGRAM_SNAPSHOT_MAX_BYTES};
use serde::Serialize;

#[derive(Args)]
pub(super) struct PrepareFileBrowserArgs {
    /// Existing regular file containing the local File Browser executable.
    #[arg(long, value_name = "PATH")]
    source: PathBuf,
    /// Independently trusted SHA-256 in 64 hexadecimal characters.
    #[arg(long, value_name = "DIGEST", value_parser = parse_sha256)]
    sha256: String,
    /// New executable path in a directory writable only by its owner.
    #[arg(long, value_name = "PATH")]
    output: PathBuf,
}

#[derive(Serialize)]
struct PreparedFileBrowser {
    settings: Settings,
    bytes: u64,
}

pub(super) fn run(args: PrepareFileBrowserArgs) -> Result<()> {
    let (program_path, bytes) = super::release_verify::prepare_local_executable(
        &args.source,
        &args.output,
        &args.sha256,
        PROGRAM_SNAPSHOT_MAX_BYTES,
    )?;
    let receipt = PreparedFileBrowser {
        settings: Settings {
            program_path,
            program_sha256: Some(args.sha256),
        },
        bytes,
    };
    println!("{}", serde_json::to_string(&receipt)?);
    Ok(())
}

fn parse_sha256(value: &str) -> Result<String, &'static str> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("SHA-256 must be 64 hexadecimal characters");
    }
    Ok(value.to_ascii_lowercase())
}
