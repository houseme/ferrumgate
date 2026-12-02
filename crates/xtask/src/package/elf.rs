use std::{fs::File, io::Read, path::Path};

use anyhow::{Context, Result, bail, ensure};

/// Checks target metadata and executable ELF type, returning whether an entry point is set.
pub(super) fn linux_elf_has_entry(binary: &Path, target: &str) -> Result<bool> {
    // ELF gABI EI_CLASS, EI_DATA and e_machine for each Rust target CPU.
    let (class, data, machine) = match target.split('-').next() {
        Some("x86_64") => (2, 1, 62),
        Some("aarch64") => (2, 1, 183),
        Some("armv7") => (1, 1, 40),
        Some("mipsel") => (1, 1, 8),
        Some("mips") => (1, 2, 8),
        Some("riscv64gc") => (2, 1, 243),
        _ => bail!("no ELF architecture mapping for target {target}"),
    };
    let (length, size_offset, entry_end) = if class == 1 {
        (52, 40, 28)
    } else {
        (64, 52, 32)
    };
    let mut header = [0; 64];
    File::open(binary)
        .with_context(|| format!("open staged binary {}", binary.display()))?
        .read_exact(&mut header[..length])
        .with_context(|| format!("read ELF header for target {target}"))?;
    ensure!(
        header.starts_with(b"\x7fELF") && header[6] == 1,
        "target {target} requires an ELF binary with version 1"
    );
    ensure!(
        header[4] == class && header[5] == data,
        "ELF class or byte order does not match target {target}"
    );

    let (decode, version) = if data == 1 {
        (
            u16::from_le_bytes as fn([u8; 2]) -> u16,
            1_u32.to_le_bytes(),
        )
    } else {
        (
            u16::from_be_bytes as fn([u8; 2]) -> u16,
            1_u32.to_be_bytes(),
        )
    };
    ensure!(
        header[20..24] == version
            && usize::from(decode([header[size_offset], header[size_offset + 1]])) == length
            && matches!(decode([header[16], header[17]]), 2 | 3),
        "invalid ELF header for target {target}"
    );
    ensure!(
        decode([header[18], header[19]]) == machine,
        "ELF machine does not match target {target}"
    );
    Ok(header[24..entry_end].iter().any(|&byte| byte != 0))
}
