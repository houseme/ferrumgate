//! Release checksum lookup, SHA-256 verification, release signature policy
//! verification, and safe gzipped USTAR/PAX/GNU tar binary extraction.

use std::{
    cmp::Ordering,
    collections::BTreeMap,
    io::{self, BufRead, BufReader, Read, Write},
    sync::Arc,
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use data_encoding::HEXLOWER;
use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::update::version::{compare_version, parse_version, release_base};

/// Maximum `checksums.txt` body size (1 MiB).
pub const MAX_CHECKSUMS_BODY: u64 = 1 << 20;

/// Maximum detached signature file size (64 KiB).
pub const MAX_SIGNATURE_BODY: u64 = 64 << 10;

/// Maximum upgrade archive download/upload size (128 MiB).
pub const MAX_UPGRADE_ARCHIVE: u64 = 128 << 20;

/// Maximum extracted upgrade binary size (256 MiB).
pub const MAX_UPGRADE_BINARY: u64 = 256 << 20;

/// First formal FerrumGate release that carries a release signature.
///
/// Any release version `>= FIRST_SIGNED_RELEASE` without a signature file is
/// rejected. Older versions fall back to SHA-256 verification with an unsigned
/// warning.
pub const FIRST_SIGNED_RELEASE: &str = "v0.1.0";

const MAX_TAR_META_BYTES: usize = 64 << 10;
const MAX_DECOMPRESSED_STREAM_BYTES: u64 = MAX_UPGRADE_BINARY + (16 << 20);
const MAX_INSPECTED_MEMBERS: usize = 1024;
const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];
const ZIP_LOCAL_MAGIC: [u8; 4] = [0x50, 0x4b, 0x03, 0x04];
const ZIP_EMPTY_MAGIC: [u8; 4] = [0x50, 0x4b, 0x05, 0x06];
const ZIP_SPANNED_MAGIC: [u8; 4] = [0x50, 0x4b, 0x07, 0x08];

/// Single key verification closure: returns `Ok(())` iff `signature` is a valid
/// signature over `payload`.
pub type KeyVerifyFn = Arc<dyn Fn(&[u8], &[u8]) -> Result<()> + Send + Sync>;

/// Injectable release-signature verifier supporting multiple trusted keys
/// (e.g., primary key + rotation key from WP-93).
#[derive(Clone, Default)]
pub struct SignatureVerifier {
    keys: Vec<KeyVerifyFn>,
}

impl SignatureVerifier {
    /// Creates a verifier backed by a single verification function.
    pub fn from_fn(f: impl Fn(&[u8], &[u8]) -> Result<()> + Send + Sync + 'static) -> Self {
        Self {
            keys: vec![Arc::new(f)],
        }
    }

    /// Creates a verifier that succeeds if any trusted key verifies the
    /// signature (primary key + rotation key).
    pub fn from_keys(keys: Vec<KeyVerifyFn>) -> Self {
        Self { keys }
    }

    /// Uses independently configured minisign public keys for release checksums.
    pub fn from_minisign_keys(keys: Vec<String>) -> Self {
        if keys.is_empty() {
            return Self::default();
        }
        Self::from_fn(move |payload, signature| {
            let keys: Vec<_> = keys.iter().map(String::as_str).collect();
            fg_release_sig::verify(&keys, payload, signature).map(|_| ())
        })
    }

    /// Verifies `signature` over `payload` against every configured trusted key.
    pub fn verify(&self, payload: &[u8], signature: &[u8]) -> Result<()> {
        ensure!(
            !self.keys.is_empty(),
            "no trusted release signing keys configured"
        );
        let mut last_err = None;
        for key in &self.keys {
            match key(payload, signature) {
                Ok(()) => return Ok(()),
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow!("release signature verification failed")))
    }
}

/// Returns `true` if release `tag` is required to be signed given
/// `first_signed_release`.
///
/// Fails closed (`true`) if `tag` cannot be parsed as a version.
pub fn release_requires_signature(tag: &str, first_signed_release: &str) -> bool {
    let first_signed = first_signed_release.trim();
    if first_signed.is_empty() {
        return false;
    }
    let Some(first) = parse_version(release_base(first_signed)) else {
        return true;
    };
    let Some(ver) = parse_version(release_base(tag)) else {
        return true;
    };
    compare_version(&ver, &first) != Ordering::Less
}

/// Applies the WP-94 release signature policy to `checksums`:
/// - When `signature` is `Some`, it MUST verify with a trusted key (regardless
///   of version); returns `Ok(false)` (`unsigned = false`).
/// - When `signature` is `None` and `tag >= first_signed_release`, rejects the
///   upgrade.
/// - When `signature` is `None` and `tag < first_signed_release`, allows the
///   upgrade with `Ok(true)` (`unsigned = true` warning).
pub fn verify_release_signature(
    tag: &str,
    first_signed_release: &str,
    checksums: &[u8],
    signature: Option<&[u8]>,
    verifier: &SignatureVerifier,
) -> Result<bool> {
    if let Some(sig) = signature {
        verifier
            .verify(checksums, sig)
            .context("release signature verification failed")?;
        return Ok(false);
    }
    if release_requires_signature(tag, first_signed_release) {
        bail!("release {tag} is missing required signature");
    }
    Ok(true)
}

/// Looks up the SHA-256 hex digest for `name` in a `sha256sum`-formatted file
/// (`<64-hex>  <filename>` or `<64-hex> *<filename>`).
pub fn checksum_for(sums: &[u8], name: &str) -> Option<String> {
    let text = std::str::from_utf8(sums).ok()?;
    let target = name.trim().trim_start_matches("./");
    if target.is_empty() {
        return None;
    }
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Standard sha256sum format separates digest and filename by two spaces
        // or space + '*' (binary mode). Also tolerate single whitespace.
        let (digest, rest) = if let Some((d, r)) = line.split_once("  ") {
            (d, r)
        } else if let Some((d, r)) = line.split_once(" *") {
            (d, r)
        } else {
            let mut parts = line.splitn(2, char::is_whitespace);
            (parts.next()?, parts.next()?.trim_start())
        };
        if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let file = rest.trim().trim_start_matches('*').trim_start_matches("./");
        if file == target {
            return Some(digest.to_ascii_lowercase());
        }
    }
    None
}

pub(super) fn signed_checksum_for(checksums: &[u8], name: &str) -> Result<Option<String>> {
    let text = std::str::from_utf8(checksums).context("signed checksums.txt is not UTF-8")?;
    let entries =
        fg_release_sig::verify_checksums_file(text).context("invalid signed checksums.txt")?;
    Ok(entries
        .into_iter()
        .find(|entry| entry.filename == name)
        .map(|entry| entry.sha256))
}

/// Computes the SHA-256 of `data` and compares it in constant time against
/// `expected_hex`.
pub fn verify_sha256(data: &[u8], expected_hex: &str) -> Result<()> {
    let expected = expected_hex.trim().to_ascii_lowercase();
    ensure!(
        expected.len() == 64 && expected.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid expected SHA-256 digest"
    );
    let actual = HEXLOWER.encode(&Sha256::digest(data));
    if bool::from(actual.as_bytes().ct_eq(expected.as_bytes())) {
        Ok(())
    } else {
        bail!(
            "SHA-256 checksum mismatch (downloaded archive may be tampered or incomplete): expected {expected}, got {actual}"
        );
    }
}

/// Extracts the FerrumGate executable from a gzipped tar archive (`.tar.gz`),
/// a `.zip` archive, or a raw binary payload.
///
/// Enforces a strict 256 MiB extracted binary limit and rejects path traversal
/// entries inside archives.
pub fn extract_binary(archive: &[u8]) -> Result<Vec<u8>> {
    ensure!(!archive.is_empty(), "upgrade payload is empty");
    if archive.len() >= 2 && archive[..2] == GZIP_MAGIC {
        extract_binary_from_tar_gz(archive)
    } else if is_zip_magic(archive) {
        extract_binary_from_zip(archive)
    } else {
        ensure!(
            archive.len() as u64 <= MAX_UPGRADE_BINARY,
            "upgrade binary exceeds {} bytes",
            MAX_UPGRADE_BINARY
        );
        Ok(archive.to_vec())
    }
}

fn is_zip_magic(archive: &[u8]) -> bool {
    archive.len() >= 4
        && matches!(
            [archive[0], archive[1], archive[2], archive[3]],
            ZIP_LOCAL_MAGIC | ZIP_EMPTY_MAGIC | ZIP_SPANNED_MAGIC
        )
}

fn extract_binary_from_zip(archive: &[u8]) -> Result<Vec<u8>> {
    let mut zip = zip::ZipArchive::new(io::Cursor::new(archive)).context("open zip archive")?;
    let mut named_candidate: Option<Vec<u8>> = None;
    let mut fallback_candidate: Option<Vec<u8>> = None;

    for idx in 0..zip.len() {
        let entry = zip.by_index(idx).context("read zip archive entry")?;
        let raw_name = entry
            .name()
            .context("zip entry name is not valid UTF-8")?
            .into_owned();
        let basename = validate_tar_path(&raw_name)?.to_owned();

        if entry.is_dir() || entry.is_symlink() {
            continue;
        }

        let declared_size = entry.size();
        ensure!(
            declared_size <= MAX_UPGRADE_BINARY,
            "zip entry {raw_name:?} exceeds {} bytes",
            MAX_UPGRADE_BINARY
        );

        let unix_exec = entry.unix_mode().is_some_and(|mode| (mode & 0o111) != 0);
        if named_candidate.is_none() && is_named_binary(&basename) {
            ensure!(
                declared_size > 0,
                "binary entry {raw_name:?} in archive is empty"
            );
            let mut reader = LimitedReader::new(entry, MAX_UPGRADE_BINARY);
            let mut bin = Vec::with_capacity((declared_size as usize).min(1 << 20));
            reader
                .read_to_end(&mut bin)
                .context("read binary entry from zip")?;
            ensure!(
                !bin.is_empty(),
                "binary entry {raw_name:?} in archive is empty"
            );
            named_candidate = Some(bin);
        } else if named_candidate.is_none()
            && fallback_candidate.is_none()
            && unix_exec
            && !is_non_binary_doc(&basename)
            && declared_size > 0
        {
            let mut reader = LimitedReader::new(entry, MAX_UPGRADE_BINARY);
            let mut bin = Vec::with_capacity((declared_size as usize).min(1 << 20));
            reader
                .read_to_end(&mut bin)
                .context("read executable entry from zip")?;
            if !bin.is_empty() {
                fallback_candidate = Some(bin);
            }
        }
    }

    named_candidate
        .or(fallback_candidate)
        .ok_or_else(|| anyhow!("no executable binary found in archive"))
}

fn extract_binary_from_tar_gz(archive: &[u8]) -> Result<Vec<u8>> {
    let gz = GzDecoder::new(archive);
    let mut reader = LimitedReader::new(gz, MAX_DECOMPRESSED_STREAM_BYTES);

    let mut header = [0u8; 512];
    let mut next_long_name: Option<String> = None;
    let mut next_pax_path: Option<String> = None;
    let mut next_pax_size: Option<u64> = None;
    let mut named_candidate: Option<Vec<u8>> = None;
    let mut fallback_candidate: Option<Vec<u8>> = None;

    loop {
        if !read_tar_block(&mut reader, &mut header)? {
            break;
        }
        if header.iter().all(|&b| b == 0) {
            // End-of-archive zero block.
            break;
        }
        verify_tar_checksum(&header)?;

        let typeflag = header[156];
        let header_size = parse_tar_size(&header[124..136])?;
        let size = next_pax_size.take().unwrap_or(header_size);
        let mode = parse_tar_octal(&header[100..108]).unwrap_or(0);
        let raw_name = next_pax_path
            .take()
            .or_else(|| next_long_name.take())
            .unwrap_or_else(|| parse_tar_name(&header));

        let padded_skip = tar_padding(size);

        match typeflag {
            // GNU LongName ('L')
            b'L' => {
                ensure!(
                    size <= MAX_TAR_META_BYTES as u64,
                    "tar long filename entry exceeds limit"
                );
                let mut buf = vec![0u8; size as usize];
                reader
                    .read_exact(&mut buf)
                    .context("read GNU longname payload")?;
                skip_exact(&mut reader, padded_skip)?;
                while buf.last() == Some(&0) {
                    buf.pop();
                }
                let name = String::from_utf8(buf).context("tar longname is not valid UTF-8")?;
                next_long_name = Some(name);
            }
            // PAX extended header ('x')
            b'x' => {
                ensure!(
                    size <= MAX_TAR_META_BYTES as u64,
                    "tar PAX header exceeds limit"
                );
                let mut buf = vec![0u8; size as usize];
                reader.read_exact(&mut buf).context("read PAX header")?;
                skip_exact(&mut reader, padded_skip)?;
                let (pax_path, pax_size) = parse_pax_records(&buf)?;
                if pax_path.is_some() {
                    next_pax_path = pax_path;
                }
                if pax_size.is_some() {
                    next_pax_size = pax_size;
                }
            }
            // PAX global header ('g') or GNU LongLink ('K') -> ignore payload safely.
            b'g' | b'K' => {
                ensure!(
                    size <= MAX_TAR_META_BYTES as u64,
                    "tar metadata entry exceeds limit"
                );
                skip_exact(&mut reader, size + padded_skip)?;
            }
            // Regular file ('0' or NUL).
            b'0' | 0 => {
                let basename = validate_tar_path(&raw_name)?;
                ensure!(
                    size <= MAX_UPGRADE_BINARY,
                    "tar entry {raw_name:?} exceeds {} bytes",
                    MAX_UPGRADE_BINARY
                );

                if named_candidate.is_none() && is_named_binary(basename) {
                    ensure!(size > 0, "binary entry {raw_name:?} in archive is empty");
                    let mut bin = vec![0u8; size as usize];
                    reader
                        .read_exact(&mut bin)
                        .context("read binary entry from tar.gz")?;
                    skip_exact(&mut reader, padded_skip)?;
                    named_candidate = Some(bin);
                } else if named_candidate.is_none()
                    && fallback_candidate.is_none()
                    && (mode & 0o111) != 0
                    && !is_non_binary_doc(basename)
                    && size > 0
                {
                    let mut bin = vec![0u8; size as usize];
                    reader
                        .read_exact(&mut bin)
                        .context("read executable entry from tar.gz")?;
                    skip_exact(&mut reader, padded_skip)?;
                    fallback_candidate = Some(bin);
                } else {
                    skip_exact(&mut reader, size + padded_skip)?;
                }
            }
            // Directories / symlinks / other entries: still validate path traversal and skip.
            _ => {
                let _ = validate_tar_path(&raw_name)?;
                skip_exact(&mut reader, size + padded_skip)?;
            }
        }
    }

    named_candidate
        .or(fallback_candidate)
        .ok_or_else(|| anyhow!("no executable binary found in archive"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, schemars::JsonSchema, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExecutableFormat {
    Elf,
    MachO,
    Pe,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, schemars::JsonSchema, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ExecutableArchitecture {
    Amd64,
    Arm64,
    Arm,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub struct ReleaseExecutable {
    #[serde(rename = "binaryFormat")]
    pub format: ExecutableFormat,
    #[serde(rename = "binaryArchitecture")]
    pub architecture: ExecutableArchitecture,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseLayout {
    pub member_count: usize,
    pub binary_bytes: u64,
    #[serde(flatten)]
    pub executable: ReleaseExecutable,
}

/// Check the release archive layout without retaining member data or extracting files.
pub fn inspect_release_tar_gz(
    input: impl Read,
    artifact: &str,
    cancelled: impl Fn() -> bool,
) -> Result<ReleaseLayout> {
    let target = expected_release_executable(artifact)?;
    scan_release_tar_gz(input, target, io::sink(), cancelled)
}

/// Stream the root executable of an official release archive into private staging.
///
/// Authenticate the input and its signed filename before staging.
/// The output can contain partial or invalid bytes on error. Publish only after
/// success, which verifies the full archive layout and target executable header.
///
/// # Errors
/// Rejects unsupported targets, invalid or oversized archives, cancellation,
/// and input or output failures.
pub fn stage_release_tar_gz_binary(
    input: impl Read,
    artifact: &str,
    output: impl Write,
    cancelled: impl Fn() -> bool,
) -> Result<ReleaseLayout> {
    let target = expected_release_executable(artifact)?
        .context("binary staging requires a published release target")?;
    scan_release_tar_gz(input, Some(target), output, cancelled)
}

fn scan_release_tar_gz(
    input: impl Read,
    target: Option<ReleaseExecutable>,
    mut output: impl Write,
    cancelled: impl Fn() -> bool,
) -> Result<ReleaseLayout> {
    let windows = target.is_some_and(|target| target.format == ExecutableFormat::Pe);
    let root_binary = if windows { "fgate.exe" } else { "fgate" };
    let mut compressed = BufReader::new(InspectionReader {
        inner: input,
        cancelled: &cancelled,
    });
    // The release builder writes a single gzip stream with a fixed header.
    // Reject optional fields before a decoder can allocate space for them.
    let mut gzip_header = [0; 4];
    compressed.read_exact(&mut gzip_header)?;
    ensure!(
        gzip_header == [0x1f, 0x8b, 8, 0],
        "invalid release gzip header"
    );
    let gzip = flate2::bufread::GzDecoder::new(gzip_header.as_slice().chain(&mut compressed));
    let mut reader = LimitedReader::new(
        InspectionReader {
            inner: gzip,
            cancelled: &cancelled,
        },
        MAX_DECOMPRESSED_STREAM_BYTES,
    );
    let mut paths = BTreeMap::new();
    let mut binary = None;
    let mut pending_pax = false;
    let mut header = [0; 512];
    loop {
        ensure!(
            read_tar_block(&mut reader, &mut header)?,
            "missing tar terminator"
        );
        if header.iter().all(|byte| *byte == 0) {
            ensure!(
                !pending_pax,
                "release archive ends with unbound PAX metadata"
            );
            ensure!(
                read_tar_block(&mut reader, &mut header)?,
                "missing second tar terminator"
            );
            ensure!(
                header.iter().all(|byte| *byte == 0),
                "invalid second tar terminator"
            );
            while read_tar_block(&mut reader, &mut header)? {
                ensure!(
                    header.iter().all(|byte| *byte == 0),
                    "data after tar terminator"
                );
            }
            break;
        }
        ensure!(
            paths.len() < MAX_INSPECTED_MEMBERS,
            "too many release archive members"
        );
        verify_tar_checksum(&header)?;
        let entry_type = header[156];
        let directory = entry_type == b'5';
        let raw_name = parse_tar_name(&header);
        let path = if directory {
            raw_name.strip_suffix('/').unwrap_or(&raw_name)
        } else {
            &raw_name
        };
        validate_tar_path(path)?;
        ensure!(
            path.len() <= 256
                && path.split('/').all(|segment| {
                    !segment.is_empty()
                        && segment != "."
                        && segment.bytes().all(|byte| {
                            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
                        })
                }),
            "invalid release member path"
        );
        let size = parse_tar_size(&header[124..136])?;
        if entry_type == b'x' {
            // BSD tar writes per-member timestamps and extended attributes.
            // Accept harmless metadata while rejecting keys that change layout.
            ensure!(
                !pending_pax && size <= MAX_TAR_META_BYTES as u64,
                "invalid release PAX metadata"
            );
            let mut metadata = vec![0; size as usize];
            reader.read_exact(&mut metadata)?;
            inspect_release_pax(&metadata)?;
            skip_exact(&mut reader, tar_padding(size))?;
            pending_pax = true;
            continue;
        }
        ensure!(
            matches!(entry_type, b'0' | 0 | b'5'),
            "unsupported release archive member type"
        );
        pending_pax = false;
        ensure!(
            paths.insert(path.to_ascii_lowercase(), directory).is_none(),
            "duplicate release member"
        );
        let mode = parse_tar_octal(&header[100..108])?;
        ensure!(
            size <= MAX_UPGRADE_BINARY && (!directory || size == 0) && mode & !0o777 == 0,
            "invalid release archive member size or mode"
        );
        if path == root_binary {
            ensure!(
                !directory && mode & 0o111 != 0,
                "invalid root executable member"
            );
            let mut member = CopyingReader {
                input: (&mut reader).take(size),
                output: &mut output,
            };
            let executable = if windows {
                inspect_release_pe(&mut member, size)?;
                ReleaseExecutable {
                    format: ExecutableFormat::Pe,
                    architecture: ExecutableArchitecture::Amd64,
                }
            } else {
                let mut prefix = [0; 20];
                ensure!(
                    size >= prefix.len() as u64,
                    "invalid fgate executable header"
                );
                member.read_exact(&mut prefix)?;
                let executable = release_executable_prefix(&prefix, size)
                    .context("invalid fgate executable header")?;
                skip_exact(&mut member, size - prefix.len() as u64)?;
                executable
            };
            binary = Some((size, executable));
            skip_exact(&mut reader, tar_padding(size))?;
        } else {
            ensure!(
                !windows || !path.eq_ignore_ascii_case("fgate"),
                "unexpected Unix root executable"
            );
            skip_exact(&mut reader, size + tar_padding(size))?;
        }
    }
    // The gzip reader has consumed and validated its trailer. A second member
    // or stray compressed bytes are outside the expected release format.
    drop(reader);
    ensure!(
        compressed.fill_buf()?.is_empty(),
        "trailing compressed release data"
    );
    for path in paths.keys() {
        for (slash, _) in path.match_indices('/') {
            ensure!(
                paths.get(&path[..slash]) != Some(&false),
                "release member overlaps a file"
            );
        }
    }
    let (binary_bytes, executable) = binary.context("missing root executable")?;
    if let Some(target) = target {
        ensure!(
            executable == target,
            "fgate executable format or architecture disagrees with the release target"
        );
    }
    Ok(ReleaseLayout {
        member_count: paths.len(),
        binary_bytes,
        executable,
    })
}

struct CopyingReader<R, W> {
    input: R,
    output: W,
}

impl<R: Read, W: Write> Read for CopyingReader<R, W> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.input.read(buffer)?;
        self.output.write_all(&buffer[..read])?;
        Ok(read)
    }
}

fn inspect_release_pax(mut remaining: &[u8]) -> Result<()> {
    while !remaining.is_empty() {
        let space = remaining
            .iter()
            .position(|byte| *byte == b' ')
            .context("invalid PAX record")?;
        let length = std::str::from_utf8(&remaining[..space])?.parse::<usize>()?;
        // Use the declared record length so a binary xattr value can contain newlines.
        let (record, rest) = remaining
            .split_at_checked(length)
            .context("truncated PAX record")?;
        let fields = record.get(space + 1..).context("truncated PAX record")?;
        let fields = fields
            .strip_suffix(b"\n")
            .context("unterminated PAX record")?;
        let equals = fields
            .iter()
            .position(|byte| *byte == b'=')
            .context("invalid PAX field")?;
        let key = &fields[..equals];
        ensure!(
            matches!(
                key,
                b"atime" | b"ctime" | b"mtime" | b"uid" | b"gid" | b"uname" | b"gname"
            ) || key.starts_with(b"LIBARCHIVE.xattr.")
                || key.starts_with(b"SCHILY.xattr."),
            "unsupported PAX field"
        );
        remaining = rest;
    }
    Ok(())
}

fn expected_release_executable(artifact: &str) -> Result<Option<ReleaseExecutable>> {
    use ExecutableArchitecture::{Amd64, Arm, Arm64};
    use ExecutableFormat::{Elf, MachO, Pe};

    let Some(name) = artifact
        .strip_prefix("fgate_")
        .and_then(|name| name.strip_suffix(".tar.gz"))
    else {
        return Ok(None);
    };
    // Match the packaging workflow's platform suffix after the version.
    let mut fields = name.rsplitn(3, '_');
    let (Some(arch), Some(os), Some(version)) = (fields.next(), fields.next(), fields.next())
    else {
        return Ok(None);
    };
    if os == "windows" {
        ensure!(
            !version.is_empty() && arch == "amd64",
            "unsupported Windows release target"
        );
        return Ok(Some(ReleaseExecutable {
            format: Pe,
            architecture: Amd64,
        }));
    }
    if version.is_empty() {
        return Ok(None);
    }
    let (format, architecture) = match (os, arch) {
        ("linux" | "freebsd", "amd64") => (Elf, Amd64),
        ("linux", "arm64") => (Elf, Arm64),
        ("linux", "arm") => (Elf, Arm),
        ("darwin", "amd64") => (MachO, Amd64),
        ("darwin", "arm64") => (MachO, Arm64),
        _ => return Ok(None),
    };
    Ok(Some(ReleaseExecutable {
        format,
        architecture,
    }))
}

fn inspect_release_pe(reader: &mut impl Read, size: u64) -> Result<()> {
    const MAX_PE_HEADER_OFFSET: u64 = 64 << 10;
    const COFF_WITH_SIGNATURE: u64 = 24;
    const PE32_PLUS_FIELDS: u64 = 112;
    const SECTION_HEADER_BYTES: u64 = 40;
    const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
    const IMAGE_FILE_EXECUTABLE_IMAGE: u16 = 0x0002;
    const IMAGE_FILE_DLL: u16 = 0x2000;
    const PE32_PLUS_MAGIC: u16 = 0x020b;

    let mut dos = [0; 64];
    let dos_bytes = dos.len() as u64;
    ensure!(size >= dos_bytes, "truncated Windows executable");
    reader.read_exact(&mut dos)?;
    ensure!(dos[..2] == *b"MZ", "invalid Windows DOS signature");
    // The DOS header locates the PE signature. Bound the offset and all reads
    // by the declared tar member before consuming bytes from the stream.
    let offset = u64::from(u32::from_le_bytes([dos[60], dos[61], dos[62], dos[63]]));
    let minimum = offset + COFF_WITH_SIGNATURE + PE32_PLUS_FIELDS;
    ensure!(
        (dos_bytes..=MAX_PE_HEADER_OFFSET).contains(&offset) && minimum <= size,
        "invalid Windows PE header offset"
    );
    skip_exact(reader, offset - dos_bytes)?;
    let mut header = [0; COFF_WITH_SIGNATURE as usize + 2];
    reader.read_exact(&mut header)?;
    ensure!(header[..4] == *b"PE\0\0", "invalid Windows PE signature");
    let machine = u16::from_le_bytes([header[4], header[5]]);
    let sections = u64::from(u16::from_le_bytes([header[6], header[7]]));
    let optional_size = u64::from(u16::from_le_bytes([header[20], header[21]]));
    let flags = u16::from_le_bytes([header[22], header[23]]);
    let magic = u16::from_le_bytes([header[24], header[25]]);
    ensure!(
        machine == IMAGE_FILE_MACHINE_AMD64
            && magic == PE32_PLUS_MAGIC
            && flags & IMAGE_FILE_EXECUTABLE_IMAGE != 0
            && flags & IMAGE_FILE_DLL == 0
            && (1..=96).contains(&sections)
            && optional_size >= PE32_PLUS_FIELDS
            && offset + COFF_WITH_SIGNATURE + optional_size + sections * SECTION_HEADER_BYTES
                <= size,
        "invalid Windows PE executable header"
    );
    skip_exact(reader, size - offset - header.len() as u64)
}

fn release_executable_prefix(prefix: &[u8; 20], size: u64) -> Option<ReleaseExecutable> {
    use ExecutableArchitecture::{Amd64, Arm, Arm64, Unknown};
    use ExecutableFormat::{Elf, MachO};

    match prefix[..4] {
        [0x7f, b'E', b'L', b'F'] => {
            let header_size = match prefix[4] {
                1 => 52,
                2 => 64,
                _ => return None,
            };
            let object_type = match prefix[5] {
                1 => u16::from_le_bytes([prefix[16], prefix[17]]),
                2 => u16::from_be_bytes([prefix[16], prefix[17]]),
                _ => return None,
            };
            if size < header_size
                || prefix[6] != 1
                || !matches!(object_type, 2 | 3)
                || prefix[18..20] == [0, 0]
            {
                return None;
            }
            // Currently published ELF targets all use little-endian headers.
            let architecture = match (prefix[4], prefix[5], [prefix[18], prefix[19]]) {
                (2, 1, [62, 0]) => Amd64,
                (2, 1, [183, 0]) => Arm64,
                (1, 1, [40, 0]) => Arm,
                _ => Unknown,
            };
            Some(ReleaseExecutable {
                format: Elf,
                architecture,
            })
        }
        [0xcf, 0xfa, 0xed, 0xfe] if size >= 32 && prefix[12..16] == [2, 0, 0, 0] => {
            let architecture = match [prefix[4], prefix[5], prefix[6], prefix[7]] {
                [7, 0, 0, 1] => Amd64,
                [12, 0, 0, 1] => Arm64,
                _ => Unknown,
            };
            Some(ReleaseExecutable {
                format: MachO,
                architecture,
            })
        }
        [0xfe, 0xed, 0xfa, 0xcf] if size >= 32 && prefix[12..16] == [0, 0, 0, 2] => {
            Some(ReleaseExecutable {
                format: MachO,
                architecture: Unknown,
            })
        }
        _ => None,
    }
}

struct InspectionReader<'a, R, F> {
    inner: R,
    cancelled: &'a F,
}

impl<R: Read, F: Fn() -> bool> Read for InspectionReader<'_, R, F> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if (self.cancelled)() {
            return Err(io::Error::other("release inspection cancelled"));
        }
        self.inner.read(buf)
    }
}

struct LimitedReader<R> {
    inner: R,
    remaining: u64,
}

impl<R: Read> LimitedReader<R> {
    fn new(inner: R, limit: u64) -> Self {
        Self {
            inner,
            remaining: limit,
        }
    }
}

impl<R: Read> Read for LimitedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0 {
            let mut probe = [0u8; 1];
            let n = self.inner.read(&mut probe)?;
            if n == 0 {
                return Ok(0);
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "decompressed archive exceeds size limit",
            ));
        }
        let max_read = (buf.len() as u64).min(self.remaining) as usize;
        let n = self.inner.read(&mut buf[..max_read])?;
        self.remaining -= n as u64;
        Ok(n)
    }
}

fn read_tar_block<R: Read>(reader: &mut R, block: &mut [u8; 512]) -> Result<bool> {
    let mut filled = 0usize;
    while filled < 512 {
        let n = reader
            .read(&mut block[filled..])
            .context("read tar header block")?;
        if n == 0 {
            if filled == 0 {
                return Ok(false);
            }
            bail!("unexpected EOF while reading tar header");
        }
        filled += n;
    }
    Ok(true)
}

fn skip_exact<R: Read>(reader: &mut R, mut remaining: u64) -> Result<()> {
    let mut scratch = [0u8; 8192];
    while remaining > 0 {
        let to_read = (remaining as usize).min(scratch.len());
        let n = reader
            .read(&mut scratch[..to_read])
            .context("skip tar entry payload")?;
        ensure!(n > 0, "unexpected EOF in tar archive");
        remaining -= n as u64;
    }
    Ok(())
}

fn tar_padding(size: u64) -> u64 {
    let rem = size % 512;
    if rem == 0 { 0 } else { 512 - rem }
}

fn verify_tar_checksum(header: &[u8; 512]) -> Result<()> {
    let expected = parse_tar_octal(&header[148..156]).context("invalid tar header checksum")?;
    let mut unsigned_sum: u64 = 0;
    let mut signed_sum: i64 = 0;
    for (idx, &byte) in header.iter().enumerate() {
        let effective = if (148..156).contains(&idx) {
            b' '
        } else {
            byte
        };
        unsigned_sum += effective as u64;
        signed_sum += (effective as i8) as i64;
    }
    ensure!(
        expected == unsigned_sum || (signed_sum >= 0 && expected == signed_sum as u64),
        "corrupted tar header checksum"
    );
    Ok(())
}

fn parse_tar_octal(field: &[u8]) -> Result<u64> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    let s = std::str::from_utf8(&field[..end])
        .context("non-UTF-8 tar octal field")?
        .trim();
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8).with_context(|| format!("invalid octal value {s:?}"))
}

fn parse_tar_size(field: &[u8]) -> Result<u64> {
    if field.first().is_some_and(|&b| b & 0x80 != 0) {
        // GNU base-256 encoding: clear top indicator bit and verify no overflow.
        ensure!(
            field[0] == 0x80 && field[1..4].iter().all(|&b| b == 0),
            "unsupported or oversized base-256 tar size"
        );
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&field[4..12]);
        Ok(u64::from_be_bytes(bytes))
    } else {
        parse_tar_octal(field)
    }
}

fn parse_tar_name(header: &[u8; 512]) -> String {
    let read_cstr = |slice: &[u8]| {
        let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
        String::from_utf8_lossy(&slice[..end]).into_owned()
    };
    let name = read_cstr(&header[0..100]);
    let is_ustar = &header[257..262] == b"ustar";
    if is_ustar {
        let prefix = read_cstr(&header[345..500]);
        if !prefix.is_empty() {
            return format!("{prefix}/{name}");
        }
    }
    name
}

fn parse_pax_records(data: &[u8]) -> Result<(Option<String>, Option<u64>)> {
    let mut path = None;
    let mut size = None;
    let mut cursor = data;
    while !cursor.is_empty() {
        let Some(space) = cursor.iter().position(|&b| b == b' ') else {
            break;
        };
        let len_str = std::str::from_utf8(&cursor[..space]).context("invalid PAX record length")?;
        let record_len: usize = len_str.parse().context("parse PAX record length")?;
        ensure!(
            record_len > space + 1 && record_len <= cursor.len(),
            "truncated PAX record"
        );
        let record = &cursor[space + 1..record_len];
        cursor = &cursor[record_len..];
        let record = record.strip_suffix(b"\n").unwrap_or(record);
        if let Some(eq) = record.iter().position(|&b| b == b'=') {
            let key = &record[..eq];
            let val = &record[eq + 1..];
            if key == b"path" {
                path = Some(String::from_utf8(val.to_vec()).context("PAX path is not UTF-8")?);
            } else if key == b"size" {
                let s = std::str::from_utf8(val).context("PAX size is not UTF-8")?;
                size = Some(s.parse::<u64>().context("invalid PAX size")?);
            }
        }
    }
    Ok((path, size))
}

fn validate_tar_path(raw: &str) -> Result<&str> {
    ensure!(
        !raw.is_empty() && !raw.contains('\0') && !raw.contains('\\'),
        "invalid tar entry path {raw:?}"
    );
    ensure!(
        !raw.starts_with('/'),
        "tar entry path must not be absolute: {raw:?}"
    );
    let mut last_component = "";
    for segment in raw.split('/') {
        ensure!(
            segment != "..",
            "tar entry contains path traversal: {raw:?}"
        );
        if !segment.is_empty() && segment != "." {
            last_component = segment;
        }
    }
    Ok(last_component)
}

fn is_named_binary(basename: &str) -> bool {
    matches!(
        basename.to_ascii_lowercase().as_str(),
        "fgate" | "ferrumgate" | "gately"
    )
}

fn is_non_binary_doc(basename: &str) -> bool {
    let lower = basename.to_ascii_lowercase();
    [
        ".md", ".txt", ".json", ".sig", ".minisig", ".asc", ".yml", ".yaml", ".toml", ".sh",
        ".license",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
        || matches!(lower.as_str(), "readme" | "license" | "checksums")
}

#[cfg(test)]
pub(crate) fn release_elf_fixture() -> [u8; 64] {
    let mut header = [0; 64];
    header[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    header[16..20].copy_from_slice(&[2, 0, 62, 0]);
    header
}

#[cfg(test)]
pub(crate) fn release_pe_fixture() -> [u8; 512] {
    let mut binary = [0; 512];
    binary[..2].copy_from_slice(b"MZ");
    binary[60..64].copy_from_slice(&128_u32.to_le_bytes());
    binary[128..132].copy_from_slice(b"PE\0\0");
    binary[132..134].copy_from_slice(&0x8664_u16.to_le_bytes());
    binary[134..136].copy_from_slice(&1_u16.to_le_bytes());
    binary[148..150].copy_from_slice(&240_u16.to_le_bytes());
    binary[150..152].copy_from_slice(&2_u16.to_le_bytes());
    binary[152..154].copy_from_slice(&0x020b_u16.to_le_bytes());
    binary
}

/// Builds a valid USTAR `.tar.gz` archive containing the given `(name, mode, data)` entries.
#[cfg(test)]
pub(crate) fn build_test_tar_gz(entries: &[(&str, u32, &[u8])]) -> Vec<u8> {
    build_typed_test_tar_gz(
        entries
            .iter()
            .map(|&(name, mode, data)| (name, mode, b'0', data)),
    )
}

#[cfg(test)]
fn build_typed_test_tar_gz<'a>(
    entries: impl IntoIterator<Item = (&'a str, u32, u8, &'a [u8])>,
) -> Vec<u8> {
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write;

    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    for (name, mode, kind, data) in entries {
        let mut header = [0u8; 512];
        let name_bytes = name.as_bytes();
        header[..name_bytes.len()].copy_from_slice(name_bytes);
        write!(&mut header[100..107], "{mode:07o}").unwrap();
        write!(&mut header[108..115], "{:07o}", 0u32).unwrap();
        write!(&mut header[116..123], "{:07o}", 0u32).unwrap();
        write!(&mut header[124..135], "{:011o}", data.len()).unwrap();
        write!(&mut header[136..147], "{:011o}", 0u64).unwrap();
        header[148..156].fill(b' ');
        header[156] = kind;
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let checksum: u32 = header.iter().map(|&b| b as u32).sum();
        write!(&mut header[148..154], "{checksum:06o}").unwrap();
        header[154] = 0;
        header[155] = b' ';

        enc.write_all(&header).unwrap();
        enc.write_all(data).unwrap();
        let pad = tar_padding(data.len() as u64) as usize;
        if pad > 0 {
            enc.write_all(&vec![0u8; pad]).unwrap();
        }
    }
    enc.write_all(&[0u8; 1024]).unwrap();
    enc.finish().unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_inspection_checks_members_and_the_complete_gzip_stream() -> Result<()> {
        let binary = release_elf_fixture();
        let valid = build_test_tar_gz(&[("fgate", 0o755, &binary), ("README.md", 0o644, b"docs")]);
        let inspect = |bytes: &[u8]| inspect_release_tar_gz(bytes, "fixture.tar.gz", || false);
        let layout = inspect(&valid)?;
        assert_eq!((layout.member_count, layout.binary_bytes), (2, 64));
        assert!(inspect_release_tar_gz(valid.as_slice(), "fixture.tar.gz", || true).is_err());
        assert!(inspect(&valid[..valid.len() - 1]).is_err());
        let mut trailing = valid.clone();
        trailing.extend_from_slice(&valid);
        assert!(inspect(&trailing).is_err());

        let pax = build_typed_test_tar_gz([
            ("PaxHeader/fgate", 0o644, b'x', b"12 mtime=10\n".as_slice()),
            ("fgate", 0o755, b'0', binary.as_slice()),
        ]);
        let layout = inspect(&pax)?;
        assert_eq!((layout.member_count, layout.binary_bytes), (1, 64));

        let unsupported = [
            build_test_tar_gz(&[("fgate", 0o755, &binary), ("FGATE", 0o755, &binary)]),
            build_test_tar_gz(&[
                ("fgate", 0o755, &binary),
                ("fgate/README.md", 0o644, b"docs"),
            ]),
            build_test_tar_gz(&[("./fgate", 0o755, &binary)]),
            build_test_tar_gz(&[("nested/fgate", 0o755, &binary)]),
            build_test_tar_gz(&[("fgate", 0o644, &binary)]),
            build_test_tar_gz(&[("fgate", 0o755, b"\x7fELFtruncated")]),
            build_typed_test_tar_gz([("fgate", 0o755, b'2', b"".as_slice())]),
            build_typed_test_tar_gz([
                (
                    "PaxHeader/fgate",
                    0o644,
                    b'x',
                    b"18 path=alternate\n".as_slice(),
                ),
                ("fgate", 0o755, b'0', binary.as_slice()),
            ]),
        ];
        for archive in &unsupported {
            assert!(inspect(archive).is_err());
        }
        Ok(())
    }

    #[test]
    fn release_inspection_matches_the_published_platform_suffix() -> Result<()> {
        use ExecutableArchitecture::{Amd64, Arm, Arm64, Unknown};
        use ExecutableFormat::{Elf, MachO};

        let elf_x64 = release_elf_fixture();
        let mut elf_arm64 = elf_x64;
        elf_arm64[18..20].copy_from_slice(&183_u16.to_le_bytes());
        let mut elf_arm = elf_x64;
        elf_arm[4] = 1;
        elf_arm[18..20].copy_from_slice(&40_u16.to_le_bytes());
        let mut macho_x64 = [0; 32];
        macho_x64[..8].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe, 7, 0, 0, 1]);
        macho_x64[12] = 2;
        let mut macho_arm64 = macho_x64;
        macho_arm64[4] = 12;

        for (target, binary, format, architecture) in [
            ("linux_amd64", elf_x64.as_slice(), Elf, Amd64),
            ("freebsd_amd64", elf_x64.as_slice(), Elf, Amd64),
            ("linux_arm64", elf_arm64.as_slice(), Elf, Arm64),
            ("linux_arm", elf_arm.as_slice(), Elf, Arm),
            ("darwin_amd64", macho_x64.as_slice(), MachO, Amd64),
            ("darwin_arm64", macho_arm64.as_slice(), MachO, Arm64),
        ] {
            let archive = build_test_tar_gz(&[("fgate", 0o755, binary)]);
            let name = format!("fgate_v1.0.0-rc.2+build_{target}.tar.gz");
            assert_eq!(
                inspect_release_tar_gz(archive.as_slice(), &name, || false)?.executable,
                ReleaseExecutable {
                    format,
                    architecture,
                },
                "{target}",
            );
        }

        let archive = build_test_tar_gz(&[("fgate", 0o755, &elf_arm64)]);
        for target in ["linux_amd64", "darwin_arm64", "windows_amd64"] {
            let name = format!("fgate_v1.0.0_{target}.tar.gz");
            assert!(inspect_release_tar_gz(archive.as_slice(), &name, || false).is_err());
        }
        let mut unusual_elf = elf_x64;
        unusual_elf[5] = 2;
        unusual_elf[16..20].copy_from_slice(&[0, 2, 0, 62]);
        let archive = build_test_tar_gz(&[("fgate", 0o755, &unusual_elf)]);
        assert!(
            inspect_release_tar_gz(
                archive.as_slice(),
                "fgate_v1.0.0_linux_amd64.tar.gz",
                || false
            )
            .is_err()
        );
        let layout = inspect_release_tar_gz(archive.as_slice(), "custom.tar.gz", || false)?;
        assert_eq!(
            layout.executable,
            ReleaseExecutable {
                format: Elf,
                architecture: Unknown,
            }
        );
        Ok(())
    }

    #[test]
    fn windows_release_requires_the_official_target_and_bounded_executable_header() -> Result<()> {
        const WINDOWS: &str = "fgate_v1.2.3-rc.1+build_windows_amd64.tar.gz";
        let binary = release_pe_fixture();
        let inspect = |name: &str, data: &[u8]| {
            let archive = build_test_tar_gz(&[(name, 0o755, data)]);
            inspect_release_tar_gz(archive.as_slice(), WINDOWS, || false)
        };
        let layout = inspect("fgate.exe", &binary)?;
        assert_eq!((layout.member_count, layout.binary_bytes), (1, 512));
        assert_eq!(layout.executable.format, ExecutableFormat::Pe);
        assert_eq!(
            layout.executable.architecture,
            ExecutableArchitecture::Amd64
        );
        for wrong_member in ["fgate", "FGATE.EXE", "bin/fgate.exe"] {
            assert!(inspect(wrong_member, &binary).is_err(), "{wrong_member}");
        }
        let archive = build_test_tar_gz(&[("fgate.exe", 0o755, &binary), ("FGATE", 0o644, b"")]);
        assert!(inspect_release_tar_gz(archive.as_slice(), WINDOWS, || false).is_err());
        let archive = build_test_tar_gz(&[("fgate.exe", 0o755, &binary)]);
        for wrong_name in [
            "fgate_v1.2.3_windows_arm64.tar.gz",
            "fgate__windows_amd64.tar.gz",
            "fgate_v1.2.3_linux_amd64.tar.gz",
            "custom.tar.gz",
        ] {
            assert!(inspect_release_tar_gz(archive.as_slice(), wrong_name, || false).is_err());
        }
        for (offset, bytes) in [
            (0, b"NZ".as_slice()),
            (60, &63_u32.to_le_bytes()),
            (60, &(65537_u32).to_le_bytes()),
            (128, b"NE\0\0"),
            (132, &0xaa64_u16.to_le_bytes()),
            (134, &0_u16.to_le_bytes()),
            (134, &97_u16.to_le_bytes()),
            (148, &111_u16.to_le_bytes()),
            (148, &u16::MAX.to_le_bytes()),
            (150, &0_u16.to_le_bytes()),
            (150, &0x2002_u16.to_le_bytes()),
            (152, &0x010b_u16.to_le_bytes()),
        ] {
            let mut invalid = binary;
            invalid[offset..offset + bytes.len()].copy_from_slice(bytes);
            assert!(inspect("fgate.exe", &invalid).is_err(), "offset {offset}");
        }
        for size in [63, 151, 431] {
            assert!(
                inspect("fgate.exe", &binary[..size]).is_err(),
                "size {size}"
            );
        }
        Ok(())
    }

    #[test]
    fn checksum_for_parses_sha256sum_format() {
        let digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let sums = format!(
            "# comment\n{digest}  ferrumgate_v0.6.4_linux_amd64.tar.gz\n\
             ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef0123456789 *./gately_v0.6.4_linux_arm64.tar.gz\n"
        );
        assert_eq!(
            checksum_for(sums.as_bytes(), "ferrumgate_v0.6.4_linux_amd64.tar.gz").as_deref(),
            Some(digest)
        );
        assert_eq!(
            checksum_for(sums.as_bytes(), "gately_v0.6.4_linux_arm64.tar.gz").as_deref(),
            Some("abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789")
        );
        assert!(checksum_for(sums.as_bytes(), "missing.tar.gz").is_none());
    }

    #[test]
    fn extract_binary_handles_tar_gz_raw_and_rejections() {
        // Tar.gz with README + named binary.
        let tar_gz = build_test_tar_gz(&[
            ("README.md", 0o644, b"docs"),
            ("bin/fgate", 0o755, b"ELF-BINARY-PAYLOAD"),
        ]);
        assert_eq!(extract_binary(&tar_gz).unwrap(), b"ELF-BINARY-PAYLOAD");

        // Raw binary passthrough.
        assert_eq!(extract_binary(b"\x7fELFraw").unwrap(), b"\x7fELFraw");

        // Tar.gz with no binary rejected.
        let docs_only = build_test_tar_gz(&[("README.md", 0o644, b"docs")]);
        assert!(extract_binary(&docs_only).is_err());

        // Path traversal rejected.
        let traversal = build_test_tar_gz(&[("../evil", 0o755, b"bad")]);
        assert!(extract_binary(&traversal).is_err());

        // Oversized entry rejected via crafted tar header claiming 300 MiB.
        let mut header = [0u8; 512];
        header[..5].copy_from_slice(b"fgate");
        use std::io::Write;
        write!(&mut header[100..107], "{:07o}", 0o755u32).unwrap();
        write!(&mut header[124..135], "{:011o}", (300u64 << 20)).unwrap();
        header[148..156].fill(b' ');
        header[156] = b'0';
        header[257..263].copy_from_slice(b"ustar\0");
        let csum: u32 = header.iter().map(|&b| b as u32).sum();
        write!(&mut header[148..154], "{csum:06o}").unwrap();
        header[154] = 0;
        header[155] = b' ';
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(&header).unwrap();
        let oversized = enc.finish().unwrap();
        assert!(extract_binary(&oversized).is_err());
    }
}
