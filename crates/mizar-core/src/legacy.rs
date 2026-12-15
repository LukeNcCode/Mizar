use std::fs::{self, File};
use std::io::{self, BufWriter, Read};
use std::path::{Path, PathBuf};
use std::time::Instant;

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression as GzCompression;
use mizar_chunk::{is_incompressible_extension, is_likely_text};
use mizar_format::path_safety::{
    normalize_archive_path, safe_join_extract_path, verify_no_symlink_escape,
};
use mizar_format::FormatError;
use walkdir::WalkDir;

/// Hard upper bound (512 MiB) when reading a single legacy entry directly into RAM.
const MAX_SINGLE_LEGACY_READ_BYTES: u64 = 512 * 1024 * 1024;

fn read_bounded_vec<R: Read>(
    reader: R,
    max_bytes: u64,
    hint_cap: usize,
    err_ctx: &str,
) -> Result<Vec<u8>, MizarError> {
    let mut limited = reader.take(max_bytes.saturating_add(1));
    let mut buf = Vec::with_capacity(hint_cap.min(16 * 1024 * 1024));
    limited.read_to_end(&mut buf)?;
    if (buf.len() as u64) > max_bytes {
        return Err(MizarError::ZipBombDetected(format!(
            "{err_ctx} exceeded safety limit ({max_bytes} bytes)"
        )));
    }
    Ok(buf)
}

fn check_legacy_ratio(
    extracted: u64,
    archive_size: u64,
    opts: &ExtractOptions,
) -> Result<(), MizarError> {
    if !opts.allow_high_ratio && extracted > 256 * 1024 * 1024 {
        let ratio = extracted as f64 / (archive_size.max(1) as f64);
        if ratio > opts.max_expansion_ratio {
            return Err(MizarError::ZipBombDetected(format!(
                "legacy archive expansion ratio {:.1}x exceeds safety threshold {:.1}x",
                ratio, opts.max_expansion_ratio
            )));
        }
    }
    Ok(())
}

/// Computes the tightest streaming output byte cap for legacy extraction so spoofed entry
/// headers or single-file `.tar.gz`/`.zip`/`.7z` bombs abort mid-stream instead of writing
/// up to `opts.max_total_bytes` (100 GiB) before the expansion-ratio guard runs.
fn effective_legacy_max_bytes(archive_size: u64, opts: &ExtractOptions) -> u64 {
    if opts.allow_high_ratio {
        return opts.max_total_bytes;
    }
    let ratio_cap = ((archive_size.max(1) as f64) * opts.max_expansion_ratio)
        .min(opts.max_total_bytes as f64) as u64;
    ratio_cap.max(256 * 1024 * 1024).min(opts.max_total_bytes)
}

fn sniff_file_signature(path: &Path) -> Option<&'static str> {
    let mut f = File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    if len == 0 {
        return Some("empty file (0 bytes)");
    }
    let mut buf = [0u8; 16];
    let n = f.read(&mut buf).ok()?;
    let head = &buf[..n];
    if head.starts_with(&[0x50, 0x4B, 0x03, 0x04])
        || head.starts_with(&[0x50, 0x4B, 0x05, 0x06])
        || head.starts_with(&[0x50, 0x4B, 0x07, 0x08])
    {
        Some("ZIP (PK)")
    } else if head.starts_with(&[0x1F, 0x8B]) {
        Some("GZIP (.gz)")
    } else if head.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        Some("7-Zip (.7z)")
    } else if head.starts_with(&[0x52, 0x61, 0x72, 0x21, 0x1A, 0x07]) {
        Some("RAR (.rar)")
    } else if head.starts_with(b"BZh") {
        Some("BZip2 (.bz2)")
    } else if head.starts_with(&[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]) {
        Some("XZ (.xz)")
    } else if head.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        Some("Zstandard (.zst)")
    } else if head.starts_with(b"MZAR") {
        Some("Mizar (MZAR)")
    } else if head.starts_with(b"<!DOC")
        || head.starts_with(b"<!doc")
        || head.starts_with(b"<html")
        || head.starts_with(b"<HTML")
        || head.starts_with(b"<?xml")
    {
        Some("HTML/XML text")
    } else {
        None
    }
}

fn map_zip_open_error(path: &Path, err: zip::result::ZipError) -> MizarError {
    match err {
        zip::result::ZipError::Io(io_e) => MizarError::Io(io_e),
        other => {
            let raw = other.to_string();
            let detail = raw.strip_prefix("invalid Zip archive: ").unwrap_or(&raw);
            let sig = sniff_file_signature(path);
            let msg = match sig {
                Some("empty file (0 bytes)") => {
                    format!("ZIP parse failed ({detail}): file is empty (0 bytes)")
                }
                Some("ZIP (PK)") if detail.contains("EOCD") => format!(
                    "ZIP parse failed ({detail}): ZIP header found, but End of Central Directory is missing (truncated, corrupted, or malformed ZIP)"
                ),
                Some(actual) if actual != "ZIP (PK)" => format!(
                    "ZIP parse failed ({detail}): file header is {actual}, not a valid ZIP archive"
                ),
                _ => format!(
                    "ZIP parse failed ({detail}): file may be corrupted, truncated, or not a standard ZIP archive"
                ),
            };
            MizarError::InvalidArchive(msg)
        }
    }
}

fn map_zip_entry_error(err: zip::result::ZipError) -> MizarError {
    match err {
        zip::result::ZipError::Io(io_e) => MizarError::Io(io_e),
        zip::result::ZipError::InvalidPassword => {
            MizarError::Crypto(mizar_crypto::CryptoError::DecryptionFailed)
        }
        zip::result::ZipError::UnsupportedArchive(msg)
            if msg == zip::result::ZipError::PASSWORD_REQUIRED
                || msg.to_ascii_lowercase().contains("password") =>
        {
            MizarError::PasswordRequired
        }
        zip::result::ZipError::UnsupportedArchive(msg)
            if msg.to_ascii_lowercase().contains("encrypt") =>
        {
            MizarError::InvalidArchive(format!(
                "unsupported ZIP encryption scheme ({msg})"
            ))
        }
        other => MizarError::InvalidArchive(format!("ZIP entry error: {other}")),
    }
}

fn map_zip_stream_io_err(e: io::Error) -> MizarError {
    let low = e.to_string().to_ascii_lowercase();
    if low.contains("invalid authentication code")
        || low.contains("invalid password")
        || low.contains("wrong password")
    {
        return MizarError::Crypto(mizar_crypto::CryptoError::DecryptionFailed);
    }
    map_stream_io_err("ZIP stream error", e)
}

fn open_zip_entry<'a>(
    zip: &'a mut zip::ZipArchive<File>,
    index: usize,
    password: Option<&str>,
) -> Result<zip::read::ZipFile<'a, File>, MizarError> {
    let res = match password.filter(|s| !s.is_empty()) {
        Some(pw) => zip.by_index_decrypt(index, pw.as_bytes()),
        None => zip.by_index(index),
    };
    res.map_err(map_zip_entry_error)
}

fn open_zip_archive(path: &Path) -> Result<zip::ZipArchive<File>, MizarError> {
    let file = File::open(path)?;
    zip::ZipArchive::new(file).map_err(|e| map_zip_open_error(path, e))
}

fn map_stream_io_err(ctx: &str, e: io::Error) -> MizarError {
    match e.kind() {
        io::ErrorKind::InvalidData
        | io::ErrorKind::InvalidInput
        | io::ErrorKind::UnexpectedEof => MizarError::InvalidArchive(format!("{ctx}: {e}")),
        _ => MizarError::Io(e),
    }
}

fn open_targz_decoder(path: &Path) -> Result<GzDecoder<File>, MizarError> {
    let sig = sniff_file_signature(path);
    if sig != Some("GZIP (.gz)") {
        let hint = match sig {
            Some(actual) => format!("file header is {actual}, not GZIP (.tar.gz)"),
            None => "missing GZIP header (file may be corrupted or not a .tar.gz archive)".into(),
        };
        return Err(MizarError::InvalidArchive(format!(
            "TAR.GZ parse failed: {hint}"
        )));
    }
    Ok(GzDecoder::new(File::open(path)?))
}

fn check_zip_declared_bomb(
    zip: &mut zip::ZipArchive<File>,
    archive_file_size: u64,
    opts: &ExtractOptions,
) -> Result<u64, MizarError> {
    let total_entries = zip.len();
    let mut total_raw = 0u64;
    let mut total_compressed = 0u64;
    for i in 0..total_entries {
        let e = zip.by_index_raw(i).map_err(map_zip_entry_error)?;
        total_raw = total_raw
            .checked_add(e.size())
            .ok_or_else(|| MizarError::ZipBombDetected("ZIP declared total size overflow".into()))?;
        total_compressed = total_compressed.checked_add(e.compressed_size()).ok_or_else(|| {
            MizarError::ZipBombDetected("ZIP compressed size overflow".into())
        })?;
    }
    // Non-recursive overlapping-entry ZIP bombs (e.g. zbsm/zblg/zbxl) point many directory entries
    // at shared compressed regions so summed compressed sizes exceed the physical archive size.
    if !opts.allow_high_ratio
        && total_compressed > archive_file_size.saturating_mul(2).saturating_add(65536)
        && total_raw > 16 * 1024 * 1024
    {
        return Err(MizarError::ZipBombDetected(format!(
            "overlapping ZIP entries detected (summed compressed {total_compressed} bytes > archive size {archive_file_size} bytes, declared output {total_raw} bytes)"
        )));
    }
    if total_raw > opts.max_total_bytes {
        return Err(MizarError::ZipBombDetected(format!(
            "legacy archive extracted size {total_raw} exceeds safety cap {}",
            opts.max_total_bytes
        )));
    }
    check_legacy_ratio(total_raw, archive_file_size, opts)?;
    Ok(total_raw)
}

use crate::{
    pack_virtual_entries_with_progress, ExtractOptions, ExtractRollbackGuard, ExtractStats,
    MizarError, PackOptions, PackStats, ProgressCallback, ProgressEvent, VirtualInputFile,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyFormat {
    Zip,
    Tar,
    TarGz,
    SevenZ,
    Rar,
}

impl LegacyFormat {
    pub fn display_name(self) -> &'static str {
        match self {
            Self::Zip => "ZIP",
            Self::Tar => "TAR",
            Self::TarGz => "TAR.GZ",
            Self::SevenZ => "7-Zip",
            Self::Rar => "RAR",
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Self::Zip => "zip",
            Self::Tar => "tar",
            Self::TarGz => "tar.gz",
            Self::SevenZ => "7z",
            Self::Rar => "rar",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "zip" => Some(Self::Zip),
            "7z" | "7zip" | "sevenz" => Some(Self::SevenZ),
            "tar" => Some(Self::Tar),
            "targz" | "tar.gz" | "tgz" => Some(Self::TarGz),
            "rar" => Some(Self::Rar),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct LegacyPackStats {
    pub output_path: PathBuf,
    pub format: LegacyFormat,
    pub file_count: usize,
    pub raw_bytes: u64,
    pub archive_bytes: u64,
    pub elapsed_ms: u128,
}

/// Packs one or more files or directories into a traditional `.zip`, `.7z`, `.tar.gz`, or `.tar` archive
/// using atomic temporary-file write + rename and real-time progress reporting.
pub fn pack_legacy_with_progress(
    inputs: &[PathBuf],
    output: &Path,
    fmt: LegacyFormat,
    progress: Option<ProgressCallback<'_>>,
) -> Result<LegacyPackStats, MizarError> {
    pack_legacy_with_password_and_progress(inputs, output, fmt, None, progress)
}

/// Packs one or more files or directories into a `.zip`, `.7z`, `.tar.gz`, or `.tar` archive,
/// optionally applying standard AES-256 password encryption (supported for `.zip` and `.7z`).
pub fn pack_legacy_with_password_and_progress(
    inputs: &[PathBuf],
    output: &Path,
    fmt: LegacyFormat,
    password: Option<&str>,
    progress: Option<ProgressCallback<'_>>,
) -> Result<LegacyPackStats, MizarError> {
    let pw_opt = password.filter(|s| !s.is_empty());
    if fmt == LegacyFormat::Rar {
        return Err(MizarError::InvalidInput(
            "RAR creation is not supported (read/extract only)".into(),
        ));
    }
    if pw_opt.is_some() && matches!(fmt, LegacyFormat::Tar | LegacyFormat::TarGz) {
        return Err(MizarError::InvalidInput(
            "TAR / TAR.GZ format does not support password encryption".into(),
        ));
    }
    if inputs.is_empty() {
        return Err(MizarError::InvalidInput("No input files or folders selected".into()));
    }
    let start = Instant::now();

    // 1. Collect source files matching Mizar's archive path rules
    let mut items: Vec<(PathBuf, String, u64)> = Vec::new();
    let single_input = inputs.len() == 1;
    for inp in inputs {
        if !inp.exists() {
            return Err(MizarError::InvalidInput(format!(
                "输入路径不存在：{}",
                inp.display()
            )));
        }
        if inp.is_file() {
            let name = inp
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| MizarError::InvalidInput("无效文件名".into()))?;
            let norm = normalize_archive_path(name).map_err(FormatError::from)?;
            let sz = fs::metadata(inp)?.len();
            items.push((inp.clone(), norm, sz));
        } else if inp.is_dir() {
            let root_prefix = if single_input {
                None
            } else {
                inp.file_name().and_then(|n| n.to_str()).map(ToString::to_string)
            };
            for ent in WalkDir::new(inp).follow_links(false) {
                let ent = ent.map_err(|e| MizarError::Io(io::Error::other(e)))?;
                if !ent.file_type().is_file() {
                    continue;
                }
                let rel = ent
                    .path()
                    .strip_prefix(inp)
                    .map_err(|e| MizarError::InvalidInput(e.to_string()))?;
                let rel_str = rel.to_string_lossy().replace('\\', "/");
                let combined = match &root_prefix {
                    Some(p) => format!("{p}/{rel_str}"),
                    None => rel_str,
                };
                let norm = normalize_archive_path(&combined).map_err(FormatError::from)?;
                let sz = ent.metadata().map(|m| m.len()).unwrap_or(0);
                items.push((ent.path().to_path_buf(), norm, sz));
            }
        }
    }
    items.sort_by(|a, b| a.1.cmp(&b.1));
    let total_raw: u64 = items.iter().map(|x| x.2).sum();
    let file_count = items.len();

    if let Some(parent) = output.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp_path = output.with_extension(format!(
        "{}.mizar_tmp_{}",
        fmt.extension(),
        std::process::id()
    ));
    let phase_name = format!("压缩为传统 {}", fmt.display_name());

    let write_res: Result<(), MizarError> = (|| {
        let mut done_bytes = 0u64;
        match fmt {
            LegacyFormat::Zip => {
                let f = BufWriter::with_capacity(2 * 1024 * 1024, File::create(&tmp_path)?);
                let mut zw = zip::ZipWriter::new(f);
                for (idx, (disk_path, arc_path, sz)) in items.iter().enumerate() {
                    let method = if is_incompressible_extension(arc_path) {
                        zip::CompressionMethod::Stored
                    } else {
                        zip::CompressionMethod::Deflated
                    };
                    let base_opts = zip::write::SimpleFileOptions::default()
                        .compression_method(method)
                        .large_file(*sz >= 3_800_000_000);
                    if let Some(pw) = pw_opt {
                        let enc_opts = base_opts.with_aes_encryption(zip::AesMode::Aes256, pw);
                        zw.start_file(arc_path, enc_opts)
                            .map_err(|e| MizarError::InvalidInput(format!("zip write error: {e}")))?;
                    } else {
                        zw.start_file(arc_path, base_opts)
                            .map_err(|e| MizarError::InvalidInput(format!("zip write error: {e}")))?;
                    }
                    let mut src_f = File::open(disk_path)?;
                    io::copy(&mut src_f, &mut zw)?;
                    done_bytes = done_bytes.saturating_add(*sz);
                    if let Some(cb) = progress {
                        let frac = if total_raw > 0 {
                            (done_bytes as f32 / total_raw as f32).min(0.99)
                        } else {
                            (idx + 1) as f32 / file_count.max(1) as f32
                        };
                        cb(ProgressEvent {
                            phase: phase_name.clone(),
                            fraction: frac,
                            done_bytes,
                            total_bytes: total_raw,
                            detail: arc_path.clone(),
                        });
                    }
                }
                zw.finish()
                    .map_err(|e| MizarError::InvalidInput(format!("zip finish error: {e}")))?;
            }
            LegacyFormat::Tar => {
                let f = BufWriter::with_capacity(2 * 1024 * 1024, File::create(&tmp_path)?);
                let mut tb = tar::Builder::new(f);
                for (idx, (disk_path, arc_path, sz)) in items.iter().enumerate() {
                    let mut src_f = File::open(disk_path)?;
                    tb.append_file(arc_path, &mut src_f)?;
                    done_bytes = done_bytes.saturating_add(*sz);
                    if let Some(cb) = progress {
                        let frac = if total_raw > 0 {
                            (done_bytes as f32 / total_raw as f32).min(0.99)
                        } else {
                            (idx + 1) as f32 / file_count.max(1) as f32
                        };
                        cb(ProgressEvent {
                            phase: phase_name.clone(),
                            fraction: frac,
                            done_bytes,
                            total_bytes: total_raw,
                            detail: arc_path.clone(),
                        });
                    }
                }
                tb.finish()?;
            }
            LegacyFormat::TarGz => {
                let f = BufWriter::with_capacity(2 * 1024 * 1024, File::create(&tmp_path)?);
                let gz = GzEncoder::new(f, GzCompression::default());
                let mut tb = tar::Builder::new(gz);
                for (idx, (disk_path, arc_path, sz)) in items.iter().enumerate() {
                    let mut src_f = File::open(disk_path)?;
                    tb.append_file(arc_path, &mut src_f)?;
                    done_bytes = done_bytes.saturating_add(*sz);
                    if let Some(cb) = progress {
                        let frac = if total_raw > 0 {
                            (done_bytes as f32 / total_raw as f32).min(0.99)
                        } else {
                            (idx + 1) as f32 / file_count.max(1) as f32
                        };
                        cb(ProgressEvent {
                            phase: phase_name.clone(),
                            fraction: frac,
                            done_bytes,
                            total_bytes: total_raw,
                            detail: arc_path.clone(),
                        });
                    }
                }
                let gz = tb.into_inner()?;
                gz.finish()?;
            }
            LegacyFormat::SevenZ => {
                if let Some(pw) = pw_opt {
                    let f = File::create(&tmp_path)?;
                    let mut z = sevenz_rust::SevenZWriter::new(f)
                        .map_err(|e| MizarError::InvalidInput(format!("7z init error: {e}")))?;
                    z.set_content_methods(vec![
                        sevenz_rust::AesEncoderOptions::new(pw.into()).into(),
                        sevenz_rust::SevenZMethod::LZMA2.into(),
                    ]);
                    for (idx, (disk_path, arc_path, sz)) in items.iter().enumerate() {
                        let entry =
                            sevenz_rust::SevenZArchiveEntry::from_path(disk_path, arc_path.clone());
                        let src_f = File::open(disk_path)?;
                        z.push_archive_entry(entry, Some(src_f))
                            .map_err(|e| MizarError::InvalidInput(format!("7z write error: {e}")))?;
                        done_bytes = done_bytes.saturating_add(*sz);
                        if let Some(cb) = progress {
                            let frac = if total_raw > 0 {
                                (done_bytes as f32 / total_raw as f32).min(0.99)
                            } else {
                                (idx + 1) as f32 / file_count.max(1) as f32
                            };
                            cb(ProgressEvent {
                                phase: phase_name.clone(),
                                fraction: frac,
                                done_bytes,
                                total_bytes: total_raw,
                                detail: arc_path.clone(),
                            });
                        }
                    }
                    z.finish()
                        .map_err(|e| MizarError::InvalidInput(format!("7z finish error: {e}")))?;
                } else {
                    crate::sevenz_writer::write_fast_7z(
                        &items,
                        &tmp_path,
                        total_raw,
                        &phase_name,
                        progress,
                    )?;
                }
            }
            LegacyFormat::Rar => unreachable!("RAR creation rejected above"),
        }
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    if output.exists() {
        crate::atomic_replace_file(&tmp_path, output)?;
    } else {
        crate::atomic_rename_new_file(&tmp_path, output)?;
    }
    let archive_bytes = fs::metadata(output).map(|m| m.len()).unwrap_or(0);

    if let Some(cb) = progress {
        cb(ProgressEvent {
            phase: phase_name,
            fraction: 1.0,
            done_bytes: total_raw,
            total_bytes: total_raw,
            detail: "打包完成".to_string(),
        });
    }

    Ok(LegacyPackStats {
        output_path: output.to_path_buf(),
        format: fmt,
        file_count,
        raw_bytes: total_raw,
        archive_bytes,
        elapsed_ms: start.elapsed().as_millis(),
    })
}

#[derive(Debug, Clone)]
pub struct LegacyFileEntry {
    pub path: String,
    pub size: u64,
    pub compressed_size: u64,
    pub mtime: i64,
    pub is_text: bool,
}

/// Detects whether a file path is a supported legacy archive format (`.zip` / `.7z` / `.rar` / `.tar` / `.tar.gz` / `.tgz`).
pub fn detect_legacy_format(path: &Path) -> Option<LegacyFormat> {
    let lower = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_ascii_lowercase())?;
    if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        Some(LegacyFormat::TarGz)
    } else if lower.ends_with(".zip") {
        Some(LegacyFormat::Zip)
    } else if lower.ends_with(".7z") {
        Some(LegacyFormat::SevenZ)
    } else if lower.ends_with(".rar") {
        Some(LegacyFormat::Rar)
    } else if lower.ends_with(".tar") {
        Some(LegacyFormat::Tar)
    } else {
        None
    }
}

/// Lists files inside a legacy `.zip` / `.7z` / `.rar` / `.tar` / `.tar.gz` archive with Zip-Slip path sanitization.
pub fn list_legacy(path: &Path, password: Option<&str>) -> Result<Vec<LegacyFileEntry>, MizarError> {
    let fmt = detect_legacy_format(path)
        .ok_or_else(|| MizarError::InvalidInput(format!("unsupported legacy format: {}", path.display())))?;
    match fmt {
        LegacyFormat::Zip => list_zip(path, password),
        LegacyFormat::Tar => list_tar(File::open(path)?),
        LegacyFormat::TarGz => list_tar(open_targz_decoder(path)?),
        LegacyFormat::SevenZ => list_7z(path, password),
        LegacyFormat::Rar => list_rar(path, password),
    }
}

/// Reads a single file directly into memory from a legacy archive (zero temp files on disk, bounded RAM!).
pub fn read_legacy_file(
    path: &Path,
    archive_path: &str,
    password: Option<&str>,
) -> Result<Vec<u8>, MizarError> {
    let (bytes, _) = read_legacy_file_bounded(path, archive_path, password, MAX_SINGLE_LEGACY_READ_BYTES, false)?;
    Ok(bytes)
}

/// Reads at most `max_bytes` from the start of a legacy archive file directly in memory for safe instant preview.
pub fn read_legacy_file_prefix(
    path: &Path,
    archive_path: &str,
    password: Option<&str>,
    max_bytes: usize,
) -> Result<(Vec<u8>, u64), MizarError> {
    read_legacy_file_bounded(path, archive_path, password, max_bytes as u64, true)
}

fn read_legacy_file_bounded(
    path: &Path,
    archive_path: &str,
    password: Option<&str>,
    max_bytes: u64,
    allow_truncate: bool,
) -> Result<(Vec<u8>, u64), MizarError> {
    let target = normalize_archive_path(archive_path).map_err(FormatError::from)?;
    let fmt = detect_legacy_format(path)
        .ok_or_else(|| MizarError::InvalidInput(format!("unsupported legacy format: {}", path.display())))?;
    match fmt {
        LegacyFormat::Zip => {
            let mut zip = open_zip_archive(path)?;
            for i in 0..zip.len() {
                let raw_name = {
                    let raw = zip.by_index_raw(i).map_err(map_zip_entry_error)?;
                    if raw.is_dir() {
                        continue;
                    }
                    raw.name().to_string()
                };
                if let Ok(norm) = normalize_archive_path(&raw_name) {
                    if norm == target {
                        let mut entry = open_zip_entry(&mut zip, i, password)?;
                        let declared = entry.size();
                        let buf = if allow_truncate {
                            let mut out = Vec::with_capacity(declared.min(max_bytes).min(1024 * 1024) as usize);
                            (&mut entry)
                                .take(max_bytes)
                                .read_to_end(&mut out)
                                .map_err(map_zip_stream_io_err)?;
                            out
                        } else {
                            match read_bounded_vec(
                                &mut entry,
                                max_bytes,
                                declared.min(64 * 1024 * 1024) as usize,
                                "legacy zip entry",
                            ) {
                                Ok(b) => b,
                                Err(MizarError::Io(io_e)) => return Err(map_zip_stream_io_err(io_e)),
                                Err(e) => return Err(e),
                            }
                        };
                        let total = declared.max(buf.len() as u64);
                        return Ok((buf, total));
                    }
                }
            }
            Err(MizarError::FileNotFound(target))
        }
        LegacyFormat::Tar => read_tar_file(File::open(path)?, &target, max_bytes, allow_truncate),
        LegacyFormat::TarGz => {
            read_tar_file(open_targz_decoder(path)?, &target, max_bytes, allow_truncate)
        }
        LegacyFormat::SevenZ => {
            let mut found: Option<(Vec<u8>, u64)> = None;
            let mut fatal: Option<MizarError> = None;
            let pw = password.unwrap_or("");
            let has_pw = !pw.is_empty();
            let mut f = File::open(path)?;
            let len = f.metadata()?.len();
            let mut sz = sevenz_rust::SevenZReader::new(&mut f, len, pw.into())
                .map_err(|e| map_7z_err(path, e, has_pw))?;
            let res = sz.for_each_entries(|entry, reader| {
                if !entry.is_directory() {
                    if let Ok(norm) = normalize_archive_path(entry.name()) {
                        if norm == target {
                            let declared = entry.size;
                            if allow_truncate {
                                let mut out = Vec::with_capacity(
                                    declared.min(max_bytes).min(1024 * 1024) as usize,
                                );
                                reader.take(max_bytes).read_to_end(&mut out)?;
                                found = Some((out, declared));
                            } else {
                                match read_bounded_vec(
                                    reader,
                                    max_bytes,
                                    declared.min(64 * 1024 * 1024) as usize,
                                    "legacy 7z entry",
                                ) {
                                    Ok(buf) => found = Some((buf, declared)),
                                    Err(e) => fatal = Some(e),
                                }
                            }
                            return Ok(false);
                        }
                    }
                }
                io::copy(reader, &mut io::sink())?;
                Ok(true)
            });
            if let Some(e) = fatal {
                return Err(e);
            }
            res.map_err(|e| map_7z_err(path, e, has_pw))?;
            found.ok_or(MizarError::FileNotFound(target))
        }
        LegacyFormat::Rar => read_rar_file_bounded(path, &target, password, max_bytes, allow_truncate),
    }
}

fn matches_selected_filter(norm: &str, filter: Option<&[String]>) -> bool {
    let Some(list) = filter else {
        return true;
    };
    if list.is_empty() {
        return true;
    }
    list.iter().any(|sel| {
        norm == sel
            || (norm.len() > sel.len()
                && norm.starts_with(sel.as_str())
                && norm.as_bytes()[sel.len()] == b'/')
    })
}

/// Safely extracts a legacy `.zip` / `.7z` / `.rar` / `.tar` / `.tar.gz` archive with Mizar's Zip-Slip & Zip-Bomb guards
/// and automatic cleanup of all newly created files and directories if extraction fails or is blocked.
pub fn extract_legacy_with_progress(
    path: &Path,
    dest_dir: &Path,
    opts: &ExtractOptions,
    password: Option<&str>,
    progress: Option<ProgressCallback<'_>>,
) -> Result<ExtractStats, MizarError> {
    extract_legacy_filtered_with_progress(path, None, dest_dir, opts, password, progress)
}

/// Safely extracts only the specified files/folders from a legacy `.zip` / `.7z` / `.rar` / `.tar` / `.tar.gz` archive.
pub fn extract_legacy_selected_with_progress(
    path: &Path,
    selected_paths: &[String],
    dest_dir: &Path,
    opts: &ExtractOptions,
    password: Option<&str>,
    progress: Option<ProgressCallback<'_>>,
) -> Result<ExtractStats, MizarError> {
    let mut normalized = Vec::with_capacity(selected_paths.len());
    for p in selected_paths {
        let trimmed = p.trim().trim_matches('/').trim_matches('\\');
        if !trimmed.is_empty() {
            normalized.push(normalize_archive_path(trimmed).map_err(FormatError::from)?);
        }
    }
    let filter = if normalized.is_empty() {
        None
    } else {
        Some(normalized.as_slice())
    };
    extract_legacy_filtered_with_progress(path, filter, dest_dir, opts, password, progress)
}

fn extract_legacy_filtered_with_progress(
    path: &Path,
    selected_filter: Option<&[String]>,
    dest_dir: &Path,
    opts: &ExtractOptions,
    password: Option<&str>,
    progress: Option<ProgressCallback<'_>>,
) -> Result<ExtractStats, MizarError> {
    let start = Instant::now();
    let fmt = detect_legacy_format(path)
        .ok_or_else(|| MizarError::InvalidInput(format!("unsupported legacy format: {}", path.display())))?;

    let archive_file_size = fs::metadata(path)?.len();
    let effective_cap = effective_legacy_max_bytes(archive_file_size, opts);
    let mut files_extracted = 0usize;
    let mut bytes_extracted = 0u64;
    let rollback = ExtractRollbackGuard::new();

    let check_budget = |total: u64| -> Result<(), MizarError> {
        if total > opts.max_total_bytes {
            return Err(MizarError::ZipBombDetected(format!(
                "legacy archive extracted size {total} exceeds safety cap {}",
                opts.max_total_bytes
            )));
        }
        check_legacy_ratio(total, archive_file_size, opts)?;
        if total > effective_cap {
            return Err(MizarError::ZipBombDetected(format!(
                "legacy archive extracted size {total} exceeds effective safety cap {effective_cap}"
            )));
        }
        Ok(())
    };

    match fmt {
        LegacyFormat::Zip => {
            let mut zip = open_zip_archive(path)?;
            let total_entries = zip.len();
            let total_raw = check_zip_declared_bomb(&mut zip, archive_file_size, opts)?;
            rollback.create_dir_all(dest_dir)?;

            for i in 0..total_entries {
                let (is_dir, raw_name) = {
                    let raw = zip.by_index_raw(i).map_err(map_zip_entry_error)?;
                    (raw.is_dir(), raw.name().to_string())
                };
                if is_dir {
                    continue;
                }
                let norm = normalize_archive_path(&raw_name).map_err(FormatError::from)?;
                if !matches_selected_filter(&norm, selected_filter) {
                    continue;
                }
                let mut entry = open_zip_entry(&mut zip, i, password)?;
                let out_path = safe_join_extract_path(dest_dir, &norm).map_err(FormatError::from)?;
                verify_no_symlink_escape(dest_dir, &out_path).map_err(FormatError::from)?;
                if !opts.overwrite && out_path.exists() {
                    return Err(MizarError::FileAlreadyExists(out_path.display().to_string()));
                }
                if let Some(p) = out_path.parent() {
                    rollback.create_dir_all(p)?;
                }
                rollback.track_file_if_new(&out_path);
                let rem = effective_cap.saturating_sub(bytes_extracted);
                let mut out_f = File::create(&out_path)?;
                let mut limited = (&mut entry).take(rem.saturating_add(1));
                let copied = match io::copy(&mut limited, &mut out_f) {
                    Ok(n) => n,
                    Err(e) => {
                        drop(out_f);
                        return Err(map_zip_stream_io_err(e));
                    }
                };
                drop(out_f);
                bytes_extracted = bytes_extracted.saturating_add(copied);
                check_budget(bytes_extracted)?;
                files_extracted += 1;
                if let Some(cb) = progress {
                    let frac = if total_raw > 0 {
                        (bytes_extracted as f32 / total_raw as f32).min(1.0)
                    } else {
                        (i + 1) as f32 / total_entries.max(1) as f32
                    };
                    cb(ProgressEvent {
                        phase: "Extracting ZIP".to_string(),
                        fraction: frac,
                        done_bytes: bytes_extracted,
                        total_bytes: total_raw,
                        detail: norm,
                    });
                }
            }
        }
        LegacyFormat::Tar => {
            let reader = File::open(path)?;
            rollback.create_dir_all(dest_dir)?;
            extract_tar(
                reader,
                dest_dir,
                selected_filter,
                archive_file_size,
                opts,
                &rollback,
                &mut files_extracted,
                &mut bytes_extracted,
                progress,
            )?;
        }
        LegacyFormat::TarGz => {
            let reader = open_targz_decoder(path)?;
            rollback.create_dir_all(dest_dir)?;
            extract_tar(
                reader,
                dest_dir,
                selected_filter,
                archive_file_size,
                opts,
                &rollback,
                &mut files_extracted,
                &mut bytes_extracted,
                progress,
            )?;
        }
        LegacyFormat::SevenZ => {
            let pw = password.unwrap_or("");
            let has_pw = !pw.is_empty();
            let mut f = File::open(path)?;
            let len = f.metadata()?.len();
            let mut sz = sevenz_rust::SevenZReader::new(&mut f, len, pw.into())
                .map_err(|e| map_7z_err(path, e, has_pw))?;
            let mut total_raw = 0u64;
            for e in &sz.archive().files {
                total_raw = total_raw.checked_add(e.size).ok_or_else(|| {
                    MizarError::ZipBombDetected("7z declared size overflow".into())
                })?;
            }
            check_budget(total_raw)?;
            rollback.create_dir_all(dest_dir)?;

            let mut fatal_err: Option<MizarError> = None;
            let res = sz.for_each_entries(|entry, reader| {
                if entry.is_directory() {
                    return Ok(true);
                }
                let norm = match normalize_archive_path(entry.name()) {
                    Ok(n) => n,
                    Err(e) => {
                        fatal_err = Some(MizarError::Format(e.into()));
                        return Ok(false);
                    }
                };
                if !matches_selected_filter(&norm, selected_filter) {
                    io::copy(reader, &mut io::sink())?;
                    return Ok(true);
                }
                let out_path = match safe_join_extract_path(dest_dir, &norm) {
                    Ok(p) => p,
                    Err(e) => {
                        fatal_err = Some(MizarError::Format(e.into()));
                        return Ok(false);
                    }
                };
                if let Err(e) = verify_no_symlink_escape(dest_dir, &out_path) {
                    fatal_err = Some(MizarError::Format(e.into()));
                    return Ok(false);
                }
                if !opts.overwrite && out_path.exists() {
                    fatal_err = Some(MizarError::FileAlreadyExists(out_path.display().to_string()));
                    return Ok(false);
                }
                if let Some(p) = out_path.parent() {
                    rollback.create_dir_all(p)?;
                }
                rollback.track_file_if_new(&out_path);
                let rem = effective_cap.saturating_sub(bytes_extracted);
                let mut out_f = File::create(&out_path)?;
                let mut limited = reader.take(rem.saturating_add(1));
                let copied = io::copy(&mut limited, &mut out_f)?;
                drop(out_f);
                bytes_extracted = bytes_extracted.saturating_add(copied);
                if let Err(e) = check_budget(bytes_extracted) {
                    fatal_err = Some(e);
                    return Ok(false);
                }
                files_extracted += 1;
                if let Some(cb) = progress {
                    let frac = if total_raw > 0 {
                        (bytes_extracted as f32 / total_raw as f32).min(1.0)
                    } else {
                        0.5
                    };
                    cb(ProgressEvent {
                        phase: "Extracting 7z".to_string(),
                        fraction: frac,
                        done_bytes: bytes_extracted,
                        total_bytes: total_raw,
                        detail: norm,
                    });
                }
                Ok(true)
            });
            if let Some(e) = fatal_err {
                return Err(e);
            }
            res.map_err(|e| map_7z_err(path, e, has_pw))?;
        }
        LegacyFormat::Rar => {
            let mut rar = open_rar_archive(path, password)?;
            let total_raw = check_rar_declared_bomb(&rar, archive_file_size, opts)?;
            let members: Vec<_> = rar.entries().collect();
            let total_entries = members.len();
            rollback.create_dir_all(dest_dir)?;

            for (i, info) in members.into_iter().enumerate() {
                if info.is_directory {
                    continue;
                }
                if info.is_symlink || info.is_hardlink {
                    return Err(MizarError::Format(
                        mizar_format::path_safety::PathSafetyError::EscapesDestination(
                            format!("symlink/hardlink blocked: {}", info.raw_name),
                        )
                        .into(),
                    ));
                }
                let norm = normalize_archive_path(&info.raw_name).map_err(FormatError::from)?;
                if !matches_selected_filter(&norm, selected_filter) {
                    if rar.is_solid() {
                        let entry = rar.by_index(i).map_err(|e| map_rar_err(path, e))?;
                        let entry = match password.filter(|s| !s.is_empty()) {
                            Some(pw) => entry.with_password(pw),
                            None => entry,
                        };
                        entry.skip().map_err(|e| map_rar_err(path, e))?;
                    }
                    continue;
                }
                let out_path = safe_join_extract_path(dest_dir, &norm).map_err(FormatError::from)?;
                verify_no_symlink_escape(dest_dir, &out_path).map_err(FormatError::from)?;
                if !opts.overwrite && out_path.exists() {
                    return Err(MizarError::FileAlreadyExists(out_path.display().to_string()));
                }
                if let Some(p) = out_path.parent() {
                    rollback.create_dir_all(p)?;
                }
                rollback.track_file_if_new(&out_path);
                let rem = effective_cap.saturating_sub(bytes_extracted);
                let mut entry = rar.by_index(i).map_err(|e| map_rar_err(path, e))?;
                if let Some(pw) = password.filter(|s| !s.is_empty()) {
                    entry = entry.with_password(pw);
                }
                let mut out_f = File::create(&out_path)?;
                let mut limited = (&mut entry).take(rem.saturating_add(1));
                let copied = match io::copy(&mut limited, &mut out_f) {
                    Ok(n) => n,
                    Err(e) => {
                        drop(out_f);
                        return Err(map_rar_io_err(path, e));
                    }
                };
                drop(out_f);
                bytes_extracted = bytes_extracted.saturating_add(copied);
                check_budget(bytes_extracted)?;
                files_extracted += 1;
                if let Some(cb) = progress {
                    let frac = if total_raw > 0 {
                        (bytes_extracted as f32 / total_raw as f32).min(1.0)
                    } else {
                        (i + 1) as f32 / total_entries.max(1) as f32
                    };
                    cb(ProgressEvent {
                        phase: "Extracting RAR".to_string(),
                        fraction: frac,
                        done_bytes: bytes_extracted,
                        total_bytes: total_raw,
                        detail: norm,
                    });
                }
            }
        }
    }

    rollback.commit();
    if let Some(cb) = progress {
        cb(ProgressEvent {
            phase: "Done".to_string(),
            fraction: 1.0,
            done_bytes: bytes_extracted,
            total_bytes: bytes_extracted,
            detail: String::new(),
        });
    }

    Ok(ExtractStats {
        files_extracted,
        bytes_extracted,
        elapsed_ms: start.elapsed().as_millis(),
    })
}

/// Zero-temp-file streaming conversion from `.zip` / `.7z` / `.tar` / `.tar.gz` directly into
/// `.mzf` / `.mzb` / `.mzx` (with full deduplication, optional encryption, and automatic search indexing!).
pub fn convert_legacy_to_mizar_with_progress(
    input: &Path,
    output: &Path,
    input_password: Option<&str>,
    pack_opts: &PackOptions,
    progress: Option<ProgressCallback<'_>>,
) -> Result<PackStats, MizarError> {
    let fmt = detect_legacy_format(input)
        .ok_or_else(|| MizarError::InvalidInput(format!("unsupported legacy format: {}", input.display())))?;
    let archive_file_size = fs::metadata(input)?.len();
    let guard_opts = ExtractOptions {
        overwrite: true,
        ..Default::default()
    };
    const IN_RAM_CONVERT_LIMIT: u64 = 512 * 1024 * 1024; // 512 MiB zero-temp RAM threshold
    let max_convert_bytes: u64 = guard_opts.max_total_bytes;

    // Pre-check declared size for ZIP / 7z to catch Zip-Bombs early and route > 512 MiB archives
    // through low-memory disk-staged streaming conversion instead of holding gigabytes in RAM!
    let mut use_disk_staging = archive_file_size > IN_RAM_CONVERT_LIMIT;
    if !use_disk_staging {
        match fmt {
            LegacyFormat::Zip => {
                let mut zip = open_zip_archive(input)?;
                let total_raw = check_zip_declared_bomb(&mut zip, archive_file_size, &guard_opts)?;
                if total_raw > IN_RAM_CONVERT_LIMIT {
                    use_disk_staging = true;
                }
            }
            LegacyFormat::SevenZ => {
                let pw = input_password.unwrap_or("");
                let has_pw = !pw.is_empty();
                let mut f = File::open(input)?;
                let len = f.metadata()?.len();
                let sz = sevenz_rust::SevenZReader::new(&mut f, len, pw.into())
                    .map_err(|e| map_7z_err(input, e, has_pw))?;
                let mut total_raw = 0u64;
                for e in &sz.archive().files {
                    total_raw = total_raw.checked_add(e.size).ok_or_else(|| {
                        MizarError::ZipBombDetected("7z declared size overflow".into())
                    })?;
                }
                if total_raw > max_convert_bytes {
                    return Err(MizarError::ZipBombDetected(
                        "7z exceeds conversion safety cap".into(),
                    ));
                }
                check_legacy_ratio(total_raw, archive_file_size, &guard_opts)?;
                if total_raw > IN_RAM_CONVERT_LIMIT {
                    use_disk_staging = true;
                }
            }
            LegacyFormat::Rar => {
                let rar = open_rar_archive(input, input_password)?;
                let total_raw = check_rar_declared_bomb(&rar, archive_file_size, &guard_opts)?;
                if total_raw > IN_RAM_CONVERT_LIMIT {
                    use_disk_staging = true;
                }
            }
            LegacyFormat::Tar | LegacyFormat::TarGz => {}
        }
    }

    let run_disk_staged_convert = |progress: Option<ProgressCallback<'_>>| -> Result<PackStats, MizarError> {
        let stage_dir = make_conversion_stage_dir(output)?;
        struct StageGuard(PathBuf);
        impl Drop for StageGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _guard = StageGuard(stage_dir.clone());

        let ext_cb = |ev: ProgressEvent| {
            if let Some(cb) = progress {
                cb(ProgressEvent {
                    phase: format!("低内存解包 · {}", ev.phase),
                    fraction: 0.02 + 0.28 * ev.fraction,
                    done_bytes: ev.done_bytes,
                    total_bytes: ev.total_bytes,
                    detail: ev.detail,
                });
            }
        };
        extract_legacy_with_progress(
            input,
            &stage_dir,
            &guard_opts,
            input_password,
            progress.map(|_| &ext_cb as ProgressCallback<'_>),
        )?;

        let stage_is_empty = fs::read_dir(&stage_dir)?.next().is_none();
        if stage_is_empty {
            return pack_virtual_entries_with_progress(Vec::new(), output, pack_opts, progress);
        }
        let pack_cb = |ev: ProgressEvent| {
            if let Some(cb) = progress {
                cb(ProgressEvent {
                    phase: format!("流式转换打包 · {}", ev.phase),
                    fraction: 0.30 + 0.70 * ev.fraction,
                    done_bytes: ev.done_bytes,
                    total_bytes: ev.total_bytes,
                    detail: ev.detail,
                });
            }
        };
        crate::pack_paths_with_progress(
            std::slice::from_ref(&stage_dir),
            output,
            pack_opts,
            progress.map(|_| &pack_cb as ProgressCallback<'_>),
        )
    };

    if use_disk_staging {
        return run_disk_staged_convert(progress);
    }

    if let Some(cb) = progress {
        cb(ProgressEvent {
            phase: format!("流式解包 {}", fmt.display_name()),
            fraction: 0.02,
            done_bytes: 0,
            total_bytes: 0,
            detail: format!("正在零落盘读取 {} 条目...", fmt.display_name()),
        });
    }

    let mut virtual_files: Vec<VirtualInputFile> = Vec::new();
    let mut read_total: u64 = 0;

    let mut exceeded_ram_threshold = false;

    match fmt {
        LegacyFormat::Zip => {
            let mut zip = open_zip_archive(input)?;
            let total_entries = zip.len();
            let total_raw = check_zip_declared_bomb(&mut zip, archive_file_size, &guard_opts)?;
            for i in 0..total_entries {
                let (is_dir, raw_name) = {
                    let raw = zip.by_index_raw(i).map_err(map_zip_entry_error)?;
                    (raw.is_dir(), raw.name().to_string())
                };
                if is_dir {
                    continue;
                }
                let norm = normalize_archive_path(&raw_name).map_err(FormatError::from)?;
                let mut entry = open_zip_entry(&mut zip, i, input_password)?;
                let rem = IN_RAM_CONVERT_LIMIT.saturating_sub(read_total);
                let hint = entry.size().min(64 * 1024 * 1024) as usize;
                let data = match read_bounded_vec(&mut entry, rem, hint, "zip conversion entry") {
                    Ok(d) => d,
                    Err(MizarError::ZipBombDetected(_)) => {
                        check_legacy_ratio(
                            read_total.saturating_add(rem).saturating_add(1),
                            archive_file_size,
                            &guard_opts,
                        )?;
                        exceeded_ram_threshold = true;
                        break;
                    }
                    Err(MizarError::Io(io_e)) => return Err(map_zip_stream_io_err(io_e)),
                    Err(e) => return Err(e),
                };
                read_total = read_total.saturating_add(data.len() as u64);
                check_legacy_ratio(read_total, archive_file_size, &guard_opts)?;
                virtual_files.push(VirtualInputFile {
                    archive_path: norm.clone(),
                    data,
                    mtime: 0,
                });
                if let Some(cb) = progress {
                    let f = if total_raw > 0 {
                        0.02 + 0.28 * (read_total as f32 / total_raw as f32).min(1.0)
                    } else {
                        0.30
                    };
                    cb(ProgressEvent {
                        phase: "流式解包 ZIP".to_string(),
                        fraction: f,
                        done_bytes: read_total,
                        total_bytes: total_raw,
                        detail: norm,
                    });
                }
            }
        }
        LegacyFormat::Tar => {
            exceeded_ram_threshold = collect_tar_virtual(
                File::open(input)?,
                &mut virtual_files,
                &mut read_total,
                IN_RAM_CONVERT_LIMIT,
                archive_file_size,
                &guard_opts,
                progress,
            )?;
        }
        LegacyFormat::TarGz => {
            exceeded_ram_threshold = collect_tar_virtual(
                open_targz_decoder(input)?,
                &mut virtual_files,
                &mut read_total,
                IN_RAM_CONVERT_LIMIT,
                archive_file_size,
                &guard_opts,
                progress,
            )?;
        }
        LegacyFormat::SevenZ => {
            let pw = input_password.unwrap_or("");
            let has_pw = !pw.is_empty();
            let mut f = File::open(input)?;
            let len = f.metadata()?.len();
            let mut sz = sevenz_rust::SevenZReader::new(&mut f, len, pw.into())
                .map_err(|e| map_7z_err(input, e, has_pw))?;
            let mut total_raw = 0u64;
            for e in &sz.archive().files {
                total_raw = total_raw.checked_add(e.size).ok_or_else(|| {
                    MizarError::ZipBombDetected("7z declared size overflow".into())
                })?;
            }
            let mut fatal: Option<MizarError> = None;
            let res = sz.for_each_entries(|entry, reader| {
                if entry.is_directory() {
                    return Ok(true);
                }
                let norm = match normalize_archive_path(entry.name()) {
                    Ok(n) => n,
                    Err(e) => {
                        fatal = Some(MizarError::Format(e.into()));
                        return Ok(false);
                    }
                };
                let rem = IN_RAM_CONVERT_LIMIT.saturating_sub(read_total);
                let hint = entry.size.min(64 * 1024 * 1024) as usize;
                let data = match read_bounded_vec(reader, rem, hint, "7z conversion entry") {
                    Ok(d) => d,
                    Err(MizarError::ZipBombDetected(_)) => {
                        if let Err(ratio_err) = check_legacy_ratio(
                            read_total.saturating_add(rem).saturating_add(1),
                            archive_file_size,
                            &guard_opts,
                        ) {
                            fatal = Some(ratio_err);
                        } else {
                            exceeded_ram_threshold = true;
                        }
                        return Ok(false);
                    }
                    Err(e) => {
                        fatal = Some(e);
                        return Ok(false);
                    }
                };
                read_total = read_total.saturating_add(data.len() as u64);
                if let Err(e) = check_legacy_ratio(read_total, archive_file_size, &guard_opts) {
                    fatal = Some(e);
                    return Ok(false);
                }
                virtual_files.push(VirtualInputFile {
                    archive_path: norm.clone(),
                    data,
                    mtime: 0,
                });
                if let Some(cb) = progress {
                    let frac = if total_raw > 0 {
                        0.02 + 0.28 * (read_total as f32 / total_raw as f32).min(1.0)
                    } else {
                        0.30
                    };
                    cb(ProgressEvent {
                        phase: "流式解包 7z".to_string(),
                        fraction: frac,
                        done_bytes: read_total,
                        total_bytes: total_raw,
                        detail: norm,
                    });
                }
                Ok(true)
            });
            if let Some(e) = fatal {
                return Err(e);
            }
            if !exceeded_ram_threshold {
                res.map_err(|e| map_7z_err(input, e, has_pw))?;
            }
        }
        LegacyFormat::Rar => {
            let mut rar = open_rar_archive(input, input_password)?;
            let total_raw = check_rar_declared_bomb(&rar, archive_file_size, &guard_opts)?;
            let members: Vec<_> = rar.entries().collect();
            for (i, info) in members.into_iter().enumerate() {
                if info.is_directory {
                    continue;
                }
                if info.is_symlink || info.is_hardlink {
                    return Err(MizarError::Format(
                        mizar_format::path_safety::PathSafetyError::EscapesDestination(
                            format!("symlink/hardlink blocked: {}", info.raw_name),
                        )
                        .into(),
                    ));
                }
                let norm = normalize_archive_path(&info.raw_name).map_err(FormatError::from)?;
                let rem = IN_RAM_CONVERT_LIMIT.saturating_sub(read_total);
                let hint = info.unpacked_size.unwrap_or(0).min(64 * 1024 * 1024) as usize;
                let mut entry = rar.by_index(i).map_err(|e| map_rar_err(input, e))?;
                if let Some(pw) = input_password.filter(|s| !s.is_empty()) {
                    entry = entry.with_password(pw);
                }
                let data = match read_bounded_vec(&mut entry, rem, hint, "rar conversion entry") {
                    Ok(d) => d,
                    Err(MizarError::ZipBombDetected(_)) => {
                        check_legacy_ratio(
                            read_total.saturating_add(rem).saturating_add(1),
                            archive_file_size,
                            &guard_opts,
                        )?;
                        exceeded_ram_threshold = true;
                        break;
                    }
                    Err(MizarError::Io(io_e)) => return Err(map_rar_io_err(input, io_e)),
                    Err(e) => return Err(e),
                };
                read_total = read_total.saturating_add(data.len() as u64);
                check_legacy_ratio(read_total, archive_file_size, &guard_opts)?;
                let mtime = info
                    .mtime
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                virtual_files.push(VirtualInputFile {
                    archive_path: norm.clone(),
                    data,
                    mtime,
                });
                if let Some(cb) = progress {
                    let frac = if total_raw > 0 {
                        0.02 + 0.28 * (read_total as f32 / total_raw as f32).min(1.0)
                    } else {
                        0.30
                    };
                    cb(ProgressEvent {
                        phase: "Reading RAR".to_string(),
                        fraction: frac,
                        done_bytes: read_total,
                        total_bytes: total_raw,
                        detail: norm,
                    });
                }
            }
        }
    }

    if exceeded_ram_threshold {
        drop(virtual_files);
        return run_disk_staged_convert(progress);
    }

    // Remap pack progress from 0.0..1.0 into 0.30..1.00 for seamless end-to-end progress bar!
    let remapped = |ev: ProgressEvent| {
        if let Some(cb) = progress {
            cb(ProgressEvent {
                phase: format!("转换打包 · {}", ev.phase),
                fraction: 0.30 + 0.70 * ev.fraction,
                done_bytes: ev.done_bytes,
                total_bytes: ev.total_bytes,
                detail: ev.detail,
            });
        }
    };
    pack_virtual_entries_with_progress(
        virtual_files,
        output,
        pack_opts,
        if progress.is_some() { Some(&remapped) } else { None },
    )
}

/// Quickly inspects a legacy archive (`.zip` / `.7z` / `.rar` / `.tar` / `.tar.gz`) to report
/// whether its headers or any file entry is password-encrypted.
pub fn is_legacy_archive_encrypted(path: &Path) -> bool {
    let Some(fmt) = detect_legacy_format(path) else {
        return false;
    };
    match fmt {
        LegacyFormat::Zip => {
            let Ok(mut zip) = open_zip_archive(path) else {
                return false;
            };
            (0..zip.len()).any(|i| {
                zip.by_index_raw(i)
                    .map(|e| !e.is_dir() && e.encrypted())
                    .unwrap_or(false)
            })
        }
        LegacyFormat::SevenZ => {
            let Ok(mut f) = File::open(path) else {
                return false;
            };
            let Ok(meta) = f.metadata() else {
                return false;
            };
            match sevenz_rust::SevenZReader::new(&mut f, meta.len(), "".into()) {
                Ok(sz) => sz.archive().folders.iter().any(|folder| {
                    folder.coders.iter().any(|c| {
                        c.decompression_method_id() == sevenz_rust::SevenZMethod::ID_AES256SHA256
                    })
                }),
                Err(e) => matches!(
                    map_7z_err(path, e, false),
                    MizarError::PasswordRequired
                        | MizarError::Crypto(mizar_crypto::CryptoError::DecryptionFailed)
                ),
            }
        }
        LegacyFormat::Rar => match open_rar_archive(path, None) {
            Ok(rar) => rar.entries().any(|e| e.is_encrypted),
            Err(MizarError::PasswordRequired)
            | Err(MizarError::Crypto(mizar_crypto::CryptoError::DecryptionFailed)) => true,
            Err(_) => false,
        },
        LegacyFormat::Tar | LegacyFormat::TarGz => false,
    }
}

fn list_zip(path: &Path, password: Option<&str>) -> Result<Vec<LegacyFileEntry>, MizarError> {
    let mut zip = open_zip_archive(path)?;
    let mut entries = Vec::with_capacity(zip.len());
    let mut first_encrypted_idx: Option<usize> = None;
    for i in 0..zip.len() {
        let entry = zip.by_index_raw(i).map_err(map_zip_entry_error)?;
        if entry.is_dir() {
            continue;
        }
        if entry.encrypted() && first_encrypted_idx.is_none() {
            first_encrypted_idx = Some(i);
        }
        if let Ok(norm) = normalize_archive_path(entry.name()) {
            let is_text = !is_incompressible_extension(&norm) && guess_text_by_ext(&norm);
            entries.push(LegacyFileEntry {
                path: norm,
                size: entry.size(),
                compressed_size: entry.compressed_size(),
                mtime: 0,
                is_text,
            });
        }
    }
    if let (Some(idx), Some(pw)) = (first_encrypted_idx, password.filter(|s| !s.is_empty())) {
        // Validate supplied password immediately against the first encrypted entry.
        let mut entry = open_zip_entry(&mut zip, idx, Some(pw))?;
        let mut probe = [0u8; 64];
        let _ = entry.read(&mut probe).map_err(map_zip_stream_io_err)?;
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(entries)
}

fn list_tar<R: Read>(reader: R) -> Result<Vec<LegacyFileEntry>, MizarError> {
    let mut ar = tar::Archive::new(reader);
    let mut entries = Vec::new();
    for entry_res in ar.entries().map_err(|e| map_stream_io_err("TAR parse failed", e))? {
        let entry = entry_res.map_err(|e| map_stream_io_err("TAR parse failed", e))?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path_str = entry
            .path()
            .map_err(|e| map_stream_io_err("TAR entry path error", e))?
            .to_string_lossy()
            .into_owned();
        if let Ok(norm) = normalize_archive_path(&path_str) {
            let size = entry
                .header()
                .size()
                .map_err(|e| map_stream_io_err("TAR header size error", e))?;
            let mtime = entry.header().mtime().unwrap_or(0) as i64;
            let is_text = !is_incompressible_extension(&norm) && guess_text_by_ext(&norm);
            entries.push(LegacyFileEntry {
                path: norm,
                size,
                compressed_size: size,
                mtime,
                is_text,
            });
        }
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(entries)
}

fn read_tar_file<R: Read>(
    reader: R,
    target: &str,
    max_bytes: u64,
    allow_truncate: bool,
) -> Result<(Vec<u8>, u64), MizarError> {
    let mut ar = tar::Archive::new(reader);
    for entry_res in ar.entries()? {
        let mut entry = entry_res?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path_str = entry.path()?.to_string_lossy().into_owned();
        if let Ok(norm) = normalize_archive_path(&path_str) {
            if norm == target {
                let declared = entry.header().size().unwrap_or(0);
                let buf = if allow_truncate {
                    let mut out =
                        Vec::with_capacity(declared.min(max_bytes).min(1024 * 1024) as usize);
                    (&mut entry).take(max_bytes).read_to_end(&mut out)?;
                    out
                } else {
                    read_bounded_vec(
                        &mut entry,
                        max_bytes,
                        declared.min(64 * 1024 * 1024) as usize,
                        "legacy tar entry",
                    )?
                };
                let total = declared.max(buf.len() as u64);
                return Ok((buf, total));
            }
        }
    }
    Err(MizarError::FileNotFound(target.to_string()))
}

fn extract_tar<R: Read>(
    reader: R,
    dest_dir: &Path,
    selected_filter: Option<&[String]>,
    archive_file_size: u64,
    opts: &ExtractOptions,
    rollback: &ExtractRollbackGuard,
    files_extracted: &mut usize,
    bytes_extracted: &mut u64,
    progress: Option<ProgressCallback<'_>>,
) -> Result<(), MizarError> {
    let effective_cap = effective_legacy_max_bytes(archive_file_size, opts);
    let mut ar = tar::Archive::new(reader);
    for entry_res in ar.entries().map_err(|e| map_stream_io_err("TAR parse failed", e))? {
        let mut entry = entry_res.map_err(|e| map_stream_io_err("TAR parse failed", e))?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path_str = entry
            .path()
            .map_err(|e| map_stream_io_err("TAR entry path error", e))?
            .to_string_lossy()
            .into_owned();
        let norm = normalize_archive_path(&path_str).map_err(FormatError::from)?;
        if !matches_selected_filter(&norm, selected_filter) {
            continue;
        }
        let out_path = safe_join_extract_path(dest_dir, &norm).map_err(FormatError::from)?;
        verify_no_symlink_escape(dest_dir, &out_path).map_err(FormatError::from)?;
        if !opts.overwrite && out_path.exists() {
            return Err(MizarError::FileAlreadyExists(out_path.display().to_string()));
        }
        if let Some(p) = out_path.parent() {
            rollback.create_dir_all(p)?;
        }
        rollback.track_file_if_new(&out_path);
        let rem = effective_cap.saturating_sub(*bytes_extracted);
        let mut out_f = File::create(&out_path)?;
        let mut limited = (&mut entry).take(rem.saturating_add(1));
        let copied = match io::copy(&mut limited, &mut out_f) {
            Ok(n) => n,
            Err(e) => {
                drop(out_f);
                return Err(map_stream_io_err("TAR stream error", e));
            }
        };
        drop(out_f);
        *bytes_extracted = bytes_extracted.saturating_add(copied);
        if *bytes_extracted > opts.max_total_bytes {
            return Err(MizarError::ZipBombDetected("tar extracted size exceeded cap".into()));
        }
        check_legacy_ratio(*bytes_extracted, archive_file_size, opts)?;
        if *bytes_extracted > effective_cap {
            return Err(MizarError::ZipBombDetected(format!(
                "tar extracted size {} exceeded effective safety cap {effective_cap}",
                *bytes_extracted
            )));
        }
        *files_extracted += 1;
        if let Some(cb) = progress {
            cb(ProgressEvent {
                phase: "Extracting TAR".to_string(),
                fraction: 0.5,
                done_bytes: *bytes_extracted,
                total_bytes: *bytes_extracted,
                detail: norm,
            });
        }
    }
    Ok(())
}

fn create_private_dir_all(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
    }
}

fn make_conversion_stage_dir(output: &Path) -> io::Result<PathBuf> {
    let base = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let salt = mizar_crypto::generate_salt();
    let nonce = u64::from_le_bytes(salt[..8].try_into().unwrap());
    let dir = base.join(format!(".mizar-conv-{}-{:016x}", std::process::id(), nonce));
    create_private_dir_all(&dir)?;
    Ok(dir)
}

fn collect_tar_virtual<R: Read>(
    reader: R,
    out: &mut Vec<VirtualInputFile>,
    read_total: &mut u64,
    ram_limit: u64,
    archive_file_size: u64,
    guard_opts: &ExtractOptions,
    progress: Option<ProgressCallback<'_>>,
) -> Result<bool, MizarError> {
    let mut ar = tar::Archive::new(reader);
    for entry_res in ar.entries()? {
        let mut entry = entry_res?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path_str = entry.path()?.to_string_lossy().into_owned();
        let norm = normalize_archive_path(&path_str).map_err(FormatError::from)?;
        let mtime = entry.header().mtime().unwrap_or(0) as i64;
        let rem = ram_limit.saturating_sub(*read_total);
        let hint = entry.header().size().unwrap_or(0).min(64 * 1024 * 1024) as usize;
        let data = match read_bounded_vec(&mut entry, rem, hint, "tar conversion entry") {
            Ok(d) => d,
            Err(MizarError::ZipBombDetected(_)) => {
                check_legacy_ratio(
                    read_total.saturating_add(rem).saturating_add(1),
                    archive_file_size,
                    guard_opts,
                )?;
                return Ok(true);
            }
            Err(e) => return Err(e),
        };
        *read_total = read_total.saturating_add(data.len() as u64);
        check_legacy_ratio(*read_total, archive_file_size, guard_opts)?;
        out.push(VirtualInputFile {
            archive_path: norm.clone(),
            data,
            mtime,
        });
        if let Some(cb) = progress {
            cb(ProgressEvent {
                phase: "流式解包 TAR".to_string(),
                fraction: 0.25,
                done_bytes: *read_total,
                total_bytes: *read_total,
                detail: norm,
            });
        }
    }
    Ok(false)
}

fn list_7z(path: &Path, password: Option<&str>) -> Result<Vec<LegacyFileEntry>, MizarError> {
    let pw = password.unwrap_or("");
    let has_pw = !pw.is_empty();
    let mut f = File::open(path)?;
    let len = f.metadata()?.len();
    let sz = sevenz_rust::SevenZReader::new(&mut f, len, pw.into())
        .map_err(|e| map_7z_err(path, e, has_pw))?;
    let mut entries = Vec::new();
    for entry in &sz.archive().files {
        if entry.is_directory {
            continue;
        }
        if let Ok(norm) = normalize_archive_path(&entry.name) {
            let is_text = !is_incompressible_extension(&norm) && guess_text_by_ext(&norm);
            entries.push(LegacyFileEntry {
                path: norm,
                size: entry.size,
                compressed_size: entry.size,
                mtime: 0,
                is_text,
            });
        }
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(entries)
}

fn map_7z_err(path: &Path, e: sevenz_rust::Error, has_password: bool) -> MizarError {
    match e {
        sevenz_rust::Error::PasswordRequired => {
            if has_password {
                MizarError::Crypto(mizar_crypto::CryptoError::DecryptionFailed)
            } else {
                MizarError::PasswordRequired
            }
        }
        sevenz_rust::Error::MaybeBadPassword(_) => {
            if has_password {
                MizarError::Crypto(mizar_crypto::CryptoError::DecryptionFailed)
            } else {
                MizarError::PasswordRequired
            }
        }
        other => {
            let msg = other.to_string();
            if msg.to_ascii_lowercase().contains("password") {
                if has_password {
                    return MizarError::Crypto(mizar_crypto::CryptoError::DecryptionFailed);
                }
                return MizarError::PasswordRequired;
            }
            let sig = sniff_file_signature(path);
            match sig {
                Some("empty file (0 bytes)") => {
                    MizarError::InvalidArchive("7z parse failed: file is empty (0 bytes)".into())
                }
                Some(actual) if actual != "7-Zip (.7z)" => MizarError::InvalidArchive(format!(
                    "7z parse failed ({msg}): file header is {actual}, not 7-Zip"
                )),
                _ => MizarError::InvalidArchive(format!("7z parse failed: {msg}")),
            }
        }
    }
}

// RAR decompression via `unrar-rs` (read/extract only):
// UnRAR source code may be used in any software to handle RAR archives without
// limitations free of charge, but cannot be used to develop RAR (WinRAR)
// compatible archiver and to re-create RAR compression algorithm, which is
// proprietary.
fn open_rar_archive(path: &Path, password: Option<&str>) -> Result<unrar_rs::RarArchive, MizarError> {
    let f = File::open(path)?;
    let res = match password.filter(|s| !s.is_empty()) {
        Some(pw) => unrar_rs::RarArchive::open_with_password(f, pw),
        None => unrar_rs::RarArchive::open(f),
    };
    res.map_err(|e| map_rar_err(path, e))
}

fn map_rar_err(path: &Path, e: unrar_rs::RarError) -> MizarError {
    use unrar_rs::RarError;
    match e {
        RarError::EncryptedArchive | RarError::EncryptedMember { .. } => {
            MizarError::PasswordRequired
        }
        RarError::InvalidPassword | RarError::WrongPassword { .. } => {
            MizarError::Crypto(mizar_crypto::CryptoError::DecryptionFailed)
        }
        RarError::ResourceLimit { .. } | RarError::DictionaryTooLarge { .. } => {
            MizarError::ZipBombDetected(e.to_string())
        }
        RarError::HeaderCrcMismatch { .. }
        | RarError::DataCrcMismatch { .. }
        | RarError::PackedDataCrcMismatch { .. }
        | RarError::Blake2Mismatch { .. }
        | RarError::PackedDataBlake2Mismatch { .. } => {
            MizarError::IntegrityFailed(e.to_string())
        }
        RarError::Io(io_e) => MizarError::Io(io_e),
        other => {
            let msg = other.to_string();
            let sig = sniff_file_signature(path);
            match sig {
                Some("empty file (0 bytes)") => {
                    MizarError::InvalidArchive("RAR parse failed: file is empty (0 bytes)".into())
                }
                Some(actual) if actual != "RAR (.rar)" => MizarError::InvalidArchive(format!(
                    "RAR parse failed ({msg}): file header is {actual}, not RAR"
                )),
                _ => MizarError::InvalidArchive(format!("RAR parse failed: {msg}")),
            }
        }
    }
}

fn map_rar_io_err(path: &Path, e: io::Error) -> MizarError {
    if let Some(inner) = e.get_ref().and_then(|err| err.downcast_ref::<unrar_rs::RarError>()) {
        let msg = inner.to_string();
        let low = msg.to_ascii_lowercase();
        if low.contains("wrong password") || low.contains("invalid password") {
            return MizarError::Crypto(mizar_crypto::CryptoError::DecryptionFailed);
        }
        if low.contains("encrypted") {
            return MizarError::PasswordRequired;
        }
        if low.contains("crc mismatch") || low.contains("blake2 hash mismatch") {
            return MizarError::IntegrityFailed(msg);
        }
        if low.contains("resource limit") || low.contains("dictionary size") {
            return MizarError::ZipBombDetected(msg);
        }
        return MizarError::InvalidArchive(format!("RAR stream error: {msg}"));
    }
    let msg = e.to_string();
    let low = msg.to_ascii_lowercase();
    if low.contains("wrong password") || low.contains("invalid password") {
        return MizarError::Crypto(mizar_crypto::CryptoError::DecryptionFailed);
    }
    if low.contains("is encrypted") {
        return MizarError::PasswordRequired;
    }
    if low.contains("crc mismatch") || low.contains("blake2") {
        return MizarError::IntegrityFailed(msg);
    }
    let _ = path;
    map_stream_io_err("RAR stream error", e)
}

fn check_rar_declared_bomb(
    rar: &unrar_rs::RarArchive,
    archive_file_size: u64,
    opts: &ExtractOptions,
) -> Result<u64, MizarError> {
    let mut total_raw = 0u64;
    for info in rar.entries() {
        if info.is_directory {
            continue;
        }
        if let Some(sz) = info.unpacked_size {
            total_raw = total_raw.checked_add(sz).ok_or_else(|| {
                MizarError::ZipBombDetected("RAR declared total size overflow".into())
            })?;
        }
    }
    if total_raw > opts.max_total_bytes {
        return Err(MizarError::ZipBombDetected(format!(
            "RAR declared extracted size {total_raw} exceeds safety cap {}",
            opts.max_total_bytes
        )));
    }
    check_legacy_ratio(total_raw, archive_file_size, opts)?;
    Ok(total_raw)
}

fn list_rar(path: &Path, password: Option<&str>) -> Result<Vec<LegacyFileEntry>, MizarError> {
    let rar = open_rar_archive(path, password)?;
    let mut entries = Vec::new();
    for info in rar.entries() {
        if info.is_directory || info.is_symlink || info.is_hardlink {
            continue;
        }
        if let Ok(norm) = normalize_archive_path(&info.raw_name) {
            let is_text = !is_incompressible_extension(&norm) && guess_text_by_ext(&norm);
            let mtime = info
                .mtime
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            entries.push(LegacyFileEntry {
                path: norm,
                size: info.unpacked_size.unwrap_or(0),
                compressed_size: info.compressed_size,
                mtime,
                is_text,
            });
        }
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(entries)
}

fn read_rar_file_bounded(
    path: &Path,
    target: &str,
    password: Option<&str>,
    max_bytes: u64,
    allow_truncate: bool,
) -> Result<(Vec<u8>, u64), MizarError> {
    let mut rar = open_rar_archive(path, password)?;
    let members: Vec<_> = rar.entries().collect();
    for (i, info) in members.into_iter().enumerate() {
        if info.is_directory || info.is_symlink || info.is_hardlink {
            continue;
        }
        let Ok(norm) = normalize_archive_path(&info.raw_name) else {
            continue;
        };
        if norm == target {
            let declared = info.unpacked_size.unwrap_or(0);
            let mut entry = rar.by_index(i).map_err(|e| map_rar_err(path, e))?;
            if let Some(pw) = password.filter(|s| !s.is_empty()) {
                entry = entry.with_password(pw);
            }
            let buf = if allow_truncate {
                let mut out =
                    Vec::with_capacity(declared.min(max_bytes).min(1024 * 1024) as usize);
                (&mut entry)
                    .take(max_bytes)
                    .read_to_end(&mut out)
                    .map_err(|e| map_rar_io_err(path, e))?;
                out
            } else {
                match read_bounded_vec(
                    &mut entry,
                    max_bytes,
                    declared.min(64 * 1024 * 1024) as usize,
                    "legacy rar entry",
                ) {
                    Ok(b) => b,
                    Err(MizarError::Io(io_e)) => return Err(map_rar_io_err(path, io_e)),
                    Err(e) => return Err(e),
                }
            };
            let total = declared.max(buf.len() as u64);
            return Ok((buf, total));
        } else if rar.is_solid() {
            let entry = rar.by_index(i).map_err(|e| map_rar_err(path, e))?;
            let entry = match password.filter(|s| !s.is_empty()) {
                Some(pw) => entry.with_password(pw),
                None => entry,
            };
            entry.skip().map_err(|e| map_rar_err(path, e))?;
        }
    }
    Err(MizarError::FileNotFound(target.to_string()))
}

fn guess_text_by_ext(path: &str) -> bool {
    let _ = is_likely_text;
    let ext = Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        ext.as_str(),
        "txt" | "md" | "rs" | "toml" | "json" | "yaml" | "yml" | "xml" | "html" | "htm" | "css"
            | "js" | "ts" | "jsx" | "tsx" | "py" | "c" | "h" | "cpp" | "hpp" | "java" | "go"
            | "sh" | "bat" | "ps1" | "ini" | "cfg" | "conf" | "log" | "csv" | "sql" | "lua"
            | "gitignore" | "env"
    )
}

/// Helper to cleanly write a zip file in tests.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::MizarArchive;
    use std::io::Write;
    use tempfile::tempdir;
    use zip::write::SimpleFileOptions;

    #[test]
    fn converts_zip_and_targz_to_mizar_zero_temp() {
        let dir = tempdir().unwrap();
        let zip_path = dir.path().join("legacy.zip");
        {
            let f = File::create(&zip_path).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = SimpleFileOptions::default();
            zw.start_file("docs/hello.txt", opts).unwrap();
            zw.write_all(b"Hello from legacy ZIP! Mizar conversion test.\n").unwrap();
            zw.start_file("notes/cn.md", opts).unwrap();
            zw.write_all("中文内容无缝转换测试\n星辰大海\n".as_bytes()).unwrap();
            zw.finish().unwrap();
        }

        // List & read single file from legacy ZIP
        let list = list_legacy(&zip_path, None).unwrap();
        assert_eq!(list.len(), 2);
        let raw_txt = read_legacy_file(&zip_path, "docs/hello.txt", None).unwrap();
        assert!(String::from_utf8(raw_txt).unwrap().contains("Mizar conversion"));

        // Stream-convert ZIP -> .mzb
        let mzb_base = dir.path().join("converted");
        let stats = convert_legacy_to_mizar_with_progress(
            &zip_path,
            &mzb_base,
            None,
            &PackOptions::default(),
            None,
        )
        .unwrap();
        assert_eq!(stats.file_count, 2);

        let arc = MizarArchive::open(&stats.output_path, None).unwrap();
        let rep = arc.search("星辰大海", &Default::default()).unwrap();
        assert_eq!(rep.hits.len(), 1);
        assert_eq!(rep.hits[0].path, "notes/cn.md");
    }

    #[test]
    fn packs_and_extracts_legacy_zip_7z_and_targz() {
        let dir = tempdir().unwrap();
        let src = dir.path().join("sample");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("hello.txt"), "hello legacy world\n").unwrap();
        fs::write(src.join("sub").join("cn.md"), "中文传统格式打包解压测试\n").unwrap();

        for (fmt, name) in [
            (LegacyFormat::Zip, "out.zip"),
            (LegacyFormat::SevenZ, "out.7z"),
            (LegacyFormat::TarGz, "out.tar.gz"),
        ] {
            let out_arc = dir.path().join(name);
            let st = pack_legacy_with_progress(&[src.clone()], &out_arc, fmt, None).unwrap();
            assert_eq!(st.file_count, 2);
            assert!(out_arc.exists());

            let listed = list_legacy(&out_arc, None).unwrap();
            assert_eq!(listed.len(), 2);

            let ext_dir = dir.path().join(format!("ext_{}", fmt.extension().replace('.', "_")));
            let ext_st = extract_legacy_with_progress(
                &out_arc,
                &ext_dir,
                &ExtractOptions::default(),
                None,
                None,
            )
            .unwrap();
            assert_eq!(ext_st.files_extracted, 2);
            assert_eq!(
                fs::read_to_string(ext_dir.join("sub").join("cn.md")).unwrap(),
                "中文传统格式打包解压测试\n"
            );
        }
    }

    #[test]
    fn diagnoses_invalid_zip_and_signature_mismatches_as_invalid_archive() {
        let dir = tempdir().unwrap();

        // 1. GZIP stream renamed to .zip -> InvalidArchive mentioning GZIP (.gz)
        let fake_gz_zip = dir.path().join("bomb_as_gz.zip");
        {
            let mut gz = GzEncoder::new(File::create(&fake_gz_zip).unwrap(), GzCompression::fast());
            gz.write_all(&vec![0u8; 4096]).unwrap();
            gz.finish().unwrap();
        }
        let err = extract_legacy_with_progress(
            &fake_gz_zip,
            &dir.path().join("out1"),
            &ExtractOptions::default(),
            None,
            None,
        )
        .unwrap_err();
        match err {
            MizarError::InvalidArchive(msg) => {
                assert!(msg.contains("GZIP"), "expected GZIP diagnosis, got: {msg}");
            }
            other => panic!("expected InvalidArchive, got {other:?}"),
        }

        // 2. Truncated ZIP (starts with PK\x03\x04 but missing EOCD) -> InvalidArchive mentioning EOCD/truncated
        let truncated_zip = dir.path().join("truncated.zip");
        fs::write(&truncated_zip, b"PK\x03\x04\x14\x00\x00\x00\x08\x00truncated_payload").unwrap();
        let err2 = list_legacy(&truncated_zip, None).unwrap_err();
        match err2 {
            MizarError::InvalidArchive(msg) => {
                assert!(
                    msg.contains("End of Central Directory") || msg.contains("EOCD"),
                    "expected EOCD diagnosis, got: {msg}"
                );
            }
            other => panic!("expected InvalidArchive, got {other:?}"),
        }

        // 3. RAR bytes renamed to .zip -> InvalidArchive mentioning RAR (.rar)
        let fake_rar_zip = dir.path().join("rar_disguised.zip");
        fs::write(&fake_rar_zip, b"Rar!\x1a\x07\x01\x00fake_rar_body").unwrap();
        let err3 = list_legacy(&fake_rar_zip, None).unwrap_err();
        match err3 {
            MizarError::InvalidArchive(msg) => {
                assert!(msg.contains("RAR"), "expected RAR diagnosis, got: {msg}");
            }
            other => panic!("expected InvalidArchive, got {other:?}"),
        }
    }

    #[test]
    fn effective_legacy_max_bytes_caps_streaming_bombs_tightly() {
        let default_opts = ExtractOptions::default();
        // A 50 KiB bomb at 1000x ratio must be capped at 256 MiB, NOT 100 GiB.
        assert_eq!(effective_legacy_max_bytes(50 * 1024, &default_opts), 256 * 1024 * 1024);
        // A 1 MiB archive at 1000x ratio is capped at 1000 MiB.
        assert_eq!(
            effective_legacy_max_bytes(1024 * 1024, &default_opts),
            1000 * 1024 * 1024
        );
        // Explicit low max_total_bytes always wins.
        let tight = ExtractOptions {
            max_total_bytes: 2 * 1024 * 1024,
            ..Default::default()
        };
        assert_eq!(effective_legacy_max_bytes(50 * 1024, &tight), 2 * 1024 * 1024);
    }

    #[test]
    fn streaming_targz_bomb_aborts_mid_stream_and_cleans_partial_file() {
        let dir = tempdir().unwrap();
        let tgz_path = dir.path().join("bomb.tar.gz");
        {
            let gz = GzEncoder::new(File::create(&tgz_path).unwrap(), GzCompression::best());
            let mut tb = tar::Builder::new(gz);
            let payload = vec![0u8; 4 * 1024 * 1024]; // 4 MiB of zeros compresses to ~4 KiB!
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(payload.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            tb.append_data(&mut hdr, "zeros.bin", payload.as_slice()).unwrap();
            let gz = tb.into_inner().unwrap();
            gz.finish().unwrap();
        }
        let out_dir = dir.path().join("out_bomb");
        let opts = ExtractOptions {
            max_total_bytes: 512 * 1024, // 512 KiB hard cap for fast test
            max_expansion_ratio: 10.0,
            allow_high_ratio: false,
            overwrite: true,
        };
        let res = extract_legacy_with_progress(&tgz_path, &out_dir, &opts, None, None);
        assert!(
            matches!(res, Err(MizarError::ZipBombDetected(_))),
            "expected ZipBombDetected, got {res:?}"
        );
        assert!(
            !out_dir.join("zeros.bin").exists(),
            "partial extracted bomb file must be removed on abort"
        );
        assert!(
            !out_dir.exists(),
            "newly created destination directory must be removed on abort"
        );
    }

    #[test]
    fn failed_extraction_cleans_nested_dirs_but_preserves_existing_files() {
        let dir = tempdir().unwrap();
        let tgz_path = dir.path().join("partial_then_bomb.tar.gz");
        {
            let gz = GzEncoder::new(File::create(&tgz_path).unwrap(), GzCompression::best());
            let mut tb = tar::Builder::new(gz);
            // File 1: small legitimate file inside a nested directory
            let ok_data = b"hello before bomb";
            let mut h1 = tar::Header::new_gnu();
            h1.set_size(ok_data.len() as u64);
            h1.set_mode(0o644);
            h1.set_cksum();
            tb.append_data(&mut h1, "nested/sub/ok.txt", ok_data.as_slice()).unwrap();

            // File 2: zip-bomb payload exceeding cap
            let bomb_data = vec![0u8; 2 * 1024 * 1024];
            let mut h2 = tar::Header::new_gnu();
            h2.set_size(bomb_data.len() as u64);
            h2.set_mode(0o644);
            h2.set_cksum();
            tb.append_data(&mut h2, "nested/sub/bomb.bin", bomb_data.as_slice()).unwrap();
            let gz = tb.into_inner().unwrap();
            gz.finish().unwrap();
        }

        // Case A: Extracting into a new folder -> entire folder must vanish on abort
        let new_out = dir.path().join("fresh_sub");
        let opts = ExtractOptions {
            max_total_bytes: 256 * 1024,
            max_expansion_ratio: 10.0,
            allow_high_ratio: false,
            overwrite: true,
        };
        assert!(matches!(
            extract_legacy_with_progress(&tgz_path, &new_out, &opts, None, None),
            Err(MizarError::ZipBombDetected(_))
        ));
        assert!(!new_out.exists(), "new destination folder must be removed on abort");

        // Case B: Extracting into an existing folder with user files -> remove only newly created items
        let existing_out = dir.path().join("existing_dir");
        fs::create_dir_all(&existing_out).unwrap();
        let keep_file = existing_out.join("keep_me.txt");
        fs::write(&keep_file, "pre-existing user file").unwrap();
        assert!(matches!(
            extract_legacy_with_progress(&tgz_path, &existing_out, &opts, None, None),
            Err(MizarError::ZipBombDetected(_))
        ));
        assert!(keep_file.exists(), "pre-existing user file must remain untouched");
        assert!(
            !existing_out.join("nested").exists(),
            "newly created nested folder must be removed on abort"
        );
    }

    #[test]
    fn detects_rar_and_extracts_minimal_rar5_archive() {
        let dir = tempdir().unwrap();
        assert_eq!(detect_legacy_format(Path::new("demo.rar")), Some(LegacyFormat::Rar));
        assert_eq!(detect_legacy_format(Path::new("DEMO.RAR")), Some(LegacyFormat::Rar));

        // Build a minimal valid stored RAR5 archive in-memory (no proprietary compressor needed):
        // Signature + Main Archive Header + File Header (store) + End of Archive Header
        fn encode_vint(mut v: u64, out: &mut Vec<u8>) {
            loop {
                let mut byte = (v & 0x7f) as u8;
                v >>= 7;
                if v != 0 {
                    byte |= 0x80;
                }
                out.push(byte);
                if v == 0 {
                    break;
                }
            }
        }
        fn push_rar5_block(out: &mut Vec<u8>, body: &[u8]) {
            let mut size_vint = Vec::new();
            encode_vint(body.len() as u64, &mut size_vint);
            let mut hasher = crc32fast::Hasher::new();
            hasher.update(&size_vint);
            hasher.update(body);
            let crc = hasher.finalize();
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&size_vint);
            out.extend_from_slice(body);
        }

        let payload = b"Hello from RAR5 inside Mizar!\n";
        let payload_crc = crc32fast::hash(payload);
        let name = b"docs/hello.txt";

        let mut rar_bytes = Vec::new();
        // RAR5 8-byte signature
        rar_bytes.extend_from_slice(&[0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00]);
        // Main archive header (type=1, header_flags=0, archive_flags=0)
        push_rar5_block(&mut rar_bytes, &[1, 0, 0]);
        // File header (type=2, header_flags=0x0002 (has data area))
        let mut fh = Vec::new();
        encode_vint(2, &mut fh); // header type = File
        encode_vint(0x02, &mut fh); // header flags: data area present
        encode_vint(payload.len() as u64, &mut fh); // data size
        encode_vint(0x04, &mut fh); // file flags: CRC32 present
        encode_vint(payload.len() as u64, &mut fh); // unpacked size
        encode_vint(0x20, &mut fh); // attributes
        fh.extend_from_slice(&payload_crc.to_le_bytes()); // data CRC32
        encode_vint(0, &mut fh); // compression info: v0, stored (method=0)
        encode_vint(0, &mut fh); // host OS: Windows
        encode_vint(name.len() as u64, &mut fh); // name len
        fh.extend_from_slice(name);
        push_rar5_block(&mut rar_bytes, &fh);
        rar_bytes.extend_from_slice(payload);
        // End of archive header (type=5, header_flags=0, end_flags=0)
        push_rar5_block(&mut rar_bytes, &[5, 0, 0]);

        let rar_path = dir.path().join("sample.rar");
        fs::write(&rar_path, &rar_bytes).unwrap();

        let entries = list_legacy(&rar_path, None).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path, "docs/hello.txt");
        assert_eq!(entries[0].size, payload.len() as u64);

        let mem = read_legacy_file(&rar_path, "docs/hello.txt", None).unwrap();
        assert_eq!(mem, payload);

        let out_dir = dir.path().join("rar_out");
        let st = extract_legacy_with_progress(&rar_path, &out_dir, &ExtractOptions::default(), None, None).unwrap();
        assert_eq!(st.files_extracted, 1);
        assert_eq!(fs::read(out_dir.join("docs").join("hello.txt")).unwrap(), payload);

        // Selected extraction also works
        let sel_dir = dir.path().join("rar_sel");
        let sel_st = extract_legacy_selected_with_progress(
            &rar_path,
            &["docs".to_string()],
            &sel_dir,
            &ExtractOptions::default(),
            None,
            None,
        )
        .unwrap();
        assert_eq!(sel_st.files_extracted, 1);
        assert_eq!(fs::read(sel_dir.join("docs").join("hello.txt")).unwrap(), payload);

        // Convert RAR -> .mzb
        let mzb_out = dir.path().join("from_rar");
        let conv = convert_legacy_to_mizar_with_progress(&rar_path, &mzb_out, None, &PackOptions::default(), None).unwrap();
        assert_eq!(conv.file_count, 1);

        // Corrupted .rar returns InvalidArchive and does not leave an empty output folder
        let bad_rar = dir.path().join("corrupt.rar");
        fs::write(&bad_rar, b"not a rar file").unwrap();
        let bad_out = dir.path().join("should_not_exist");
        let err = extract_legacy_with_progress(&bad_rar, &bad_out, &ExtractOptions::default(), None, None).unwrap_err();
        assert!(matches!(err, MizarError::InvalidArchive(_)));
        assert!(!bad_out.exists(), "failed RAR extraction must not leave empty folder");
    }

    #[test]
    fn encrypted_zip_and_7z_pack_extract_and_convert_preserve_password() {
        let dir = tempdir().unwrap();
        let src_dir = dir.path().join("secret_src");
        fs::create_dir_all(src_dir.join("sub")).unwrap();
        let secret_text = b"top-secret mizar payload 1234567890";
        fs::write(src_dir.join("sub").join("note.txt"), secret_text).unwrap();

        let pw = "Mizar@2026!";

        // 1. Pack AES-256 encrypted ZIP
        let zip_path = dir.path().join("secret.zip");
        pack_legacy_with_password_and_progress(
            &[src_dir.clone()],
            &zip_path,
            LegacyFormat::Zip,
            Some(pw),
            None,
        )
        .unwrap();
        assert!(is_legacy_archive_encrypted(&zip_path));

        // Extracting encrypted ZIP without password must return PasswordRequired and leave no folder
        let no_pw_out = dir.path().join("zip_nopw");
        let err = extract_legacy_with_progress(&zip_path, &no_pw_out, &ExtractOptions::default(), None, None)
            .unwrap_err();
        assert!(matches!(err, MizarError::PasswordRequired), "got {err:?}");
        assert!(!no_pw_out.exists());

        // Wrong password must return DecryptionFailed
        let bad_pw_out = dir.path().join("zip_badpw");
        let err = extract_legacy_with_progress(
            &zip_path,
            &bad_pw_out,
            &ExtractOptions::default(),
            Some("wrong-pass"),
            None,
        )
        .unwrap_err();
        assert!(
            matches!(err, MizarError::Crypto(mizar_crypto::CryptoError::DecryptionFailed)),
            "got {err:?}"
        );
        assert!(!bad_pw_out.exists());

        // Right password succeeds
        let ok_zip_out = dir.path().join("zip_ok");
        extract_legacy_with_progress(&zip_path, &ok_zip_out, &ExtractOptions::default(), Some(pw), None)
            .unwrap();
        assert_eq!(fs::read(ok_zip_out.join("sub").join("note.txt")).unwrap(), secret_text);

        // 2. Convert encrypted ZIP -> encrypted .mzb preserving password
        let mzb_path = dir.path().join("converted.mzb");
        let mut pack_opts = PackOptions::default();
        pack_opts.encryption = mizar_format::EncryptionMode::FullStealth;
        pack_opts.password = Some(zeroize::Zeroizing::new(pw.to_string()));
        convert_legacy_to_mizar_with_progress(&zip_path, &mzb_path, Some(pw), &pack_opts, None)
            .unwrap();
        assert!(matches!(MizarArchive::open(&mzb_path, None), Err(MizarError::PasswordRequired)));
        let arc = MizarArchive::open(&mzb_path, Some(pw)).unwrap();
        assert!(arc.header.encryption_mode.is_encrypted());
        assert_eq!(arc.read_file("sub/note.txt").unwrap(), secret_text);

        // 3. Pack AES-256 encrypted 7z
        let sz_path = dir.path().join("secret.7z");
        pack_legacy_with_password_and_progress(
            &[src_dir.clone()],
            &sz_path,
            LegacyFormat::SevenZ,
            Some(pw),
            None,
        )
        .unwrap();
        assert!(is_legacy_archive_encrypted(&sz_path));

        let sz_nopw_out = dir.path().join("sz_nopw");
        let sz_nopw_err = extract_legacy_with_progress(
            &sz_path,
            &sz_nopw_out,
            &ExtractOptions::default(),
            None,
            None,
        )
        .unwrap_err();
        assert!(matches!(sz_nopw_err, MizarError::PasswordRequired), "got {sz_nopw_err:?}");
        assert!(!sz_nopw_out.exists());

        let sz_bad_out = dir.path().join("sz_bad");
        let sz_bad_err = extract_legacy_with_progress(
            &sz_path,
            &sz_bad_out,
            &ExtractOptions::default(),
            Some("wrong-pass"),
            None,
        )
        .unwrap_err();
        assert!(
            matches!(sz_bad_err, MizarError::Crypto(mizar_crypto::CryptoError::DecryptionFailed)),
            "got {sz_bad_err:?}"
        );
        assert!(!sz_bad_out.exists());

        let sz_ok_out = dir.path().join("sz_ok");
        extract_legacy_with_progress(&sz_path, &sz_ok_out, &ExtractOptions::default(), Some(pw), None)
            .unwrap();
        assert_eq!(fs::read(sz_ok_out.join("sub").join("note.txt")).unwrap(), secret_text);

        // 4. Encrypted TAR.GZ must be rejected instead of silently writing plaintext
        let tgz_path = dir.path().join("should_fail.tar.gz");
        assert!(pack_legacy_with_password_and_progress(
            &[src_dir],
            &tgz_path,
            LegacyFormat::TarGz,
            Some(pw),
            None,
        )
        .is_err());
        assert!(!tgz_path.exists());
    }
}
