mod convert;
mod rar;
mod sevenz;
mod tar;
#[cfg(test)]
mod tests;
mod zip;
mod zipcrypto_writer;

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::Instant;

use mizar_chunk::is_likely_text;
use mizar_format::path_safety::normalize_archive_path;
use mizar_format::FormatError;
use walkdir::WalkDir;

use crate::{
    ExtractOptions, ExtractRollbackGuard, ExtractStats, MizarError, ProgressCallback, ProgressEvent,
};

pub use convert::convert_legacy_to_mizar_with_progress;

/// Wraps a streaming decompressor and aborts immediately if total decompressed bytes exceed `max_bytes`.
/// Prevents Zip-Bomb bypasses via skipped non-file TAR entries or oversized PAX/GNU metadata headers.
pub(super) struct CountingLimitReader<R> {
    inner: R,
    read_bytes: u64,
    max_bytes: u64,
}

impl<R> CountingLimitReader<R> {
    pub(super) fn new(inner: R, max_bytes: u64) -> Self {
        Self {
            inner,
            read_bytes: 0,
            max_bytes,
        }
    }
}

impl<R: Read> Read for CountingLimitReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.read_bytes = self.read_bytes.saturating_add(n as u64);
        if self.read_bytes > self.max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "decompressed stream exceeded safety limit ({} bytes)",
                    self.max_bytes
                ),
            ));
        }
        Ok(n)
    }
}

/// Checks whether `norm` collides with an already-extracted path (case-insensitively on Windows/macOS).
pub(super) fn check_extract_path_collision(
    seen: &mut HashSet<String>,
    norm: &str,
) -> Result<(), MizarError> {
    #[cfg(any(windows, target_os = "macos"))]
    let key = norm.to_ascii_lowercase();
    #[cfg(not(any(windows, target_os = "macos")))]
    let key = norm.to_string();
    if !seen.insert(key) {
        return Err(MizarError::InvalidArchive(format!(
            "duplicate or case-colliding archive entry path: {norm}"
        )));
    }
    Ok(())
}

/// Helper to safely write an extracted file without corrupting a pre-existing file if streaming aborts.
/// When `overwrite && out_path.exists()`, writes to a unique sibling temp file and atomically replaces
/// `out_path` only on `commit()`. Otherwise writes directly to `out_path` (tracked by `rollback`).
pub(super) struct SafeExtractFile {
    target: PathBuf,
    temp_path: Option<PathBuf>,
    file: Option<File>,
}

impl SafeExtractFile {
    pub(super) fn open(
        out_path: &Path,
        overwrite: bool,
        rollback: &ExtractRollbackGuard,
    ) -> Result<Self, MizarError> {
        if out_path.exists() {
            if !overwrite {
                return Err(MizarError::FileAlreadyExists(out_path.display().to_string()));
            }
            let salt = mizar_crypto::generate_salt();
            let nonce = u64::from_le_bytes(salt[..8].try_into().unwrap());
            let mut tmp_os = out_path.as_os_str().to_os_string();
            tmp_os.push(format!(".mizar_ext_{}_{:016x}", std::process::id(), nonce));
            let tmp_path = PathBuf::from(tmp_os);
            let f = File::create(&tmp_path)?;
            Ok(Self {
                target: out_path.to_path_buf(),
                temp_path: Some(tmp_path),
                file: Some(f),
            })
        } else {
            rollback.track_file_if_new(out_path);
            let f = File::create(out_path)?;
            Ok(Self {
                target: out_path.to_path_buf(),
                temp_path: None,
                file: Some(f),
            })
        }
    }

    pub(super) fn writer(&mut self) -> &mut File {
        self.file.as_mut().expect("SafeExtractFile already finalized")
    }

    pub(super) fn commit(mut self) -> Result<(), MizarError> {
        if let Some(f) = self.file.take() {
            drop(f);
        }
        if let Some(tmp) = self.temp_path.take() {
            crate::atomic_replace_file(&tmp, &self.target)?;
        }
        Ok(())
    }
}

impl Drop for SafeExtractFile {
    fn drop(&mut self) {
        self.file.take();
        if let Some(tmp) = self.temp_path.take() {
            let _ = fs::remove_file(tmp);
        }
    }
}

/// Hard upper bound (512 MiB) when reading a single legacy entry directly into RAM.
pub(super) const MAX_SINGLE_LEGACY_READ_BYTES: u64 = 512 * 1024 * 1024;

pub(super) fn read_bounded_vec<R: Read>(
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

pub(super) fn check_legacy_ratio(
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
pub(super) fn effective_legacy_max_bytes(archive_size: u64, opts: &ExtractOptions) -> u64 {
    if opts.allow_high_ratio {
        return opts.max_total_bytes;
    }
    let ratio_cap = ((archive_size.max(1) as f64) * opts.max_expansion_ratio)
        .min(opts.max_total_bytes as f64) as u64;
    ratio_cap.max(256 * 1024 * 1024).min(opts.max_total_bytes)
}

pub(super) fn sniff_file_signature(path: &Path) -> Option<&'static str> {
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


pub(super) fn map_stream_io_err(ctx: &str, e: io::Error) -> MizarError {
    match e.kind() {
        io::ErrorKind::InvalidData
        | io::ErrorKind::InvalidInput
        | io::ErrorKind::UnexpectedEof => MizarError::InvalidArchive(format!("{ctx}: {e}")),
        _ => MizarError::Io(e),
    }
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyFormat {
    Zip,
    Tar,
    TarGz,
    TarXz,
    TarZst,
    SevenZ,
    Rar,
}

impl LegacyFormat {
    pub fn display_name(self) -> &'static str {
        match self {
            Self::Zip => "ZIP",
            Self::Tar => "TAR",
            Self::TarGz => "TAR.GZ",
            Self::TarXz => "TAR.XZ",
            Self::TarZst => "TAR.ZST",
            Self::SevenZ => "7-Zip",
            Self::Rar => "RAR",
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Self::Zip => "zip",
            Self::Tar => "tar",
            Self::TarGz => "tar.gz",
            Self::TarXz => "tar.xz",
            Self::TarZst => "tar.zst",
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
            "tarxz" | "tar.xz" | "txz" => Some(Self::TarXz),
            "tarzst" | "tar.zst" | "tzst" => Some(Self::TarZst),
            "rar" => Some(Self::Rar),
            _ => None,
        }
    }
}

/// ZIP-compatible archive and package container extensions supported for preview, extraction, and conversion.
pub const ZIP_CONTAINER_EXTENSIONS: &[&str] = &[
    ".zip", ".apk", ".apks", ".aab", ".jar", ".war", ".ear", ".ipa", ".xpi", ".epub", ".cbz",
    ".whl", ".nupkg", ".vsix", ".crx",
];

/// Returns a human-friendly container label for display (e.g. `"APK"` for `.apk`, `"JAR"` for `.jar`,
/// `"CBR"` for `.cbr`, or `fmt.display_name()` for standard archive extensions).
pub fn detect_legacy_display_name(path: &Path, fmt: LegacyFormat) -> String {
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        let low = ext.to_ascii_lowercase();
        if matches!(
            low.as_str(),
            "apk"
                | "apks"
                | "aab"
                | "jar"
                | "war"
                | "ear"
                | "ipa"
                | "xpi"
                | "epub"
                | "cbz"
                | "cbr"
                | "whl"
                | "nupkg"
                | "vsix"
                | "crx"
        ) {
            return low.to_ascii_uppercase();
        }
    }
    fmt.display_name().to_string()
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ZipEncryptionMode {
    /// Traditional PKWARE ZipCrypto — compatible with built-in Windows File Explorer,
    /// macOS Archive Utility, 7-Zip, Bandizip, WinRAR, and Mizar (weaker legacy cipher).
    #[default]
    ZipCrypto,
    /// WinZip AES-256 — strong modern encryption supported by Mizar, 7-Zip, Bandizip,
    /// and WinRAR (not supported by built-in Windows File Explorer).
    Aes256,
}

impl ZipEncryptionMode {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "zipcrypto" | "legacy" | "traditional" | "compat" => Some(Self::ZipCrypto),
            "aes256" | "aes-256" | "aes" => Some(Self::Aes256),
            _ => None,
        }
    }
}

/// Packs one or more files or directories into a traditional `.zip`, `.7z`, `.tar.gz`, or `.tar` archive
/// using atomic temporary-file write + rename and real-time progress reporting.
pub fn pack_legacy_with_progress(
    inputs: &[PathBuf],
    output: &Path,
    fmt: LegacyFormat,
    progress: Option<ProgressCallback<'_>>,
) -> Result<LegacyPackStats, MizarError> {
    pack_legacy_with_options_and_progress(
        inputs,
        output,
        fmt,
        None,
        ZipEncryptionMode::default(),
        progress,
    )
}

/// Packs one or more files or directories into a `.zip`, `.7z`, `.tar.gz`, or `.tar` archive,
/// optionally applying password encryption (defaulting to Windows-Explorer-compatible ZipCrypto
/// for `.zip`, and AES-256 for `.7z`).
pub fn pack_legacy_with_password_and_progress(
    inputs: &[PathBuf],
    output: &Path,
    fmt: LegacyFormat,
    password: Option<&str>,
    progress: Option<ProgressCallback<'_>>,
) -> Result<LegacyPackStats, MizarError> {
    pack_legacy_with_options_and_progress(
        inputs,
        output,
        fmt,
        password,
        ZipEncryptionMode::default(),
        progress,
    )
}

/// Packs one or more files or directories into a `.zip`, `.7z`, `.tar.gz`, or `.tar` archive,
/// allowing callers to choose `ZipEncryptionMode::ZipCrypto` (Windows File Explorer compatible)
/// or `ZipEncryptionMode::Aes256` (strong WinZip AES-256) when encrypting `.zip` archives.
pub fn pack_legacy_with_options_and_progress(
    inputs: &[PathBuf],
    output: &Path,
    fmt: LegacyFormat,
    password: Option<&str>,
    zip_encryption: ZipEncryptionMode,
    progress: Option<ProgressCallback<'_>>,
) -> Result<LegacyPackStats, MizarError> {
    let pw_opt = password.filter(|s| !s.is_empty());
    if matches!(fmt, LegacyFormat::Rar | LegacyFormat::TarXz | LegacyFormat::TarZst) {
        return Err(MizarError::InvalidInput(format!(
            "{} creation is not supported (read/extract/convert only)",
            fmt.display_name()
        )));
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

    // 1. Collect source files matching Mizar's archive path rules (with duplicate-path detection & UTF-8 check)
    let mut items: Vec<(PathBuf, String, u64)> = Vec::new();
    let mut seen_paths: HashSet<String> = HashSet::new();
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
                .ok_or_else(|| MizarError::InvalidInput("无效文件名（非有效 UTF-8）".into()))?;
            let norm = normalize_archive_path(name).map_err(FormatError::from)?;
            if !seen_paths.insert(norm.clone()) {
                return Err(MizarError::InvalidInput(format!(
                    "存在重复的归档文件路径：{norm}"
                )));
            }
            let sz = fs::metadata(inp)?.len();
            items.push((inp.clone(), norm, sz));
        } else if inp.is_dir() {
            let root_prefix = if single_input {
                None
            } else {
                let name = inp
                    .file_name()
                    .and_then(|n| n.to_str())
                    .ok_or_else(|| MizarError::InvalidInput("无效目录名（非有效 UTF-8）".into()))?;
                Some(name.to_string())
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
                let rel_utf8 = rel
                    .to_str()
                    .ok_or_else(|| {
                        MizarError::InvalidInput(format!(
                            "路径包含非 UTF-8 字符：{}",
                            ent.path().display()
                        ))
                    })?;
                let rel_str = rel_utf8.replace('\\', "/");
                let combined = match &root_prefix {
                    Some(p) => format!("{p}/{rel_str}"),
                    None => rel_str,
                };
                let norm = normalize_archive_path(&combined).map_err(FormatError::from)?;
                if !seen_paths.insert(norm.clone()) {
                    return Err(MizarError::InvalidInput(format!(
                        "存在重复的归档文件路径：{norm}"
                    )));
                }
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
    let salt = mizar_crypto::generate_salt();
    let nonce = u64::from_le_bytes(salt[..8].try_into().unwrap());
    let mut tmp_os = output.as_os_str().to_os_string();
    tmp_os.push(format!(".mizar_tmp_{}_{:016x}", std::process::id(), nonce));
    let tmp_path = PathBuf::from(tmp_os);
    struct TempFileGuard(Option<PathBuf>);
    impl Drop for TempFileGuard {
        fn drop(&mut self) {
            if let Some(p) = self.0.take() {
                let _ = fs::remove_file(p);
            }
        }
    }
    let mut tmp_guard = TempFileGuard(Some(tmp_path.clone()));
    let phase_name = format!("压缩为传统 {}", fmt.display_name());

    match fmt {
        LegacyFormat::Zip => {
            zip::write_zip(
                &items,
                &tmp_path,
                total_raw,
                pw_opt,
                zip_encryption,
                &phase_name,
                progress,
            )?;
        }
        LegacyFormat::Tar => {
            tar::write_tar(&items, &tmp_path, total_raw, &phase_name, progress)?;
        }
        LegacyFormat::TarGz => {
            tar::write_targz(&items, &tmp_path, total_raw, &phase_name, progress)?;
        }
        LegacyFormat::SevenZ => {
            sevenz::write_7z(&items, &tmp_path, total_raw, pw_opt, &phase_name, progress)?;
        }
        LegacyFormat::Rar | LegacyFormat::TarXz | LegacyFormat::TarZst => {
            unreachable!("unsupported pack format rejected above")
        }
    }

    if output.exists() {
        crate::atomic_replace_file(&tmp_path, output)?;
    } else {
        crate::atomic_rename_new_file(&tmp_path, output)?;
    }
    tmp_guard.0 = None;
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
    pub compressed_size: Option<u64>,
    pub compressed_is_solid: bool,
    pub mtime: i64,
    pub mtime_local: Option<String>,
    pub crc32: Option<u32>,
    pub checksum_hex: Option<String>,
    pub checksum_algo: Option<&'static str>,
    pub comment: Option<String>,
    pub extra_info: Option<String>,
    pub is_text: bool,
    pub is_encrypted: bool,
}

#[derive(Debug, Clone)]
pub struct LegacyArchiveListing {
    pub entries: Vec<LegacyFileEntry>,
    pub archive_comment: Option<String>,
}

pub(super) fn hex_upper(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Converts a Gregorian civil date/time (UTC or naive wall-clock) into seconds since 1970-01-01.
pub(super) fn civil_datetime_to_unix(
    year: i64,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
) -> i64 {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return 0;
    }
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = month as i64;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + (day as i64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    days * 86400 + (hour as i64) * 3600 + (minute as i64) * 60 + (second as i64)
}

/// Detects whether a file path is a supported legacy archive or package container format
/// (`.zip`, `.apk`, `.jar`, `.ipa`, `.epub`, `.cbz`, `.xpi`, `.whl`, `.nupkg`, `.vsix`,
/// `.7z`, `.rar`, `.cbr`, `.tar`, `.tar.gz`/`.tgz`, `.tar.xz`/`.txz`, `.tar.zst`/`.tzst`).
pub fn detect_legacy_format(path: &Path) -> Option<LegacyFormat> {
    let lower = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_ascii_lowercase())?;
    if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        Some(LegacyFormat::TarGz)
    } else if lower.ends_with(".tar.xz") || lower.ends_with(".txz") {
        Some(LegacyFormat::TarXz)
    } else if lower.ends_with(".tar.zst") || lower.ends_with(".tzst") {
        Some(LegacyFormat::TarZst)
    } else if ZIP_CONTAINER_EXTENSIONS.iter().any(|ext| lower.ends_with(ext)) {
        Some(LegacyFormat::Zip)
    } else if lower.ends_with(".7z") {
        Some(LegacyFormat::SevenZ)
    } else if lower.ends_with(".rar") || lower.ends_with(".cbr") {
        Some(LegacyFormat::Rar)
    } else if lower.ends_with(".tar") {
        Some(LegacyFormat::Tar)
    } else {
        None
    }
}

/// Lists files inside a legacy archive with Zip-Slip path sanitization.
pub fn list_legacy(path: &Path, password: Option<&str>) -> Result<Vec<LegacyFileEntry>, MizarError> {
    Ok(list_legacy_with_meta(path, password)?.entries)
}

/// Lists files and archive-level metadata (such as archive comment) from a legacy archive.
pub fn list_legacy_with_meta(
    path: &Path,
    password: Option<&str>,
) -> Result<LegacyArchiveListing, MizarError> {
    let fmt = detect_legacy_format(path)
        .ok_or_else(|| MizarError::InvalidInput(format!("unsupported legacy format: {}", path.display())))?;
    let archive_size = fs::metadata(path)?.len();
    let scan_cap = effective_legacy_max_bytes(archive_size, &ExtractOptions::default());
    match fmt {
        LegacyFormat::Zip => zip::list_zip(path, password),
        LegacyFormat::Tar => Ok(LegacyArchiveListing {
            entries: tar::list_tar(File::open(path)?, None, scan_cap)?,
            archive_comment: None,
        }),
        LegacyFormat::TarGz => Ok(LegacyArchiveListing {
            entries: tar::list_tar(tar::open_targz_decoder(path)?, Some("GZIP Stream"), scan_cap)?,
            archive_comment: None,
        }),
        LegacyFormat::TarXz => Ok(LegacyArchiveListing {
            entries: tar::list_tar(tar::open_tarxz_decoder(path)?, Some("XZ Stream"), scan_cap)?,
            archive_comment: None,
        }),
        LegacyFormat::TarZst => Ok(LegacyArchiveListing {
            entries: tar::list_tar(tar::open_tarzst_decoder(path)?, Some("Zstd Stream"), scan_cap)?,
            archive_comment: None,
        }),
        LegacyFormat::SevenZ => Ok(LegacyArchiveListing {
            entries: sevenz::list_7z(path, password)?,
            archive_comment: None,
        }),
        LegacyFormat::Rar => rar::list_rar(path, password),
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
    let archive_size = fs::metadata(path)?.len();
    let scan_cap = effective_legacy_max_bytes(archive_size, &ExtractOptions::default());
    match fmt {
        LegacyFormat::Zip => zip::read_zip_file_bounded(path, &target, password, max_bytes, allow_truncate),
        LegacyFormat::Tar => tar::read_tar_file(File::open(path)?, &target, max_bytes, allow_truncate, scan_cap),
        LegacyFormat::TarGz => tar::read_tar_file(tar::open_targz_decoder(path)?, &target, max_bytes, allow_truncate, scan_cap),
        LegacyFormat::TarXz => tar::read_tar_file(tar::open_tarxz_decoder(path)?, &target, max_bytes, allow_truncate, scan_cap),
        LegacyFormat::TarZst => tar::read_tar_file(tar::open_tarzst_decoder(path)?, &target, max_bytes, allow_truncate, scan_cap),
        LegacyFormat::SevenZ => sevenz::read_7z_file_bounded(path, &target, password, max_bytes, allow_truncate),
        LegacyFormat::Rar => rar::read_rar_file_bounded(path, &target, password, max_bytes, allow_truncate),
    }
}


pub(super) fn matches_selected_filter(norm: &str, filter: Option<&[String]>) -> bool {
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
            zip::extract_zip(
                path,
                dest_dir,
                selected_filter,
                archive_file_size,
                effective_cap,
                opts,
                password,
                &rollback,
                &check_budget,
                &mut files_extracted,
                &mut bytes_extracted,
                progress,
            )?;
        }
        LegacyFormat::Tar => {
            let reader = File::open(path)?;
            rollback.create_dir_all(dest_dir)?;
            tar::extract_tar(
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
            let reader = tar::open_targz_decoder(path)?;
            rollback.create_dir_all(dest_dir)?;
            tar::extract_tar(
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
        LegacyFormat::TarXz => {
            let reader = tar::open_tarxz_decoder(path)?;
            rollback.create_dir_all(dest_dir)?;
            tar::extract_tar(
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
        LegacyFormat::TarZst => {
            let reader = tar::open_tarzst_decoder(path)?;
            rollback.create_dir_all(dest_dir)?;
            tar::extract_tar(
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
            sevenz::extract_7z(
                path,
                dest_dir,
                selected_filter,
                effective_cap,
                opts,
                password,
                &rollback,
                &check_budget,
                &mut files_extracted,
                &mut bytes_extracted,
                progress,
            )?;
        }
        LegacyFormat::Rar => {
            rar::extract_rar(
                path,
                dest_dir,
                selected_filter,
                archive_file_size,
                effective_cap,
                opts,
                password,
                &rollback,
                &check_budget,
                &mut files_extracted,
                &mut bytes_extracted,
                progress,
            )?;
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


/// Quickly inspects a legacy archive (`.zip` / `.7z` / `.rar` / `.tar` / `.tar.gz`) to report
/// whether its headers or any file entry is password-encrypted.
pub fn is_legacy_archive_encrypted(path: &Path) -> bool {
    let Some(fmt) = detect_legacy_format(path) else {
        return false;
    };
    match fmt {
        LegacyFormat::Zip => zip::is_zip_encrypted(path),
        LegacyFormat::SevenZ => sevenz::is_7z_encrypted(path),
        LegacyFormat::Rar => rar::is_rar_encrypted(path),
        LegacyFormat::Tar | LegacyFormat::TarGz | LegacyFormat::TarXz | LegacyFormat::TarZst => false,
    }
}

pub(super) fn guess_text_by_ext(path: &str) -> bool {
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

