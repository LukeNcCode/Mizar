use std::fs::{self, File};
use std::io::{self, Read};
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

use crate::{
    pack_virtual_entries_with_progress, ExtractOptions, ExtractStats, MizarError, PackOptions,
    PackStats, ProgressCallback, ProgressEvent, VirtualInputFile,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyFormat {
    Zip,
    Tar,
    TarGz,
    SevenZ,
}

impl LegacyFormat {
    pub fn display_name(self) -> &'static str {
        match self {
            Self::Zip => "ZIP",
            Self::Tar => "TAR",
            Self::TarGz => "TAR.GZ",
            Self::SevenZ => "7-Zip",
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Self::Zip => "zip",
            Self::Tar => "tar",
            Self::TarGz => "tar.gz",
            Self::SevenZ => "7z",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "zip" => Some(Self::Zip),
            "7z" | "7zip" | "sevenz" => Some(Self::SevenZ),
            "tar" => Some(Self::Tar),
            "targz" | "tar.gz" | "tgz" => Some(Self::TarGz),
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
    if inputs.is_empty() {
        return Err(MizarError::InvalidInput("未选择任何待压缩的文件或文件夹".into()));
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
                let f = File::create(&tmp_path)?;
                let mut zw = zip::ZipWriter::new(f);
                for (idx, (disk_path, arc_path, sz)) in items.iter().enumerate() {
                    let method = if is_incompressible_extension(arc_path) {
                        zip::CompressionMethod::Stored
                    } else {
                        zip::CompressionMethod::Deflated
                    };
                    let opts = zip::write::SimpleFileOptions::default()
                        .compression_method(method)
                        .large_file(*sz >= 3_800_000_000);
                    zw.start_file(arc_path, opts)
                        .map_err(|e| MizarError::InvalidInput(format!("zip write error: {e}")))?;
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
                let f = File::create(&tmp_path)?;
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
                let f = File::create(&tmp_path)?;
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
                let f = File::create(&tmp_path)?;
                let mut szw = sevenz_rust::SevenZWriter::new(f).map_err(map_7z_err)?;
                for (idx, (disk_path, arc_path, sz)) in items.iter().enumerate() {
                    let entry = sevenz_rust::SevenZArchiveEntry::from_path(
                        disk_path,
                        arc_path.clone(),
                    );
                    let src_f = File::open(disk_path)?;
                    szw.push_archive_entry(entry, Some(src_f))
                        .map_err(map_7z_err)?;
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
                szw.finish()?;
            }
        }
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    if output.exists() {
        let _ = fs::remove_file(output);
    }
    fs::rename(&tmp_path, output)?;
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

/// Detects whether a file path is a supported legacy archive format (`.zip` / `.7z` / `.tar` / `.tar.gz` / `.tgz`).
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
    } else if lower.ends_with(".tar") {
        Some(LegacyFormat::Tar)
    } else {
        None
    }
}

/// Lists files inside a legacy `.zip` / `.7z` / `.tar` / `.tar.gz` archive with Zip-Slip path sanitization.
pub fn list_legacy(path: &Path, password: Option<&str>) -> Result<Vec<LegacyFileEntry>, MizarError> {
    let fmt = detect_legacy_format(path)
        .ok_or_else(|| MizarError::InvalidInput(format!("unsupported legacy format: {}", path.display())))?;
    match fmt {
        LegacyFormat::Zip => list_zip(path),
        LegacyFormat::Tar => list_tar(File::open(path)?),
        LegacyFormat::TarGz => list_tar(GzDecoder::new(File::open(path)?)),
        LegacyFormat::SevenZ => list_7z(path, password),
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
            let file = File::open(path)?;
            let mut zip = zip::ZipArchive::new(file)
                .map_err(|e| MizarError::InvalidInput(format!("invalid zip: {e}")))?;
            for i in 0..zip.len() {
                let mut entry = zip
                    .by_index(i)
                    .map_err(|e| MizarError::InvalidInput(format!("zip entry error: {e}")))?;
                if entry.is_dir() {
                    continue;
                }
                if let Ok(norm) = normalize_archive_path(entry.name()) {
                    if norm == target {
                        let declared = entry.size();
                        let buf = if allow_truncate {
                            let mut out = Vec::with_capacity(declared.min(max_bytes).min(1024 * 1024) as usize);
                            (&mut entry).take(max_bytes).read_to_end(&mut out)?;
                            out
                        } else {
                            read_bounded_vec(
                                &mut entry,
                                max_bytes,
                                declared.min(64 * 1024 * 1024) as usize,
                                "legacy zip entry",
                            )?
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
            read_tar_file(GzDecoder::new(File::open(path)?), &target, max_bytes, allow_truncate)
        }
        LegacyFormat::SevenZ => {
            let mut found: Option<(Vec<u8>, u64)> = None;
            let mut fatal: Option<MizarError> = None;
            let pw = password.unwrap_or("");
            let mut f = File::open(path)?;
            let len = f.metadata()?.len();
            let mut sz = sevenz_rust::SevenZReader::new(&mut f, len, pw.into())
                .map_err(map_7z_err)?;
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
            res.map_err(map_7z_err)?;
            found.ok_or(MizarError::FileNotFound(target))
        }
    }
}

/// Safely extracts a legacy `.zip` / `.7z` / `.tar` / `.tar.gz` archive with Mizar's Zip-Slip & Zip-Bomb guards!
pub fn extract_legacy_with_progress(
    path: &Path,
    dest_dir: &Path,
    opts: &ExtractOptions,
    password: Option<&str>,
    progress: Option<ProgressCallback<'_>>,
) -> Result<ExtractStats, MizarError> {
    let start = Instant::now();
    let fmt = detect_legacy_format(path)
        .ok_or_else(|| MizarError::InvalidInput(format!("unsupported legacy format: {}", path.display())))?;
    fs::create_dir_all(dest_dir)?;

    let archive_file_size = fs::metadata(path)?.len();
    let mut files_extracted = 0usize;
    let mut bytes_extracted = 0u64;

    let check_budget = |total: u64| -> Result<(), MizarError> {
        if total > opts.max_total_bytes {
            return Err(MizarError::ZipBombDetected(format!(
                "legacy archive extracted size {total} exceeds safety cap {}",
                opts.max_total_bytes
            )));
        }
        check_legacy_ratio(total, archive_file_size, opts)?;
        Ok(())
    };

    match fmt {
        LegacyFormat::Zip => {
            let file = File::open(path)?;
            let mut zip = zip::ZipArchive::new(file)
                .map_err(|e| MizarError::InvalidInput(format!("invalid zip: {e}")))?;
            let total_entries = zip.len();
            let mut total_raw = 0u64;
            for i in 0..total_entries {
                if let Ok(e) = zip.by_index_raw(i) {
                    total_raw = total_raw.checked_add(e.size()).ok_or_else(|| {
                        MizarError::ZipBombDetected("zip declared size overflow".into())
                    })?;
                }
            }
            check_budget(total_raw)?;

            for i in 0..total_entries {
                let mut entry = zip
                    .by_index(i)
                    .map_err(|e| MizarError::InvalidInput(format!("zip entry error: {e}")))?;
                if entry.is_dir() {
                    continue;
                }
                let norm = normalize_archive_path(entry.name()).map_err(FormatError::from)?;
                let out_path = safe_join_extract_path(dest_dir, &norm).map_err(FormatError::from)?;
                verify_no_symlink_escape(dest_dir, &out_path).map_err(FormatError::from)?;
                if !opts.overwrite && out_path.exists() {
                    return Err(MizarError::FileAlreadyExists(out_path.display().to_string()));
                }
                if let Some(p) = out_path.parent() {
                    fs::create_dir_all(p)?;
                }
                let rem = opts.max_total_bytes.saturating_sub(bytes_extracted);
                let mut out_f = File::create(&out_path)?;
                let mut limited = (&mut entry).take(rem.saturating_add(1));
                let copied = io::copy(&mut limited, &mut out_f)?;
                drop(out_f);
                bytes_extracted = bytes_extracted.saturating_add(copied);
                if let Err(e) = check_budget(bytes_extracted) {
                    let _ = fs::remove_file(&out_path);
                    return Err(e);
                }
                files_extracted += 1;
                if let Some(cb) = progress {
                    let frac = if total_raw > 0 {
                        (bytes_extracted as f32 / total_raw as f32).min(1.0)
                    } else {
                        (i + 1) as f32 / total_entries.max(1) as f32
                    };
                    cb(ProgressEvent {
                        phase: "安全解压 ZIP".to_string(),
                        fraction: frac,
                        done_bytes: bytes_extracted,
                        total_bytes: total_raw,
                        detail: norm,
                    });
                }
            }
        }
        LegacyFormat::Tar => {
            extract_tar(
                File::open(path)?,
                dest_dir,
                archive_file_size,
                opts,
                &mut files_extracted,
                &mut bytes_extracted,
                progress,
            )?;
        }
        LegacyFormat::TarGz => {
            extract_tar(
                GzDecoder::new(File::open(path)?),
                dest_dir,
                archive_file_size,
                opts,
                &mut files_extracted,
                &mut bytes_extracted,
                progress,
            )?;
        }
        LegacyFormat::SevenZ => {
            let pw = password.unwrap_or("");
            let mut f = File::open(path)?;
            let len = f.metadata()?.len();
            let mut sz = sevenz_rust::SevenZReader::new(&mut f, len, pw.into())
                .map_err(map_7z_err)?;
            let mut total_raw = 0u64;
            for e in &sz.archive().files {
                total_raw = total_raw.checked_add(e.size).ok_or_else(|| {
                    MizarError::ZipBombDetected("7z declared size overflow".into())
                })?;
            }
            check_budget(total_raw)?;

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
                    fs::create_dir_all(p)?;
                }
                let rem = opts.max_total_bytes.saturating_sub(bytes_extracted);
                let mut out_f = File::create(&out_path)?;
                let mut limited = reader.take(rem.saturating_add(1));
                let copied = io::copy(&mut limited, &mut out_f)?;
                drop(out_f);
                bytes_extracted = bytes_extracted.saturating_add(copied);
                if let Err(e) = check_budget(bytes_extracted) {
                    let _ = fs::remove_file(&out_path);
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
                        phase: "安全解压 7z".to_string(),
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
            res.map_err(map_7z_err)?;
        }
    }

    if let Some(cb) = progress {
        cb(ProgressEvent {
            phase: "解压完成".to_string(),
            fraction: 1.0,
            done_bytes: bytes_extracted,
            total_bytes: bytes_extracted,
            detail: "完成".to_string(),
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
    let max_convert_bytes: u64 = 16 * 1024 * 1024 * 1024; // 16 GiB Zip-Bomb guard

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

    match fmt {
        LegacyFormat::Zip => {
            let file = File::open(input)?;
            let mut zip = zip::ZipArchive::new(file)
                .map_err(|e| MizarError::InvalidInput(format!("invalid zip: {e}")))?;
            let total_entries = zip.len();
            let mut total_raw = 0u64;
            for i in 0..total_entries {
                if let Ok(e) = zip.by_index_raw(i) {
                    total_raw = total_raw.checked_add(e.size()).ok_or_else(|| {
                        MizarError::ZipBombDetected("zip declared size overflow".into())
                    })?;
                }
            }
            if total_raw > max_convert_bytes {
                return Err(MizarError::ZipBombDetected("zip exceeds conversion safety cap".into()));
            }
            for i in 0..total_entries {
                let mut entry = zip
                    .by_index(i)
                    .map_err(|e| MizarError::InvalidInput(format!("zip entry error: {e}")))?;
                if entry.is_dir() {
                    continue;
                }
                let norm = normalize_archive_path(entry.name()).map_err(FormatError::from)?;
                let rem = max_convert_bytes.saturating_sub(read_total);
                let hint = entry.size().min(64 * 1024 * 1024) as usize;
                let data = read_bounded_vec(&mut entry, rem, hint, "zip conversion entry")?;
                read_total = read_total.saturating_add(data.len() as u64);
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
            collect_tar_virtual(File::open(input)?, &mut virtual_files, &mut read_total, max_convert_bytes, progress)?;
        }
        LegacyFormat::TarGz => {
            collect_tar_virtual(
                GzDecoder::new(File::open(input)?),
                &mut virtual_files,
                &mut read_total,
                max_convert_bytes,
                progress,
            )?;
        }
        LegacyFormat::SevenZ => {
            let pw = input_password.unwrap_or("");
            let mut f = File::open(input)?;
            let len = f.metadata()?.len();
            let mut sz = sevenz_rust::SevenZReader::new(&mut f, len, pw.into())
                .map_err(map_7z_err)?;
            let mut total_raw = 0u64;
            for e in &sz.archive().files {
                total_raw = total_raw.checked_add(e.size).ok_or_else(|| {
                    MizarError::ZipBombDetected("7z declared size overflow".into())
                })?;
            }
            if total_raw > max_convert_bytes {
                return Err(MizarError::ZipBombDetected("7z exceeds conversion safety cap".into()));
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
                let rem = max_convert_bytes.saturating_sub(read_total);
                let hint = entry.size.min(64 * 1024 * 1024) as usize;
                let data = match read_bounded_vec(reader, rem, hint, "7z conversion entry") {
                    Ok(d) => d,
                    Err(e) => {
                        fatal = Some(e);
                        return Ok(false);
                    }
                };
                read_total = read_total.saturating_add(data.len() as u64);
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
            res.map_err(map_7z_err)?;
        }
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

fn list_zip(path: &Path) -> Result<Vec<LegacyFileEntry>, MizarError> {
    let file = File::open(path)?;
    let mut zip = zip::ZipArchive::new(file)
        .map_err(|e| MizarError::InvalidInput(format!("invalid zip: {e}")))?;
    let mut entries = Vec::with_capacity(zip.len());
    for i in 0..zip.len() {
        let entry = zip
            .by_index_raw(i)
            .map_err(|e| MizarError::InvalidInput(format!("zip entry error: {e}")))?;
        if entry.is_dir() {
            continue;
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
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(entries)
}

fn list_tar<R: Read>(reader: R) -> Result<Vec<LegacyFileEntry>, MizarError> {
    let mut ar = tar::Archive::new(reader);
    let mut entries = Vec::new();
    for entry_res in ar.entries()? {
        let entry = entry_res?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path_str = entry.path()?.to_string_lossy().into_owned();
        if let Ok(norm) = normalize_archive_path(&path_str) {
            let size = entry.header().size()?;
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
    archive_file_size: u64,
    opts: &ExtractOptions,
    files_extracted: &mut usize,
    bytes_extracted: &mut u64,
    progress: Option<ProgressCallback<'_>>,
) -> Result<(), MizarError> {
    let mut ar = tar::Archive::new(reader);
    for entry_res in ar.entries()? {
        let mut entry = entry_res?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path_str = entry.path()?.to_string_lossy().into_owned();
        let norm = normalize_archive_path(&path_str).map_err(FormatError::from)?;
        let out_path = safe_join_extract_path(dest_dir, &norm).map_err(FormatError::from)?;
        verify_no_symlink_escape(dest_dir, &out_path).map_err(FormatError::from)?;
        if !opts.overwrite && out_path.exists() {
            return Err(MizarError::FileAlreadyExists(out_path.display().to_string()));
        }
        if let Some(p) = out_path.parent() {
            fs::create_dir_all(p)?;
        }
        let rem = opts.max_total_bytes.saturating_sub(*bytes_extracted);
        let mut out_f = File::create(&out_path)?;
        let mut limited = (&mut entry).take(rem.saturating_add(1));
        let copied = io::copy(&mut limited, &mut out_f)?;
        drop(out_f);
        *bytes_extracted = bytes_extracted.saturating_add(copied);
        if *bytes_extracted > opts.max_total_bytes {
            let _ = fs::remove_file(&out_path);
            return Err(MizarError::ZipBombDetected("tar extracted size exceeded cap".into()));
        }
        if let Err(e) = check_legacy_ratio(*bytes_extracted, archive_file_size, opts) {
            let _ = fs::remove_file(&out_path);
            return Err(e);
        }
        *files_extracted += 1;
        if let Some(cb) = progress {
            cb(ProgressEvent {
                phase: "安全解压 TAR".to_string(),
                fraction: 0.5,
                done_bytes: *bytes_extracted,
                total_bytes: *bytes_extracted,
                detail: norm,
            });
        }
    }
    Ok(())
}

fn collect_tar_virtual<R: Read>(
    reader: R,
    out: &mut Vec<VirtualInputFile>,
    read_total: &mut u64,
    max_bytes: u64,
    progress: Option<ProgressCallback<'_>>,
) -> Result<(), MizarError> {
    let mut ar = tar::Archive::new(reader);
    for entry_res in ar.entries()? {
        let mut entry = entry_res?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path_str = entry.path()?.to_string_lossy().into_owned();
        let norm = normalize_archive_path(&path_str).map_err(FormatError::from)?;
        let mtime = entry.header().mtime().unwrap_or(0) as i64;
        let rem = max_bytes.saturating_sub(*read_total);
        let hint = entry.header().size().unwrap_or(0).min(64 * 1024 * 1024) as usize;
        let data = read_bounded_vec(&mut entry, rem, hint, "tar conversion entry")?;
        *read_total = read_total.saturating_add(data.len() as u64);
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
    Ok(())
}

fn list_7z(path: &Path, password: Option<&str>) -> Result<Vec<LegacyFileEntry>, MizarError> {
    let pw = password.unwrap_or("");
    let mut f = File::open(path)?;
    let len = f.metadata()?.len();
    let sz = sevenz_rust::SevenZReader::new(&mut f, len, pw.into()).map_err(map_7z_err)?;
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

fn map_7z_err(e: sevenz_rust::Error) -> MizarError {
    let msg = e.to_string();
    if msg.to_ascii_lowercase().contains("password") {
        MizarError::PasswordRequired
    } else {
        MizarError::InvalidInput(format!("7z error: {msg}"))
    }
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
}
