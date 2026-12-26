use std::collections::HashSet;
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression as GzCompression;
use liblzma::bufread::XzDecoder;
use mizar_chunk::is_incompressible_extension;
use mizar_format::path_safety::{
    normalize_archive_path, safe_join_extract_path, verify_no_symlink_escape,
};
use mizar_format::FormatError;

use crate::{
    ExtractOptions, ExtractRollbackGuard, MizarError, ProgressCallback, ProgressEvent,
    VirtualInputFile,
};

use super::{
    check_extract_path_collision, check_legacy_ratio, effective_legacy_max_bytes,
    guess_text_by_ext, map_stream_io_err, matches_selected_filter, read_bounded_vec,
    sniff_file_signature, CountingLimitReader, LegacyFileEntry, SafeExtractFile,
};

/// Maximum RAM allowed for a single XZ stream decoder (128 MiB, matching Mizar's own LZMA2 decoder).
const MAX_XZ_DECODER_MEM: u64 = 128 * 1024 * 1024;

fn map_tar_err(ctx: &str, e: io::Error) -> MizarError {
    let msg = e.to_string();
    if msg.contains("exceeded safety limit") {
        return MizarError::ZipBombDetected(msg);
    }
    if e.kind() == io::ErrorKind::Other {
        return MizarError::InvalidArchive(format!("{ctx}: {msg}"));
    }
    map_stream_io_err(ctx, e)
}

/// Strips harmless leading `./` prefix commonly emitted by `tar -czf archive.tar.gz .` while
/// strictly preserving absolute-path and `..` rejection inside `normalize_archive_path`.
fn normalize_tar_path(raw: &str) -> Result<String, mizar_format::path_safety::PathSafetyError> {
    if raw.starts_with('/') || raw.starts_with('\\') {
        return normalize_archive_path(raw);
    }
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return normalize_archive_path(raw);
    }
    let mut s = raw;
    while let Some(rest) = s.strip_prefix("./").or_else(|| s.strip_prefix(".\\")) {
        s = rest;
    }
    normalize_archive_path(s)
}

fn is_tar_regular_file(et: tar::EntryType) -> bool {
    et.is_file() || et.is_contiguous() || et.is_gnu_sparse()
}

pub(super) fn open_targz_decoder(path: &Path) -> Result<MultiGzDecoder<File>, MizarError> {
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
    Ok(MultiGzDecoder::new(File::open(path)?))
}

pub(super) fn open_tarxz_decoder(path: &Path) -> Result<XzDecoder<BufReader<File>>, MizarError> {
    let sig = sniff_file_signature(path);
    if sig != Some("XZ (.xz)") {
        let hint = match sig {
            Some(actual) => format!("file header is {actual}, not XZ (.tar.xz)"),
            None => "missing XZ header (file may be corrupted or not a .tar.xz archive)".into(),
        };
        return Err(MizarError::InvalidArchive(format!(
            "TAR.XZ parse failed: {hint}"
        )));
    }
    let stream = liblzma::stream::Stream::new_stream_decoder(
        MAX_XZ_DECODER_MEM,
        liblzma::stream::CONCATENATED,
    )
    .map_err(|e| MizarError::InvalidArchive(format!("TAR.XZ decoder init failed: {e}")))?;
    Ok(XzDecoder::new_stream(BufReader::new(File::open(path)?), stream))
}

pub(super) fn open_tarzst_decoder(
    path: &Path,
) -> Result<zstd::stream::read::Decoder<'static, BufReader<File>>, MizarError> {
    let sig = sniff_file_signature(path);
    if sig != Some("Zstandard (.zst)") {
        let hint = match sig {
            Some(actual) => format!("file header is {actual}, not Zstandard (.tar.zst)"),
            None => "missing Zstd header (file may be corrupted or not a .tar.zst archive)".into(),
        };
        return Err(MizarError::InvalidArchive(format!(
            "TAR.ZST parse failed: {hint}"
        )));
    }
    zstd::stream::read::Decoder::new(File::open(path)?)
        .map_err(|e| map_stream_io_err("TAR.ZST init failed", e))
}



pub(super) fn write_tar(
    items: &[(PathBuf, String, u64)],
    tmp_path: &Path,
    total_raw: u64,
    phase_name: &str,
    progress: Option<ProgressCallback<'_>>,
) -> Result<(), MizarError> {
    let file_count = items.len();
    let mut done_bytes = 0u64;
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
                phase: phase_name.to_string(),
                fraction: frac,
                done_bytes,
                total_bytes: total_raw,
                detail: arc_path.clone(),
            });
        }
    }
    tb.finish()?;
    let mut writer = tb.into_inner()?;
    writer.flush()?;
    Ok(())
}

pub(super) fn write_targz(
    items: &[(PathBuf, String, u64)],
    tmp_path: &Path,
    total_raw: u64,
    phase_name: &str,
    progress: Option<ProgressCallback<'_>>,
) -> Result<(), MizarError> {
    let file_count = items.len();
    let mut done_bytes = 0u64;
    let f = BufWriter::with_capacity(2 * 1024 * 1024, File::create(tmp_path)?);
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
                phase: phase_name.to_string(),
                fraction: frac,
                done_bytes,
                total_bytes: total_raw,
                detail: arc_path.clone(),
            });
        }
    }
    let gz = tb.into_inner()?;
    let mut writer = gz.finish()?;
    writer.flush()?;
    Ok(())
}

pub(super) fn list_tar<R: Read>(
    reader: R,
    stream_label: Option<&'static str>,
    scan_cap: u64,
) -> Result<Vec<LegacyFileEntry>, MizarError> {
    let is_stream = stream_label.is_some();
    let bounded = CountingLimitReader::new(reader, scan_cap.saturating_add(16 * 1024 * 1024));
    let mut ar = tar::Archive::new(bounded);
    let mut entries = Vec::new();
    for entry_res in ar.entries().map_err(|e| map_tar_err("TAR parse failed", e))? {
        let entry = entry_res.map_err(|e| map_tar_err("TAR parse failed", e))?;
        if !is_tar_regular_file(entry.header().entry_type()) {
            continue;
        }
        let path_str = entry
            .path()
            .map_err(|e| map_tar_err("TAR entry path error", e))?
            .to_string_lossy()
            .into_owned();
        if let Ok(norm) = normalize_tar_path(&path_str) {
            let size = entry.size();
            let mtime = entry.header().mtime().unwrap_or(0) as i64;
            let is_text = !is_incompressible_extension(&norm) && guess_text_by_ext(&norm);
            let mut extra_parts = vec![stream_label.unwrap_or("TAR").to_string()];
            if let Ok(mode) = entry.header().mode() {
                let perm = mode & 0o7777;
                if perm != 0 {
                    extra_parts.push(format!("{perm:04o}"));
                }
            }
            if let Ok(Some(uname)) = entry.header().username() {
                if !uname.is_empty() {
                    let gname = entry.header().groupname().ok().flatten().unwrap_or("");
                    if !gname.is_empty() {
                        extra_parts.push(format!("{uname}:{gname}"));
                    } else {
                        extra_parts.push(uname.to_string());
                    }
                }
            }
            entries.push(LegacyFileEntry {
                path: norm,
                size,
                compressed_size: if is_stream { None } else { Some(size) },
                compressed_is_solid: is_stream,
                mtime,
                mtime_local: None,
                crc32: None,
                checksum_hex: None,
                checksum_algo: None,
                comment: None,
                extra_info: Some(extra_parts.join(" · ")),
                is_text,
                is_encrypted: false,
            });
        }
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(entries)
}

pub(super) fn read_tar_file<R: Read>(
    reader: R,
    target: &str,
    max_bytes: u64,
    allow_truncate: bool,
    scan_cap: u64,
) -> Result<(Vec<u8>, u64), MizarError> {
    let bounded = CountingLimitReader::new(reader, scan_cap.saturating_add(16 * 1024 * 1024));
    let mut ar = tar::Archive::new(bounded);
    for entry_res in ar.entries().map_err(|e| map_tar_err("TAR parse failed", e))? {
        let mut entry = entry_res.map_err(|e| map_tar_err("TAR parse failed", e))?;
        if !is_tar_regular_file(entry.header().entry_type()) {
            continue;
        }
        let path_str = entry
            .path()
            .map_err(|e| map_tar_err("TAR entry path error", e))?
            .to_string_lossy()
            .into_owned();
        if let Ok(norm) = normalize_tar_path(&path_str) {
            if norm == target {
                let declared = entry.size();
                let buf = if allow_truncate {
                    let mut out =
                        Vec::with_capacity(declared.min(max_bytes).min(1024 * 1024) as usize);
                    (&mut entry)
                        .take(max_bytes)
                        .read_to_end(&mut out)
                        .map_err(|e| map_tar_err("TAR stream error", e))?;
                    out
                } else {
                    match read_bounded_vec(
                        &mut entry,
                        max_bytes,
                        declared.min(64 * 1024 * 1024) as usize,
                        "legacy tar entry",
                    ) {
                        Ok(b) => b,
                        Err(MizarError::Io(io_e)) => return Err(map_tar_err("TAR stream error", io_e)),
                        Err(e) => return Err(e),
                    }
                };
                let total = declared.max(buf.len() as u64);
                return Ok((buf, total));
            }
        }
    }
    Err(MizarError::FileNotFound(target.to_string()))
}

pub(super) fn extract_tar<R: Read>(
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
    // Cap total decompressed stream bytes (including skipped non-file / filtered / PAX entries!)
    let stream_cap = effective_cap.saturating_add(16 * 1024 * 1024);
    let mut ar = tar::Archive::new(CountingLimitReader::new(reader, stream_cap));
    let mut seen_paths = HashSet::new();
    for entry_res in ar.entries().map_err(|e| map_tar_err("TAR parse failed", e))? {
        let mut entry = entry_res.map_err(|e| map_tar_err("TAR parse failed", e))?;
        if !is_tar_regular_file(entry.header().entry_type()) {
            continue;
        }
        let path_str = entry
            .path()
            .map_err(|e| map_tar_err("TAR entry path error", e))?
            .to_string_lossy()
            .into_owned();
        let norm = normalize_tar_path(&path_str).map_err(FormatError::from)?;
        if !matches_selected_filter(&norm, selected_filter) {
            continue;
        }
        check_extract_path_collision(&mut seen_paths, &norm)?;
        let out_path = safe_join_extract_path(dest_dir, &norm).map_err(FormatError::from)?;
        verify_no_symlink_escape(dest_dir, &out_path).map_err(FormatError::from)?;
        if let Some(p) = out_path.parent() {
            rollback.create_dir_all(p)?;
        }
        let mut safe_f = SafeExtractFile::open(&out_path, opts.overwrite, rollback)?;
        let rem = effective_cap.saturating_sub(*bytes_extracted);
        let mut limited = (&mut entry).take(rem.saturating_add(1));
        let copied = match io::copy(&mut limited, safe_f.writer()) {
            Ok(n) => n,
            Err(e) => {
                drop(safe_f);
                return Err(map_tar_err("TAR stream error", e));
            }
        };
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
        safe_f.commit()?;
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


pub(super) fn collect_tar_virtual<R: Read>(
    reader: R,
    out: &mut Vec<VirtualInputFile>,
    read_total: &mut u64,
    ram_limit: u64,
    archive_file_size: u64,
    guard_opts: &ExtractOptions,
    progress: Option<ProgressCallback<'_>>,
) -> Result<bool, MizarError> {
    let stream_cap = effective_legacy_max_bytes(archive_file_size, guard_opts)
        .min(ram_limit.saturating_add(64 * 1024 * 1024));
    let mut ar = tar::Archive::new(CountingLimitReader::new(reader, stream_cap));
    for entry_res in ar.entries().map_err(|e| map_tar_err("TAR parse failed", e))? {
        let mut entry = entry_res.map_err(|e| map_tar_err("TAR parse failed", e))?;
        if !is_tar_regular_file(entry.header().entry_type()) {
            continue;
        }
        let path_str = entry
            .path()
            .map_err(|e| map_tar_err("TAR entry path error", e))?
            .to_string_lossy()
            .into_owned();
        let norm = normalize_tar_path(&path_str).map_err(FormatError::from)?;
        let mtime = entry.header().mtime().unwrap_or(0) as i64;
        let rem = ram_limit.saturating_sub(*read_total);
        let hint = entry.size().min(64 * 1024 * 1024) as usize;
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
            Err(MizarError::Io(io_e)) => return Err(map_tar_err("TAR stream error", io_e)),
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

