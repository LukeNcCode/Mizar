use std::fs::File;
use std::io::{self, BufWriter, Read};
use std::path::{Path, PathBuf};

use mizar_chunk::is_incompressible_extension;
use mizar_format::path_safety::{
    normalize_archive_path, safe_join_extract_path, verify_no_symlink_escape,
};
use mizar_format::FormatError;

use crate::{ExtractOptions, ExtractRollbackGuard, MizarError, ProgressCallback, ProgressEvent};

use super::{
    check_legacy_ratio, guess_text_by_ext, map_stream_io_err, matches_selected_filter,
    read_bounded_vec, sniff_file_signature, LegacyFileEntry,
};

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

pub(super) fn map_zip_entry_error(err: zip::result::ZipError) -> MizarError {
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

pub(super) fn map_zip_stream_io_err(e: io::Error) -> MizarError {
    let low = e.to_string().to_ascii_lowercase();
    if low.contains("invalid authentication code")
        || low.contains("invalid password")
        || low.contains("wrong password")
    {
        return MizarError::Crypto(mizar_crypto::CryptoError::DecryptionFailed);
    }
    map_stream_io_err("ZIP stream error", e)
}

pub(super) fn open_zip_entry<'a>(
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

pub(super) fn open_zip_archive(path: &Path) -> Result<zip::ZipArchive<File>, MizarError> {
    let file = File::open(path)?;
    zip::ZipArchive::new(file).map_err(|e| map_zip_open_error(path, e))
}


pub(super) fn check_zip_declared_bomb(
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


pub(super) fn write_zip(
    items: &[(PathBuf, String, u64)],
    tmp_path: &Path,
    total_raw: u64,
    pw_opt: Option<&str>,
    phase_name: &str,
    progress: Option<ProgressCallback<'_>>,
) -> Result<(), MizarError> {
    let file_count = items.len();
    let mut done_bytes = 0u64;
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
                phase: phase_name.to_string(),
                fraction: frac,
                done_bytes,
                total_bytes: total_raw,
                detail: arc_path.clone(),
            });
        }
    }
    zw.finish()
        .map_err(|e| MizarError::InvalidInput(format!("zip finish error: {e}")))?;
    Ok(())
}

pub(super) fn is_zip_encrypted(path: &Path) -> bool {
    let Ok(mut zip) = open_zip_archive(path) else {
        return false;
    };
    (0..zip.len()).any(|i| {
        zip.by_index_raw(i)
            .map(|e| !e.is_dir() && e.encrypted())
            .unwrap_or(false)
    })
}

pub(super) fn list_zip(path: &Path, password: Option<&str>) -> Result<Vec<LegacyFileEntry>, MizarError> {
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



pub(super) fn read_zip_file_bounded(
    path: &Path,
    target: &str,
    password: Option<&str>,
    max_bytes: u64,
    allow_truncate: bool,
) -> Result<(Vec<u8>, u64), MizarError> {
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
    Err(MizarError::FileNotFound(target.to_string()))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn extract_zip(
    path: &Path,
    dest_dir: &Path,
    selected_filter: Option<&[String]>,
    archive_file_size: u64,
    effective_cap: u64,
    opts: &ExtractOptions,
    password: Option<&str>,
    rollback: &ExtractRollbackGuard,
    check_budget: &dyn Fn(u64) -> Result<(), MizarError>,
    files_extracted: &mut usize,
    bytes_extracted: &mut u64,
    progress: Option<ProgressCallback<'_>>,
) -> Result<(), MizarError> {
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
        let rem = effective_cap.saturating_sub(*bytes_extracted);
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
        *bytes_extracted = bytes_extracted.saturating_add(copied);
        check_budget(*bytes_extracted)?;
        *files_extracted += 1;
        if let Some(cb) = progress {
            let frac = if total_raw > 0 {
                (*bytes_extracted as f32 / total_raw as f32).min(1.0)
            } else {
                (i + 1) as f32 / total_entries.max(1) as f32
            };
            cb(ProgressEvent {
                phase: "Extracting ZIP".to_string(),
                fraction: frac,
                done_bytes: *bytes_extracted,
                total_bytes: total_raw,
                detail: norm,
            });
        }
    }
    Ok(())
}
