use std::fs::File;
use std::io::{self, BufWriter, Read};
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression as GzCompression;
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
    check_legacy_ratio, effective_legacy_max_bytes, guess_text_by_ext, map_stream_io_err,
    matches_selected_filter, read_bounded_vec, sniff_file_signature, LegacyFileEntry,
};

pub(super) fn open_targz_decoder(path: &Path) -> Result<GzDecoder<File>, MizarError> {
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
                phase: phase_name.to_string(),
                fraction: frac,
                done_bytes,
                total_bytes: total_raw,
                detail: arc_path.clone(),
            });
        }
    }
    let gz = tb.into_inner()?;
    gz.finish()?;
    Ok(())
}

pub(super) fn list_tar<R: Read>(reader: R) -> Result<Vec<LegacyFileEntry>, MizarError> {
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

pub(super) fn read_tar_file<R: Read>(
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


pub(super) fn collect_tar_virtual<R: Read>(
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

