use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use mizar_chunk::is_incompressible_extension;
use mizar_format::path_safety::{
    normalize_archive_path, safe_join_extract_path, verify_no_symlink_escape,
};

use crate::{ExtractOptions, ExtractRollbackGuard, MizarError, ProgressCallback, ProgressEvent};

use super::{
    guess_text_by_ext, matches_selected_filter, read_bounded_vec, sniff_file_signature,
    LegacyFileEntry,
};

pub(super) fn write_7z(
    items: &[(PathBuf, String, u64)],
    tmp_path: &Path,
    total_raw: u64,
    pw_opt: Option<&str>,
    phase_name: &str,
    progress: Option<ProgressCallback<'_>>,
) -> Result<(), MizarError> {
    let file_count = items.len();
    let mut done_bytes = 0u64;
    if let Some(pw) = pw_opt {
        let f = File::create(tmp_path)?;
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
                    phase: phase_name.to_string(),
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
            items,
            tmp_path,
            total_raw,
            phase_name,
            progress,
        )?;
    }
    Ok(())
}

pub(super) fn is_7z_encrypted(path: &Path) -> bool {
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

pub(super) fn list_7z(path: &Path, password: Option<&str>) -> Result<Vec<LegacyFileEntry>, MizarError> {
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

pub(super) fn map_7z_err(path: &Path, e: sevenz_rust::Error, has_password: bool) -> MizarError {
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


pub(super) fn read_7z_file_bounded(
    path: &Path,
    target: &str,
    password: Option<&str>,
    max_bytes: u64,
    allow_truncate: bool,
) -> Result<(Vec<u8>, u64), MizarError> {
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
    found.ok_or_else(|| MizarError::FileNotFound(target.to_string()))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn extract_7z(
    path: &Path,
    dest_dir: &Path,
    selected_filter: Option<&[String]>,
    effective_cap: u64,
    opts: &ExtractOptions,
    password: Option<&str>,
    rollback: &ExtractRollbackGuard,
    check_budget: &dyn Fn(u64) -> Result<(), MizarError>,
    files_extracted: &mut usize,
    bytes_extracted: &mut u64,
    progress: Option<ProgressCallback<'_>>,
) -> Result<(), MizarError> {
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
        let rem = effective_cap.saturating_sub(*bytes_extracted);
        let mut out_f = File::create(&out_path)?;
        let mut limited = reader.take(rem.saturating_add(1));
        let copied = io::copy(&mut limited, &mut out_f)?;
        drop(out_f);
        *bytes_extracted = bytes_extracted.saturating_add(copied);
        if let Err(e) = check_budget(*bytes_extracted) {
            fatal_err = Some(e);
            return Ok(false);
        }
        *files_extracted += 1;
        if let Some(cb) = progress {
            let frac = if total_raw > 0 {
                (*bytes_extracted as f32 / total_raw as f32).min(1.0)
            } else {
                0.5
            };
            cb(ProgressEvent {
                phase: "Extracting 7z".to_string(),
                fraction: frac,
                done_bytes: *bytes_extracted,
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
    Ok(())
}
