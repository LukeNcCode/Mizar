use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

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

pub(super) fn is_rar_encrypted(path: &Path) -> bool {
    match open_rar_archive(path, None) {
        Ok(rar) => rar.entries().any(|e| e.is_encrypted),
        Err(MizarError::PasswordRequired)
        | Err(MizarError::Crypto(mizar_crypto::CryptoError::DecryptionFailed)) => true,
        Err(_) => false,
    }
}

pub(super) fn open_rar_archive(path: &Path, password: Option<&str>) -> Result<unrar_rs::RarArchive, MizarError> {
    let f = File::open(path)?;
    let res = match password.filter(|s| !s.is_empty()) {
        Some(pw) => unrar_rs::RarArchive::open_with_password(f, pw),
        None => unrar_rs::RarArchive::open(f),
    };
    res.map_err(|e| map_rar_err(path, e))
}

pub(super) fn map_rar_err(path: &Path, e: unrar_rs::RarError) -> MizarError {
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

pub(super) fn map_rar_io_err(path: &Path, e: io::Error) -> MizarError {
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

pub(super) fn check_rar_declared_bomb(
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

pub(super) fn list_rar(path: &Path, password: Option<&str>) -> Result<Vec<LegacyFileEntry>, MizarError> {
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

pub(super) fn read_rar_file_bounded(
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



#[allow(clippy::too_many_arguments)]
pub(super) fn extract_rar(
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
        let rem = effective_cap.saturating_sub(*bytes_extracted);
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
                phase: "Extracting RAR".to_string(),
                fraction: frac,
                done_bytes: *bytes_extracted,
                total_bytes: total_raw,
                detail: norm,
            });
        }
    }
    Ok(())
}
