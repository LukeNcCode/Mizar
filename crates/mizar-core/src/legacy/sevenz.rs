use std::collections::HashSet;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use mizar_chunk::is_incompressible_extension;
use mizar_format::path_safety::{
    normalize_archive_path, safe_join_extract_path, verify_no_symlink_escape,
};

use crate::{ExtractOptions, ExtractRollbackGuard, MizarError, ProgressCallback, ProgressEvent};

use super::{
    check_extract_path_collision, effective_legacy_max_bytes, guess_text_by_ext,
    matches_selected_filter, read_bounded_vec, sniff_file_signature, LegacyFileEntry,
    SafeExtractFile,
};

/// Sentinel error string used to break out of `sevenz_rust::SevenZReader::for_each_entries`
/// across ALL folders (since `sevenz-rust 0.6.1` ignores `Ok(false)` between folders).
pub(super) const SEVENZ_ABORT_SENTINEL: &str = "__mizar_7z_abort__";
const MAX_7Z_NEXT_HEADER_BYTES: u64 = 64 * 1024 * 1024;

/// Validates the 32-byte 7z start header before passing the file to `sevenz_rust::SevenZReader::new`,
/// blocking crafted `next_header_size` values that would otherwise trigger unbounded `vec![0; size]` OOM.
pub(super) fn preflight_validate_7z(path: &Path) -> Result<u64, MizarError> {
    let mut f = File::open(path)?;
    let file_len = f.metadata()?.len();
    if file_len == 0 {
        return Err(MizarError::InvalidArchive(
            "7z parse failed: file is empty (0 bytes)".into(),
        ));
    }
    if file_len < 32 {
        return Err(MizarError::InvalidArchive(
            "7z parse failed: file is truncated (< 32-byte header)".into(),
        ));
    }
    let mut hdr = [0u8; 32];
    f.read_exact(&mut hdr)?;
    if hdr[0..6] != [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C] {
        let sig = sniff_file_signature(path);
        return match sig {
            Some(actual) => Err(MizarError::InvalidArchive(format!(
                "7z parse failed: file header is {actual}, not 7-Zip"
            ))),
            None => Err(MizarError::InvalidArchive(
                "7z parse failed: invalid 7-Zip signature".into(),
            )),
        };
    }
    let stored_crc = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
    let actual_crc = crc32fast::hash(&hdr[12..32]);
    if stored_crc != actual_crc {
        return Err(MizarError::InvalidArchive(
            "7z parse failed: start header CRC mismatch".into(),
        ));
    }
    let next_offset = u64::from_le_bytes(hdr[12..20].try_into().unwrap());
    let next_size = u64::from_le_bytes(hdr[20..28].try_into().unwrap());
    if next_size > MAX_7Z_NEXT_HEADER_BYTES {
        return Err(MizarError::ZipBombDetected(format!(
            "7z header size {next_size} exceeds safety cap {MAX_7Z_NEXT_HEADER_BYTES}"
        )));
    }
    let end = 32u64
        .checked_add(next_offset)
        .and_then(|v| v.checked_add(next_size))
        .ok_or_else(|| MizarError::InvalidArchive("7z header offset overflow".into()))?;
    if end > file_len {
        return Err(MizarError::InvalidArchive(
            "7z parse failed: header extends past end of file (truncated or malformed)".into(),
        ));
    }
    Ok(file_len)
}

pub(super) fn write_7z(
    items: &[(PathBuf, String, u64)],
    tmp_path: &Path,
    total_raw: u64,
    pw_opt: Option<&str>,
    phase_name: &str,
    progress: Option<ProgressCallback<'_>>,
) -> Result<(), MizarError> {
    crate::sevenz_writer::write_fast_7z_with_password(
        items,
        tmp_path,
        total_raw,
        pw_opt,
        phase_name,
        progress,
    )
}

pub(super) fn is_7z_encrypted(path: &Path) -> bool {
    let Ok(len) = preflight_validate_7z(path) else {
        return false;
    };
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    match sevenz_rust::SevenZReader::new(&mut f, len, "".into()) {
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

fn sevenz_coder_label(id: &[u8]) -> Option<&'static str> {
    use sevenz_rust::SevenZMethod as M;
    match id {
        x if x == M::ID_LZMA2 => Some("LZMA2"),
        x if x == M::ID_LZMA => Some("LZMA"),
        x if x == M::ID_ZSTD => Some("Zstd"),
        x if x == M::ID_DEFLATE => Some("Deflate"),
        x if x == M::ID_DEFLATE64 => Some("Deflate64"),
        x if x == M::ID_BZIP2 => Some("BZip2"),
        x if x == M::ID_COPY => Some("Store"),
        x if x == M::ID_BCJ_X86 => Some("BCJ"),
        x if x == M::ID_BCJ2 => Some("BCJ2"),
        x if x == M::ID_BCJ_ARM || x == M::ID_BCJ_ARM_THUMB => Some("BCJ-ARM"),
        x if x == M::ID_DELTA => Some("Delta"),
        x if x == M::ID_AES256SHA256 => Some("AES-256"),
        _ => None,
    }
}

fn format_win_attrs(attrs: u32) -> Option<String> {
    let mut s = String::new();
    if (attrs & 0x01) != 0 {
        s.push('R');
    }
    if (attrs & 0x02) != 0 {
        s.push('H');
    }
    if (attrs & 0x04) != 0 {
        s.push('S');
    }
    if (attrs & 0x20) != 0 {
        s.push('A');
    }
    if s.is_empty() { None } else { Some(s) }
}

pub(super) fn list_7z(path: &Path, password: Option<&str>) -> Result<Vec<LegacyFileEntry>, MizarError> {
    let len = preflight_validate_7z(path)?;
    let pw = password.unwrap_or("");
    let has_pw = !pw.is_empty();
    let mut f = File::open(path)?;
    let sz = sevenz_rust::SevenZReader::new(&mut f, len, pw.into())
        .map_err(|e| map_7z_err(path, e, has_pw))?;
    let archive = sz.archive();

    // Precompute per-folder file count and total raw bytes for exact vs solid-block compressed sizes.
    let folder_count = archive.folders.len();
    let mut folder_file_counts = vec![0usize; folder_count];
    let mut folder_raw_totals = vec![0u64; folder_count];
    for (idx, entry) in archive.files.iter().enumerate() {
        if entry.is_directory || !entry.has_stream || entry.size == 0 {
            continue;
        }
        if let Some(Some(fi)) = archive.stream_map.file_folder_index.get(idx) {
            if *fi < folder_count {
                folder_file_counts[*fi] += 1;
                folder_raw_totals[*fi] = folder_raw_totals[*fi].saturating_add(entry.size);
            }
        }
    }

    let mut folder_pack_totals = vec![0u64; folder_count];
    for (fi, folder) in archive.folders.iter().enumerate() {
        if let Some(&first_pack) = archive.stream_map.folder_first_pack_stream_index.get(fi) {
            let n_packs = folder.packed_streams.len().max(1);
            let end = first_pack.saturating_add(n_packs).min(archive.pack_sizes.len());
            if first_pack < end {
                folder_pack_totals[fi] = archive.pack_sizes[first_pack..end]
                    .iter()
                    .copied()
                    .fold(0u64, u64::saturating_add);
            }
        }
    }

    let mut entries = Vec::new();
    let mut probe_encrypted_target: Option<(String, u64)> = None;
    for (idx, entry) in archive.files.iter().enumerate() {
        if entry.is_directory {
            continue;
        }
        if let Ok(norm) = normalize_archive_path(&entry.name) {
            let is_text = !is_incompressible_extension(&norm) && guess_text_by_ext(&norm);
            let mtime = if entry.has_last_modified_date {
                entry.last_modified_date.to_unix_time().max(0)
            } else {
                0
            };
            let folder_idx = archive
                .stream_map
                .file_folder_index
                .get(idx)
                .copied()
                .flatten()
                .filter(|&fi| fi < folder_count);
            let entry_encrypted = folder_idx.is_some_and(|fi| {
                archive.folders[fi].coders.iter().any(|c| {
                    c.decompression_method_id() == sevenz_rust::SevenZMethod::ID_AES256SHA256
                })
            });
            if entry_encrypted && entry.size > 0 {
                let better = probe_encrypted_target
                    .as_ref()
                    .map(|(_, best)| entry.size < *best)
                    .unwrap_or(true);
                if better {
                    probe_encrypted_target = Some((norm.clone(), entry.size));
                }
            }

            let (crc32, checksum_hex, checksum_algo) = if entry.has_crc {
                let c = entry.crc as u32;
                (Some(c), Some(format!("{c:08X}")), Some("CRC-32"))
            } else if let Some(fi) = folder_idx.filter(|&fi| {
                folder_file_counts[fi] == 1 && archive.folders[fi].has_crc
            }) {
                let c = archive.folders[fi].crc as u32;
                (Some(c), Some(format!("{c:08X}")), Some("CRC-32"))
            } else {
                (None, None, None)
            };

            let (compressed_size, compressed_is_solid) = if !entry.has_stream || entry.size == 0 {
                (Some(0), false)
            } else if let Some(fi) = folder_idx {
                let pack_tot = folder_pack_totals[fi];
                if folder_file_counts[fi] <= 1 {
                    (Some(pack_tot), false)
                } else {
                    let raw_tot = folder_raw_totals[fi].max(1);
                    let share = ((pack_tot as u128) * (entry.size as u128) + (raw_tot as u128) / 2)
                        / (raw_tot as u128);
                    (Some(share as u64), true)
                }
            } else {
                (None, false)
            };

            let mut extra_parts: Vec<String> = Vec::new();
            if let Some(fi) = folder_idx {
                let mut methods: Vec<&'static str> = Vec::new();
                for coder in &archive.folders[fi].coders {
                    if let Some(lbl) = sevenz_coder_label(coder.decompression_method_id()) {
                        if !methods.contains(&lbl) {
                            methods.push(lbl);
                        }
                    }
                }
                if !methods.is_empty() {
                    extra_parts.push(methods.join("+"));
                }
                if compressed_is_solid {
                    extra_parts.push("Solid".to_string());
                }
            }
            if entry.has_windows_attributes {
                if let Some(attr_str) = format_win_attrs(entry.windows_attributes) {
                    extra_parts.push(attr_str);
                }
            }

            entries.push(LegacyFileEntry {
                path: norm,
                size: entry.size,
                compressed_size,
                compressed_is_solid,
                mtime,
                mtime_local: None,
                crc32,
                checksum_hex,
                checksum_algo,
                comment: None,
                extra_info: if extra_parts.is_empty() {
                    None
                } else {
                    Some(extra_parts.join(" · "))
                },
                is_text,
                is_encrypted: entry_encrypted,
            });
        }
    }
    drop(sz);
    // For file-encrypted (unencrypted-header) 7z archives, validate a supplied password immediately
    // against the smallest encrypted entry so wrong passwords do not silently pass listing!
    if has_pw {
        if let Some((target_path, _)) = probe_encrypted_target {
            let _ = read_7z_file_bounded(path, &target_path, Some(pw), 4096, true)?;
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
    let len = preflight_validate_7z(path)?;
    let skip_cap = effective_legacy_max_bytes(len, &ExtractOptions::default());
    let mut skipped_bytes = 0u64;
    let mut found: Option<(Vec<u8>, u64)> = None;
    let mut fatal: Option<MizarError> = None;
    let pw = password.unwrap_or("");
    let has_pw = !pw.is_empty();
    let mut f = File::open(path)?;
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
                    // Must return Err to abort across remaining folders in sevenz-rust 0.6.1!
                    return Err(sevenz_rust::Error::other(SEVENZ_ABORT_SENTINEL));
                }
            }
        }
        let rem_skip = skip_cap.saturating_sub(skipped_bytes);
        let n = io::copy(&mut reader.take(rem_skip.saturating_add(1)), &mut io::sink())?;
        skipped_bytes = skipped_bytes.saturating_add(n);
        if skipped_bytes > skip_cap {
            fatal = Some(MizarError::ZipBombDetected(format!(
                "7z skipped stream exceeded safety limit ({skip_cap} bytes)"
            )));
            return Err(sevenz_rust::Error::other(SEVENZ_ABORT_SENTINEL));
        }
        Ok(true)
    });
    if let Some(e) = fatal {
        return Err(e);
    }
    if let Some(ok) = found {
        return Ok(ok);
    }
    res.map_err(|e| map_7z_err(path, e, has_pw))?;
    Err(MizarError::FileNotFound(target.to_string()))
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
    let len = preflight_validate_7z(path)?;
    let pw = password.unwrap_or("");
    let has_pw = !pw.is_empty();
    let mut f = File::open(path)?;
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

    let mut seen_paths = HashSet::new();
    let mut skipped_bytes = 0u64;
    let mut fatal_err: Option<MizarError> = None;
    let res = sz.for_each_entries(|entry, reader| {
        if entry.is_directory() {
            return Ok(true);
        }
        let norm = match normalize_archive_path(entry.name()) {
            Ok(n) => n,
            Err(e) => {
                fatal_err = Some(MizarError::Format(e.into()));
                return Err(sevenz_rust::Error::other(SEVENZ_ABORT_SENTINEL));
            }
        };
        if !matches_selected_filter(&norm, selected_filter) {
            let rem = effective_cap.saturating_sub(bytes_extracted.saturating_add(skipped_bytes));
            let n = io::copy(&mut reader.take(rem.saturating_add(1)), &mut io::sink())?;
            skipped_bytes = skipped_bytes.saturating_add(n);
            if let Err(e) = check_budget(bytes_extracted.saturating_add(skipped_bytes)) {
                fatal_err = Some(e);
                return Err(sevenz_rust::Error::other(SEVENZ_ABORT_SENTINEL));
            }
            return Ok(true);
        }
        if let Err(e) = check_extract_path_collision(&mut seen_paths, &norm) {
            fatal_err = Some(e);
            return Err(sevenz_rust::Error::other(SEVENZ_ABORT_SENTINEL));
        }
        let out_path = match safe_join_extract_path(dest_dir, &norm) {
            Ok(p) => p,
            Err(e) => {
                fatal_err = Some(MizarError::Format(e.into()));
                return Err(sevenz_rust::Error::other(SEVENZ_ABORT_SENTINEL));
            }
        };
        if let Err(e) = verify_no_symlink_escape(dest_dir, &out_path) {
            fatal_err = Some(MizarError::Format(e.into()));
            return Err(sevenz_rust::Error::other(SEVENZ_ABORT_SENTINEL));
        }
        if let Some(p) = out_path.parent() {
            rollback.create_dir_all(p)?;
        }
        let mut safe_f = match SafeExtractFile::open(&out_path, opts.overwrite, rollback) {
            Ok(sf) => sf,
            Err(e) => {
                fatal_err = Some(e);
                return Err(sevenz_rust::Error::other(SEVENZ_ABORT_SENTINEL));
            }
        };
        let rem = effective_cap.saturating_sub(*bytes_extracted);
        let mut limited = reader.take(rem.saturating_add(1));
        let copied = io::copy(&mut limited, safe_f.writer())?;
        *bytes_extracted = bytes_extracted.saturating_add(copied);
        if let Err(e) = check_budget(*bytes_extracted) {
            drop(safe_f);
            fatal_err = Some(e);
            return Err(sevenz_rust::Error::other(SEVENZ_ABORT_SENTINEL));
        }
        if let Err(e) = safe_f.commit() {
            fatal_err = Some(e);
            return Err(sevenz_rust::Error::other(SEVENZ_ABORT_SENTINEL));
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
