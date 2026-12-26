use std::collections::HashSet;
use std::fs::File;
use std::io::{self, Write};
use std::path::Path;

use mizar_chunk::is_incompressible_extension;
use mizar_format::path_safety::{
    normalize_archive_path, safe_join_extract_path, verify_no_symlink_escape,
};
use mizar_format::FormatError;

use crate::{ExtractOptions, ExtractRollbackGuard, MizarError, ProgressCallback, ProgressEvent};

use super::{
    check_extract_path_collision, check_legacy_ratio, effective_legacy_max_bytes,
    guess_text_by_ext, hex_upper, matches_selected_filter, sniff_file_signature,
    LegacyArchiveListing, LegacyFileEntry, SafeExtractFile,
};

const RAR_LIMIT_EXCEEDED_SENTINEL: &str = "__mizar_rar_budget_exceeded__";
const RAR_PREFIX_DONE_SENTINEL: &str = "__mizar_rar_prefix_done__";
const MAX_RAR_DICT_BYTES: u64 = 128 * 1024 * 1024;

pub(super) fn rar_limits_for(max_unpacked_bytes: u64) -> unrar_rs::Limits {
    let mut limits = unrar_rs::Limits::default();
    limits.max_unpacked_size = max_unpacked_bytes;
    limits.max_dict_size = MAX_RAR_DICT_BYTES;
    limits
}

/// Streaming writer passed to `unrar_rs::Entry::copy_to` so RAR members decode directly to the
/// destination without `unrar_rs::Entry::read`'s 500 GiB `%TEMP%` spool!
pub(super) struct RarBudgetWriter<W: Write> {
    inner: W,
    written: u64,
    max_bytes: u64,
    allow_truncate: bool,
    pub(super) exceeded: bool,
    pub(super) truncated: bool,
}

impl<W: Write> RarBudgetWriter<W> {
    pub(super) fn new(inner: W, max_bytes: u64, allow_truncate: bool) -> Self {
        Self {
            inner,
            written: 0,
            max_bytes,
            allow_truncate,
            exceeded: false,
            truncated: false,
        }
    }

    pub(super) fn written(&self) -> u64 {
        self.written
    }

    pub(super) fn into_inner(self) -> W {
        self.inner
    }
}

impl<W: Write> Write for RarBudgetWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let rem = self.max_bytes.saturating_sub(self.written);
        if self.allow_truncate {
            if rem == 0 {
                self.truncated = true;
                return Err(io::Error::other(RAR_PREFIX_DONE_SENTINEL));
            }
            let take = (buf.len() as u64).min(rem) as usize;
            self.inner.write_all(&buf[..take])?;
            self.written = self.written.saturating_add(take as u64);
            if take < buf.len() || self.written >= self.max_bytes {
                self.truncated = true;
                return Err(io::Error::other(RAR_PREFIX_DONE_SENTINEL));
            }
            Ok(buf.len())
        } else {
            if (buf.len() as u64) > rem {
                self.exceeded = true;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    RAR_LIMIT_EXCEEDED_SENTINEL,
                ));
            }
            self.inner.write_all(buf)?;
            self.written = self.written.saturating_add(buf.len() as u64);
            Ok(buf.len())
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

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
    let archive_size = f.metadata()?.len();
    let default_cap = effective_legacy_max_bytes(archive_size, &ExtractOptions::default());
    let res = match password.filter(|s| !s.is_empty()) {
        Some(pw) => unrar_rs::RarArchive::open_with_password(f, pw),
        None => unrar_rs::RarArchive::open(f),
    };
    let mut rar = res.map_err(|e| map_rar_err(path, e))?;
    rar.set_limits(rar_limits_for(default_cap));
    Ok(rar)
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

pub(super) fn list_rar(
    path: &Path,
    password: Option<&str>,
) -> Result<LegacyArchiveListing, MizarError> {
    let mut rar = open_rar_archive(path, password)?;
    let archive_comment = rar
        .comment()
        .ok()
        .flatten()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let mut entries = Vec::new();
    let mut probe_encrypted_target: Option<(String, u64)> = None;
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
            let (crc32, checksum_hex, checksum_algo) = if let Some(c) = info.crc32 {
                (Some(c), Some(format!("{c:08X}")), Some("CRC-32"))
            } else if let Some(unrar_rs::FileHash::Blake2sp(digest)) = info.hash {
                (None, Some(hex_upper(&digest)), Some("BLAKE2sp"))
            } else {
                (None, None, None)
            };

            let fmt_lbl = match info.compression.format {
                unrar_rs::ArchiveFormat::Rar5 => "RAR5",
                unrar_rs::ArchiveFormat::Rar4 => "RAR4",
                unrar_rs::ArchiveFormat::Rar14 => "RAR1.4",
            };
            let method_lbl = match info.compression.method {
                unrar_rs::CompressionMethod::Store => "Store",
                unrar_rs::CompressionMethod::Fastest => "Fastest",
                unrar_rs::CompressionMethod::Fast => "Fast",
                unrar_rs::CompressionMethod::Normal => "Normal",
                unrar_rs::CompressionMethod::Good => "Good",
                unrar_rs::CompressionMethod::Best => "Best",
                unrar_rs::CompressionMethod::Unknown(_) => "RAR",
            };
            let mut extra_parts = vec![format!("{fmt_lbl}/{method_lbl}")];
            if info.compression.solid {
                extra_parts.push("Solid".to_string());
            }
            if info.is_encrypted {
                extra_parts.push("Encrypted".to_string());
            }
            match info.host_os {
                unrar_rs::HostOs::Windows => extra_parts.push("Windows".to_string()),
                unrar_rs::HostOs::Unix => extra_parts.push("Unix".to_string()),
                unrar_rs::HostOs::Darwin => extra_parts.push("macOS".to_string()),
                unrar_rs::HostOs::Unknown(_) => {}
            }
            let sz = info.unpacked_size.unwrap_or(0);
            if info.is_encrypted && sz > 0 {
                let better = probe_encrypted_target
                    .as_ref()
                    .map(|(_, best)| sz < *best)
                    .unwrap_or(true);
                if better {
                    probe_encrypted_target = Some((norm.clone(), sz));
                }
            }

            entries.push(LegacyFileEntry {
                path: norm,
                size: sz,
                compressed_size: Some(info.compressed_size),
                compressed_is_solid: info.compression.solid,
                mtime,
                mtime_local: None,
                crc32,
                checksum_hex,
                checksum_algo,
                comment: None,
                extra_info: Some(extra_parts.join(" · ")),
                is_text,
                is_encrypted: info.is_encrypted,
            });
        }
    }
    drop(rar);
    if let (Some(pw), Some((target_path, _))) =
        (password.filter(|s| !s.is_empty()), probe_encrypted_target)
    {
        let _ = read_rar_file_bounded(path, &target_path, Some(pw), 4096, true)?;
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(LegacyArchiveListing {
        entries,
        archive_comment,
    })
}

pub(super) fn read_rar_file_bounded(
    path: &Path,
    target: &str,
    password: Option<&str>,
    max_bytes: u64,
    allow_truncate: bool,
) -> Result<(Vec<u8>, u64), MizarError> {
    let mut rar = open_rar_archive(path, password)?;
    if !allow_truncate {
        rar.set_limits(rar_limits_for(max_bytes));
    }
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
            let cap_hint = declared.min(max_bytes).min(1024 * 1024) as usize;
            let mut writer =
                RarBudgetWriter::new(Vec::with_capacity(cap_hint), max_bytes, allow_truncate);
            match entry.copy_to(&mut writer) {
                Ok(_) => {}
                Err(_) if writer.truncated => {}
                Err(_) if writer.exceeded => {
                    return Err(MizarError::ZipBombDetected(format!(
                        "legacy rar entry exceeded safety limit ({max_bytes} bytes)"
                    )));
                }
                Err(e) => return Err(map_rar_err(path, e)),
            }
            let buf = writer.into_inner();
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
    rar.set_limits(rar_limits_for(effective_cap));
    let total_raw = check_rar_declared_bomb(&rar, archive_file_size, opts)?;
    let members: Vec<_> = rar.entries().collect();
    let total_entries = members.len();
    rollback.create_dir_all(dest_dir)?;

    let mut seen_paths = HashSet::new();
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
        check_extract_path_collision(&mut seen_paths, &norm)?;
        let out_path = safe_join_extract_path(dest_dir, &norm).map_err(FormatError::from)?;
        verify_no_symlink_escape(dest_dir, &out_path).map_err(FormatError::from)?;
        if let Some(p) = out_path.parent() {
            rollback.create_dir_all(p)?;
        }
        let mut safe_f = SafeExtractFile::open(&out_path, opts.overwrite, rollback)?;
        let rem = effective_cap.saturating_sub(*bytes_extracted);
        let mut entry = rar.by_index(i).map_err(|e| map_rar_err(path, e))?;
        if let Some(pw) = password.filter(|s| !s.is_empty()) {
            entry = entry.with_password(pw);
        }
        let mut writer = RarBudgetWriter::new(safe_f.writer(), rem, false);
        let copy_res = entry.copy_to(&mut writer);
        let copied = writer.written();
        let exceeded = writer.exceeded;
        drop(writer);
        if exceeded {
            drop(safe_f);
            return Err(MizarError::ZipBombDetected(format!(
                "RAR extracted size exceeded safety cap ({effective_cap} bytes)"
            )));
        }
        if let Err(e) = copy_res {
            drop(safe_f);
            return Err(map_rar_err(path, e));
        }
        *bytes_extracted = bytes_extracted.saturating_add(copied);
        check_budget(*bytes_extracted)?;
        safe_f.commit()?;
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
