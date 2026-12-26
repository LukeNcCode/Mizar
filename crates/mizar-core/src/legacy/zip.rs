use std::collections::HashSet;
use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use mizar_chunk::is_incompressible_extension;
use mizar_format::path_safety::{
    normalize_archive_path, safe_join_extract_path, verify_no_symlink_escape,
};
use mizar_format::FormatError;

use crate::{ExtractOptions, ExtractRollbackGuard, MizarError, ProgressCallback, ProgressEvent};

use super::zipcrypto_writer::write_zip_streaming_zipcrypto;
use super::{
    check_extract_path_collision, check_legacy_ratio, civil_datetime_to_unix, guess_text_by_ext,
    map_stream_io_err, matches_selected_filter, read_bounded_vec, sniff_file_signature,
    LegacyArchiveListing, LegacyFileEntry, SafeExtractFile, ZipEncryptionMode,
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
    // Preflight guard against `zip 2.6.1` AesReader subtraction underflow when a crafted AES entry
    // declares compressed_size < salt_len + 2 (pw verify) + 10 (HMAC-SHA1-80).
    {
        let raw = zip.by_index_raw(index).map_err(map_zip_entry_error)?;
        if raw.encrypted() {
            if let Some((_, min_overhead)) = parse_zip_aes_meta(raw.extra_data()) {
                if raw.compressed_size() < min_overhead {
                    return Err(MizarError::InvalidArchive(format!(
                        "malformed WinZip AES entry (compressed_size {} < minimum overhead {min_overhead})",
                        raw.compressed_size()
                    )));
                }
            }
        }
    }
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


#[cfg(windows)]
fn disk_mtime_to_zip_datetime(path: &Path) -> Option<zip::DateTime> {
    use std::os::windows::fs::MetadataExt;
    #[repr(C)]
    struct FileTime {
        dw_low_date_time: u32,
        dw_high_date_time: u32,
    }
    #[repr(C)]
    struct SystemTimeWin {
        w_year: u16,
        w_month: u16,
        w_day_of_week: u16,
        w_day: u16,
        w_hour: u16,
        w_minute: u16,
        w_second: u16,
        w_milliseconds: u16,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn FileTimeToSystemTime(
            lp_file_time: *const FileTime,
            lp_system_time: *mut SystemTimeWin,
        ) -> i32;
        fn SystemTimeToTzSpecificLocalTime(
            lp_time_zone_information: *const std::ffi::c_void,
            lp_universal_time: *const SystemTimeWin,
            lp_local_time: *mut SystemTimeWin,
        ) -> i32;
    }

    let meta = std::fs::metadata(path).ok()?;
    let ft_u64 = meta.last_write_time();
    let utc_ft = FileTime {
        dw_low_date_time: (ft_u64 & 0xFFFF_FFFF) as u32,
        dw_high_date_time: (ft_u64 >> 32) as u32,
    };
    let mut utc_st = SystemTimeWin {
        w_year: 0,
        w_month: 0,
        w_day_of_week: 0,
        w_day: 0,
        w_hour: 0,
        w_minute: 0,
        w_second: 0,
        w_milliseconds: 0,
    };
    let mut st = SystemTimeWin {
        w_year: 0,
        w_month: 0,
        w_day_of_week: 0,
        w_day: 0,
        w_hour: 0,
        w_minute: 0,
        w_second: 0,
        w_milliseconds: 0,
    };
    // SAFETY: valid pointers to stack-allocated structs matching Win32 FILETIME/SYSTEMTIME ABI.
    // Using SystemTimeToTzSpecificLocalTime applies historical DST rules for the file's actual date.
    let ok = unsafe {
        FileTimeToSystemTime(&utc_ft, &mut utc_st) != 0
            && SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc_st, &mut st) != 0
    };
    if !ok {
        return None;
    }
    if st.w_year < 1980 {
        return zip::DateTime::from_date_and_time(1980, 1, 1, 0, 0, 0).ok();
    }
    if st.w_year > 2107 {
        return zip::DateTime::from_date_and_time(2107, 12, 31, 23, 59, 58).ok();
    }
    zip::DateTime::from_date_and_time(
        st.w_year,
        st.w_month as u8,
        st.w_day as u8,
        st.w_hour as u8,
        st.w_minute as u8,
        st.w_second as u8,
    )
    .ok()
}

#[cfg(not(windows))]
fn disk_mtime_to_zip_datetime(path: &Path) -> Option<zip::DateTime> {
    let secs = std::fs::metadata(path)
        .ok()?
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = (rem / 3_600) as u8;
    let minute = ((rem % 3_600) / 60) as u8;
    let second = (rem % 60) as u8;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u8;
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u8;
    let year = y + if month <= 2 { 1 } else { 0 };
    if year < 1980 {
        return zip::DateTime::from_date_and_time(1980, 1, 1, 0, 0, 0).ok();
    }
    if year > 2107 {
        return zip::DateTime::from_date_and_time(2107, 12, 31, 23, 59, 58).ok();
    }
    zip::DateTime::from_date_and_time(year as u16, month, day, hour, minute, second).ok()
}

pub(super) fn write_zip(
    items: &[(PathBuf, String, u64)],
    tmp_path: &Path,
    total_raw: u64,
    pw_opt: Option<&str>,
    zip_encryption: ZipEncryptionMode,
    phase_name: &str,
    progress: Option<ProgressCallback<'_>>,
) -> Result<(), MizarError> {
    if let (Some(pw), ZipEncryptionMode::ZipCrypto) = (pw_opt, zip_encryption) {
        return write_zip_streaming_zipcrypto(
            items,
            tmp_path,
            total_raw,
            pw,
            phase_name,
            progress,
            disk_mtime_to_zip_datetime,
        );
    }

    let file_count = items.len();
    let mut done_bytes = 0u64;
    let f = BufWriter::with_capacity(2 * 1024 * 1024, File::create(tmp_path)?);
    let mut zw = zip::ZipWriter::new(f);
    for (idx, (disk_path, arc_path, sz)) in items.iter().enumerate() {
        let method = if is_incompressible_extension(arc_path) {
            zip::CompressionMethod::Stored
        } else {
            zip::CompressionMethod::Deflated
        };
        let mut base_opts = zip::write::SimpleFileOptions::default()
            .compression_method(method)
            .large_file(*sz >= 3_800_000_000);
        if let Some(dt) = disk_mtime_to_zip_datetime(disk_path) {
            base_opts = base_opts.last_modified_time(dt);
        }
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
    let mut writer = zw
        .finish()
        .map_err(|e| MizarError::InvalidInput(format!("zip finish error: {e}")))?;
    writer.flush()?;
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

/// Parses WinZip AES extra field (`0x9901`): returns `(vendor_version, min_overhead_bytes)`
/// where `min_overhead_bytes = salt_len + 2 (pw verify) + 10 (HMAC-SHA1-80)`.
fn parse_zip_aes_meta(extra: Option<&[u8]>) -> Option<(u16, u64)> {
    let mut bytes = extra?;
    while bytes.len() >= 4 {
        let header_id = u16::from_le_bytes([bytes[0], bytes[1]]);
        let data_len = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
        bytes = &bytes[4..];
        if bytes.len() < data_len {
            break;
        }
        if header_id == 0x9901 && data_len >= 5 {
            let ver = u16::from_le_bytes([bytes[0], bytes[1]]);
            let salt_len: u64 = match bytes[4] {
                0x01 => 8,  // AES-128
                0x02 => 12, // AES-192
                0x03 => 16, // AES-256
                _ => 8,
            };
            return Some((ver, salt_len + 12));
        }
        bytes = &bytes[data_len..];
    }
    None
}

/// Extracts UTC Unix timestamp from ZIP Extended Timestamp (`0x5455`) or NTFS (`0x000a`) extra fields.
fn parse_zip_utc_mtime(extra: Option<&[u8]>) -> Option<i64> {
    let mut bytes = extra?;
    let mut ntfs_unix: Option<i64> = None;
    while bytes.len() >= 4 {
        let header_id = u16::from_le_bytes([bytes[0], bytes[1]]);
        let data_len = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
        bytes = &bytes[4..];
        if bytes.len() < data_len {
            break;
        }
        if header_id == 0x5455 && data_len >= 5 && (bytes[0] & 0x01) != 0 {
            let ts = i32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as i64;
            if ts > 0 {
                return Some(ts);
            }
        } else if header_id == 0x000a && data_len >= 16 {
            // NTFS extra field: 4-byte reserved, then tag(2), size(2), mtime_filetime(8)...
            let mut sub = &bytes[4..data_len];
            while sub.len() >= 4 {
                let tag = u16::from_le_bytes([sub[0], sub[1]]);
                let sz = u16::from_le_bytes([sub[2], sub[3]]) as usize;
                sub = &sub[4..];
                if sub.len() < sz {
                    break;
                }
                if tag == 0x0001 && sz >= 8 {
                    let ft = u64::from_le_bytes(sub[..8].try_into().unwrap());
                    let secs = (ft / 10_000_000) as i64 - 11_644_473_600;
                    if secs > 0 {
                        ntfs_unix = Some(secs);
                    }
                }
                sub = &sub[sz..];
            }
        }
        bytes = &bytes[data_len..];
    }
    ntfs_unix
}

fn detect_zip_aes_label(extra: Option<&[u8]>) -> Option<&'static str> {
    let mut bytes = extra?;
    while bytes.len() >= 4 {
        let header_id = u16::from_le_bytes([bytes[0], bytes[1]]);
        let data_len = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
        bytes = &bytes[4..];
        if bytes.len() < data_len {
            break;
        }
        if header_id == 0x9901 {
            // WinZip AES extra field layout: [ver_lo, ver_hi, 'A', 'E', strength, method_lo, method_hi]
            if data_len >= 5 {
                return Some(match bytes[4] {
                    0x01 => "AES-128",
                    0x02 => "AES-192",
                    0x03 => "AES-256",
                    _ => "AES",
                });
            }
            return Some("AES");
        }
        bytes = &bytes[data_len..];
    }
    None
}

fn zip_method_label(m: zip::CompressionMethod) -> String {
    match m {
        zip::CompressionMethod::Stored => "Store".to_string(),
        zip::CompressionMethod::Deflated => "Deflate".to_string(),
        zip::CompressionMethod::Bzip2 => "BZip2".to_string(),
        zip::CompressionMethod::Zstd => "Zstd".to_string(),
        zip::CompressionMethod::Aes => "AES".to_string(),
        other => format!("{other:?}"),
    }
}

pub(super) fn list_zip(
    path: &Path,
    password: Option<&str>,
) -> Result<LegacyArchiveListing, MizarError> {
    let mut zip = open_zip_archive(path)?;
    let archive_comment = {
        let raw = zip.comment();
        if raw.is_empty() {
            None
        } else {
            let s = String::from_utf8_lossy(raw).trim().to_string();
            if s.is_empty() { None } else { Some(s) }
        }
    };
    let mut entries = Vec::with_capacity(zip.len());
    let mut probe_encrypted: Option<(usize, u64)> = None;
    for i in 0..zip.len() {
        let entry = zip.by_index_raw(i).map_err(map_zip_entry_error)?;
        if entry.is_dir() || entry.is_symlink() {
            continue;
        }
        if entry.encrypted() {
            let sz = entry.size();
            let replace = match probe_encrypted {
                None => true,
                Some((_, best_sz)) => (best_sz == 0 && sz > 0) || (sz > 0 && sz < best_sz),
            };
            if replace {
                probe_encrypted = Some((i, sz));
            }
        }
        if let Ok(norm) = normalize_archive_path(entry.name()) {
            let is_text = !is_incompressible_extension(&norm) && guess_text_by_ext(&norm);
            let utc_ext_mtime = parse_zip_utc_mtime(entry.extra_data());
            let (mtime, mtime_local) = match entry.last_modified() {
                Some(dt) if dt.year() >= 1980 => {
                    let unix = utc_ext_mtime.unwrap_or_else(|| {
                        civil_datetime_to_unix(
                            dt.year() as i64,
                            dt.month(),
                            dt.day(),
                            dt.hour(),
                            dt.minute(),
                            dt.second(),
                        )
                    });
                    let formatted = format!(
                        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
                        dt.year(),
                        dt.month(),
                        dt.day(),
                        dt.hour(),
                        dt.minute(),
                        dt.second()
                    );
                    (unix, Some(formatted))
                }
                _ => (utc_ext_mtime.unwrap_or(0), None),
            };
            let aes_meta = parse_zip_aes_meta(entry.extra_data());
            let is_ae2_zero_crc = matches!(aes_meta, Some((2, _))) && entry.crc32() == 0;
            let (crc32, checksum_hex, checksum_algo) = if is_ae2_zero_crc {
                (None, None, None)
            } else {
                let crc = entry.crc32();
                (Some(crc), Some(format!("{crc:08X}")), Some("CRC-32"))
            };
            let comment = {
                let c = entry.comment().trim();
                if c.is_empty() {
                    None
                } else {
                    Some(c.to_string())
                }
            };
            let mut extra_parts = vec![zip_method_label(entry.compression())];
            if entry.encrypted() {
                if let Some(aes_lbl) = detect_zip_aes_label(entry.extra_data()) {
                    extra_parts.push(aes_lbl.to_string());
                } else if entry.compression() == zip::CompressionMethod::Aes {
                    extra_parts.push("AES".to_string());
                } else {
                    extra_parts.push("ZipCrypto".to_string());
                }
            }
            if let Some(mode) = entry.unix_mode() {
                let perm = mode & 0o7777;
                if perm != 0 {
                    extra_parts.push(format!("{perm:04o}"));
                }
            }
            entries.push(LegacyFileEntry {
                path: norm,
                size: entry.size(),
                compressed_size: Some(entry.compressed_size()),
                compressed_is_solid: false,
                mtime,
                mtime_local,
                crc32,
                checksum_hex,
                checksum_algo,
                comment,
                extra_info: Some(extra_parts.join(" · ")),
                is_text,
                is_encrypted: entry.encrypted(),
            });
        }
    }
    if let (Some((idx, _)), Some(pw)) = (probe_encrypted, password.filter(|s| !s.is_empty())) {
        // Validate supplied password against the smallest non-empty encrypted entry (up to 64 KiB
        // so small entries reach EOF and trigger full CRC-32 / WinZip AES HMAC verification).
        let mut entry = open_zip_entry(&mut zip, idx, Some(pw))?;
        let mut sink = Vec::new();
        (&mut entry)
            .take(64 * 1024)
            .read_to_end(&mut sink)
            .map_err(map_zip_stream_io_err)?;
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(LegacyArchiveListing {
        entries,
        archive_comment,
    })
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
            if raw.is_dir() || raw.is_symlink() {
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

    let mut seen_paths = HashSet::new();
    for i in 0..total_entries {
        let (skip_entry, raw_name) = {
            let raw = zip.by_index_raw(i).map_err(map_zip_entry_error)?;
            (raw.is_dir() || raw.is_symlink(), raw.name().to_string())
        };
        if skip_entry {
            continue;
        }
        let norm = normalize_archive_path(&raw_name).map_err(FormatError::from)?;
        if !matches_selected_filter(&norm, selected_filter) {
            continue;
        }
        check_extract_path_collision(&mut seen_paths, &norm)?;
        let mut entry = open_zip_entry(&mut zip, i, password)?;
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
                return Err(map_zip_stream_io_err(e));
            }
        };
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
