use std::collections::HashMap;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

use mizar_format::path_safety::normalize_archive_path;
use mizar_format::FormatError;

use crate::{
    pack_virtual_entries_with_progress, ExtractOptions, MizarError, PackOptions, PackStats,
    ProgressCallback, ProgressEvent, VirtualInputFile,
};

use super::rar::{
    check_rar_declared_bomb, map_rar_err, open_rar_archive, rar_limits_for, RarBudgetWriter,
};
use super::sevenz::{map_7z_err, preflight_validate_7z, SEVENZ_ABORT_SENTINEL};
use super::tar::{
    collect_tar_virtual, open_targz_decoder, open_tarxz_decoder, open_tarzst_decoder,
};
use super::zip::{
    check_zip_declared_bomb, map_zip_entry_error, map_zip_stream_io_err, open_zip_archive,
    open_zip_entry,
};
use super::{
    check_legacy_ratio, civil_datetime_to_unix, detect_legacy_format, extract_legacy_with_progress,
    read_bounded_vec, LegacyFormat,
};

fn create_private_dir_all(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
    }
}

fn make_conversion_stage_dir(output: &Path) -> io::Result<PathBuf> {
    let base = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let salt = mizar_crypto::generate_salt();
    let nonce = u64::from_le_bytes(salt[..8].try_into().unwrap());
    let dir = base.join(format!(".mizar-conv-{}-{:016x}", std::process::id(), nonce));
    create_private_dir_all(&dir)?;
    Ok(dir)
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
    let archive_file_size = fs::metadata(input)?.len();
    let guard_opts = ExtractOptions {
        overwrite: true,
        ..Default::default()
    };
    const IN_RAM_CONVERT_LIMIT: u64 = 512 * 1024 * 1024; // 512 MiB zero-temp RAM threshold
    let max_convert_bytes: u64 = guard_opts.max_total_bytes;

    // Pre-check declared size for ZIP / 7z to catch Zip-Bombs early and route > 512 MiB archives
    // through low-memory disk-staged streaming conversion instead of holding gigabytes in RAM!
    let mut use_disk_staging = archive_file_size > IN_RAM_CONVERT_LIMIT;
    if !use_disk_staging {
        match fmt {
            LegacyFormat::Zip => {
                let mut zip = open_zip_archive(input)?;
                let total_raw = check_zip_declared_bomb(&mut zip, archive_file_size, &guard_opts)?;
                if total_raw > IN_RAM_CONVERT_LIMIT {
                    use_disk_staging = true;
                }
            }
            LegacyFormat::SevenZ => {
                let len = preflight_validate_7z(input)?;
                let pw = input_password.unwrap_or("");
                let has_pw = !pw.is_empty();
                let mut f = File::open(input)?;
                let sz = sevenz_rust::SevenZReader::new(&mut f, len, pw.into())
                    .map_err(|e| map_7z_err(input, e, has_pw))?;
                let mut total_raw = 0u64;
                for e in &sz.archive().files {
                    total_raw = total_raw.checked_add(e.size).ok_or_else(|| {
                        MizarError::ZipBombDetected("7z declared size overflow".into())
                    })?;
                }
                if total_raw > max_convert_bytes {
                    return Err(MizarError::ZipBombDetected(
                        "7z exceeds conversion safety cap".into(),
                    ));
                }
                check_legacy_ratio(total_raw, archive_file_size, &guard_opts)?;
                if total_raw > IN_RAM_CONVERT_LIMIT {
                    use_disk_staging = true;
                }
            }
            LegacyFormat::Rar => {
                let rar = open_rar_archive(input, input_password)?;
                let total_raw = check_rar_declared_bomb(&rar, archive_file_size, &guard_opts)?;
                if total_raw > IN_RAM_CONVERT_LIMIT {
                    use_disk_staging = true;
                }
            }
            LegacyFormat::Tar
            | LegacyFormat::TarGz
            | LegacyFormat::TarXz
            | LegacyFormat::TarZst => {}
        }
    }

    let run_disk_staged_convert = |progress: Option<ProgressCallback<'_>>| -> Result<PackStats, MizarError> {
        let stage_dir = make_conversion_stage_dir(output)?;
        struct StageGuard(PathBuf);
        impl Drop for StageGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _guard = StageGuard(stage_dir.clone());

        let ext_cb = |ev: ProgressEvent| {
            if let Some(cb) = progress {
                cb(ProgressEvent {
                    phase: format!("低内存解包 · {}", ev.phase),
                    fraction: 0.02 + 0.28 * ev.fraction,
                    done_bytes: ev.done_bytes,
                    total_bytes: ev.total_bytes,
                    detail: ev.detail,
                });
            }
        };
        extract_legacy_with_progress(
            input,
            &stage_dir,
            &guard_opts,
            input_password,
            progress.map(|_| &ext_cb as ProgressCallback<'_>),
        )?;

        let stage_is_empty = fs::read_dir(&stage_dir)?.next().is_none();
        if stage_is_empty {
            return pack_virtual_entries_with_progress(Vec::new(), output, pack_opts, progress);
        }
        let pack_cb = |ev: ProgressEvent| {
            if let Some(cb) = progress {
                cb(ProgressEvent {
                    phase: format!("流式转换打包 · {}", ev.phase),
                    fraction: 0.30 + 0.70 * ev.fraction,
                    done_bytes: ev.done_bytes,
                    total_bytes: ev.total_bytes,
                    detail: ev.detail,
                });
            }
        };
        crate::pack_paths_with_progress(
            std::slice::from_ref(&stage_dir),
            output,
            pack_opts,
            progress.map(|_| &pack_cb as ProgressCallback<'_>),
        )
    };

    if use_disk_staging {
        return run_disk_staged_convert(progress);
    }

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

    let mut exceeded_ram_threshold = false;

    match fmt {
        LegacyFormat::Zip => {
            let mut zip = open_zip_archive(input)?;
            let total_entries = zip.len();
            let total_raw = check_zip_declared_bomb(&mut zip, archive_file_size, &guard_opts)?;
            for i in 0..total_entries {
                let (skip_entry, raw_name, entry_mtime) = {
                    let raw = zip.by_index_raw(i).map_err(map_zip_entry_error)?;
                    let mt = raw
                        .last_modified()
                        .filter(|dt| dt.year() >= 1980)
                        .map(|dt| {
                            civil_datetime_to_unix(
                                dt.year() as i64,
                                dt.month(),
                                dt.day(),
                                dt.hour(),
                                dt.minute(),
                                dt.second(),
                            )
                        })
                        .unwrap_or(0);
                    (raw.is_dir() || raw.is_symlink(), raw.name().to_string(), mt)
                };
                if skip_entry {
                    continue;
                }
                let norm = normalize_archive_path(&raw_name).map_err(FormatError::from)?;
                let mut entry = open_zip_entry(&mut zip, i, input_password)?;
                let rem = IN_RAM_CONVERT_LIMIT.saturating_sub(read_total);
                let hint = entry.size().min(64 * 1024 * 1024) as usize;
                let data = match read_bounded_vec(&mut entry, rem, hint, "zip conversion entry") {
                    Ok(d) => d,
                    Err(MizarError::ZipBombDetected(_)) => {
                        check_legacy_ratio(
                            read_total.saturating_add(rem).saturating_add(1),
                            archive_file_size,
                            &guard_opts,
                        )?;
                        exceeded_ram_threshold = true;
                        break;
                    }
                    Err(MizarError::Io(io_e)) => return Err(map_zip_stream_io_err(io_e)),
                    Err(e) => return Err(e),
                };
                read_total = read_total.saturating_add(data.len() as u64);
                check_legacy_ratio(read_total, archive_file_size, &guard_opts)?;
                virtual_files.push(VirtualInputFile {
                    archive_path: norm.clone(),
                    data,
                    mtime: entry_mtime,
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
            exceeded_ram_threshold = collect_tar_virtual(
                File::open(input)?,
                &mut virtual_files,
                &mut read_total,
                IN_RAM_CONVERT_LIMIT,
                archive_file_size,
                &guard_opts,
                progress,
            )?;
        }
        LegacyFormat::TarGz => {
            exceeded_ram_threshold = collect_tar_virtual(
                open_targz_decoder(input)?,
                &mut virtual_files,
                &mut read_total,
                IN_RAM_CONVERT_LIMIT,
                archive_file_size,
                &guard_opts,
                progress,
            )?;
        }
        LegacyFormat::TarXz => {
            exceeded_ram_threshold = collect_tar_virtual(
                open_tarxz_decoder(input)?,
                &mut virtual_files,
                &mut read_total,
                IN_RAM_CONVERT_LIMIT,
                archive_file_size,
                &guard_opts,
                progress,
            )?;
        }
        LegacyFormat::TarZst => {
            exceeded_ram_threshold = collect_tar_virtual(
                open_tarzst_decoder(input)?,
                &mut virtual_files,
                &mut read_total,
                IN_RAM_CONVERT_LIMIT,
                archive_file_size,
                &guard_opts,
                progress,
            )?;
        }
        LegacyFormat::SevenZ => {
            let len = preflight_validate_7z(input)?;
            let pw = input_password.unwrap_or("");
            let has_pw = !pw.is_empty();
            let mut f = File::open(input)?;
            let mut sz = sevenz_rust::SevenZReader::new(&mut f, len, pw.into())
                .map_err(|e| map_7z_err(input, e, has_pw))?;
            let mut total_raw = 0u64;
            for e in &sz.archive().files {
                total_raw = total_raw.checked_add(e.size).ok_or_else(|| {
                    MizarError::ZipBombDetected("7z declared size overflow".into())
                })?;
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
                        return Err(sevenz_rust::Error::other(SEVENZ_ABORT_SENTINEL));
                    }
                };
                let rem = IN_RAM_CONVERT_LIMIT.saturating_sub(read_total);
                let hint = entry.size.min(64 * 1024 * 1024) as usize;
                let data = match read_bounded_vec(reader, rem, hint, "7z conversion entry") {
                    Ok(d) => d,
                    Err(MizarError::ZipBombDetected(_)) => {
                        if let Err(ratio_err) = check_legacy_ratio(
                            read_total.saturating_add(rem).saturating_add(1),
                            archive_file_size,
                            &guard_opts,
                        ) {
                            fatal = Some(ratio_err);
                        } else {
                            exceeded_ram_threshold = true;
                        }
                        return Err(sevenz_rust::Error::other(SEVENZ_ABORT_SENTINEL));
                    }
                    Err(e) => {
                        fatal = Some(e);
                        return Err(sevenz_rust::Error::other(SEVENZ_ABORT_SENTINEL));
                    }
                };
                read_total = read_total.saturating_add(data.len() as u64);
                if let Err(e) = check_legacy_ratio(read_total, archive_file_size, &guard_opts) {
                    fatal = Some(e);
                    return Err(sevenz_rust::Error::other(SEVENZ_ABORT_SENTINEL));
                }
                let entry_mtime = if entry.has_last_modified_date {
                    entry.last_modified_date.to_unix_time().max(0)
                } else {
                    0
                };
                virtual_files.push(VirtualInputFile {
                    archive_path: norm.clone(),
                    data,
                    mtime: entry_mtime,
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
            if !exceeded_ram_threshold {
                res.map_err(|e| map_7z_err(input, e, has_pw))?;
            }
        }
        LegacyFormat::Rar => {
            let mut rar = open_rar_archive(input, input_password)?;
            rar.set_limits(rar_limits_for(IN_RAM_CONVERT_LIMIT.saturating_add(1)));
            let total_raw = check_rar_declared_bomb(&rar, archive_file_size, &guard_opts)?;
            let members: Vec<_> = rar.entries().collect();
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
                let rem = IN_RAM_CONVERT_LIMIT.saturating_sub(read_total);
                let hint = info.unpacked_size.unwrap_or(0).min(64 * 1024 * 1024) as usize;
                let mut entry = rar.by_index(i).map_err(|e| map_rar_err(input, e))?;
                if let Some(pw) = input_password.filter(|s| !s.is_empty()) {
                    entry = entry.with_password(pw);
                }
                let mut writer = RarBudgetWriter::new(Vec::with_capacity(hint), rem, false);
                match entry.copy_to(&mut writer) {
                    Ok(_) => {}
                    Err(_) if writer.exceeded => {
                        check_legacy_ratio(
                            read_total.saturating_add(rem).saturating_add(1),
                            archive_file_size,
                            &guard_opts,
                        )?;
                        exceeded_ram_threshold = true;
                        break;
                    }
                    Err(e) => return Err(map_rar_err(input, e)),
                }
                let data = writer.into_inner();
                read_total = read_total.saturating_add(data.len() as u64);
                check_legacy_ratio(read_total, archive_file_size, &guard_opts)?;
                let mtime = info
                    .mtime
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                virtual_files.push(VirtualInputFile {
                    archive_path: norm.clone(),
                    data,
                    mtime,
                });
                if let Some(cb) = progress {
                    let frac = if total_raw > 0 {
                        0.02 + 0.28 * (read_total as f32 / total_raw as f32).min(1.0)
                    } else {
                        0.30
                    };
                    cb(ProgressEvent {
                        phase: "Reading RAR".to_string(),
                        fraction: frac,
                        done_bytes: read_total,
                        total_bytes: total_raw,
                        detail: norm,
                    });
                }
            }
        }
    }

    if exceeded_ram_threshold {
        drop(virtual_files);
        return run_disk_staged_convert(progress);
    }

    // Deduplicate duplicate entries with last-wins semantics (matching disk-staged & TAR/ZIP extraction)
    if virtual_files.len() > 1 {
        let mut last_idx: HashMap<String, usize> = HashMap::with_capacity(virtual_files.len());
        for (i, vf) in virtual_files.iter().enumerate() {
            last_idx.insert(vf.archive_path.clone(), i);
        }
        if last_idx.len() < virtual_files.len() {
            virtual_files = virtual_files
                .into_iter()
                .enumerate()
                .filter(|(i, vf)| last_idx.get(&vf.archive_path) == Some(i))
                .map(|(_, vf)| vf)
                .collect();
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

