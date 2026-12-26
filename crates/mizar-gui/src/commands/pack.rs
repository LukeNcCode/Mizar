use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use mizar_core::legacy::{
    convert_legacy_to_mizar_with_progress, extract_legacy_with_progress,
    is_legacy_archive_encrypted, list_legacy_with_meta, pack_legacy_with_options_and_progress,
    pack_legacy_with_progress, LegacyFormat, ZipEncryptionMode,
};
use mizar_core::{
    is_split_volume_path, merge_archive_volumes_with_progress, pack_paths_with_progress,
    pack_virtual_entries_with_progress, parse_volume_size, split_archive_volumes_with_progress,
    ExtractOptions, MizarArchive, MizarError, PackOptions, ProgressEvent, ScopeKeySpec,
};
use mizar_crypto::KdfPreset;
use mizar_format::{EncryptionMode, Tier};
use tauri::{AppHandle, State};
use zeroize::Zeroizing;

use crate::dto::{
    ConvertArchiveRequest, MergeResultDto, PackRequest, PackResultDto, SplitResultDto,
};
use crate::state::{
    create_private_dir_all, detect_archive_encrypted, emit_progress_factory, is_auth_err,
    is_mizar_file, output_overlaps_inputs, paths_refer_to_same_file, probe_legacy_candidates,
    probe_mizar_candidates, strip_archive_stem, tr_ui, unique_output_path, AppState, CmdError,
};

#[tauri::command]
pub async fn pack_archive(
    app: AppHandle,
    state: State<'_, AppState>,
    req: PackRequest,
) -> Result<PackResultDto, CmdError> {
    if req.inputs.is_empty() {
        return Err(CmdError::loc(
            "请先添加至少一个文件或文件夹",
            "請先新增至少一個檔案或資料夾",
            "Add at least one file or folder",
            "ファイルまたはフォルダを1つ以上追加してください",
        ));
    }
    if req.output_path.trim().is_empty() {
        return Err(CmdError::loc(
            "请指定输出压缩包路径",
            "請指定輸出壓縮包路徑",
            "Specify an output archive path",
            "出力先アーカイブのパスを指定してください",
        ));
    }
    let tier = req.tier.parse::<Tier>().unwrap_or(Tier::Balanced);
    let encryption = if req.enable_encrypt {
        if req.password.is_empty() {
            return Err(CmdError::plain(if req.multi_scope {
                "启用多密码分权限时，管理员主密码不能为空"
            } else {
                "启用加密时密码不能为空"
            }));
        }
        if req.multi_scope {
            EncryptionMode::MultiScope
        } else if req.stealth_mode {
            EncryptionMode::FullStealth
        } else {
            EncryptionMode::ContentOnly
        }
    } else {
        EncryptionMode::None
    };

    let scope_keys: Vec<ScopeKeySpec> = if encryption.is_multi_scope() {
        req.scope_keys
            .into_iter()
            .map(|sk| ScopeKeySpec {
                label: sk.label,
                password: Zeroizing::new(sk.password),
                scopes: sk.scopes,
            })
            .collect()
    } else {
        Vec::new()
    };

    let pw_to_remember = if encryption.is_encrypted() && !req.password.is_empty() {
        Some(Zeroizing::new(req.password.clone()))
    } else {
        None
    };

    let inputs: Vec<PathBuf> = req.inputs.into_iter().map(PathBuf::from).collect();
    let output = tier.resolve_output_path(Path::new(req.output_path.trim()));
    if output_overlaps_inputs(&output, &inputs) {
        return Err(CmdError::loc(
            "输出路径不能与输入文件重合或位于待打包目录内部",
            "輸出路徑不能與輸入檔案重合或位於待打包資料夾內部",
            "Output path cannot match an input file or lie inside an input folder",
            "出力先は入力ファイルと同じ場所または入力フォルダ内に指定できません",
        ));
    }
    let opts = PackOptions {
        tier,
        encryption,
        password: if encryption.is_encrypted() {
            Some(Zeroizing::new(req.password))
        } else {
            None
        },
        scope_keys,
        kdf_preset: if req.kdf_high {
            KdfPreset::High
        } else {
            KdfPreset::Standard
        },
        build_index: req.build_index,
        ..Default::default()
    };

    let split_bytes = match req.split_size.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(spec) => Some(parse_volume_size(spec).map_err(CmdError::from_mizar)?),
        None => None,
    };

    let title = format!("压缩 — {}", tier.display_name());
    let on_prog = emit_progress_factory(app.clone(), title, Instant::now());

    let stats = tauri::async_runtime::spawn_blocking(move || {
        pack_paths_with_progress(&inputs, &output, &opts, Some(&on_prog))
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
    .map_err(CmdError::from_mizar)?;

    let final_output = if let Some(part_sz) = split_bytes {
        let src_arc = stats.output_path.clone();
        let sp_prog = emit_progress_factory(
            app,
            tr_ui("切分分卷", "分割分卷", "Splitting volumes", "ボリューム分割中"),
            Instant::now(),
        );
        let sp = tauri::async_runtime::spawn_blocking(move || {
            split_archive_volumes_with_progress(&src_arc, part_sz, true, Some(&sp_prog))
        })
        .await
        .map_err(|e| CmdError::plain(e.to_string()))?
        .map_err(CmdError::from_mizar)?;
        sp.part_paths
            .first()
            .cloned()
            .unwrap_or(stats.output_path)
    } else {
        stats.output_path
    };

    if let Some(ref pw) = pw_to_remember {
        state.record_password_if_allowed(pw.as_str(), Some(&final_output), None);
    }

    Ok(PackResultDto {
        output_path: final_output.to_string_lossy().into_owned(),
        files_packed: stats.file_count,
        raw_bytes: stats.raw_bytes,
        archive_bytes: stats.archive_bytes,
        deduplicated_refs: stats.deduplicated_refs,
        elapsed_ms: stats.elapsed_ms as u64,
    })
}

#[tauri::command]
pub async fn quick_pack(
    app: AppHandle,
    tier: String,
    target: String,
) -> Result<PackResultDto, CmdError> {
    let parsed_tier = tier.parse::<Tier>().unwrap_or(Tier::Balanced);
    let target_pb = PathBuf::from(target.trim());
    let parent = target_pb.parent().unwrap_or_else(|| Path::new("."));
    let stem = if target_pb.is_dir() {
        target_pb.file_name()
    } else {
        target_pb.file_stem().or_else(|| target_pb.file_name())
    }
    .and_then(|s| s.to_str())
    .unwrap_or("archive");
    let desired = parent.join(format!("{stem}.{}", parsed_tier.extension()));
    let output = unique_output_path(&desired);

    let opts = PackOptions {
        tier: parsed_tier,
        encryption: EncryptionMode::None,
        password: None,
        build_index: true,
        ..Default::default()
    };
    let title = format!("压缩 — {}", parsed_tier.display_name());
    let on_prog = emit_progress_factory(app, title, Instant::now());

    let stats = tauri::async_runtime::spawn_blocking(move || {
        pack_paths_with_progress(&[target_pb], &output, &opts, Some(&on_prog))
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
    .map_err(CmdError::from_mizar)?;

    Ok(PackResultDto {
        output_path: stats.output_path.to_string_lossy().into_owned(),
        files_packed: stats.file_count,
        raw_bytes: stats.raw_bytes,
        archive_bytes: stats.archive_bytes,
        deduplicated_refs: stats.deduplicated_refs,
        elapsed_ms: stats.elapsed_ms as u64,
    })
}

#[tauri::command]
pub async fn quick_pack_legacy(
    app: AppHandle,
    format: String,
    target: String,
) -> Result<PackResultDto, CmdError> {
    let fmt = LegacyFormat::parse(&format).ok_or_else(|| {
        CmdError::plain(format!(
            "{}{format}",
            tr_ui(
                "不支持的传统压缩包格式：",
                "不支援的傳統壓縮包格式：",
                "Unsupported legacy archive format: ",
                "未対応のアーカイブ形式: ",
            )
        ))
    })?;
    let target_pb = PathBuf::from(target.trim());
    let parent = target_pb.parent().unwrap_or_else(|| Path::new("."));
    let stem = if target_pb.is_dir() {
        target_pb.file_name()
    } else {
        target_pb.file_stem().or_else(|| target_pb.file_name())
    }
    .and_then(|s| s.to_str())
    .unwrap_or("archive");
    let desired = parent.join(format!("{stem}.{}", fmt.extension()));
    let output = unique_output_path(&desired);

    let title = format!("压缩 — {}", fmt.display_name());
    let on_prog = emit_progress_factory(app, title, Instant::now());

    let stats = tauri::async_runtime::spawn_blocking(move || {
        pack_legacy_with_progress(&[target_pb], &output, fmt, Some(&on_prog))
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
    .map_err(CmdError::from_mizar)?;

    Ok(PackResultDto {
        output_path: stats.output_path.to_string_lossy().into_owned(),
        files_packed: stats.file_count,
        raw_bytes: stats.raw_bytes,
        archive_bytes: stats.archive_bytes,
        deduplicated_refs: 0,
        elapsed_ms: stats.elapsed_ms as u64,
    })
}

#[tauri::command]
pub async fn pack_legacy_custom(
    app: AppHandle,
    state: State<'_, AppState>,
    inputs: Vec<String>,
    output_path: String,
    format: String,
    password: Option<String>,
    zip_encryption: Option<String>,
) -> Result<PackResultDto, CmdError> {
    if inputs.is_empty() {
        return Err(CmdError::loc(
            "请先添加至少一个文件或文件夹",
            "請先新增至少一個檔案或資料夾",
            "Add at least one file or folder",
            "ファイルまたはフォルダを1つ以上追加してください",
        ));
    }
    if output_path.trim().is_empty() {
        return Err(CmdError::loc(
            "请指定输出压缩包路径",
            "請指定輸出壓縮包路徑",
            "Specify an output archive path",
            "出力先アーカイブのパスを指定してください",
        ));
    }
    let fmt = LegacyFormat::parse(&format).ok_or_else(|| {
        CmdError::plain(format!(
            "{}{format}",
            tr_ui(
                "不支持的传统压缩包格式：",
                "不支援的傳統壓縮包格式：",
                "Unsupported legacy archive format: ",
                "未対応のアーカイブ形式: ",
            )
        ))
    })?;
    let pw_zero = password.filter(|s| !s.is_empty()).map(Zeroizing::new);
    if pw_zero.is_some() && matches!(fmt, LegacyFormat::Tar | LegacyFormat::TarGz) {
        return Err(CmdError::loc(
            "TAR / TAR.GZ 格式不支持密码加密，请选择 .zip、.7z 或 Mizar 格式",
            "TAR / TAR.GZ 格式不支援密碼加密，請選擇 .zip、.7z 或 Mizar 格式",
            "TAR / TAR.GZ does not support password encryption. Choose .zip, .7z, or a Mizar format.",
            "TAR / TAR.GZ はパスワード暗号化に対応していません。.zip / .7z または Mizar 形式を選択してください。",
        ));
    }
    let input_pbs: Vec<PathBuf> = inputs.into_iter().map(|s| PathBuf::from(s.trim())).collect();
    let out_pb = PathBuf::from(output_path.trim());
    if output_overlaps_inputs(&out_pb, &input_pbs) {
        return Err(CmdError::loc(
            "输出路径不能与输入文件重合或位于待打包目录内部",
            "輸出路徑不能與輸入檔案重合或位於待打包資料夾內部",
            "Output path cannot match an input file or lie inside an input folder",
            "出力先は入力ファイルと同じ場所または入力フォルダ内に指定できません",
        ));
    }
    let title = tr_ui(
        &format!("压缩 — {}", fmt.display_name()),
        &format!("壓縮 — {}", fmt.display_name()),
        &format!("Compressing ({})", fmt.display_name()),
        &format!("圧縮中 ({})", fmt.display_name()),
    );
    let on_prog = emit_progress_factory(app, title, Instant::now());

    let pw_for_task = pw_zero.clone();
    let zip_enc = zip_encryption
        .as_deref()
        .and_then(ZipEncryptionMode::parse)
        .unwrap_or_default();
    let stats = tauri::async_runtime::spawn_blocking(move || {
        pack_legacy_with_options_and_progress(
            &input_pbs,
            &out_pb,
            fmt,
            pw_for_task.as_deref().map(|s| s.as_str()),
            zip_enc,
            Some(&on_prog),
        )
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
    .map_err(CmdError::from_mizar)?;

    if let Some(ref pw) = pw_zero {
        state.record_password_if_allowed(pw.as_str(), Some(&stats.output_path), None);
    }

    Ok(PackResultDto {
        output_path: stats.output_path.to_string_lossy().into_owned(),
        files_packed: stats.file_count,
        raw_bytes: stats.raw_bytes,
        archive_bytes: stats.archive_bytes,
        deduplicated_refs: 0,
        elapsed_ms: stats.elapsed_ms as u64,
    })
}

#[tauri::command]
pub async fn convert_legacy(
    app: AppHandle,
    state: State<'_, AppState>,
    tier: String,
    input_path: Option<String>,
    password: Option<String>,
) -> Result<PackResultDto, CmdError> {
    let parsed_tier = tier.parse::<Tier>().unwrap_or(Tier::Balanced);
    let supplied_pw = password.filter(|s| !s.is_empty()).map(Zeroizing::new);
    let (src_path, legacy_pw) = if let Some(p) = input_path {
        (PathBuf::from(p), supplied_pw)
    } else {
        let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        let Some(ref leg) = guard.legacy else {
            return Err(CmdError::loc(
                "当前未打开传统格式压缩包",
                "目前未開啟傳統格式壓縮包",
                "No legacy archive is currently open",
                "従来形式のアーカイブが開かれていません",
            ));
        };
        (leg.path.clone(), supplied_pw.or_else(|| leg.password.clone()))
    };

    let stem = strip_archive_stem(&src_path);
    let parent = src_path.parent().unwrap_or_else(|| Path::new("."));
    let desired = parent.join(format!("{stem}.{}", parsed_tier.extension()));
    let out_path = unique_output_path(&desired);
    let src_encrypted = legacy_pw.is_some() || is_legacy_archive_encrypted(&src_path);
    let (encryption, pack_pw) = if src_encrypted {
        match legacy_pw.clone() {
            Some(pw) => (EncryptionMode::FullStealth, Some(pw)),
            None => (EncryptionMode::None, None),
        }
    } else {
        (EncryptionMode::None, None)
    };
    let opts = PackOptions {
        tier: parsed_tier,
        encryption,
        password: pack_pw,
        build_index: true,
        ..Default::default()
    };

    let title = tr_ui(
        &format!("转换为 .{}", parsed_tier.extension()),
        &format!("轉換為 .{}", parsed_tier.extension()),
        &format!("Converting to .{}", parsed_tier.extension()),
        &format!(".{} へ変換中", parsed_tier.extension()),
    );
    let on_prog = emit_progress_factory(app, title, Instant::now());

    let stats = tauri::async_runtime::spawn_blocking(move || {
        convert_legacy_to_mizar_with_progress(
            &src_path,
            &out_path,
            legacy_pw.as_deref().map(|s| s.as_str()),
            &opts,
            Some(&on_prog),
        )
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
    .map_err(CmdError::from_mizar)?;

    Ok(PackResultDto {
        output_path: stats.output_path.to_string_lossy().into_owned(),
        files_packed: stats.file_count,
        raw_bytes: stats.raw_bytes,
        archive_bytes: stats.archive_bytes,
        deduplicated_refs: stats.deduplicated_refs,
        elapsed_ms: stats.elapsed_ms as u64,
    })
}

#[tauri::command]
pub async fn convert_archive_to(
    app: AppHandle,
    state: State<'_, AppState>,
    req: ConvertArchiveRequest,
) -> Result<PackResultDto, CmdError> {
    let src_str = req.input_path.trim();
    let out_str = req.output_path.trim();
    if src_str.is_empty() {
        return Err(CmdError::loc(
            "源压缩包路径不能为空",
            "來源壓縮包路徑不能為空",
            "Source archive path is empty",
            "変換元アーカイブのパスが空です",
        ));
    }
    if out_str.is_empty() {
        return Err(CmdError::loc(
            "请指定输出文件路径",
            "請指定輸出檔案路徑",
            "Specify an output file path",
            "出力先ファイルパスを指定してください",
        ));
    }

    let src_pb = PathBuf::from(src_str);
    if !src_pb.is_file() {
        return Err(CmdError::loc(
            "源压缩包文件不存在",
            "來源壓縮包檔案不存在",
            "Source archive file does not exist",
            "変換元アーカイブが見つかりません",
        ));
    }

    enum TargetFmt {
        Mizar(Tier),
        Legacy(LegacyFormat),
    }

    let target_fmt = match req.target_format.trim().to_ascii_lowercase().as_str() {
        "fast" | "mzf" => TargetFmt::Mizar(Tier::Fast),
        "balanced" | "mzb" => TargetFmt::Mizar(Tier::Balanced),
        "extreme" | "mzx" => TargetFmt::Mizar(Tier::Extreme),
        "zip" => TargetFmt::Legacy(LegacyFormat::Zip),
        "7z" => TargetFmt::Legacy(LegacyFormat::SevenZ),
        "targz" | "tar.gz" | "tgz" => TargetFmt::Legacy(LegacyFormat::TarGz),
        other => {
            return Err(CmdError::plain(format!(
                "{}{other}",
                tr_ui(
                    "不支持的目标转换格式：",
                    "不支援的目標轉換格式：",
                    "Unsupported target format: ",
                    "未対応の変換先形式: ",
                )
            )));
        }
    };

    // Resolve effective output path (including auto-appended .mzf/.mzb/.mzx) BEFORE same-file
    // and overwrite guards so bare paths like `C:\data\backup` cannot bypass them!
    let raw_out_pb = PathBuf::from(out_str);
    let out_pb = match target_fmt {
        TargetFmt::Mizar(tier) => tier.resolve_output_path(&raw_out_pb),
        TargetFmt::Legacy(_) => raw_out_pb,
    };
    if paths_refer_to_same_file(&src_pb, &out_pb) {
        return Err(CmdError::loc(
            "输出路径不能与源压缩包相同，请更换格式、文件名或保存目录",
            "輸出路徑不能與來源壓縮包相同，請更換格式、檔名或儲存資料夾",
            "Output file cannot be the same as the source archive",
            "出力先は変換元アーカイブと同じファイルにできません",
        ));
    }
    let overwrite = req.overwrite.unwrap_or(false);
    if out_pb.exists() && !overwrite {
        return Err(CmdError::loc(
            "目标文件已存在，请更改文件名或勾选「覆盖已存在的同名文件」",
            "目標檔案已存在，請更改檔名或勾選「覆蓋已存在的同名檔案」",
            "Target file already exists. Rename it or enable overwrite.",
            "出力先ファイルが既に存在します。名前を変更するか上書きを有効にしてください。",
        ));
    }

    let session_pw = {
        let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        let same_open = guard
            .archive_path
            .as_ref()
            .map(|p| paths_refer_to_same_file(p, &src_pb))
            .unwrap_or(false);
        if same_open {
            guard
                .archive_password
                .clone()
                .or_else(|| guard.legacy.as_ref().and_then(|l| l.password.clone()))
        } else {
            None
        }
    };
    let user_supplied_pw = req
        .password
        .filter(|s| !s.is_empty())
        .map(Zeroizing::new);
    let initial_pw = user_supplied_pw.clone().or(session_pw);
    let preserve_password = req.preserve_password.unwrap_or(true);
    // Default encrypted conversion to `.zip` to strong AES-256 unless caller explicitly opts into ZipCrypto!
    let zip_enc_for_conv = req
        .zip_encryption
        .as_deref()
        .and_then(ZipEncryptionMode::parse)
        .unwrap_or(ZipEncryptionMode::Aes256);
    let vault_candidates = if initial_pw.is_none() {
        let max_fb = if is_mizar_file(&src_pb) { 3 } else { 10 };
        state.password_candidates(&src_pb, max_fb)
    } else {
        Vec::new()
    };
    let pw_to_save = user_supplied_pw;
    let remember_pw = req.remember_password;
    let src_pb_for_save = src_pb.clone();

    let title = match &target_fmt {
        TargetFmt::Mizar(t) => tr_ui(
            &format!("转换为 .{}", t.extension()),
            &format!("轉換為 .{}", t.extension()),
            &format!("Converting to .{}", t.extension()),
            &format!(".{} へ変換中", t.extension()),
        ),
        TargetFmt::Legacy(f) => tr_ui(
            &format!("转换为 {}", f.display_name()),
            &format!("轉換為 {}", f.display_name()),
            &format!("Converting to {}", f.display_name()),
            &format!("{} へ変換中", f.display_name()),
        ),
    };
    let on_prog = emit_progress_factory(app, title, Instant::now());

    let (res, src_was_actually_encrypted) =
        tauri::async_runtime::spawn_blocking(move || -> Result<(PackResultDto, bool), MizarError> {
            let src_is_mizar = is_mizar_file(&src_pb);
            let src_detected_encrypted = detect_archive_encrypted(&src_pb);
            if preserve_password
                && src_detected_encrypted
                && matches!(target_fmt, TargetFmt::Legacy(LegacyFormat::Tar | LegacyFormat::TarGz))
            {
                return Err(MizarError::InvalidInput(tr_ui(
                    "TAR.GZ 格式不支持密码加密。如需保留密码，请选择 .mzf / .mzb / .mzx / .zip / .7z；若确认转为无密码的 .tar.gz，请取消勾选「保留原密码」。",
                    "TAR.GZ 格式不支援密碼加密。如需保留密碼，請選擇 .mzf / .mzb / .mzx / .zip / .7z；若確認轉為無密碼的 .tar.gz，請取消勾選「保留原密碼」。",
                    "TAR.GZ does not support password encryption. Choose .mzf / .mzb / .mzx / .zip / .7z to keep the password, or uncheck \"Keep original password\" to output unencrypted TAR.GZ.",
                    "TAR.GZ 形式はパスワード暗号化に対応していません。パスワードを維持するには .mzf / .mzb / .mzx / .zip / .7z を選択するか、「元のパスワードを維持」のチェックを外してください。",
                )));
            }

            let pw_zero = if initial_pw.is_some() || !src_detected_encrypted || vault_candidates.is_empty() {
                initial_pw
            } else if src_is_mizar {
                probe_mizar_candidates(&src_pb, &vault_candidates)?.map(|(_, pw)| pw)
            } else {
                match list_legacy_with_meta(&src_pb, None) {
                    Ok(lst) => probe_legacy_candidates(&src_pb, Some(&lst), &vault_candidates)?
                        .map(|(_, pw)| pw),
                    Err(err) if is_auth_err(&err) => {
                        probe_legacy_candidates(&src_pb, None, &vault_candidates)?.map(|(_, pw)| pw)
                    }
                    Err(err) => return Err(err),
                }
            };

            let pw_ref = pw_zero.as_deref().map(|s| s.as_str());
            if preserve_password && src_detected_encrypted && pw_ref.is_none() {
                return Err(MizarError::PasswordRequired);
            }

            // Fast streaming path: legacy archive -> Mizar archive (zero-temp in RAM up to 512 MiB)
            if !src_is_mizar {
                if let TargetFmt::Mizar(tier) = target_fmt {
                    let (out_enc, out_pw) = if preserve_password && src_detected_encrypted {
                        match pw_zero.clone() {
                            Some(pw) => (EncryptionMode::FullStealth, Some(pw)),
                            None => (EncryptionMode::None, None),
                        }
                    } else {
                        (EncryptionMode::None, None)
                    };
                    let pack_opts = PackOptions {
                        tier,
                        encryption: out_enc,
                        password: out_pw,
                        build_index: true,
                        ..Default::default()
                    };
                    let stats = convert_legacy_to_mizar_with_progress(
                        &src_pb,
                        &out_pb,
                        pw_ref,
                        &pack_opts,
                        Some(&on_prog),
                    )?;
                    return Ok((
                        PackResultDto {
                            output_path: stats.output_path.to_string_lossy().into_owned(),
                            files_packed: stats.file_count,
                            raw_bytes: stats.raw_bytes,
                            archive_bytes: stats.archive_bytes,
                            deduplicated_refs: stats.deduplicated_refs,
                            elapsed_ms: stats.elapsed_ms as u64,
                        },
                        src_detected_encrypted,
                    ));
                }
            }

            // General path: Mizar -> Mizar, Mizar -> Legacy, or Legacy -> Legacy via private temp stage
            let salt = mizar_crypto::generate_salt();
            let nonce = u64::from_le_bytes(salt[..8].try_into().unwrap());
            let stage_dir = std::env::temp_dir().join(format!(
                "mizar-conv-{}-{:016x}",
                std::process::id(),
                nonce
            ));
            create_private_dir_all(&stage_dir)?;
            struct StageGuard(PathBuf);
            impl Drop for StageGuard {
                fn drop(&mut self) {
                    let _ = std::fs::remove_dir_all(&self.0);
                }
            }
            let _stage_guard = StageGuard(stage_dir.clone());

            let guard_opts = ExtractOptions {
                overwrite: true,
                ..Default::default()
            };
            let ext_cb = |ev: ProgressEvent| {
                on_prog(ProgressEvent {
                    phase: ev.phase,
                    fraction: 0.45 * ev.fraction.clamp(0.0, 1.0),
                    done_bytes: ev.done_bytes,
                    total_bytes: ev.total_bytes,
                    detail: ev.detail,
                });
            };
            let (src_was_encrypted, src_mizar_enc_mode, src_kdf_high) = if src_is_mizar {
                let arc = MizarArchive::open(&src_pb, pw_ref)?;
                let mode = arc.header().encryption_mode;
                let kdf_high = arc.header().kdf_mem_kib >= 256 * 1024;
                if mode.is_multi_scope() && !arc.access_scope().map(|s| s.is_master).unwrap_or(false) {
                    return Err(MizarError::InvalidInput(tr_ui(
                        "当前为多密码分域子钥匙视图，转换会丢失无权访问的分域文件；请先用管理员主密码解锁后再转换。",
                        "目前為多密碼分域子金鑰檢視，轉換會遺失無權存取的分域檔案；請先用管理員主密碼解鎖後再轉換。",
                        "Cannot convert a Multi-Key archive opened with a scoped key because inaccessible compartments would be lost; unlock with the master password first.",
                        "スコープキーで開かれたマルチキーアーカイブは変換できません（アクセス権のないファイルが失われます）。マスターパスワードで解除してから変換してください。",
                    )));
                }
                if mode.is_encrypted() && preserve_password && pw_ref.is_none() {
                    return Err(MizarError::PasswordRequired);
                }
                arc.extract_all_with_progress(&stage_dir, &guard_opts, Some(&ext_cb))?;
                (mode.is_encrypted(), mode, kdf_high)
            } else {
                extract_legacy_with_progress(&src_pb, &stage_dir, &guard_opts, pw_ref, Some(&ext_cb))?;
                (src_detected_encrypted, EncryptionMode::FullStealth, false)
            };

            let transfer_pw: Option<Zeroizing<String>> = if preserve_password && src_was_encrypted {
                pw_zero.clone()
            } else {
                None
            };

            let pack_cb = |ev: ProgressEvent| {
                on_prog(ProgressEvent {
                    phase: ev.phase,
                    fraction: 0.45 + 0.55 * ev.fraction.clamp(0.0, 1.0),
                    done_bytes: ev.done_bytes,
                    total_bytes: ev.total_bytes,
                    detail: ev.detail,
                });
            };
            let is_empty = std::fs::read_dir(&stage_dir)?.next().is_none();

            let dto = match target_fmt {
                TargetFmt::Mizar(tier) => {
                    let target_enc = if transfer_pw.is_some() {
                        match src_mizar_enc_mode {
                            EncryptionMode::ContentOnly => EncryptionMode::ContentOnly,
                            _ => EncryptionMode::FullStealth,
                        }
                    } else {
                        EncryptionMode::None
                    };
                    let pack_opts = PackOptions {
                        tier,
                        encryption: target_enc,
                        password: transfer_pw,
                        kdf_preset: if src_kdf_high {
                            KdfPreset::High
                        } else {
                            KdfPreset::Standard
                        },
                        build_index: true,
                        ..Default::default()
                    };
                    let stats = if is_empty {
                        pack_virtual_entries_with_progress(
                            Vec::new(),
                            &out_pb,
                            &pack_opts,
                            Some(&pack_cb),
                        )?
                    } else {
                        pack_paths_with_progress(
                            std::slice::from_ref(&stage_dir),
                            &out_pb,
                            &pack_opts,
                            Some(&pack_cb),
                        )?
                    };
                    PackResultDto {
                        output_path: stats.output_path.to_string_lossy().into_owned(),
                        files_packed: stats.file_count,
                        raw_bytes: stats.raw_bytes,
                        archive_bytes: stats.archive_bytes,
                        deduplicated_refs: stats.deduplicated_refs,
                        elapsed_ms: stats.elapsed_ms as u64,
                    }
                }
                TargetFmt::Legacy(fmt) => {
                    let stats = pack_legacy_with_options_and_progress(
                        std::slice::from_ref(&stage_dir),
                        &out_pb,
                        fmt,
                        transfer_pw.as_deref().map(|s| s.as_str()),
                        zip_enc_for_conv,
                        Some(&pack_cb),
                    )?;
                    PackResultDto {
                        output_path: stats.output_path.to_string_lossy().into_owned(),
                        files_packed: stats.file_count,
                        raw_bytes: stats.raw_bytes,
                        archive_bytes: stats.archive_bytes,
                        deduplicated_refs: 0,
                        elapsed_ms: stats.elapsed_ms as u64,
                    }
                }
            };
            Ok((dto, src_was_encrypted))
        })
        .await
        .map_err(|e| CmdError::plain(e.to_string()))?
        .map_err(CmdError::from_mizar)?;

    if src_was_actually_encrypted {
        if let Some(ref pw) = pw_to_save {
            state.record_password_if_allowed(pw.as_str(), Some(&src_pb_for_save), remember_pw);
            if preserve_password {
                state.record_password_if_allowed(
                    pw.as_str(),
                    Some(Path::new(&res.output_path)),
                    remember_pw,
                );
            }
        }
    }

    Ok(res)
}

#[tauri::command]
pub async fn split_current_archive(
    app: AppHandle,
    state: State<'_, AppState>,
    size_spec: String,
    keep_original: bool,
) -> Result<SplitResultDto, CmdError> {
    let part_sz = parse_volume_size(&size_spec).map_err(CmdError::from_mizar)?;
    let (expected_gen, arc_path, cached_pw, old_mount) = {
        let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        if guard.remote_url.is_some() {
            return Err(CmdError::loc(
                "远程压缩包不支持本地切分分卷",
                "遠端壓縮包不支援本機切分分卷",
                "Remote archives cannot be split locally",
                "リモートアーカイブは分割できません",
            ));
        }
        if guard.archive.is_none() {
            return Err(CmdError::loc(
                "请先打开一个本地 Mizar 压缩包",
                "請先開啟一個本機 Mizar 壓縮包",
                "Open a local Mizar archive first",
                "ローカルの Mizar アーカイブを開いてください",
            ));
        }
        let Some(p) = guard.archive_path.clone() else {
            return Err(CmdError::loc(
                "请先打开一个本地 Mizar 压缩包",
                "請先開啟一個本機 Mizar 壓縮包",
                "Open a local Mizar archive first",
                "ローカルの Mizar アーカイブを開いてください",
            ));
        };
        if is_split_volume_path(&p) {
            return Err(CmdError::loc(
                "当前压缩包已经是分卷格式",
                "目前壓縮包已經是分卷格式",
                "This archive is already split into volumes",
                "このアーカイブはすでに分割されています",
            ));
        }
        let mut mount = None;
        if !keep_original {
            mount = guard.take_mount_for_unmount();
            guard.archive = None;
            guard.latest_archive = None;
        }
        (guard.session_gen, p, guard.archive_password.clone(), mount)
    };
    if let Some(mut m) = old_mount {
        let _ = tauri::async_runtime::spawn_blocking(move || {
            let _ = m.unmount();
        })
        .await;
    }
    let on_prog = emit_progress_factory(
        app,
        tr_ui("切分分卷", "分割分卷", "Splitting volumes", "ボリューム分割中"),
        Instant::now(),
    );
    let p_split = arc_path.clone();
    let res = tauri::async_runtime::spawn_blocking(move || {
        split_archive_volumes_with_progress(&p_split, part_sz, !keep_original, Some(&on_prog))
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?;

    let st = match res {
        Ok(s) => s,
        Err(e) => {
            if !keep_original && arc_path.exists() {
                let p_re = arc_path.clone();
                if let Ok(Ok((arc, snaps))) = tauri::async_runtime::spawn_blocking(move || {
                    let a = MizarArchive::open(&p_re, cached_pw.as_deref().map(|s| s.as_str()))?;
                    let s = a.list_snapshots().map(|v| v.len()).unwrap_or(1);
                    Ok::<_, MizarError>((Arc::new(a), s))
                })
                .await
                {
                    let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
                    if guard.session_gen == expected_gen {
                        guard.latest_archive = Some(arc.clone());
                        guard.archive = Some(arc);
                        guard.active_version = snaps;
                        guard.total_snapshots = snaps;
                    }
                }
            }
            return Err(CmdError::from_mizar(e));
        }
    };

    if !keep_original {
        // Original archive was deleted: either seamlessly reopen Part 1 or clear stale archive_path!
        if let Some(first_part) = st.part_paths.first().cloned() {
            let p_open = first_part.clone();
            let pw_open = cached_pw.clone();
            let reopened = tauri::async_runtime::spawn_blocking(move || {
                let a = MizarArchive::open(&p_open, pw_open.as_deref().map(|s| s.as_str()))?;
                let s = a.list_snapshots().map(|v| v.len()).unwrap_or(1);
                Ok::<_, MizarError>((Arc::new(a), s))
            })
            .await
            .ok()
            .and_then(|r| r.ok());

            let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
            if guard.session_gen == expected_gen {
                if let Some((arc, snaps)) = reopened {
                    guard.archive_path = Some(first_part);
                    guard.latest_archive = Some(arc.clone());
                    guard.archive = Some(arc);
                    guard.active_version = snaps;
                    guard.total_snapshots = snaps;
                } else {
                    guard.archive_path = None;
                    guard.archive_password = None;
                }
            }
        }
    }

    Ok(SplitResultDto {
        part_paths: st
            .part_paths
            .into_iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect(),
        total_bytes: st.total_bytes,
        part_size: st.part_size,
        elapsed_ms: st.elapsed_ms as u64,
    })
}

#[tauri::command]
pub async fn merge_volume_archive(
    app: AppHandle,
    state: State<'_, AppState>,
    part_path: Option<String>,
) -> Result<MergeResultDto, CmdError> {
    let target_part = match part_path.filter(|s| !s.trim().is_empty()) {
        Some(s) => PathBuf::from(s),
        None => {
            let open_part = {
                let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
                guard
                    .archive_path
                    .clone()
                    .filter(|p| is_split_volume_path(p))
            };
            match open_part {
                Some(p) => p,
                None => {
                    let dlg_title = tr_ui(
                        "选择任意分卷文件（如 *.part001.mzb 或 *.mzb.001）",
                        "選擇任意分卷檔案（如 *.part001.mzb 或 *.mzb.001）",
                        "Select any volume file (e.g. *.part001.mzb or *.mzb.001)",
                        "分割ボリュームを選択 (*.part001.mzb / *.mzb.001)",
                    );
                    let f_vol = tr_ui(
                        "Mizar 分卷文件 (*.part001.mzf/.mzb/.mzx, *.001)",
                        "Mizar 分卷檔案 (*.part001.mzf/.mzb/.mzx, *.001)",
                        "Mizar Split Volumes (*.part001.mzf/.mzb/.mzx, *.001)",
                        "Mizar 分割ボリューム (*.part001.mzf/.mzb/.mzx, *.001)",
                    );
                    let f_all = tr_ui("所有文件", "所有檔案", "All Files", "すべてのファイル");
                    let picked = tauri::async_runtime::spawn_blocking(move || {
                        rfd::FileDialog::new()
                            .set_title(&dlg_title)
                            .add_filter(&f_vol, &["mzf", "mzb", "mzx", "001", "002", "003"])
                            .add_filter(&f_all, &["*"])
                            .pick_file()
                    })
                    .await
                    .map_err(|e| CmdError::plain(e.to_string()))?;
                    let Some(p) = picked else {
                        return Err(CmdError {
                            code: "CANCELLED",
                            message: tr_ui(
                                "已取消合卷",
                                "已取消合併分卷",
                                "Volume merge cancelled",
                                "ボリューム結合をキャンセルしました",
                            ),
                        });
                    };
                    p
                }
            }
        }
    };

    let on_prog = emit_progress_factory(
        app,
        tr_ui("合并分卷压缩包", "合併分卷壓縮包", "Merging volumes", "ボリュームを結合中"),
        Instant::now(),
    );
    let st = tauri::async_runtime::spawn_blocking(move || {
        merge_archive_volumes_with_progress(&target_part, None, Some(&on_prog))
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
    .map_err(CmdError::from_mizar)?;

    Ok(MergeResultDto {
        output_path: st.output_path.to_string_lossy().into_owned(),
        parts_merged: st.parts_merged,
        total_bytes: st.total_bytes,
        elapsed_ms: st.elapsed_ms as u64,
    })
}
