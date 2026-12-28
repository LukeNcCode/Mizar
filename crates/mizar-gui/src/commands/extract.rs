use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::Instant;

use mizar_core::legacy::{
    extract_legacy_selected_with_progress, extract_legacy_with_progress,
    is_legacy_archive_encrypted, list_legacy, list_legacy_with_meta, read_legacy_file,
};
use mizar_core::{ExtractOptions, MizarArchive, MizarError};
use mizar_format::path_safety::{normalize_archive_path, safe_join_extract_path};
use mizar_format::{EncryptionMode, FormatError};
use tauri::{AppHandle, State, WebviewWindow};
use zeroize::Zeroizing;

use crate::commands::window::pick_extract_dir;
use crate::dto::{remote_display_name, ExtractRequest, ExtractResultDto};
use crate::platform;
use crate::state::{
    create_private_dir_all, emit_progress_factory, is_auth_err, is_mizar_file,
    probe_legacy_candidates, probe_mizar_candidates, strip_archive_stem, tr_ui, unique_dir_path,
    AppState, CmdError,
};

#[tauri::command]
pub async fn start_drag_out(
    app: AppHandle,
    window: WebviewWindow,
    state: State<'_, AppState>,
    paths: Vec<String>,
    base_dir: Option<String>,
) -> Result<bool, CmdError> {
    if !platform::capabilities().supports_drag_out {
        return Err(CmdError::loc(
            "当前系统暂不支持列表拖出解压",
            "目前系統暫不支援列表拖出解壓",
            "Native drag-out extraction is not supported on this platform yet",
            "このプラットフォームではドラッグ展開にまだ対応していません",
        ));
    }
    let clean_paths: Vec<String> = paths
        .into_iter()
        .map(|s| s.trim().trim_matches('/').trim_matches('\\').to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if clean_paths.is_empty() {
        return Ok(false);
    }

    let (arc_opt, leg_opt, seq) = {
        let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        guard.ephemeral_seq = guard.ephemeral_seq.wrapping_add(1);
        (guard.archive.clone(), guard.legacy.clone(), guard.ephemeral_seq)
    };
    if arc_opt.is_none() && leg_opt.is_none() {
        return Err(CmdError::loc(
            "当前尚未打开压缩包",
            "目前尚未開啟壓縮包",
            "No archive is currently open",
            "アーカイブが開かれていません",
        ));
    }

    // Prevent concurrent drag-out sessions via atomic CAS (never blindly overwrite flag).
    if state
        .is_dragging_out
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Ok(false);
    }
    struct DragFlagGuard<'a>(&'a std::sync::atomic::AtomicBool);
    impl Drop for DragFlagGuard<'_> {
        fn drop(&mut self) {
            self.0.store(false, Ordering::Release);
        }
    }
    let _drag_guard = DragFlagGuard(&state.is_dragging_out);

    // Stage into a dedicated `mizar-drag-*` root outside `ephemeral_root` so closing Mizar
    // immediately after dropping a large folder won't kill Finder/Nautilus/Explorer's async copy.
    let salt = mizar_crypto::generate_salt();
    let nonce = u64::from_le_bytes(salt[..8].try_into().unwrap());
    let stage_dir = std::env::temp_dir()
        .join(format!("mizar-drag-{}-{nonce:016x}-{seq}", std::process::id()));
    let paths_for_ext = clean_paths.clone();
    let stage_for_ext = stage_dir.clone();
    let base_clean = base_dir
        .unwrap_or_default()
        .trim()
        .trim_matches('/')
        .trim_matches('\\')
        .to_string();

    let extracted = tauri::async_runtime::spawn_blocking(move || {
        create_private_dir_all(&stage_for_ext).map_err(|e| CmdError::plain(e.to_string()))?;
        let opts = ExtractOptions {
            overwrite: true,
            ..Default::default()
        };
        if let Some(leg) = leg_opt {
            extract_legacy_selected_with_progress(
                &leg.path,
                &paths_for_ext,
                &stage_for_ext,
                &opts,
                leg.password.as_deref().map(|s| s.as_str()),
                None,
            )
            .map_err(CmdError::from_mizar)?;
        } else if let Some(arc) = arc_opt {
            arc.extract_selected_with_progress(&paths_for_ext, &stage_for_ext, &opts, None)
                .map_err(CmdError::from_mizar)?;
        }

        let mut parent = if base_clean.is_empty() {
            stage_for_ext.clone()
        } else {
            let norm_base = normalize_archive_path(&base_clean)
                .map_err(|e| CmdError::from_mizar(MizarError::Format(FormatError::from(e))))?;
            safe_join_extract_path(&stage_for_ext, &norm_base)
                .map_err(|e| CmdError::from_mizar(MizarError::Format(FormatError::from(e))))?
        };

        let mut children = Vec::new();
        for rel in &paths_for_ext {
            let norm_rel = normalize_archive_path(rel)
                .map_err(|e| CmdError::from_mizar(MizarError::Format(FormatError::from(e))))?;
            let full = safe_join_extract_path(&stage_for_ext, &norm_rel)
                .map_err(|e| CmdError::from_mizar(MizarError::Format(FormatError::from(e))))?;
            if full.exists() {
                children.push(full);
            }
        }

        // Ensure every dragged item is a direct single-level child of `parent` (required by
        // Windows `SHCreateDataObject` PCUITEMID_CHILD_ARRAY contract when dragging multi-folder
        // filtered search results).
        let all_direct_children = children.iter().all(|c| c.parent() == Some(parent.as_path()));
        if !children.is_empty() && !all_direct_children {
            let flat_dir = stage_for_ext.join("_flat");
            create_private_dir_all(&flat_dir).map_err(|e| CmdError::plain(e.to_string()))?;
            let mut flat_children = Vec::with_capacity(children.len());
            for item in children {
                let Some(fname) = item.file_name() else {
                    continue;
                };
                let target = crate::state::unique_output_path(&flat_dir.join(fname));
                if std::fs::rename(&item, &target).is_ok() {
                    flat_children.push(target);
                }
            }
            parent = flat_dir;
            children = flat_children;
        }

        Ok::<_, CmdError>((parent, children))
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()));

    let (parent_dir, child_paths) = match extracted {
        Ok(Ok(pair)) => pair,
        Ok(Err(e)) | Err(e) => {
            let _ = std::fs::remove_dir_all(&stage_dir);
            return Err(e);
        }
    };

    if child_paths.is_empty() || !parent_dir.exists() {
        let _ = std::fs::remove_dir_all(&stage_dir);
        return Ok(false);
    }

    let (tx, rx) = std::sync::mpsc::channel::<Result<bool, String>>();
    let p_clone = parent_dir.clone();
    let c_clone = child_paths.clone();
    let win_clone = window.clone();
    let dispatch_res = app.run_on_main_thread(move || {
        platform::start_native_file_drag(&win_clone, &p_clone, &c_clone, tx);
    });
    let drag_result = match dispatch_res {
        Ok(()) => match tauri::async_runtime::spawn_blocking(move || {
            // On Windows, DoDragDrop is synchronous and always signals completion.
            // On macOS/Linux, async drag callbacks can fail to fire on Wayland/button-release,
            // so bound the wait to prevent permanently bricking `is_dragging_out`.
            #[cfg(windows)]
            {
                rx.recv().unwrap_or(Ok(false))
            }
            #[cfg(not(windows))]
            {
                match rx.recv_timeout(std::time::Duration::from_secs(45)) {
                    Ok(res) => res,
                    Err(_) => Ok(false),
                }
            }
        })
        .await
        {
            Ok(r) => r,
            Err(e) => Err(e.to_string()),
        },
        Err(e) => Err(e.to_string()),
    };
    drop(_drag_guard);

    match drag_result {
        Ok(true) => Ok(true),
        Ok(false) => {
            // Some Linux file managers report Cancel even when an async copy started;
            // keep the folder briefly and let `sweep_stale_ephemeral_roots` clean it up.
            #[cfg(not(target_os = "linux"))]
            {
                let _ = std::fs::remove_dir_all(&stage_dir);
            }
            Ok(false)
        }
        Err(msg) => {
            let _ = std::fs::remove_dir_all(&stage_dir);
            Err(CmdError::plain(msg))
        }
    }
}

/// Smart Extract destination rule:
/// - Empty archive or single top-level item (1 single file OR 1 single top-level folder) -> extract directly into target folder (returns `false`)
/// - 2+ distinct top-level items -> create a subfolder named after the archive stem (returns `true`)
pub fn smart_extract_needs_subfolder<S: AsRef<str>>(entry_paths: &[S]) -> bool {
    let mut first_top: Option<&str> = None;
    for raw in entry_paths {
        let trimmed = raw.as_ref().trim_matches('/');
        if trimmed.is_empty() {
            continue;
        }
        let top = trimmed.split('/').next().unwrap_or(trimmed);
        if top.is_empty() {
            continue;
        }
        match first_top {
            None => first_top = Some(top),
            Some(prev) if prev != top => return true,
            Some(_) => {}
        }
    }
    false
}

fn resolve_dest_dir(base_dir: &Path, arc_path: &Path, use_subfolder: bool, overwrite: bool) -> PathBuf {
    if use_subfolder {
        let stem = strip_archive_stem(arc_path);
        let sub = base_dir.join(&stem);
        let safe_sub = if sub.parent() == Some(base_dir) {
            sub
        } else {
            base_dir.join("archive")
        };
        if overwrite {
            safe_sub
        } else {
            unique_dir_path(&safe_sub)
        }
    } else {
        base_dir.to_path_buf()
    }
}

#[tauri::command]
pub async fn extract_archive(
    app: AppHandle,
    state: State<'_, AppState>,
    req: ExtractRequest,
) -> Result<ExtractResultDto, CmdError> {
    // Mode 1: Quick extract / Smart Extract / "Extract To..." launched from Explorer context menu
    if let Some(qpath) = req.quick_archive {
        let arc_pb = PathBuf::from(qpath);
        let mode = match req.extract_mode.as_deref() {
            Some("smart") => "smart",
            Some("here") => "here",
            Some("subfolder") => "subfolder",
            _ => {
                if req.quick_to_subfolder.unwrap_or(true) {
                    "subfolder"
                } else {
                    "here"
                }
            }
        };
        let overwrite = req.overwrite.unwrap_or(false);
        let base_dir = req
            .dest_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| arc_pb.parent().unwrap_or_else(|| Path::new(".")).to_path_buf());
        let user_pw = req.password.filter(|s| !s.is_empty()).map(Zeroizing::new);
        let is_mizar = is_mizar_file(&arc_pb);
        let candidates = if user_pw.is_none() {
            state.password_candidates(&arc_pb, if is_mizar { 3 } else { 10 })
        } else {
            Vec::new()
        };
        let title = match mode {
            "smart" => tr_ui("智能解压", "智慧解壓", "Smart Extracting", "スマート展開中"),
            "subfolder" => tr_ui("解压到文件夹", "解壓至資料夾", "Extracting to folder", "フォルダへ展開中"),
            _ => tr_ui("解压到选定文件夹", "解壓至選定資料夾", "Extracting to folder", "指定フォルダへ展開中"),
        };
        let on_prog = emit_progress_factory(app, title, Instant::now());
        let arc_for_task = arc_pb.clone();
        let user_pw_clone = user_pw.clone();

        let (stats, final_dest, used_pw, auto_unlocked) = tauri::async_runtime::spawn_blocking(
            move || -> Result<_, MizarError> {
                let opts = ExtractOptions {
                    overwrite,
                    ..Default::default()
                };
                if is_mizar {
                    let (arc, resolved_pw, auto_ok) = if let Some(ref pw) = user_pw_clone {
                        (MizarArchive::open(&arc_for_task, Some(pw.as_str()))?, user_pw_clone, false)
                    } else {
                        match MizarArchive::open(&arc_for_task, None) {
                            Ok(arc) if arc.header().encryption_mode == EncryptionMode::ContentOnly => {
                                match probe_mizar_candidates(&arc_for_task, &candidates)? {
                                    Some((a, pw)) => (a, Some(pw), true),
                                    None => (arc, None, false),
                                }
                            }
                            Ok(arc) => (arc, None, false),
                            Err(err) if is_auth_err(&err) && !candidates.is_empty() => {
                                match probe_mizar_candidates(&arc_for_task, &candidates)? {
                                    Some((a, pw)) => (a, Some(pw), true),
                                    None => return Err(err),
                                }
                            }
                            Err(err) => return Err(err),
                        }
                    };

                    let use_sub = match mode {
                        "smart" => {
                            let paths: Vec<&str> = arc.files().iter().map(|f| f.path.as_str()).collect();
                            smart_extract_needs_subfolder(&paths)
                        }
                        "subfolder" => true,
                        _ => false,
                    };
                    let dest = resolve_dest_dir(&base_dir, &arc_for_task, use_sub, overwrite);
                    let st = arc.extract_all_with_progress(&dest, &opts, Some(&on_prog))?;
                    Ok((st, dest, resolved_pw, auto_ok))
                } else {
                    // Legacy archive: resolve saved password if encrypted and no password supplied
                    let mut resolved_pw = user_pw_clone;
                    let mut auto_ok = false;
                    let mut cached_entries = None;

                    if resolved_pw.is_none() && !candidates.is_empty() {
                        match list_legacy_with_meta(&arc_for_task, None) {
                            Ok(lst) => {
                                if is_legacy_archive_encrypted(&arc_for_task) {
                                    if let Some((_, ok_pw)) = probe_legacy_candidates(
                                        &arc_for_task,
                                        Some(&lst),
                                        &candidates,
                                    )? {
                                        resolved_pw = Some(ok_pw);
                                        auto_ok = true;
                                    }
                                }
                                cached_entries = Some(lst.entries);
                            }
                            Err(err) if is_auth_err(&err) => {
                                if let Some((ok_lst, ok_pw)) =
                                    probe_legacy_candidates(&arc_for_task, None, &candidates)?
                                {
                                    resolved_pw = Some(ok_pw);
                                    auto_ok = true;
                                    cached_entries = Some(ok_lst.entries);
                                }
                            }
                            Err(err) => return Err(err),
                        }
                    }

                    let use_sub = match mode {
                        "smart" => {
                            let entries = match cached_entries {
                                Some(e) => e,
                                None => list_legacy(
                                    &arc_for_task,
                                    resolved_pw.as_deref().map(|s| s.as_str()),
                                )?,
                            };
                            let paths: Vec<&str> = entries.iter().map(|e| e.path.as_str()).collect();
                            smart_extract_needs_subfolder(&paths)
                        }
                        "subfolder" => true,
                        _ => false,
                    };
                    let dest = resolve_dest_dir(&base_dir, &arc_for_task, use_sub, overwrite);
                    let st = extract_legacy_with_progress(
                        &arc_for_task,
                        &dest,
                        &opts,
                        resolved_pw.as_deref().map(|s| s.as_str()),
                        Some(&on_prog),
                    )?;
                    Ok((st, dest, resolved_pw, auto_ok))
                }
            },
        )
        .await
        .map_err(|e| CmdError::plain(e.to_string()))?
        .map_err(CmdError::from_mizar)?;

        if let Some(ref pw) = used_pw {
            if auto_unlocked {
                state.record_password_if_allowed(pw.as_str(), Some(&arc_pb), None);
            } else {
                state.record_password_if_allowed(pw.as_str(), Some(&arc_pb), req.remember_password);
            }
        }

        return Ok(ExtractResultDto {
            dest_dir: final_dest.to_string_lossy().into_owned(),
            files_extracted: stats.files_extracted,
            bytes_extracted: stats.bytes_extracted,
            elapsed_ms: stats.elapsed_ms as u64,
        });
    }

    // Mode 2: Interactive extract of currently open archive
    let (arc_opt, leg_opt, open_arc_path, open_remote_url, has_mizar_pw) = {
        let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        (
            guard.archive.clone(),
            guard.legacy.clone(),
            guard.archive_path.clone(),
            guard.remote_url.clone(),
            guard.archive_password.is_some(),
        )
    };

    // Fail fast BEFORE popping the OS folder picker if the open archive is still locked!
    if let Some(ref leg) = leg_opt {
        if leg.password.is_none() {
            let needs_pw = if req.selected_paths.is_empty() {
                leg.entries.iter().any(|e| e.is_encrypted) || is_legacy_archive_encrypted(&leg.path)
            } else {
                leg.entries.iter().any(|e| {
                    e.is_encrypted
                        && req.selected_paths.iter().any(|sel| {
                            let s = sel.trim_matches('/');
                            e.path == s || e.path.starts_with(&format!("{s}/"))
                        })
                })
            };
            if needs_pw {
                return Err(CmdError::from_mizar(MizarError::PasswordRequired));
            }
        }
    } else if let Some(ref arc) = arc_opt {
        if arc.header().encryption_mode.is_encrypted() && !has_mizar_pw {
            return Err(CmdError::from_mizar(MizarError::PasswordRequired));
        }
    } else {
        return Err(CmdError::loc(
            "请先打开一个压缩包",
            "請先開啟一個壓縮包",
            "Open an archive first",
            "先にアーカイブを開いてください",
        ));
    }

    let base_dest_dir = match req.dest_dir {
        Some(d) if !d.trim().is_empty() => PathBuf::from(d),
        _ => {
            let picked = pick_extract_dir().await;
            let Some(d) = picked else {
                return Err(CmdError {
                    code: "CANCELLED",
                    message: tr_ui("已取消解压", "已取消解壓", "Extraction cancelled", "展開をキャンセルしました"),
                });
            };
            PathBuf::from(d)
        }
    };
    let gui_overwrite = req.overwrite.unwrap_or(false);
    let gui_mode = if !req.selected_paths.is_empty() {
        "here"
    } else {
        match req.extract_mode.as_deref() {
            Some("smart") => "smart",
            Some("subfolder") => "subfolder",
            Some("here") => "here",
            _ => {
                if state
                    .prefs
                    .lock()
                    .map(|p| p.smart_extract_in_gui)
                    .unwrap_or(true)
                {
                    "smart"
                } else {
                    "here"
                }
            }
        }
    };

    if let Some(leg) = leg_opt {
        let selected = req.selected_paths;
        let use_sub = match gui_mode {
            "subfolder" => true,
            "smart" => {
                let paths: Vec<&str> = leg.entries.iter().map(|e| e.path.as_str()).collect();
                smart_extract_needs_subfolder(&paths)
            }
            _ => false,
        };
        let dest_dir = resolve_dest_dir(&base_dest_dir, &leg.path, use_sub, gui_overwrite);
        let title = if !selected.is_empty() {
            tr_ui(
                &format!("提取 {} 项", selected.len()),
                &format!("擷取 {} 項", selected.len()),
                &format!("Extracting {} item(s)", selected.len()),
                &format!("{} 項目を展開中", selected.len()),
            )
        } else {
            tr_ui(
                &format!("解压 {}", leg.format.display_name()),
                &format!("解壓 {}", leg.format.display_name()),
                &format!("Extracting {}", leg.format.display_name()),
                &format!("{} を展開中", leg.format.display_name()),
            )
        };
        let on_prog = emit_progress_factory(app, title, Instant::now());
        let dest_clone = dest_dir.clone();
        let stats = tauri::async_runtime::spawn_blocking(move || {
            let opts = ExtractOptions {
                overwrite: gui_overwrite,
                ..Default::default()
            };
            let pw = leg.password.as_deref().map(|s| s.as_str());
            if selected.is_empty() {
                extract_legacy_with_progress(&leg.path, &dest_clone, &opts, pw, Some(&on_prog))
            } else {
                extract_legacy_selected_with_progress(
                    &leg.path,
                    &selected,
                    &dest_clone,
                    &opts,
                    pw,
                    Some(&on_prog),
                )
            }
        })
        .await
        .map_err(|e| CmdError::plain(e.to_string()))?
        .map_err(CmdError::from_mizar)?;

        return Ok(ExtractResultDto {
            dest_dir: dest_dir.to_string_lossy().into_owned(),
            files_extracted: stats.files_extracted,
            bytes_extracted: stats.bytes_extracted,
            elapsed_ms: stats.elapsed_ms as u64,
        });
    }

    let Some(arc) = arc_opt else {
        return Err(CmdError::loc(
            "请先打开一个压缩包",
            "請先開啟一個壓縮包",
            "Open an archive first",
            "先にアーカイブを開いてください",
        ));
    };

    let selected = req.selected_paths;
    let use_sub = match gui_mode {
        "subfolder" => true,
        "smart" => {
            let paths: Vec<&str> = arc.files().iter().map(|f| f.path.as_str()).collect();
            smart_extract_needs_subfolder(&paths)
        }
        _ => false,
    };
    let remote_pb = open_remote_url
        .as_deref()
        .map(|u| PathBuf::from(remote_display_name(u)));
    let fallback_pb = PathBuf::from("archive.mzb");
    let arc_ref = open_arc_path
        .as_deref()
        .or(remote_pb.as_deref())
        .unwrap_or(&fallback_pb);
    let dest_dir = resolve_dest_dir(&base_dest_dir, arc_ref, use_sub, gui_overwrite);
    let title = if !selected.is_empty() {
        let n = selected.len();
        tr_ui(
            &format!("提取 {n} 项"),
            &format!("擷取 {n} 項"),
            &format!("Extracting {n} items"),
            &format!("{n} 件を展開中"),
        )
    } else {
        tr_ui("解压全部文件", "解壓全部檔案", "Extracting all files", "すべて展開中")
    };
    let on_prog = emit_progress_factory(app, title, Instant::now());
    let dest_clone = dest_dir.clone();

    let stats = tauri::async_runtime::spawn_blocking(move || {
        let opts = ExtractOptions {
            overwrite: gui_overwrite,
            ..Default::default()
        };
        if selected.is_empty() {
            arc.extract_all_with_progress(&dest_clone, &opts, Some(&on_prog))
        } else {
            arc.extract_selected_with_progress(&selected, &dest_clone, &opts, Some(&on_prog))
        }
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
    .map_err(CmdError::from_mizar)?;

    Ok(ExtractResultDto {
        dest_dir: dest_dir.to_string_lossy().into_owned(),
        files_extracted: stats.files_extracted,
        bytes_extracted: stats.bytes_extracted,
        elapsed_ms: stats.elapsed_ms as u64,
    })
}

#[tauri::command]
pub async fn extract_single_file(
    state: State<'_, AppState>,
    archive_path: String,
) -> Result<String, CmdError> {
    let (arc_opt, leg_opt, has_mizar_pw) = {
        let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        (
            guard.archive.clone(),
            guard.legacy.clone(),
            guard.archive_password.is_some(),
        )
    };

    // Fail fast BEFORE popping the Save-As dialog if the target entry requires unlocking!
    if let Some(ref leg) = leg_opt {
        if leg.password.is_none() {
            let entry_enc = leg
                .entries
                .iter()
                .find(|e| e.path == archive_path)
                .map(|e| e.is_encrypted)
                .unwrap_or_else(|| is_legacy_archive_encrypted(&leg.path));
            if entry_enc {
                return Err(CmdError::from_mizar(MizarError::PasswordRequired));
            }
        }
    } else if let Some(ref arc) = arc_opt {
        if arc.header().encryption_mode.is_encrypted() && !has_mizar_pw {
            return Err(CmdError::from_mizar(MizarError::PasswordRequired));
        }
    } else {
        return Err(CmdError::loc(
            "当前未打开压缩包",
            "目前未開啟壓縮包",
            "No archive is currently open",
            "アーカイブが開かれていません",
        ));
    }

    let default_name = Path::new(&archive_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("extracted.bin")
        .to_string();

    let dlg_title = tr_ui("提取文件", "擷取檔案", "Extract file", "ファイルを展開");
    let save_to = tauri::async_runtime::spawn_blocking(move || {
        rfd::FileDialog::new()
            .set_title(&dlg_title)
            .set_file_name(&default_name)
            .save_file()
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?;

    let Some(save_to) = save_to else {
        return Err(CmdError {
            code: "CANCELLED",
            message: tr_ui("已取消保存", "已取消儲存", "Save cancelled", "保存をキャンセルしました"),
        });
    };

    let out_path = save_to.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let data = if let Some(leg) = leg_opt {
            read_legacy_file(
                &leg.path,
                &archive_path,
                leg.password.as_deref().map(|s| s.as_str()),
            )?
        } else if let Some(arc) = arc_opt {
            arc.read_file(&archive_path)?
        } else {
            return Err(MizarError::InvalidInput(tr_ui(
                "当前未打开压缩包",
                "目前未開啟壓縮包",
                "No archive is currently open",
                "アーカイブが開かれていません",
            )));
        };
        std::fs::write(&out_path, data)?;
        Ok::<_, MizarError>(())
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
    .map_err(CmdError::from_mizar)?;

    Ok(save_to.to_string_lossy().into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smart_extract_rule_handles_single_and_multiple_top_level_entries() {
        let empty: [&str; 0] = [];
        assert!(!smart_extract_needs_subfolder(&empty));
        assert!(!smart_extract_needs_subfolder(&["readme.txt"]));
        assert!(!smart_extract_needs_subfolder(&[
            "project/Cargo.toml",
            "project/src/main.rs",
            "project/src/lib.rs",
        ]));
        assert!(smart_extract_needs_subfolder(&["a.txt", "b.txt"]));
        assert!(smart_extract_needs_subfolder(&["project/a.txt", "README.md"]));
        assert!(smart_extract_needs_subfolder(&["dir1/a.txt", "dir2/b.txt"]));
    }
}
