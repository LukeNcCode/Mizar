use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::Instant;

use mizar_core::legacy::{
    extract_legacy_selected_with_progress, extract_legacy_with_progress, read_legacy_file,
};
use mizar_core::{ExtractOptions, MizarArchive, MizarError};
use mizar_format::path_safety::{normalize_archive_path, safe_join_extract_path};
use mizar_format::FormatError;
use tauri::{AppHandle, State};
use zeroize::Zeroizing;

use crate::commands::window::pick_extract_dir;
use crate::dto::{ExtractRequest, ExtractResultDto};
use crate::platform;
use crate::state::{
    create_private_dir_all, emit_progress_factory, is_mizar_file, strip_archive_stem, tr_ui,
    unique_output_path, AppState, CmdError,
};

#[tauri::command]
pub async fn start_drag_out(
    app: AppHandle,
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

    let (arc_opt, leg_opt, sandbox_root, seq) = {
        let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        guard.ephemeral_seq = guard.ephemeral_seq.wrapping_add(1);
        (
            guard.archive.clone(),
            guard.legacy.clone(),
            guard.ephemeral_root.clone(),
            guard.ephemeral_seq,
        )
    };
    if arc_opt.is_none() && leg_opt.is_none() {
        return Err(CmdError::loc(
            "当前尚未打开压缩包",
            "目前尚未開啟壓縮包",
            "No archive is currently open",
            "アーカイブが開かれていません",
        ));
    }

    let stage_dir = sandbox_root.join(format!("drag-{seq}"));
    let paths_for_ext = clean_paths.clone();
    let stage_for_ext = stage_dir.clone();
    let base_clean = base_dir
        .unwrap_or_default()
        .trim()
        .trim_matches('/')
        .trim_matches('\\')
        .to_string();

    let extracted = tauri::async_runtime::spawn_blocking(move || {
        create_private_dir_all(&sandbox_root).map_err(|e| CmdError::plain(e.to_string()))?;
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

        let parent = if base_clean.is_empty() {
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

    state.is_dragging_out.store(true, Ordering::SeqCst);
    let (tx, rx) = std::sync::mpsc::channel::<Result<bool, String>>();
    let p_clone = parent_dir.clone();
    let c_clone = child_paths.clone();
    let dispatch_res = app.run_on_main_thread(move || {
        let res = platform::start_native_file_drag(&p_clone, &c_clone);
        let _ = tx.send(res);
    });
    let drag_result = match dispatch_res {
        Ok(()) => tauri::async_runtime::spawn_blocking(move || {
            rx.recv().unwrap_or_else(|e| Err(e.to_string()))
        })
        .await
        .map_err(|e| CmdError::plain(e.to_string()))?,
        Err(e) => Err(e.to_string()),
    };
    state.is_dragging_out.store(false, Ordering::SeqCst);

    match drag_result {
        Ok(true) => Ok(true),
        Ok(false) => {
            let _ = std::fs::remove_dir_all(&stage_dir);
            Ok(false)
        }
        Err(msg) => {
            let _ = std::fs::remove_dir_all(&stage_dir);
            Err(CmdError::plain(msg))
        }
    }
}

#[tauri::command]
pub async fn extract_archive(
    app: AppHandle,
    state: State<'_, AppState>,
    req: ExtractRequest,
) -> Result<ExtractResultDto, CmdError> {
    // Mode 1: Quick extract (or "Extract To...") launched from Explorer context menu
    if let Some(qpath) = req.quick_archive {
        let arc_pb = PathBuf::from(qpath);
        let to_sub = req.quick_to_subfolder.unwrap_or(true);
        let overwrite = req.overwrite.unwrap_or(false);
        let base_dir = req
            .dest_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| arc_pb.parent().unwrap_or_else(|| Path::new(".")).to_path_buf());
        let dest = if to_sub {
            let sub = base_dir.join(strip_archive_stem(&arc_pb));
            if overwrite {
                sub
            } else {
                unique_output_path(&sub)
            }
        } else {
            base_dir
        };
        let pw_zero = req.password.filter(|s| !s.is_empty()).map(Zeroizing::new);
        let title = if to_sub {
            tr_ui("解压到文件夹", "解壓至資料夾", "Extracting to folder", "フォルダへ展開中")
        } else {
            tr_ui("解压到选定文件夹", "解壓至選定資料夾", "Extracting to folder", "指定フォルダへ展開中")
        };
        let on_prog = emit_progress_factory(app, title, Instant::now());

        let (stats, final_dest) = tauri::async_runtime::spawn_blocking(move || {
            let opts = ExtractOptions {
                overwrite,
                ..Default::default()
            };
            if is_mizar_file(&arc_pb) {
                let arc = MizarArchive::open(&arc_pb, pw_zero.as_deref().map(|s| s.as_str()))?;
                let st = arc.extract_all_with_progress(&dest, &opts, Some(&on_prog))?;
                Ok::<_, MizarError>((st, dest))
            } else {
                let st = extract_legacy_with_progress(
                    &arc_pb,
                    &dest,
                    &opts,
                    pw_zero.as_deref().map(|s| s.as_str()),
                    Some(&on_prog),
                )?;
                Ok((st, dest))
            }
        })
        .await
        .map_err(|e| CmdError::plain(e.to_string()))?
        .map_err(CmdError::from_mizar)?;

        return Ok(ExtractResultDto {
            dest_dir: final_dest.to_string_lossy().into_owned(),
            files_extracted: stats.files_extracted,
            bytes_extracted: stats.bytes_extracted,
            elapsed_ms: stats.elapsed_ms as u64,
        });
    }

    // Mode 2: Interactive extract of currently open archive
    let dest_dir = match req.dest_dir {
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

    let (arc_opt, leg_opt) = {
        let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        (guard.archive.clone(), guard.legacy.clone())
    };

    if let Some(leg) = leg_opt {
        let selected = req.selected_paths;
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
            let opts = ExtractOptions::default();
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
        let opts = ExtractOptions::default();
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

    let (arc_opt, leg_opt) = {
        let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        (guard.archive.clone(), guard.legacy.clone())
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
