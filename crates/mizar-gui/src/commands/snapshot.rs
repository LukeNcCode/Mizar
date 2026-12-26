use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use mizar_core::{
    append_paths_with_progress, compact_archive_with_progress, is_split_volume_path,
    remove_paths_with_progress, DiffKind, MizarArchive, MizarError,
};
use tauri::{AppHandle, State};

use crate::dto::{
    build_mizar_payload, build_mizar_payload_named, encryption_display, encryption_mode_code,
    remote_display_name, tier_code_str, AppendResultDto, ArchivePayload, CompactResultDto,
    DiffEntryDto, RemoveResultDto, SnapshotDto, SnapshotListDto, VerifyResultDto,
};
use crate::state::{emit_progress_factory, tr_ui, AppState, CmdError};

#[tauri::command]
pub async fn append_files(
    app: AppHandle,
    state: State<'_, AppState>,
    inputs: Vec<String>,
) -> Result<AppendResultDto, CmdError> {
    if inputs.is_empty() {
        return Err(CmdError::loc(
            "未选择任何待追加的文件或文件夹",
            "未選擇任何待加入的檔案或資料夾",
            "No files or folders selected to add",
            "追加するファイルまたはフォルダが選択されていません",
        ));
    }
    let (arc_path, pw) = {
        let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        if guard.remote_url.is_some() {
            return Err(CmdError::loc(
                "网络直读压缩包为只读视图，不支持尾部增量追加",
                "網路直讀壓縮包為唯讀檢視，不支援增量加入",
                "Remote archives are read-only and cannot be modified",
                "リモートアーカイブは読み取り専用です",
            ));
        }
        let Some(ref p) = guard.archive_path else {
            return Err(CmdError::loc(
                "请先打开 Mizar 压缩包",
                "請先開啟 Mizar 壓縮包",
                "Open a Mizar archive first",
                "先に Mizar アーカイブを開いてください",
            ));
        };
        if guard.archive.is_none() {
            return Err(CmdError::loc(
                "仅 Mizar 格式支持增量追加",
                "僅 Mizar 格式支援增量加入",
                "Only native Mizar archives support incremental append",
                "増分追加は Mizar 形式のみ対応しています",
            ));
        }
        if is_split_volume_path(p) {
            return Err(CmdError::loc(
                "分卷压缩包暂不支持增量追加，请先合并为单包",
                "分卷壓縮包暫不支援增量加入，請先合併為單檔",
                "Merge split volumes before adding files",
                "ファイルを追加する前に分割ボリュームを結合してください",
            ));
        }
        (p.clone(), guard.archive_password.clone())
    };

    let file_paths: Vec<PathBuf> = inputs.into_iter().map(PathBuf::from).collect();
    let on_prog = emit_progress_factory(
        app,
        tr_ui("添加文件", "加入檔案", "Adding files", "ファイルを追加中"),
        Instant::now(),
    );

    let stats = tauri::async_runtime::spawn_blocking(move || {
        append_paths_with_progress(
            &arc_path,
            &file_paths,
            pw.as_deref().map(|s| s.as_str()),
            Some(&on_prog),
        )
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
    .map_err(CmdError::from_mizar)?;

    Ok(AppendResultDto {
        archive_path: stats.archive_path.to_string_lossy().into_owned(),
        new_version: stats.new_version,
        files_added: stats.files_added,
        files_modified: stats.files_modified,
        files_unchanged: stats.files_unchanged,
        bytes_appended: stats.bytes_appended,
        elapsed_ms: stats.elapsed_ms as u64,
    })
}

#[tauri::command]
pub async fn remove_selected(
    app: AppHandle,
    state: State<'_, AppState>,
    targets: Vec<String>,
) -> Result<RemoveResultDto, CmdError> {
    if targets.is_empty() {
        return Err(CmdError::loc(
            "请先勾选要移除的文件或文件夹",
            "請先勾選要移除的檔案或資料夾",
            "Select files or folders to remove first",
            "削除するファイルまたはフォルダを選択してください",
        ));
    }
    let (arc_path, pw) = {
        let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        if guard.remote_url.is_some() {
            return Err(CmdError::loc(
                "网络直读压缩包为只读视图，不支持增量移除",
                "網路直讀壓縮包為唯讀檢視，不支援增量移除",
                "Remote archives are read-only and cannot be modified",
                "リモートアーカイブは読み取り専用です",
            ));
        }
        let Some(ref p) = guard.archive_path else {
            return Err(CmdError::loc(
                "请先打开 Mizar 压缩包",
                "請先開啟 Mizar 壓縮包",
                "Open a Mizar archive first",
                "先に Mizar アーカイブを開いてください",
            ));
        };
        if guard.archive.is_none() {
            return Err(CmdError::loc(
                "仅 Mizar 格式支持增量移除",
                "僅 Mizar 格式支援增量移除",
                "Only native Mizar archives support removing entries",
                "項目の削除は Mizar 形式のみ対応しています",
            ));
        }
        if is_split_volume_path(p) {
            return Err(CmdError::loc(
                "分卷压缩包暂不支持增量移除，请先合并为单包",
                "分卷壓縮包暫不支援增量移除，請先合併為單檔",
                "Merge split volumes before removing entries",
                "項目を削除する前に分割ボリュームを結合してください",
            ));
        }
        (p.clone(), guard.archive_password.clone())
    };

    let on_prog = emit_progress_factory(
        app,
        tr_ui("移除条目", "移除項目", "Removing items", "項目を削除中"),
        Instant::now(),
    );

    let stats = tauri::async_runtime::spawn_blocking(move || {
        remove_paths_with_progress(
            &arc_path,
            &targets,
            pw.as_deref().map(|s| s.as_str()),
            Some(&on_prog),
        )
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
    .map_err(CmdError::from_mizar)?;

    Ok(RemoveResultDto {
        archive_path: stats.archive_path.to_string_lossy().into_owned(),
        new_version: stats.new_version,
        files_removed: stats.files_removed,
        files_remaining: stats.files_remaining,
        elapsed_ms: stats.elapsed_ms as u64,
    })
}

#[tauri::command]
pub async fn list_snapshots(state: State<'_, AppState>) -> Result<SnapshotListDto, CmdError> {
    let (arc, active_version) = {
        let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        let Some(ref arc) = guard.latest_archive else {
            return Err(CmdError::loc(
                "当前未打开 Mizar 压缩包",
                "目前未開啟 Mizar 壓縮包",
                "No Mizar archive is currently open",
                "Mizar アーカイブが開かれていません",
            ));
        };
        (arc.clone(), guard.active_version)
    };
    let snaps = tauri::async_runtime::spawn_blocking(move || {
        arc.list_snapshots().map(|list| {
            list.into_iter()
                .map(|s| SnapshotDto {
                    version: s.version,
                    file_count: s.file_count,
                    raw_bytes: s.raw_bytes,
                    chunk_count: s.chunk_count,
                })
                .collect::<Vec<_>>()
        })
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
    .map_err(CmdError::from_mizar)?;
    Ok(SnapshotListDto {
        snapshots: snaps,
        active_version,
    })
}

#[tauri::command]
pub async fn diff_snapshots(
    state: State<'_, AppState>,
    from_ver: usize,
    to_ver: usize,
) -> Result<Vec<DiffEntryDto>, CmdError> {
    let arc = {
        let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        let Some(ref arc) = guard.latest_archive else {
            return Err(CmdError::loc(
                "当前未打开 Mizar 压缩包",
                "目前未開啟 Mizar 壓縮包",
                "No Mizar archive is currently open",
                "Mizar アーカイブが開かれていません",
            ));
        };
        arc.clone()
    };
    let diffs = tauri::async_runtime::spawn_blocking(move || {
        arc.diff_snapshots(from_ver, to_ver).map(|list| {
            list.into_iter()
                .map(|d| DiffEntryDto {
                    kind: match d.kind {
                        DiffKind::Added => "added",
                        DiffKind::Modified => "modified",
                        DiffKind::Removed => "removed",
                    },
                    path: d.path,
                    old_size: d.old_size,
                    new_size: d.new_size,
                })
                .collect::<Vec<_>>()
        })
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
    .map_err(CmdError::from_mizar)?;
    Ok(diffs)
}

#[tauri::command]
pub async fn switch_snapshot(
    state: State<'_, AppState>,
    version: usize,
) -> Result<ArchivePayload, CmdError> {
    let (expected_gen, latest, has_pw, display_path, display_name, total, old_mount) = {
        let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        let Some(latest) = guard.latest_archive.clone() else {
            return Err(CmdError::loc(
                "当前未打开 Mizar 压缩包",
                "目前未開啟 Mizar 壓縮包",
                "No Mizar archive is currently open",
                "Mizar アーカイブが開かれていません",
            ));
        };
        let (display_path, display_name) = if let Some(ref url) = guard.remote_url {
            (url.clone(), remote_display_name(url))
        } else {
            let p = guard
                .archive_path
                .clone()
                .unwrap_or_else(|| PathBuf::from("archive.mzb"));
            let n = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("archive")
                .to_string();
            (p.to_string_lossy().into_owned(), n)
        };
        let total = guard.total_snapshots;
        let has_pw = guard.archive_password.is_some();
        let m = guard.take_mount_for_unmount();
        (guard.session_gen, latest, has_pw, display_path, display_name, total, m)
    };

    if let Some(mut m) = old_mount {
        let _ = tauri::async_runtime::spawn_blocking(move || {
            let _ = m.unmount();
        })
        .await;
    }

    if version >= total {
        let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        if guard.session_gen == expected_gen {
            guard.archive = Some(latest.clone());
            guard.active_version = total;
        }
        Ok(build_mizar_payload_named(
            display_path,
            display_name,
            &latest,
            total,
            total,
            true,
            has_pw,
        ))
    } else {
        let latest_c = latest.clone();
        let hist = tauri::async_runtime::spawn_blocking(move || latest_c.open_snapshot(version))
            .await
            .map_err(|e| CmdError::plain(e.to_string()))?
            .map_err(CmdError::from_mizar)?;
        let hist = Arc::new(hist);
        let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        if guard.session_gen == expected_gen {
            guard.archive = Some(hist.clone());
            guard.active_version = version;
        }
        Ok(build_mizar_payload_named(
            display_path,
            display_name,
            &hist,
            version,
            total,
            false,
            has_pw,
        ))
    }
}

#[tauri::command]
pub async fn compact_archive(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<CompactResultDto, CmdError> {
    // Release open file handles before atomic replacement on Windows!
    let (expected_gen, arc_path, pw, old_mount) = {
        let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        if guard.remote_url.is_some() {
            return Err(CmdError::loc(
                "网络直读压缩包为只读视图，不支持整理瘦身",
                "網路直讀壓縮包為唯讀檢視，不支援整理瘦身",
                "Remote archives are read-only and cannot be compacted",
                "リモートアーカイブは読み取り専用のため最適化できません",
            ));
        }
        if guard.archive.is_none() {
            return Err(CmdError::loc(
                "当前未打开 Mizar 压缩包",
                "目前未開啟 Mizar 壓縮包",
                "No Mizar archive is currently open",
                "Mizar アーカイブが開かれていません",
            ));
        }
        let Some(p) = guard.archive_path.clone() else {
            return Err(CmdError::loc(
                "当前未打开 Mizar 压缩包",
                "目前未開啟 Mizar 壓縮包",
                "No Mizar archive is currently open",
                "Mizar アーカイブが開かれていません",
            ));
        };
        if is_split_volume_path(&p) {
            return Err(CmdError::loc(
                "分卷压缩包请先合并为单包后再整理瘦身",
                "分卷壓縮包請先合併為單檔後再整理瘦身",
                "Merge split volumes before compacting",
                "最適化する前に分割ボリュームを結合してください",
            ));
        }
        let m = guard.take_mount_for_unmount();
        guard.archive = None;
        guard.latest_archive = None;
        (guard.session_gen, p, guard.archive_password.clone(), m)
    };
    if let Some(mut m) = old_mount {
        let _ = tauri::async_runtime::spawn_blocking(move || {
            let _ = m.unmount();
        })
        .await;
    }

    let p_clone = arc_path.clone();
    let pw_clone = pw.clone();
    let on_prog = emit_progress_factory(
        app,
        tr_ui("整理压缩包", "整理壓縮包", "Compacting archive", "アーカイブを最適化中"),
        Instant::now(),
    );

    let compact_res = tauri::async_runtime::spawn_blocking(move || {
        compact_archive_with_progress(&p_clone, pw_clone.as_deref().map(|s| s.as_str()), Some(&on_prog))
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?;

    // Reopen archive whether compact succeeded or failed
    let p_reopen = arc_path.clone();
    let pw_reopen = pw.clone();
    let reopened = tauri::async_runtime::spawn_blocking(move || {
        let arc = MizarArchive::open(&p_reopen, pw_reopen.as_deref().map(|s| s.as_str()))?;
        let snaps = arc.list_snapshots().map(|s| s.len()).unwrap_or(1);
        Ok::<_, MizarError>((Arc::new(arc), snaps))
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?;

    if let Ok((ref arc, snaps)) = reopened {
        let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        if guard.session_gen == expected_gen {
            guard.latest_archive = Some(arc.clone());
            guard.archive = Some(arc.clone());
            guard.active_version = snaps;
            guard.total_snapshots = snaps;
        }
    }

    let stats = compact_res.map_err(CmdError::from_mizar)?;
    let (arc, snaps) = reopened.map_err(CmdError::from_mizar)?;
    let payload = build_mizar_payload(&arc_path, &arc, snaps, snaps, true, pw.is_some());

    Ok(CompactResultDto {
        old_archive_bytes: stats.old_archive_bytes,
        new_archive_bytes: stats.new_archive_bytes,
        bytes_reclaimed: stats.bytes_reclaimed,
        chunks_kept_raw: stats.chunks_kept_raw,
        chunks_repacked: stats.chunks_repacked,
        chunks_dropped: stats.chunks_dropped,
        elapsed_ms: stats.elapsed_ms as u64,
        archive: payload,
    })
}

#[tauri::command]
pub async fn verify_archive(state: State<'_, AppState>) -> Result<VerifyResultDto, CmdError> {
    let arc = {
        let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        guard.archive.clone()
    };
    let Some(arc) = arc else {
        return Err(CmdError::loc(
            "请先打开 Mizar 压缩包",
            "請先開啟 Mizar 壓縮包",
            "Open a Mizar archive first",
            "先に Mizar アーカイブを開いてください",
        ));
    };
    let report = tauri::async_runtime::spawn_blocking(move || arc.verify())
        .await
        .map_err(|e| CmdError::plain(e.to_string()))?
        .map_err(CmdError::from_mizar)?;

    Ok(VerifyResultDto {
        chunks_checked: report.chunks_checked,
        files_checked: report.files_checked,
        tier: report.tier.display_name().to_string(),
        tier_code: tier_code_str(report.tier),
        encryption: encryption_display(report.encryption),
        encryption_mode: encryption_mode_code(report.encryption),
        elapsed_ms: report.elapsed_ms as u64,
    })
}
