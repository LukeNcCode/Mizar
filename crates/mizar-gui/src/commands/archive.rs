use std::path::{Path, PathBuf};
use std::sync::Arc;

use mizar_core::legacy::{detect_legacy_format, list_legacy};
use mizar_core::{
    is_http_url, is_native_office_or_pdf, search_multiple_archives, MizarArchive, MizarError,
    MultiSearchOptions, RemoteAuth, RemoteOptions, SearchOptions,
};
use tauri::{State, Window};
use zeroize::Zeroizing;

use crate::dto::{
    build_legacy_payload, build_mizar_payload, build_mizar_payload_named, classify_file_kind,
    encryption_display, encryption_mode_code, legacy_tier_code, remote_display_name, tier_code_str,
    ArchiveInfoDto, ArchivePayload, MultiArchiveHitDto, MultiSearchReportDto, OpenRemoteRequest,
    RemoteStatsDto, SearchHitDto, SearchReportDto,
};
use crate::state::{is_mizar_file, AppState, CmdError, LegacyArchiveView};

#[tauri::command]
pub async fn open_archive(
    window: Window,
    state: State<'_, AppState>,
    path: String,
    password: Option<String>,
) -> Result<ArchivePayload, CmdError> {
    let path_buf = PathBuf::from(path.trim());
    let pw_zero = password
        .filter(|s| !s.is_empty())
        .map(Zeroizing::new);

    if !is_mizar_file(&path_buf) {
        if let Some(fmt) = detect_legacy_format(&path_buf) {
            let p_clone = path_buf.clone();
            let pw_clone = pw_zero.clone();
            let entries = tauri::async_runtime::spawn_blocking(move || {
                list_legacy(&p_clone, pw_clone.as_deref().map(|s| s.as_str()))
            })
            .await
            .map_err(|e| CmdError::plain(e.to_string()))?
            .map_err(CmdError::from_mizar)?;

            let view = LegacyArchiveView {
                path: path_buf.clone(),
                format: fmt,
                entries,
                password: pw_zero,
            };
            let payload = build_legacy_payload(&view);
            let title = format!("{} [{}] — Mizar", payload.name, fmt.display_name());
            let _ = window.set_title(&title);

            let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
            guard.unmount_if_active();
            guard.archive = None;
            guard.latest_archive = None;
            guard.archive_password = None;
            guard.archive_path = Some(path_buf);
            guard.remote_url = None;
            guard.remote_opts = None;
            guard.active_version = 1;
            guard.total_snapshots = 1;
            guard.legacy = Some(view);
            return Ok(payload);
        }
    }

    let p_clone = path_buf.clone();
    let pw_clone = pw_zero.clone();
    let (arc, snap_cnt) = tauri::async_runtime::spawn_blocking(move || {
        let arc = MizarArchive::open(&p_clone, pw_clone.as_deref().map(|s| s.as_str()))?;
        let snaps = arc.list_snapshots().map(|s| s.len()).unwrap_or(1);
        Ok::<_, MizarError>((Arc::new(arc), snaps))
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
    .map_err(CmdError::from_mizar)?;

    let payload = build_mizar_payload(&path_buf, &arc, snap_cnt, snap_cnt, true);
    let win_title = match payload.access_label.as_deref() {
        Some(lbl) => format!("{} [{}] — Mizar", payload.name, lbl),
        None => format!("{} — Mizar", payload.name),
    };
    let _ = window.set_title(&win_title);

    let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
    guard.unmount_if_active();
    guard.latest_archive = Some(arc.clone());
    guard.archive = Some(arc);
    guard.legacy = None;
    guard.archive_path = Some(path_buf);
    guard.remote_url = None;
    guard.remote_opts = None;
    guard.archive_password = pw_zero;
    guard.active_version = snap_cnt;
    guard.total_snapshots = snap_cnt;
    Ok(payload)
}

#[tauri::command]
pub async fn open_remote_archive(
    window: Window,
    state: State<'_, AppState>,
    req: OpenRemoteRequest,
) -> Result<ArchivePayload, CmdError> {
    let url_trimmed = req.url.trim().to_string();
    if !is_http_url(&url_trimmed) {
        return Err(CmdError::plain(
            "请输入有效的 http:// 或 https:// 压缩包直链 URL",
        ));
    }
    let pw_zero = req.password.filter(|s| !s.is_empty()).map(Zeroizing::new);

    let remote_opts = if req.reuse_session_auth {
        let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        if guard.remote_url.as_deref() == Some(url_trimmed.as_str()) {
            guard.remote_opts.clone().unwrap_or_default()
        } else {
            RemoteOptions::default()
        }
    } else {
        RemoteOptions {
            auth: RemoteAuth {
                username: req.http_user.filter(|s| !s.trim().is_empty()),
                password: req.http_pass.filter(|s| !s.is_empty()).map(Zeroizing::new),
                bearer_token: req
                    .http_token
                    .filter(|s| !s.trim().is_empty())
                    .map(Zeroizing::new),
                extra_headers: Vec::new(),
            },
            proxy: req.proxy.filter(|s| !s.trim().is_empty()),
            ..Default::default()
        }
    };

    // Remember remote URL + credentials before probing so if the archive requests a password
    // (FullStealth / MultiScope), unlocking reuses the same NAS/WebDAV credentials smoothly!
    {
        let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        guard.remote_url = Some(url_trimmed.clone());
        guard.remote_opts = Some(remote_opts.clone());
    }

    let u_clone = url_trimmed.clone();
    let pw_clone = pw_zero.clone();
    let opts_clone = remote_opts.clone();
    let (arc, snap_cnt) = tauri::async_runtime::spawn_blocking(move || {
        let arc = MizarArchive::open_url(
            &u_clone,
            pw_clone.as_deref().map(|s| s.as_str()),
            &opts_clone,
        )?;
        let snaps = arc.list_snapshots().map(|s| s.len()).unwrap_or(1);
        Ok::<_, MizarError>((Arc::new(arc), snaps))
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
    .map_err(CmdError::from_mizar)?;

    let name = remote_display_name(&url_trimmed);
    let payload = build_mizar_payload_named(
        url_trimmed.clone(),
        name,
        &arc,
        snap_cnt,
        snap_cnt,
        true,
    );
    let win_title = match payload.access_label.as_deref() {
        Some(lbl) => format!("{} [HTTP · {}] — Mizar", payload.name, lbl),
        None => format!("{} [HTTP] — Mizar", payload.name),
    };
    let _ = window.set_title(&win_title);

    let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
    guard.unmount_if_active();
    guard.latest_archive = Some(arc.clone());
    guard.archive = Some(arc);
    guard.legacy = None;
    guard.archive_path = None;
    guard.remote_url = Some(url_trimmed);
    guard.remote_opts = Some(remote_opts);
    guard.archive_password = pw_zero;
    guard.active_version = snap_cnt;
    guard.total_snapshots = snap_cnt;
    Ok(payload)
}

#[tauri::command]
pub fn get_remote_stats(state: State<'_, AppState>) -> Option<RemoteStatsDto> {
    let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .archive
        .as_ref()
        .and_then(|arc| arc.remote_stats())
        .map(RemoteStatsDto::from)
}

#[tauri::command]
pub async fn reload_archive(state: State<'_, AppState>) -> Result<ArchivePayload, CmdError> {
    let (path_buf, pw_zero) = {
        let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        let Some(p) = guard.archive_path.clone() else {
            return Err(CmdError::loc(
                "当前尚未打开压缩包",
                "目前尚未開啟壓縮包",
                "No archive is currently open",
                "アーカイブが開かれていません",
            ));
        };
        (p, guard.archive_password.clone())
    };

    let p_clone = path_buf.clone();
    let pw_clone = pw_zero.clone();
    let (arc, snap_cnt) = tauri::async_runtime::spawn_blocking(move || {
        let arc = MizarArchive::open(&p_clone, pw_clone.as_deref().map(|s| s.as_str()))?;
        let snaps = arc.list_snapshots().map(|s| s.len()).unwrap_or(1);
        Ok::<_, MizarError>((Arc::new(arc), snaps))
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
    .map_err(CmdError::from_mizar)?;

    let payload = build_mizar_payload(&path_buf, &arc, snap_cnt, snap_cnt, true);
    let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
    guard.latest_archive = Some(arc.clone());
    guard.archive = Some(arc);
    guard.active_version = snap_cnt;
    guard.total_snapshots = snap_cnt;
    Ok(payload)
}

#[tauri::command]
pub fn get_archive_info(state: State<'_, AppState>) -> Result<ArchiveInfoDto, CmdError> {
    let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(ref arc) = guard.archive {
        let (path_str, name) = if let Some(ref url) = guard.remote_url {
            (url.clone(), remote_display_name(url))
        } else {
            let path = guard.archive_path.as_deref().unwrap_or(Path::new(""));
            let n = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("archive")
                .to_string();
            (path.to_string_lossy().into_owned(), n)
        };
        let h = arc.header();
        let scope_info = arc.access_scope();
        let remote_stats = arc.remote_stats().map(RemoteStatsDto::from);
        let raw_total: u64 = arc.files().iter().map(|f| f.size).sum();
        Ok(ArchiveInfoDto {
            kind: "mizar",
            path: path_str,
            name,
            tier: h.tier.display_name().to_string(),
            tier_code: tier_code_str(h.tier),
            encryption: encryption_display(h.encryption_mode),
            encryption_mode: encryption_mode_code(h.encryption_mode),
            is_remote: remote_stats.is_some(),
            remote_stats,
            volume_count: arc.volume_count(),
            mounted_drive: guard.mounted.as_ref().map(|m| m.info().drive_root.clone()),
            is_multi_scope: h.encryption_mode.is_multi_scope(),
            access_label: scope_info.map(|s| s.label.clone()),
            access_is_master: scope_info.map(|s| s.is_master).unwrap_or(false),
            access_scopes: scope_info.map(|s| s.scopes.clone()).unwrap_or_default(),
            has_index: h.has_search_index(),
            file_count: arc.files().len(),
            chunk_count: arc.chunk_count(),
            raw_total,
            archive_size: arc.archive_size(),
            total_snapshots: guard.total_snapshots,
            active_version: guard.active_version,
        })
    } else if let Some(ref leg) = guard.legacy {
        let name = leg
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("archive")
            .to_string();
        let raw_total: u64 = leg.entries.iter().map(|e| e.size).sum();
        let archive_size = std::fs::metadata(&leg.path).map(|m| m.len()).unwrap_or(0);
        Ok(ArchiveInfoDto {
            kind: "legacy",
            path: leg.path.to_string_lossy().into_owned(),
            name,
            tier: format!("传统 {}", leg.format.display_name()),
            tier_code: legacy_tier_code(leg.format),
            encryption: if leg.password.is_some() {
                "已解锁".to_string()
            } else {
                "传统格式".to_string()
            },
            encryption_mode: if leg.password.is_some() {
                "legacy_unlocked"
            } else {
                "legacy"
            },
            is_remote: false,
            remote_stats: None,
            volume_count: 1,
            mounted_drive: None,
            is_multi_scope: false,
            access_label: None,
            access_is_master: false,
            access_scopes: Vec::new(),
            has_index: false,
            file_count: leg.entries.len(),
            chunk_count: 0,
            raw_total,
            archive_size,
            total_snapshots: 1,
            active_version: 1,
        })
    } else {
        Err(CmdError::loc(
            "当前尚未打开任何压缩包",
            "目前尚未開啟任何壓縮包",
            "No archive is currently open",
            "アーカイブが開かれていません",
        ))
    }
}

#[tauri::command]
pub async fn search_archive(
    state: State<'_, AppState>,
    query: String,
    regex: bool,
    case_insensitive: bool,
) -> Result<SearchReportDto, CmdError> {
    let arc = {
        let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        guard.archive.clone()
    };
    let Some(arc) = arc else {
        return Err(CmdError::loc(
            "仅 Mizar 压缩包支持免解压全文检索",
            "僅 Mizar 壓縮包支援免解壓全文搜尋",
            "Zero-extract full-text search is only supported for Mizar archives",
            "展開なしの全文検索は Mizar アーカイブのみ対応しています",
        ));
    };
    let q_clone = query.clone();
    let report = tauri::async_runtime::spawn_blocking(move || {
        let opts = SearchOptions {
            regex,
            case_insensitive,
            max_matches: Some(2000),
        };
        arc.search(&q_clone, &opts)
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
    .map_err(CmdError::from_mizar)?;

    let hits = report
        .hits
        .into_iter()
        .map(|h| SearchHitDto {
            file_kind: classify_file_kind(&h.path, true),
            is_native_doc: is_native_office_or_pdf(&h.path),
            path: h.path,
            line_number: h.line_number,
            line_text: h.line_text,
        })
        .collect();

    Ok(SearchReportDto {
        query,
        used_index: report.used_index,
        candidate_chunks: report.candidate_chunks,
        total_chunks: report.total_chunks,
        elapsed_us: report.elapsed_us as u64,
        hits,
    })
}

#[tauri::command]
pub async fn multi_search_archives(
    targets: Vec<String>,
    query: String,
    regex: bool,
    case_insensitive: bool,
    recursive: bool,
    passwords: Vec<String>,
) -> Result<MultiSearchReportDto, CmdError> {
    let paths: Vec<PathBuf> = targets
        .into_iter()
        .map(|s| PathBuf::from(s.trim()))
        .filter(|p| p.exists())
        .collect();
    if paths.is_empty() {
        return Err(CmdError::loc(
            "请先选择至少一个包含 Mizar 压缩包的文件夹或文件",
            "請先選擇至少一個包含 Mizar 壓縮包的資料夾或檔案",
            "Select at least one Mizar archive or folder first",
            "Mizar アーカイブまたはフォルダを1つ以上選択してください",
        ));
    }
    let q_clone = query.clone();
    let opts = MultiSearchOptions {
        regex,
        case_insensitive,
        recursive,
        max_matches: Some(2000),
        passwords: passwords
            .into_iter()
            .filter(|s| !s.is_empty())
            .map(Zeroizing::new)
            .collect(),
    };
    let rep = tauri::async_runtime::spawn_blocking(move || {
        search_multiple_archives(&paths, &q_clone, &opts)
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
    .map_err(CmdError::from_mizar)?;

    let hits = rep
        .hits
        .into_iter()
        .map(|h| MultiArchiveHitDto {
            file_kind: classify_file_kind(&h.path, true),
            is_native_doc: is_native_office_or_pdf(&h.path),
            archive_path: h.archive_path.to_string_lossy().into_owned(),
            archive_name: h.archive_name,
            path: h.path,
            line_number: h.line_number,
            line_text: h.line_text,
        })
        .collect();

    Ok(MultiSearchReportDto {
        query,
        archives_discovered: rep.archives_discovered,
        archives_searched: rep.archives_searched,
        archives_matched: rep.archives_matched,
        archives_skipped_locked: rep.archives_skipped_locked,
        candidate_chunks: rep.candidate_chunks,
        total_chunks: rep.total_chunks,
        elapsed_ms: rep.elapsed_ms as u64,
        hits,
    })
}
