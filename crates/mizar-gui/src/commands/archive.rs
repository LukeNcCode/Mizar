use std::path::{Path, PathBuf};
use std::sync::Arc;

use mizar_core::legacy::{
    detect_legacy_display_name, detect_legacy_format, is_legacy_archive_encrypted,
    list_legacy_with_meta, read_legacy_file_prefix,
};
use mizar_core::{
    is_http_url, is_native_office_or_pdf, search_multiple_archives, MizarArchive, MizarError,
    MultiSearchOptions, RemoteAuth, RemoteOptions, SearchOptions,
};
use mizar_format::EncryptionMode;
use tauri::{State, Window};
use zeroize::Zeroizing;

use crate::dto::{
    build_legacy_payload, build_mizar_payload, build_mizar_payload_named, classify_file_kind,
    encryption_display, encryption_mode_code, legacy_tier_code, remote_display_name, tier_code_str,
    ArchiveInfoDto, ArchivePayload, MultiArchiveHitDto, MultiSearchReportDto, OpenRemoteRequest,
    RemoteStatsDto, SearchHitDto, SearchReportDto,
};
use crate::state::{
    is_auth_err, is_mizar_file, probe_legacy_candidates, probe_mizar_candidates, AppState,
    CmdError, LegacyArchiveView,
};

#[tauri::command]
pub async fn open_archive(
    window: Window,
    state: State<'_, AppState>,
    path: String,
    password: Option<String>,
    remember_password: Option<bool>,
) -> Result<ArchivePayload, CmdError> {
    let path_buf = PathBuf::from(path.trim());
    let user_pw = password.filter(|s| !s.is_empty()).map(Zeroizing::new);

    if !is_mizar_file(&path_buf) {
        if let Some(fmt) = detect_legacy_format(&path_buf) {
            let candidates = if user_pw.is_none() {
                state.password_candidates(&path_buf, 10)
            } else {
                Vec::new()
            };
            let p_clone = path_buf.clone();
            let pw_clone = user_pw.clone();
            let (listing, resolved_pw, auto_unlocked) = tauri::async_runtime::spawn_blocking(
                move || -> Result<_, MizarError> {
                    if let Some(ref pw) = pw_clone {
                        let lst = list_legacy_with_meta(&p_clone, Some(pw.as_str()))?;
                        if let Some(probe) = lst
                            .entries
                            .iter()
                            .filter(|e| e.is_encrypted)
                            .min_by_key(|e| if e.size == 0 { u64::MAX } else { e.size })
                        {
                            let _ = read_legacy_file_prefix(
                                &p_clone,
                                &probe.path,
                                Some(pw.as_str()),
                                65_536,
                            )?;
                        }
                        return Ok((lst, pw_clone, false));
                    }

                    match list_legacy_with_meta(&p_clone, None) {
                        Ok(lst) => {
                            if !candidates.is_empty() && is_legacy_archive_encrypted(&p_clone) {
                                if let Some((ok_lst, ok_pw)) =
                                    probe_legacy_candidates(&p_clone, Some(&lst), &candidates)?
                                {
                                    return Ok((ok_lst, Some(ok_pw), true));
                                }
                            }
                            Ok((lst, None, false))
                        }
                        Err(err) if is_auth_err(&err) && !candidates.is_empty() => {
                            if let Some((ok_lst, ok_pw)) =
                                probe_legacy_candidates(&p_clone, None, &candidates)?
                            {
                                return Ok((ok_lst, Some(ok_pw), true));
                            }
                            Err(err)
                        }
                        Err(err) => Err(err),
                    }
                },
            )
            .await
            .map_err(|e| CmdError::plain(e.to_string()))?
            .map_err(CmdError::from_mizar)?;

            if let Some(ref pw) = resolved_pw {
                if auto_unlocked {
                    state.record_password_if_allowed(pw.as_str(), Some(&path_buf), None);
                } else {
                    state.record_password_if_allowed(
                        pw.as_str(),
                        Some(&path_buf),
                        remember_password,
                    );
                }
            }

            let view = LegacyArchiveView {
                path: path_buf.clone(),
                format: fmt,
                entries: listing.entries,
                archive_comment: listing.archive_comment,
                password: resolved_pw,
            };
            let mut payload = build_legacy_payload(&view);
            payload.auto_unlocked = auto_unlocked;
            let disp_fmt = detect_legacy_display_name(&path_buf, fmt);
            let title = format!("{} [{}] — Mizar", payload.name, disp_fmt);
            let _ = window.set_title(&title);

            let old_mount = {
                let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
                let m = guard.take_mount_for_unmount();
                guard.bump_gen();
                guard.archive = None;
                guard.latest_archive = None;
                guard.archive_password = None;
                guard.archive_path = Some(path_buf);
                guard.remote_url = None;
                guard.remote_opts = None;
                guard.pending_remote = None;
                guard.active_version = 1;
                guard.total_snapshots = 1;
                guard.legacy = Some(view);
                m
            };
            if let Some(mut m) = old_mount {
                let _ = tauri::async_runtime::spawn_blocking(move || {
                    let _ = m.unmount();
                })
                .await;
            }
            return Ok(payload);
        }
    }

    let candidates = if user_pw.is_none() {
        state.password_candidates(&path_buf, 3)
    } else {
        Vec::new()
    };
    let p_clone = path_buf.clone();
    let pw_clone = user_pw.clone();
    let (arc, snap_cnt, resolved_pw, auto_unlocked) = tauri::async_runtime::spawn_blocking(
        move || -> Result<_, MizarError> {
            if let Some(ref pw) = pw_clone {
                let arc = MizarArchive::open(&p_clone, Some(pw.as_str()))?;
                let snaps = arc.list_snapshots().map(|s| s.len()).unwrap_or(1);
                return Ok((Arc::new(arc), snaps, pw_clone, false));
            }
            match MizarArchive::open(&p_clone, None) {
                Ok(arc) => {
                    if arc.header().encryption_mode == EncryptionMode::ContentOnly
                        && !candidates.is_empty()
                    {
                        if let Some((unlocked, ok_pw)) =
                            probe_mizar_candidates(&p_clone, &candidates)?
                        {
                            let snaps = unlocked.list_snapshots().map(|s| s.len()).unwrap_or(1);
                            return Ok((Arc::new(unlocked), snaps, Some(ok_pw), true));
                        }
                    }
                    let snaps = arc.list_snapshots().map(|s| s.len()).unwrap_or(1);
                    Ok((Arc::new(arc), snaps, None, false))
                }
                Err(err) if is_auth_err(&err) && !candidates.is_empty() => {
                    if let Some((unlocked, ok_pw)) =
                        probe_mizar_candidates(&p_clone, &candidates)?
                    {
                        let snaps = unlocked.list_snapshots().map(|s| s.len()).unwrap_or(1);
                        return Ok((Arc::new(unlocked), snaps, Some(ok_pw), true));
                    }
                    Err(err)
                }
                Err(err) => Err(err),
            }
        },
    )
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
    .map_err(CmdError::from_mizar)?;

    if let Some(ref pw) = resolved_pw {
        if auto_unlocked {
            state.record_password_if_allowed(pw.as_str(), Some(&path_buf), None);
        } else {
            state.record_password_if_allowed(pw.as_str(), Some(&path_buf), remember_password);
        }
    }

    let mut payload =
        build_mizar_payload(&path_buf, &arc, snap_cnt, snap_cnt, true, resolved_pw.is_some());
    payload.auto_unlocked = auto_unlocked;
    let win_title = match payload.access_label.as_deref() {
        Some(lbl) => format!("{} [{}] — Mizar", payload.name, lbl),
        None => format!("{} — Mizar", payload.name),
    };
    let _ = window.set_title(&win_title);

    let old_mount = {
        let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        let m = guard.take_mount_for_unmount();
        guard.bump_gen();
        guard.latest_archive = Some(arc.clone());
        guard.archive = Some(arc);
        guard.legacy = None;
        guard.archive_path = Some(path_buf);
        guard.remote_url = None;
        guard.remote_opts = None;
        guard.pending_remote = None;
        guard.archive_password = resolved_pw;
        guard.active_version = snap_cnt;
        guard.total_snapshots = snap_cnt;
        m
    };
    if let Some(mut m) = old_mount {
        let _ = tauri::async_runtime::spawn_blocking(move || {
            let _ = m.unmount();
        })
        .await;
    }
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
        if let Some((ref purl, ref popts)) = guard.pending_remote {
            if purl == &url_trimmed {
                popts.clone()
            } else if guard.remote_url.as_deref() == Some(url_trimmed.as_str()) {
                guard.remote_opts.clone().unwrap_or_default()
            } else {
                RemoteOptions::default()
            }
        } else if guard.remote_url.as_deref() == Some(url_trimmed.as_str()) {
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

    // Store pending credentials in a separate slot so a failed/cancelled remote connect NEVER
    // corrupts an already-open local archive's `guard.remote_url`!
    {
        let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        guard.pending_remote = Some((url_trimmed.clone(), remote_opts.clone()));
    }

    let u_clone = url_trimmed.clone();
    let pw_clone = pw_zero.clone();
    let opts_clone = remote_opts.clone();
    let open_res = tauri::async_runtime::spawn_blocking(move || {
        let arc = MizarArchive::open_url(
            &u_clone,
            pw_clone.as_deref().map(|s| s.as_str()),
            &opts_clone,
        )?;
        let snaps = arc.list_snapshots().map(|s| s.len()).unwrap_or(1);
        Ok::<_, MizarError>((Arc::new(arc), snaps))
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?;

    let (arc, snap_cnt) = match open_res {
        Ok(v) => v,
        Err(err) => {
            // Keep pending_remote ONLY if the server asked for an archive password so the prompt can reuse it;
            // clear it immediately on all network/404/other failures!
            if !is_auth_err(&err) {
                let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
                guard.pending_remote = None;
            }
            return Err(CmdError::from_mizar(err));
        }
    };

    let name = remote_display_name(&url_trimmed);
    let payload = build_mizar_payload_named(
        url_trimmed.clone(),
        name,
        &arc,
        snap_cnt,
        snap_cnt,
        true,
        pw_zero.is_some(),
    );
    let win_title = match payload.access_label.as_deref() {
        Some(lbl) => format!("{} [HTTP · {}] — Mizar", payload.name, lbl),
        None => format!("{} [HTTP] — Mizar", payload.name),
    };
    let _ = window.set_title(&win_title);

    let old_mount = {
        let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        let m = guard.take_mount_for_unmount();
        guard.bump_gen();
        guard.latest_archive = Some(arc.clone());
        guard.archive = Some(arc);
        guard.legacy = None;
        guard.archive_path = None;
        guard.remote_url = Some(url_trimmed);
        guard.remote_opts = Some(remote_opts);
        guard.pending_remote = None;
        guard.archive_password = pw_zero;
        guard.active_version = snap_cnt;
        guard.total_snapshots = snap_cnt;
        m
    };
    if let Some(mut m) = old_mount {
        let _ = tauri::async_runtime::spawn_blocking(move || {
            let _ = m.unmount();
        })
        .await;
    }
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
    let (expected_gen, leg_opt, path_opt, pw_zero) = {
        let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        (
            guard.session_gen,
            guard.legacy.clone(),
            if guard.archive.is_some() {
                guard.archive_path.clone()
            } else {
                None
            },
            guard.archive_password.clone(),
        )
    };

    if let Some(leg) = leg_opt {
        let p_clone = leg.path.clone();
        let pw_clone = leg.password.clone();
        let listing = tauri::async_runtime::spawn_blocking(move || {
            list_legacy_with_meta(&p_clone, pw_clone.as_deref().map(|s| s.as_str()))
        })
        .await
        .map_err(|e| CmdError::plain(e.to_string()))?
        .map_err(CmdError::from_mizar)?;
        let view = LegacyArchiveView {
            path: leg.path,
            format: leg.format,
            entries: listing.entries,
            archive_comment: listing.archive_comment,
            password: leg.password,
        };
        let payload = build_legacy_payload(&view);
        let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        if guard.session_gen == expected_gen {
            guard.legacy = Some(view);
        }
        return Ok(payload);
    }

    let Some(path_buf) = path_opt else {
        return Err(CmdError::loc(
            "当前尚未打开本地压缩包",
            "目前尚未開啟本機壓縮包",
            "No local archive is currently open",
            "ローカルアーカイブが開かれていません",
        ));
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

    let payload =
        build_mizar_payload(&path_buf, &arc, snap_cnt, snap_cnt, true, pw_zero.is_some());
    let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
    if guard.session_gen == expected_gen {
        guard.latest_archive = Some(arc.clone());
        guard.archive = Some(arc);
        guard.active_version = snap_cnt;
        guard.total_snapshots = snap_cnt;
    }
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
            comment: None,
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
            tier: detect_legacy_display_name(&leg.path, leg.format),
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
            comment: leg.archive_comment.clone(),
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

fn build_highlight_regex(query: &str, is_regex: bool, case_insensitive: bool) -> Option<regex::Regex> {
    if query.is_empty() {
        return None;
    }
    let pat = if is_regex {
        query.to_string()
    } else {
        regex::escape(query)
    };
    regex::RegexBuilder::new(&pat)
        .case_insensitive(case_insensitive)
        .size_limit(4 * 1024 * 1024)
        .build()
        .ok()
}

fn compute_utf16_match_spans(text: &str, re: Option<&regex::Regex>) -> Vec<(usize, usize)> {
    let Some(re) = re else {
        return Vec::new();
    };
    let mut spans = Vec::new();
    let mut last_byte = 0usize;
    let mut last_u16 = 0usize;
    for m in re.find_iter(text) {
        if m.start() == m.end() {
            continue;
        }
        last_u16 += text[last_byte..m.start()].encode_utf16().count();
        let u16_start = last_u16;
        last_u16 += text[m.start()..m.end()].encode_utf16().count();
        let u16_end = last_u16;
        last_byte = m.end();
        spans.push((u16_start, u16_end));
        if spans.len() >= 64 {
            break;
        }
    }
    spans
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

    let hl_re = build_highlight_regex(&query, regex, case_insensitive);
    let hits = report
        .hits
        .into_iter()
        .map(|h| {
            let match_spans = compute_utf16_match_spans(&h.line_text, hl_re.as_ref());
            SearchHitDto {
                file_kind: classify_file_kind(&h.path, true),
                is_native_doc: is_native_office_or_pdf(&h.path),
                path: h.path,
                line_number: h.line_number,
                line_text: h.line_text,
                match_spans,
            }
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

    let hl_re = build_highlight_regex(&query, regex, case_insensitive);
    let hits = rep
        .hits
        .into_iter()
        .map(|h| {
            let match_spans = compute_utf16_match_spans(&h.line_text, hl_re.as_ref());
            MultiArchiveHitDto {
                file_kind: classify_file_kind(&h.path, true),
                is_native_doc: is_native_office_or_pdf(&h.path),
                archive_path: h.archive_path.to_string_lossy().into_owned(),
                archive_name: h.archive_name,
                path: h.path,
                line_number: h.line_number,
                line_text: h.line_text,
                match_spans,
            }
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
