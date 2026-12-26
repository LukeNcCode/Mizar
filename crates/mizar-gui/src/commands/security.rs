use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use mizar_core::{
    add_multi_scope_key, add_multi_scope_key_by_domains, change_archive_password_with_progress,
    is_split_volume_path, list_free_drive_letters, list_multi_scope_keys, mount_archive_drive,
    reset_multi_scope_key_password, revoke_multi_scope_key, MizarArchive, MizarError, ScopeKeySpec,
};
use tauri::{AppHandle, State};
use zeroize::Zeroizing;

use crate::dto::{
    remote_display_name, CompartmentOverviewDto, KeyRingOverviewDto, KeySlotSummaryDto,
    MountInfoDto, RekeyResultDto,
};
use crate::state::{emit_progress_factory, open_with_os_default, tr_ui, AppState, CmdError};

#[tauri::command]
pub async fn change_archive_password(
    app: AppHandle,
    state: State<'_, AppState>,
    old_password: Option<String>,
    new_password: String,
) -> Result<RekeyResultDto, CmdError> {
    let (expected_gen, arc_path, old_pw, cached_pw, old_mount) = {
        let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        if guard.remote_url.is_some() {
            return Err(CmdError::loc(
                "远程压缩包不支持修改密码",
                "遠端壓縮包不支援修改密碼",
                "Password cannot be changed on remote archives",
                "リモートアーカイブのパスワードは変更できません",
            ));
        }
        if guard.archive.is_none() {
            return Err(CmdError::loc(
                "请先打开一个本地加密 Mizar 压缩包",
                "請先開啟一個本機加密 Mizar 壓縮包",
                "Open a local encrypted Mizar archive first",
                "ローカルの暗号化 Mizar アーカイブを開いてください",
            ));
        }
        let Some(p) = guard.archive_path.clone() else {
            return Err(CmdError::loc(
                "请先打开一个本地加密压缩包",
                "請先開啟一個本機加密壓縮包",
                "Open a local encrypted archive first",
                "ローカルの暗号化アーカイブを開いてください",
            ));
        };
        if is_split_volume_path(&p) {
            return Err(CmdError::loc(
                "分卷压缩包请先合并后再修改密码",
                "分卷壓縮包請先合併後再修改密碼",
                "Merge split volumes before changing passwords",
                "パスワードを変更する前に分割ボリュームを結合してください",
            ));
        }
        let pw = old_password
            .filter(|s| !s.is_empty())
            .map(Zeroizing::new)
            .or_else(|| guard.archive_password.clone())
            .ok_or_else(|| {
                CmdError::loc(
                    "请输入原密码",
                    "請輸入目前密碼",
                    "Enter the current password",
                    "現在のパスワードを入力してください",
                )
            })?;
        let cached = guard.archive_password.clone();
        let m = guard.take_mount_for_unmount();
        guard.archive = None;
        guard.latest_archive = None;
        (guard.session_gen, p, pw, cached, m)
    };
    if let Some(mut m) = old_mount {
        let _ = tauri::async_runtime::spawn_blocking(move || {
            let _ = m.unmount();
        })
        .await;
    }

    let new_pw = Zeroizing::new(new_password);
    let p_clone = arc_path.clone();
    let new_pw_clone = new_pw.clone();
    let on_prog = emit_progress_factory(
        app,
        tr_ui("更改密码", "變更密碼", "Changing password", "パスワード変更中"),
        Instant::now(),
    );

    let res = tauri::async_runtime::spawn_blocking(move || {
        change_archive_password_with_progress(&p_clone, &old_pw, &new_pw_clone, Some(&on_prog))
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?;

    let st = match res {
        Ok(s) => s,
        Err(e) => {
            // Restore the previously open archive handle only if the session hasn't moved on.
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
            return Err(CmdError::from_mizar(e));
        }
    };

    if state.remember_passwords_enabled() {
        let mut vault = state.vault.lock().unwrap_or_else(|e| e.into_inner());
        let _ = vault.record(&new_pw, Some(&arc_path), None);
    }

    // Reopen seamlessly with the new password if the session is still the same!
    let p_reopen = arc_path.clone();
    let npw_reopen = new_pw.clone();
    if let Ok(Ok((arc, snaps))) = tauri::async_runtime::spawn_blocking(move || {
        let a = MizarArchive::open(&p_reopen, Some(&npw_reopen))?;
        let s = a.list_snapshots().map(|v| v.len()).unwrap_or(1);
        Ok::<_, MizarError>((Arc::new(a), s))
    })
    .await
    {
        let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        if guard.session_gen == expected_gen {
            guard.latest_archive = Some(arc.clone());
            guard.archive = Some(arc);
            guard.archive_password = Some(new_pw);
            guard.active_version = snaps;
            guard.total_snapshots = snaps;
        }
    }

    Ok(RekeyResultDto {
        zero_data_rewrite: st.zero_data_rewrite,
        slot_count: st.slot_count,
        elapsed_ms: st.elapsed_ms as u64,
    })
}

fn resolve_local_master_pw(
    state: &State<'_, AppState>,
    explicit: Option<String>,
) -> Result<(PathBuf, Zeroizing<String>), CmdError> {
    let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
    if guard.remote_url.is_some() {
        return Err(CmdError::loc(
            "网络直读压缩包不支持远程修改钥匙环",
            "網路直讀壓縮包不支援遠端修改鑰匙圈",
            "Remote archives do not support modifying key rings",
            "リモートアーカイブのキーリングは変更できません",
        ));
    }
    if guard.archive.is_none() {
        return Err(CmdError::loc(
            "请先打开一个本地多密码分权限压缩包",
            "請先開啟一個本機多密碼分權限壓縮包",
            "Open a local multi-key archive first",
            "ローカルのマルチキーアーカイブを開いてください",
        ));
    }
    let Some(p) = guard.archive_path.clone() else {
        return Err(CmdError::loc(
            "请先打开一个本地多密码分权限压缩包",
            "請先開啟一個本機多密碼分權限壓縮包",
            "Open a local multi-key archive first",
            "ローカルのマルチキーアーカイブを開いてください",
        ));
    };
    if is_split_volume_path(&p) {
        return Err(CmdError::loc(
            "分卷压缩包请先合卷后再管理钥匙环",
            "分卷壓縮包請先合併後再管理鑰匙圈",
            "Merge split volumes before managing keys",
            "キーを管理する前に分割ボリュームを結合してください",
        ));
    }
    let pw = explicit
        .filter(|s| !s.is_empty())
        .map(Zeroizing::new)
        .or_else(|| guard.archive_password.clone())
        .ok_or_else(|| {
            CmdError::loc(
                "需要管理员主密码才能管理钥匙环",
                "需要管理員主密碼才能管理鑰匙圈",
                "Master password is required to manage keys",
                "キーを管理するにはマスターパスワードが必要です",
            )
        })?;
    Ok((p, pw))
}

#[tauri::command]
pub async fn list_archive_keys(
    state: State<'_, AppState>,
    master_password: Option<String>,
) -> Result<KeyRingOverviewDto, CmdError> {
    let (p, pw) = resolve_local_master_pw(&state, master_password)?;
    let ov = tauri::async_runtime::spawn_blocking(move || list_multi_scope_keys(&p, &pw))
        .await
        .map_err(|e| CmdError::plain(e.to_string()))?
        .map_err(CmdError::from_mizar)?;
    Ok(KeyRingOverviewDto {
        slots: ov
            .slots
            .into_iter()
            .map(|s| KeySlotSummaryDto {
                slot_id: s.slot_id,
                label: s.label,
                is_master: s.is_master,
                scopes: s.scopes,
            })
            .collect(),
        compartments: ov
            .compartments
            .into_iter()
            .map(|c| CompartmentOverviewDto {
                domain_id: c.domain_id,
                file_count: c.file_count,
                top_prefixes: c.top_prefixes,
                display_scopes: c.display_scopes,
            })
            .collect(),
    })
}

#[tauri::command]
pub async fn add_archive_key(
    state: State<'_, AppState>,
    master_password: Option<String>,
    label: String,
    password: String,
    scopes: Option<Vec<String>>,
    domain_ids: Option<Vec<u32>>,
) -> Result<RekeyResultDto, CmdError> {
    let (p, mpw) = resolve_local_master_pw(&state, master_password)?;
    let st = if let Some(dids) = domain_ids.filter(|v| !v.is_empty()) {
        let pw_z = Zeroizing::new(password);
        tauri::async_runtime::spawn_blocking(move || {
            add_multi_scope_key_by_domains(&p, &mpw, label, pw_z, &dids)
        })
        .await
        .map_err(|e| CmdError::plain(e.to_string()))?
        .map_err(CmdError::from_mizar)?
    } else {
        let spec = ScopeKeySpec {
            label,
            password: Zeroizing::new(password),
            scopes: scopes.unwrap_or_default(),
        };
        tauri::async_runtime::spawn_blocking(move || add_multi_scope_key(&p, &mpw, spec))
            .await
            .map_err(|e| CmdError::plain(e.to_string()))?
            .map_err(CmdError::from_mizar)?
    };
    Ok(RekeyResultDto {
        zero_data_rewrite: st.zero_data_rewrite,
        slot_count: st.slot_count,
        elapsed_ms: st.elapsed_ms as u64,
    })
}

#[tauri::command]
pub async fn revoke_archive_key(
    state: State<'_, AppState>,
    master_password: Option<String>,
    slot_id: u16,
) -> Result<RekeyResultDto, CmdError> {
    let (p, mpw) = resolve_local_master_pw(&state, master_password)?;
    let st = tauri::async_runtime::spawn_blocking(move || revoke_multi_scope_key(&p, &mpw, slot_id))
        .await
        .map_err(|e| CmdError::plain(e.to_string()))?
        .map_err(CmdError::from_mizar)?;
    Ok(RekeyResultDto {
        zero_data_rewrite: st.zero_data_rewrite,
        slot_count: st.slot_count,
        elapsed_ms: st.elapsed_ms as u64,
    })
}

#[tauri::command]
pub async fn reset_archive_key_password(
    state: State<'_, AppState>,
    master_password: Option<String>,
    slot_id: u16,
    new_password: String,
) -> Result<RekeyResultDto, CmdError> {
    let (p, mpw) = resolve_local_master_pw(&state, master_password)?;
    let npw = Zeroizing::new(new_password);
    let st = tauri::async_runtime::spawn_blocking(move || {
        reset_multi_scope_key_password(&p, &mpw, slot_id, &npw)
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
    .map_err(CmdError::from_mizar)?;
    Ok(RekeyResultDto {
        zero_data_rewrite: st.zero_data_rewrite,
        slot_count: st.slot_count,
        elapsed_ms: st.elapsed_ms as u64,
    })
}

#[tauri::command]
pub fn list_free_drives() -> Vec<String> {
    list_free_drive_letters()
        .into_iter()
        .map(|c| c.to_string())
        .collect()
}

#[tauri::command]
pub async fn mount_current_archive(
    state: State<'_, AppState>,
    drive_letter: Option<String>,
) -> Result<MountInfoDto, CmdError> {
    let (expected_gen, arc, label, old_mount) = {
        let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        let Some(arc) = guard.archive.clone() else {
            return Err(CmdError::loc(
                "请先打开一个 Mizar 压缩包",
                "請先開啟一個 Mizar 壓縮包",
                "Open a Mizar archive first",
                "先に Mizar アーカイブを開いてください",
            ));
        };
        let lbl = if let Some(ref url) = guard.remote_url {
            remote_display_name(url)
        } else {
            guard
                .archive_path
                .as_ref()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .unwrap_or("archive.mzb")
                .to_string()
        };
        let m = guard.take_mount_for_unmount();
        (guard.session_gen, arc, lbl, m)
    };
    if let Some(mut m) = old_mount {
        let _ = tauri::async_runtime::spawn_blocking(move || {
            let _ = m.unmount();
        })
        .await;
    }

    let pref = drive_letter
        .as_deref()
        .and_then(|s| s.trim().chars().next())
        .filter(|c| c.is_ascii_alphabetic());

    let mounted = tauri::async_runtime::spawn_blocking(move || {
        mount_archive_drive(arc, &label, pref)
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
    .map_err(CmdError::from_mizar)?;

    let info = mounted.info().clone();
    let dto = MountInfoDto {
        drive_letter: info.drive_letter.to_string(),
        drive_root: info.drive_root.clone(),
        file_count: info.file_count,
        archive_label: info.archive_label.clone(),
    };
    let displaced = {
        let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        if guard.session_gen == expected_gen {
            let prev = guard.mounted.replace(mounted);
            (false, prev)
        } else {
            (true, Some(mounted))
        }
    };
    if let Some(mut m) = displaced.1 {
        let _ = tauri::async_runtime::spawn_blocking(move || {
            let _ = m.unmount();
        })
        .await;
    }
    if displaced.0 {
        return Err(CmdError::loc(
            "会话已切换，已取消本次挂载",
            "工作階段已切換，已取消此次掛載",
            "Archive session changed; mount cancelled",
            "アーカイブが切り替わったためマウントを中止しました",
        ));
    }
    let _ = open_with_os_default(Path::new(&dto.drive_root));
    Ok(dto)
}

#[tauri::command]
pub async fn unmount_current_archive(state: State<'_, AppState>) -> Result<(), CmdError> {
    let mounted_opt = {
        let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        guard.mounted.take()
    };
    if let Some(mut m) = mounted_opt {
        tauri::async_runtime::spawn_blocking(move || m.unmount())
            .await
            .map_err(|e| CmdError::plain(e.to_string()))?
            .map_err(CmdError::from_mizar)?;
    }
    Ok(())
}

#[tauri::command]
pub fn open_drive_in_explorer(state: State<'_, AppState>) -> Result<(), CmdError> {
    let drive_root = {
        let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .mounted
            .as_ref()
            .map(|m| m.info().drive_root.clone())
            .ok_or_else(|| {
                CmdError::loc(
                    "当前没有已挂载的虚拟盘",
                    "目前沒有已掛載的虛擬磁碟機",
                    "No virtual drive is currently mounted",
                    "マウント中の仮想ドライブはありません",
                )
            })?
    };
    open_with_os_default(Path::new(&drive_root)).map_err(CmdError::plain)
}
