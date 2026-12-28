use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use mizar_core::updater::{
    builtin_mirrors, check_for_update_with_cancel as core_check_for_update_with_cancel,
    download_update_asset, probe_mirrors, resolve_mirror_candidates, sanitize_release_asset_name,
    validate_custom_mirror, validate_release_page_url, MirrorPreset, MirrorProbeReport,
    UpdateAssetKey, UpdateCheckOptions, UpdateCheckResult,
};
use serde::Serialize;
use tauri::{AppHandle, Emitter, State};

use crate::platform;
use crate::state::{
    create_private_dir_all, open_with_os_default, tr_ui, AppState, CachedUpdateCheck, CmdError,
};
use crate::window_state::save_window_prefs;

const CACHE_TTL: Duration = Duration::from_secs(15 * 60);

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallMode {
    WindowsSetup,
    WindowsPortable,
    MacosDmg,
    LinuxAppImage,
    LinuxDeb,
}

impl InstallMode {
    pub fn code(self) -> &'static str {
        match self {
            Self::WindowsSetup => "windows_setup",
            Self::WindowsPortable => "windows_portable",
            Self::MacosDmg => "macos_dmg",
            Self::LinuxAppImage => "linux_appimage",
            Self::LinuxDeb => "linux_deb",
        }
    }

    pub fn asset_key(self) -> UpdateAssetKey {
        match self {
            Self::WindowsSetup => UpdateAssetKey::WindowsX8664Setup,
            Self::WindowsPortable => UpdateAssetKey::WindowsX8664Portable,
            Self::MacosDmg => UpdateAssetKey::MacosUniversalDmg,
            Self::LinuxAppImage => UpdateAssetKey::LinuxX8664Appimage,
            Self::LinuxDeb => UpdateAssetKey::LinuxX8664Deb,
        }
    }

    pub fn supports_auto_relaunch(self) -> bool {
        matches!(
            self,
            Self::WindowsSetup | Self::WindowsPortable | Self::LinuxAppImage
        )
    }
}

#[cfg(windows)]
fn strip_verbatim_prefix(p: &Path) -> String {
    let s = p.to_string_lossy();
    if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else {
        s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn validated_linux_appimage_path() -> Option<PathBuf> {
    let appimage_raw = std::env::var_os("APPIMAGE").filter(|v| !v.is_empty())?;
    let appdir_raw = std::env::var_os("APPDIR").filter(|v| !v.is_empty())?;
    let appimage = PathBuf::from(appimage_raw);
    let appdir = PathBuf::from(appdir_raw);
    if !appimage.is_absolute() || !appdir.is_absolute() {
        return None;
    }
    // Verify we are genuinely executing from inside the mounted AppImage `$APPDIR`
    let exe = std::env::current_exe().ok()?;
    let exe_canon = std::fs::canonicalize(&exe).unwrap_or(exe);
    let appdir_canon = std::fs::canonicalize(&appdir).unwrap_or(appdir);
    if !exe_canon.starts_with(&appdir_canon) {
        return None;
    }
    // Reject symlinks/directories to prevent clobbering unintended targets via spoofed `$APPIMAGE`
    let meta = std::fs::symlink_metadata(&appimage).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    Some(appimage)
}

pub fn detect_install_mode() -> InstallMode {
    #[cfg(windows)]
    {
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                if is_windows_inno_install_dir(dir) {
                    return InstallMode::WindowsSetup;
                }
            }
        }
        InstallMode::WindowsPortable
    }
    #[cfg(target_os = "macos")]
    {
        InstallMode::MacosDmg
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        if validated_linux_appimage_path().is_some() {
            InstallMode::LinuxAppImage
        } else {
            InstallMode::LinuxDeb
        }
    }
}

#[cfg(windows)]
fn is_windows_inno_install_dir(exe_dir: &Path) -> bool {
    use std::ffi::c_void;
    #[link(name = "advapi32")]
    extern "system" {
        fn RegGetValueW(
            hkey: isize,
            lp_sub_key: *const u16,
            lp_value: *const u16,
            dw_flags: u32,
            pdw_type: *mut u32,
            pv_data: *mut c_void,
            pcb_data: *mut u32,
        ) -> i32;
    }
    const HKEY_CURRENT_USER: isize = 0x8000_0001u32 as i32 as isize;
    const HKEY_LOCAL_MACHINE: isize = 0x8000_0002u32 as i32 as isize;
    const RRF_RT_REG_SZ: u32 = 0x0000_0002;
    let sub: Vec<u16> =
        "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{9A7E4C91-5B3D-4F2A-9E81-7C6D5E4F3A21}_is1\0"
            .encode_utf16()
            .collect();
    let val: Vec<u16> = "InstallLocation\0".encode_utf16().collect();

    let norm = |p: &Path| {
        let resolved = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        strip_verbatim_prefix(&resolved)
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    };
    let exe_norm = norm(exe_dir);

    for root in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
        let mut buf = vec![0u16; 1024];
        let mut bytes = (buf.len() * 2) as u32;
        let rc = unsafe {
            RegGetValueW(
                root,
                sub.as_ptr(),
                val.as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                buf.as_mut_ptr() as *mut c_void,
                &mut bytes,
            )
        };
        if rc == 0 && bytes >= 2 {
            let len = buf
                .iter()
                .position(|&c| c == 0)
                .unwrap_or((bytes / 2) as usize);
            let reg_dir = PathBuf::from(String::from_utf16_lossy(&buf[..len]));
            if norm(&reg_dir) == exe_norm {
                return true;
            }
        }
    }
    false
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateSettingsDto {
    pub auto_check_updates: bool,
    pub update_mirror: String,
    pub custom_update_mirror: String,
    pub skipped_update_version: Option<String>,
    pub install_mode: &'static str,
    pub supports_auto_relaunch: bool,
    pub current_version: &'static str,
    pub presets: &'static [MirrorPreset],
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateCheckDto {
    pub current_version: String,
    pub latest_version: String,
    pub tag: String,
    pub has_update: bool,
    pub is_skipped: bool,
    pub published_at: String,
    pub release_url: String,
    pub notes: String,
    pub install_mode: &'static str,
    pub supports_auto_relaunch: bool,
    pub asset_available: bool,
    pub asset_name: Option<String>,
    pub asset_size: u64,
    pub asset_sha256: Option<String>,
    pub sha256_source: String,
    pub trust_verified: bool,
    pub active_mirror_id: String,
    pub active_mirror_name: String,
    pub discovery_source: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateProgressPayload {
    pub phase: String,
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
    pub speed_bps: u64,
    pub mirror_id: String,
    pub mirror_name: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateInstallOutcomeDto {
    pub version: String,
    pub restarting: bool,
    pub downloaded_path: String,
    pub sha256: String,
    pub mirror_name: String,
    pub message: String,
}

struct BusyGuard<'a>(&'a std::sync::atomic::AtomicBool);

impl Drop for BusyGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[tauri::command]
pub fn get_update_settings(state: State<'_, AppState>) -> UpdateSettingsDto {
    let mode = detect_install_mode();
    let (auto_check, mirror, custom, skipped) = state
        .prefs
        .lock()
        .map(|p| {
            (
                p.auto_check_updates,
                p.update_mirror.clone(),
                p.custom_update_mirror.clone(),
                p.skipped_update_version.clone(),
            )
        })
        .unwrap_or_else(|_| (true, "auto".to_string(), String::new(), None));
    UpdateSettingsDto {
        auto_check_updates: auto_check,
        update_mirror: mirror,
        custom_update_mirror: custom,
        skipped_update_version: skipped,
        install_mode: mode.code(),
        supports_auto_relaunch: mode.supports_auto_relaunch(),
        current_version: env!("CARGO_PKG_VERSION"),
        presets: builtin_mirrors(),
    }
}

#[tauri::command]
pub fn save_update_settings(
    state: State<'_, AppState>,
    auto_check_updates: bool,
    update_mirror: String,
    custom_update_mirror: String,
) -> Result<UpdateSettingsDto, CmdError> {
    let clean_mirror = update_mirror.trim().to_string();
    let valid_mode = clean_mirror == "auto"
        || clean_mirror == "direct"
        || clean_mirror == "custom"
        || builtin_mirrors().iter().any(|m| m.id == clean_mirror);
    if !valid_mode {
        return Err(CmdError::loc(
            "不支持的加速节点选项",
            "不支援的加速節點選項",
            "Unsupported acceleration mirror option",
            "サポートされていないミラーノード設定です",
        ));
    }

    let prev_custom = state
        .prefs
        .lock()
        .map(|p| p.custom_update_mirror.clone())
        .unwrap_or_default();
    let trimmed_custom = custom_update_mirror.trim().to_string();

    // Never persist unvalidated custom mirror URLs even when switching away from "custom"
    let normalized_custom = if clean_mirror == "custom" {
        validate_custom_mirror(&trimmed_custom).map_err(|_| {
            CmdError::loc(
                "自定义加速节点必须是有效的公网 HTTPS 地址（例如 https://mirror.example.com/），不支持内网或带账号密码的链接",
                "自訂加速節點必須是有效的公網 HTTPS 位址（例如 https://mirror.example.com/），不支援內網或帶帳號密碼的連結",
                "Custom mirror must be a valid public HTTPS URL (e.g. https://mirror.example.com/) without credentials or private addresses",
                "カスタムミラーは認証情報やプライベートアドレスを含まない有効な公開 HTTPS URL を指定してください",
            )
        })?
    } else if trimmed_custom.is_empty() {
        String::new()
    } else {
        validate_custom_mirror(&trimmed_custom).unwrap_or(prev_custom)
    };

    let mut mirror_changed = false;
    if let Ok(mut prefs) = state.prefs.lock() {
        mirror_changed = prefs.update_mirror != clean_mirror
            || prefs.custom_update_mirror != normalized_custom;
        prefs.auto_check_updates = auto_check_updates;
        prefs.update_mirror = clean_mirror;
        prefs.custom_update_mirror = normalized_custom;
        save_window_prefs(&prefs);
    }

    // Invalidate cached check whenever mirror configuration changed so downloads never reuse stale mirror/hash metadata
    if mirror_changed {
        if let Ok(mut slot) = state.last_update_check.lock() {
            *slot = None;
        }
    }

    Ok(get_update_settings(state))
}

#[tauri::command]
pub fn skip_update_version(
    state: State<'_, AppState>,
    version: Option<String>,
) -> Result<(), CmdError> {
    let cleaned = version
        .map(|s| s.trim().trim_start_matches(['v', 'V']).to_string())
        .filter(|s| !s.is_empty());
    if let Ok(mut prefs) = state.prefs.lock() {
        prefs.skipped_update_version = cleaned;
        save_window_prefs(&prefs);
    }
    Ok(())
}

#[tauri::command]
pub async fn test_update_mirrors(
    state: State<'_, AppState>,
    custom_mirror: Option<String>,
) -> Result<MirrorProbeReport, CmdError> {
    let custom_raw = custom_mirror.or_else(|| {
        state
            .prefs
            .lock()
            .ok()
            .map(|p| p.custom_update_mirror.clone())
    });
    let report = tauri::async_runtime::spawn_blocking(move || {
        probe_mirrors(custom_raw.as_deref(), 5)
    })
    .await
    .map_err(|e| CmdError::plain(format!("Mirror probe task failed: {e}")))?;
    Ok(report)
}

#[tauri::command]
pub async fn check_for_update(
    state: State<'_, AppState>,
    mirror_override: Option<String>,
    custom_mirror_override: Option<String>,
) -> Result<UpdateCheckDto, CmdError> {
    let install_mode = detect_install_mode();
    let (saved_mirror, saved_custom) = state
        .prefs
        .lock()
        .map(|p| (p.update_mirror.clone(), p.custom_update_mirror.clone()))
        .unwrap_or_else(|_| ("auto".to_string(), String::new()));

    let mirror_mode = mirror_override
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| saved_mirror.clone());
    let custom_mirror = custom_mirror_override
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| saved_custom.clone());

    let matches_saved = mirror_mode == saved_mirror && custom_mirror == saved_custom;

    let opts = UpdateCheckOptions {
        current_version: env!("CARGO_PKG_VERSION").to_string(),
        target_asset: install_mode.asset_key(),
        mirror_mode: mirror_mode.clone(),
        custom_mirror: custom_mirror.clone(),
    };

    let res: UpdateCheckResult =
        tauri::async_runtime::spawn_blocking(move || core_check_for_update_with_cancel(&opts, None))
            .await
            .map_err(|e| CmdError::plain(format!("Update check task failed: {e}")))?
            .map_err(CmdError::plain)?;

    // Only commit into shared backend cache when using saved prefs and no download is active
    if matches_saved && !state.update_in_progress.load(Ordering::Acquire) {
        if let Ok(mut slot) = state.last_update_check.lock() {
            *slot = Some(CachedUpdateCheck {
                result: res.clone(),
                checked_at: Instant::now(),
                mirror_mode,
                custom_mirror,
            });
        }
    }

    // Read `skipped_update_version` AFTER network completes so skipping mid-check isn't resurrected
    let skipped = state
        .prefs
        .lock()
        .ok()
        .and_then(|p| p.skipped_update_version.clone());
    let is_skipped = skipped
        .as_deref()
        .map(|s| s == res.latest_version)
        .unwrap_or(false);

    Ok(UpdateCheckDto {
        current_version: res.current_version,
        latest_version: res.latest_version,
        tag: res.tag,
        has_update: res.has_update,
        is_skipped,
        published_at: res.published_at,
        release_url: res.release_url,
        notes: res.notes,
        install_mode: install_mode.code(),
        supports_auto_relaunch: install_mode.supports_auto_relaunch(),
        asset_available: res.asset_available,
        asset_name: res.asset_name,
        asset_size: res.asset_size,
        asset_sha256: res.asset_sha256,
        sha256_source: res.sha256_source,
        trust_verified: res.trust_verified,
        active_mirror_id: res.active_mirror_id,
        active_mirror_name: res.active_mirror_name,
        discovery_source: res.discovery_source,
    })
}

#[tauri::command]
pub fn cancel_update_download(state: State<'_, AppState>) {
    state.update_cancel.store(true, Ordering::Release);
}

#[tauri::command]
pub fn open_release_url(url: Option<String>) -> Result<String, CmdError> {
    let target = match url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(u) => validate_release_page_url(u).map_err(CmdError::plain)?,
        None => mizar_core::updater::GITHUB_RELEASES_PAGE.to_string(),
    };
    open_with_os_default(Path::new(&target)).map_err(CmdError::plain)?;
    Ok(target)
}

/// Resolves a durable download folder for manual installers (`.dmg` / `.deb`) so restarting
/// Mizar before the user finishes installing never sweeps away the downloaded package.
fn resolve_manual_download_dir(tag: &str, nonce: u64) -> PathBuf {
    #[cfg(unix)]
    {
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            let dl = PathBuf::from(home).join("Downloads");
            if dl.is_dir() {
                return dl;
            }
        }
    }
    if let Some(cfg) = platform::config_dir() {
        return cfg.join("updates").join(tag);
    }
    std::env::temp_dir().join(format!("mizar-downloads-{nonce:016x}"))
}

#[tauri::command]
pub async fn download_and_install_update(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<UpdateInstallOutcomeDto, CmdError> {
    if state
        .update_in_progress
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Err(CmdError::loc(
            "当前已有更新任务正在进行，请稍候",
            "目前已有更新任務正在進行，請稍候",
            "An update download is already in progress",
            "更新のダウンロードがすでに進行中です",
        ));
    }
    let _busy_guard = BusyGuard(&state.update_in_progress);
    state.update_cancel.store(false, Ordering::Release);

    let install_mode = detect_install_mode();
    let (mirror_mode, custom_mirror) = state
        .prefs
        .lock()
        .map(|p| (p.update_mirror.clone(), p.custom_update_mirror.clone()))
        .unwrap_or_else(|_| ("auto".to_string(), String::new()));

    // Always resolve download URL & SHA-256 from fresh, matching trusted backend state
    let cached = state
        .last_update_check
        .lock()
        .ok()
        .and_then(|g| g.clone());

    let check = match cached {
        Some(c)
            if c.checked_at.elapsed() < CACHE_TTL
                && c.mirror_mode == mirror_mode
                && c.custom_mirror == custom_mirror
                && c.result.has_update
                && c.result.asset_available =>
        {
            c.result
        }
        _ => {
            let opts = UpdateCheckOptions {
                current_version: env!("CARGO_PKG_VERSION").to_string(),
                target_asset: install_mode.asset_key(),
                mirror_mode: mirror_mode.clone(),
                custom_mirror: custom_mirror.clone(),
            };
            let cancel_chk = state.update_cancel.clone();
            let fresh = tauri::async_runtime::spawn_blocking(move || {
                core_check_for_update_with_cancel(&opts, Some(cancel_chk))
            })
            .await
            .map_err(|e| CmdError::plain(format!("Update check task failed: {e}")))?
            .map_err(|err| {
                if err == "CANCELLED" {
                    CmdError {
                        code: "CANCELLED",
                        message: tr_ui(
                            "已取消更新下载",
                            "已取消更新下載",
                            "Update download cancelled",
                            "更新のダウンロードをキャンセルしました",
                        ),
                    }
                } else {
                    CmdError::plain(err)
                }
            })?;
            if let Ok(mut slot) = state.last_update_check.lock() {
                *slot = Some(CachedUpdateCheck {
                    result: fresh.clone(),
                    checked_at: Instant::now(),
                    mirror_mode: mirror_mode.clone(),
                    custom_mirror: custom_mirror.clone(),
                });
            }
            fresh
        }
    };

    if !check.has_update {
        return Err(CmdError::loc(
            "当前已是最新版本，无需更新",
            "目前已是最新版本，無需更新",
            "Mizar is already up to date",
            "すでに最新バージョンです",
        ));
    }
    if !check.trust_verified {
        return Err(CmdError::loc(
            "当前加速节点未提供有效的离线 Ed25519 发布签名，且无法直连 GitHub 核验；出于供应链安全已阻止自动安装，请稍后重试或前往 GitHub Release 手动下载",
            "目前加速節點未提供有效的離線 Ed25519 發布簽章，且無法直連 GitHub 核驗；出於供應鏈安全已阻止自動安裝，請稍後重試或前往 GitHub Release 手動下載",
            "Refused automatic install: neither an offline Ed25519 release signature nor direct GitHub verification succeeded. Please retry shortly or download from GitHub Releases.",
            "有効なオフライン Ed25519 署名および GitHub 直結検証のいずれも確認できなかったため、安全のため自動インストールを中止しました。GitHub Release から手動で入手してください。",
        ));
    }
    let asset_url = check.asset_url.clone().ok_or_else(|| {
        CmdError::loc(
            "最新版本尚未上传当前平台的安装包，请稍后再试或前往 GitHub Release 下载",
            "最新版本尚未上傳目前平台的安裝包，請稍後再試或前往 GitHub Release 下載",
            "The latest release package for this platform is not uploaded yet",
            "このプラットフォーム向けの最新パッケージはまだ公開されていません",
        )
    })?;
    let asset_name = check
        .asset_name
        .clone()
        .unwrap_or_else(|| install_mode.asset_key().expected_filename(&check.tag));
    let expected_sha256 = check.asset_sha256.clone().ok_or_else(|| {
        CmdError::loc(
            "未能获取新版本的 SHA-256 校验值，出于安全考虑已拒绝安装",
            "未能取得新版本的 SHA-256 校驗值，出於安全考量已拒絕安裝",
            "Missing SHA-256 checksum for the update package; refusing unverified install",
            "更新パッケージの SHA-256 チェックサムが取得できないためインストールを中止しました",
        )
    })?;

    // Strict asset filename validation matching expected platform package name
    let safe_name = sanitize_release_asset_name(&asset_name).map_err(CmdError::plain)?;
    let expected_name = install_mode.asset_key().expected_filename(&check.tag);
    if !safe_name.eq_ignore_ascii_case(&expected_name) {
        return Err(CmdError::plain(format!(
            "Unexpected update package filename '{safe_name}'"
        )));
    }

    let salt = mizar_crypto::generate_salt();
    let nonce = u64::from_le_bytes(salt[..8].try_into().unwrap());
    let is_manual_pkg = matches!(install_mode, InstallMode::MacosDmg | InstallMode::LinuxDeb);
    let staging_dir = if is_manual_pkg {
        let dir = resolve_manual_download_dir(&check.tag, nonce);
        std::fs::create_dir_all(&dir).map_err(|e| CmdError::plain(e.to_string()))?;
        dir
    } else {
        let dir = std::env::temp_dir()
            .join(format!("mizar-update-{}-{nonce:016x}", std::process::id()));
        create_private_dir_all(&dir).map_err(|e| CmdError::plain(e.to_string()))?;
        dir
    };
    let dest_path = staging_dir.join(&safe_name);

    let cancel = state.update_cancel.clone();
    let app_for_dl = app.clone();
    let dest_for_dl = dest_path.clone();
    let expected_size = check.asset_size;
    let preferred_mirror_id = check.active_mirror_id.clone();

    let outcome = tauri::async_runtime::spawn_blocking(move || {
        let mut candidates = resolve_mirror_candidates(&mirror_mode, &custom_mirror, false)?;
        // Only promote cached fastest mirror in `auto` mode; never override explicit user selection
        if mirror_mode.eq_ignore_ascii_case("auto") {
            if let Some(pos) = candidates.iter().position(|m| m.id == preferred_mirror_id) {
                if pos > 0 {
                    let winner = candidates.remove(pos);
                    candidates.insert(0, winner);
                }
            }
        }
        download_update_asset(
            &asset_url,
            &expected_sha256,
            expected_size,
            &dest_for_dl,
            &candidates,
            &cancel,
            |prog| {
                let _ = app_for_dl.emit(
                    "mizar-update-progress",
                    UpdateProgressPayload {
                        phase: prog.phase,
                        downloaded_bytes: prog.downloaded_bytes,
                        total_bytes: prog.total_bytes,
                        speed_bps: prog.speed_bps,
                        mirror_id: prog.mirror_id,
                        mirror_name: prog.mirror_name,
                    },
                );
            },
        )
    })
    .await
    .map_err(|e| CmdError::plain(format!("Update download task failed: {e}")))?;

    let outcome = match outcome {
        Ok(ok) => ok,
        Err(err) => {
            if !is_manual_pkg {
                let _ = std::fs::remove_dir_all(&staging_dir);
            }
            if err == "CANCELLED" {
                return Err(CmdError {
                    code: "CANCELLED",
                    message: tr_ui(
                        "已取消更新下载",
                        "已取消更新下載",
                        "Update download cancelled",
                        "更新のダウンロードをキャンセルしました",
                    ),
                });
            }
            return Err(CmdError::plain(err));
        }
    };

    let _ = app.emit(
        "mizar-update-progress",
        UpdateProgressPayload {
            phase: "installing".to_string(),
            downloaded_bytes: outcome.bytes,
            total_bytes: outcome.bytes,
            speed_bps: 0,
            mirror_id: outcome.mirror_id.clone(),
            mirror_name: outcome.mirror_name.clone(),
        },
    );

    let (restarting, message) = launch_verified_update(install_mode, &outcome.path, &staging_dir)
        .map_err(|e| {
            if !is_manual_pkg {
                let _ = std::fs::remove_dir_all(&staging_dir);
            }
            CmdError::plain(e)
        })?;

    if restarting {
        // Keep `update_in_progress = true` locked until process exit so the 220ms exit window
        // can never accept a duplicate update launch.
        std::mem::forget(_busy_guard);
        if let Ok(prefs) = state.prefs.lock() {
            save_window_prefs(&prefs);
        }
        state.cleanup();
        let app_exit = app.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(220));
            app_exit.exit(0);
        });
    }

    Ok(UpdateInstallOutcomeDto {
        version: check.latest_version,
        restarting,
        downloaded_path: outcome.path.to_string_lossy().into_owned(),
        sha256: outcome.sha256,
        mirror_name: outcome.mirror_name,
        message,
    })
}

fn launch_verified_update(
    mode: InstallMode,
    downloaded_file: &Path,
    staging_dir: &Path,
) -> Result<(bool, String), String> {
    match mode {
        InstallMode::WindowsSetup => launch_windows_setup(downloaded_file),
        InstallMode::WindowsPortable => launch_windows_portable(downloaded_file, staging_dir),
        InstallMode::MacosDmg => {
            open_with_os_default(downloaded_file)?;
            Ok((
                false,
                tr_ui(
                    "已下载并通过校验，正在打开 .dmg 安装镜像，请将 Mizar 拖入「应用程序」文件夹完成升级",
                    "已下載並通過校驗，正在開啟 .dmg 安裝映像，請將 Mizar 拖入「應用程式」資料夾完成升級",
                    "Verified and opened the .dmg disk image. Drag Mizar into Applications to finish updating.",
                    "検証が完了し .dmg を開きました。Mizar をアプリケーションフォルダへドラッグして更新を完了してください。",
                ),
            ))
        }
        InstallMode::LinuxAppImage => launch_linux_appimage(downloaded_file, staging_dir),
        InstallMode::LinuxDeb => {
            let parent = downloaded_file.parent().unwrap_or(staging_dir);
            let _ = open_with_os_default(parent);
            Ok((
                false,
                format!(
                    "{}{}",
                    tr_ui(
                        "已下载并通过校验，请运行安装：",
                        "已下載並通過校驗，請執行安裝：",
                        "Downloaded and verified. Install with: sudo apt install ",
                        "検証が完了しました。次を実行してインストールしてください: sudo apt install ",
                    ),
                    downloaded_file.display()
                ),
            ))
        }
    }
}

#[cfg(windows)]
fn resolve_system_powershell() -> Result<PathBuf, String> {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemDirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
    }
    let mut buf = vec![0u16; 512];
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    let sys32 = if len > 0 && len < buf.len() {
        PathBuf::from(String::from_utf16_lossy(&buf[..len]))
    } else if let Some(root) = std::env::var_os("SYSTEMROOT").filter(|v| !v.is_empty()) {
        PathBuf::from(root).join("System32")
    } else {
        return Err("Unable to locate Windows System32 directory".to_string());
    };
    let ps = sys32
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");
    if !ps.is_file() {
        return Err(format!(
            "Windows PowerShell not found at expected system path: {}",
            ps.display()
        ));
    }
    Ok(ps)
}

#[cfg(windows)]
fn launch_windows_setup(setup_exe: &Path) -> Result<(bool, String), String> {
    use std::os::windows::process::CommandExt;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

    let clean_setup = PathBuf::from(strip_verbatim_prefix(setup_exe));
    let current_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(strip_verbatim_prefix));

    let mut cmd = std::process::Command::new(&clean_setup);
    cmd.args([
        "/SILENT",
        "/CLOSEAPPLICATIONS",
        "/NORESTART",
        "/SUPPRESSMSGBOXES",
        "/SP-",
        "/AUTORELAUNCH=1",
    ]);
    if let Some(raw_dir) = current_dir {
        let mut clean_dir = raw_dir.trim().to_string();
        // Trim trailing backslash unless it is a drive root like `C:\`
        while clean_dir.len() > 3 && clean_dir.ends_with('\\') {
            clean_dir.pop();
        }
        if !clean_dir.is_empty()
            && !clean_dir.contains('"')
            && !clean_dir.chars().any(|c| c.is_control())
        {
            cmd.raw_arg(format!("/DIR=\"{clean_dir}\""));
        }
    }
    cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
    cmd.spawn()
        .map_err(|e| format!("Failed launching installer: {e}"))?;

    Ok((
        true,
        tr_ui(
            "校验通过，正在自动安装最新版本并重启 Mizar...",
            "校驗通過，正在自動安裝最新版本並重新啟動 Mizar...",
            "Verified. Installing latest version and restarting Mizar...",
            "検証完了。最新版をインストールして Mizar を再起動しています...",
        ),
    ))
}

#[cfg(not(windows))]
fn launch_windows_setup(_setup_exe: &Path) -> Result<(bool, String), String> {
    Err("Windows setup updater is only supported on Windows".to_string())
}

#[cfg(windows)]
fn launch_windows_portable(zip_path: &Path, temp_root: &Path) -> Result<(bool, String), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const DETACHED_PROCESS: u32 = 0x0000_0008;

    let ps_exe = resolve_system_powershell()?;
    let exe_path = std::env::current_exe()
        .map_err(|e| format!("Cannot resolve current executable path: {e}"))?;
    let target_dir_clean = exe_path
        .parent()
        .map(strip_verbatim_prefix)
        .ok_or_else(|| "Cannot resolve portable application directory".to_string())?;
    let temp_root_clean = strip_verbatim_prefix(temp_root);

    let stage_root = temp_root.join("stage");
    std::fs::create_dir_all(&stage_root)
        .map_err(|e| format!("Failed creating staging dir: {e}"))?;

    // Extract verified ZIP with Mizar's own Zip-Slip/Zip-Bomb-safe extractor + explicit 512 MiB cap
    let opts = mizar_core::ExtractOptions {
        overwrite: true,
        max_total_bytes: 512 * 1024 * 1024,
        ..Default::default()
    };
    mizar_core::legacy::extract_legacy_with_progress(zip_path, &stage_root, &opts, None, None)
        .map_err(|e| format!("Failed extracting portable update package: {e}"))?;

    let payload_dir = locate_portable_payload_dir(&stage_root).ok_or_else(|| {
        "Downloaded portable ZIP does not contain mizar-gui.exe".to_string()
    })?;
    let payload_dir_clean = strip_verbatim_prefix(&payload_dir);

    // Transactional UTF-8 BOM PowerShell handoff:
    // - Verifies parent PID belongs to `mizar-gui` before waiting (avoids PID-reuse stalls)
    // - Copies leaf files by relative path (no Copy-Item -Recurse nesting bug)
    // - Renames existing files aside (`*.old.<nonce>`) so Explorer-locked `mizar_preview.dll` upgrades cleanly
    // - Rolls back all renamed files if any core binary fails to install
    let ps_script = temp_root.join("apply_update.ps1");
    let script_body = "\u{feff}param(\r\n\
  [int]$ParentPid,\r\n\
  [string]$StageDir,\r\n\
  [string]$TargetDir,\r\n\
  [string]$TempRoot\r\n\
)\r\n\
$ErrorActionPreference = 'Stop'\r\n\
try {\r\n\
  $p = Get-Process -Id $ParentPid -ErrorAction SilentlyContinue\r\n\
  if ($p -and $p.ProcessName -eq 'mizar-gui') { $p.WaitForExit(30000) | Out-Null }\r\n\
} catch {}\r\n\
Start-Sleep -Milliseconds 350\r\n\
$stageNorm = [System.IO.Path]::GetFullPath($StageDir).TrimEnd('\\') + '\\'\r\n\
$nonce = [Guid]::NewGuid().ToString('N').Substring(0, 8)\r\n\
$backups = New-Object System.Collections.Generic.List[object]\r\n\
$coreNames = @('mizar-gui.exe', 'mizar.exe', 'webview2loader.dll')\r\n\
$failedCore = $false\r\n\
$files = Get-ChildItem -LiteralPath $StageDir -Recurse -File -Force\r\n\
foreach ($f in $files) {\r\n\
  $rel = $f.FullName.Substring($stageNorm.Length)\r\n\
  $dest = Join-Path $TargetDir $rel\r\n\
  $destParent = Split-Path -Path $dest -Parent\r\n\
  if (-not (Test-Path -LiteralPath $destParent)) {\r\n\
    New-Item -ItemType Directory -Force -Path $destParent | Out-Null\r\n\
  }\r\n\
  $isCore = $coreNames -contains $f.Name.ToLowerInvariant()\r\n\
  $copied = $false\r\n\
  for ($try = 0; $try -lt 12; $try++) {\r\n\
    try {\r\n\
      $bak = $null\r\n\
      if (Test-Path -LiteralPath $dest) {\r\n\
        $bak = \"$dest.old.$nonce\"\r\n\
        Move-Item -LiteralPath $dest -Destination $bak -Force\r\n\
        $backups.Add([PSCustomObject]@{ Orig = $dest; Bak = $bak })\r\n\
      }\r\n\
      Copy-Item -LiteralPath $f.FullName -Destination $dest -Force\r\n\
      $copied = $true\r\n\
      break\r\n\
    } catch {\r\n\
      Start-Sleep -Milliseconds 350\r\n\
    }\r\n\
  }\r\n\
  if (-not $copied -and $isCore) {\r\n\
    $failedCore = $true\r\n\
    break\r\n\
  }\r\n\
}\r\n\
if ($failedCore) {\r\n\
  for ($i = $backups.Count - 1; $i -ge 0; $i--) {\r\n\
    $b = $backups[$i]\r\n\
    try {\r\n\
      if (Test-Path -LiteralPath $b.Orig) { Remove-Item -LiteralPath $b.Orig -Force -ErrorAction SilentlyContinue }\r\n\
      if (Test-Path -LiteralPath $b.Bak) { Move-Item -LiteralPath $b.Bak -Destination $b.Orig -Force }\r\n\
    } catch {}\r\n\
  }\r\n\
} else {\r\n\
  foreach ($b in $backups) {\r\n\
    Remove-Item -LiteralPath $b.Bak -Force -ErrorAction SilentlyContinue\r\n\
  }\r\n\
}\r\n\
$guiExe = Join-Path $TargetDir 'mizar-gui.exe'\r\n\
if (Test-Path -LiteralPath $guiExe) {\r\n\
  Start-Process -FilePath $guiExe -WorkingDirectory $TargetDir\r\n\
}\r\n\
Start-Sleep -Milliseconds 600\r\n\
Remove-Item -LiteralPath $TempRoot -Recurse -Force -ErrorAction SilentlyContinue\r\n";

    std::fs::write(&ps_script, script_body.as_bytes())
        .map_err(|e| format!("Failed writing portable updater script: {e}"))?;

    let ps_script_clean = strip_verbatim_prefix(&ps_script);
    std::process::Command::new(&ps_exe)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-WindowStyle",
            "Hidden",
            "-File",
        ])
        .arg(&ps_script_clean)
        .arg("-ParentPid")
        .arg(std::process::id().to_string())
        .arg("-StageDir")
        .arg(&payload_dir_clean)
        .arg("-TargetDir")
        .arg(&target_dir_clean)
        .arg("-TempRoot")
        .arg(&temp_root_clean)
        .creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS)
        .spawn()
        .map_err(|e| format!("Failed launching portable updater handoff: {e}"))?;

    Ok((
        true,
        tr_ui(
            "便携版校验通过，正在自动替换程序并重启 Mizar...",
            "可攜版校驗通過，正在自動替換程式並重新啟動 Mizar...",
            "Portable update verified. Replacing binaries and restarting Mizar...",
            "ポータブル版の検証完了。ファイルを更新して Mizar を再起動しています...",
        ),
    ))
}

#[cfg(windows)]
fn locate_portable_payload_dir(stage_root: &Path) -> Option<PathBuf> {
    if stage_root.join("mizar-gui.exe").is_file() {
        return Some(stage_root.to_path_buf());
    }
    let rd = std::fs::read_dir(stage_root).ok()?;
    for ent in rd.flatten() {
        let p = ent.path();
        if p.is_dir() && p.join("mizar-gui.exe").is_file() {
            return Some(p);
        }
    }
    None
}

#[cfg(not(windows))]
fn launch_windows_portable(_zip_path: &Path, _temp_root: &Path) -> Result<(bool, String), String> {
    Err("Windows portable updater is only supported on Windows".to_string())
}

#[cfg(all(unix, not(target_os = "macos")))]
fn launch_linux_appimage(new_appimage: &Path, temp_root: &Path) -> Result<(bool, String), String> {
    use std::os::unix::fs::PermissionsExt;

    let current_appimage = validated_linux_appimage_path()
        .ok_or_else(|| "Current process is not running from a valid AppImage file".to_string())?;
    let parent = current_appimage
        .parent()
        .ok_or_else(|| "Cannot resolve AppImage parent directory".to_string())?;

    let orig_mode = std::fs::symlink_metadata(&current_appimage)
        .map(|m| m.permissions().mode())
        .unwrap_or(0o755);
    let target_mode = (orig_mode & 0o7777) | 0o100;

    let salt = mizar_crypto::generate_salt();
    let nonce = u64::from_le_bytes(salt[..8].try_into().unwrap());
    let staged_sibling = parent.join(format!(".mizar-update-{nonce:016x}.AppImage"));

    struct StagedCleanup(PathBuf);
    impl Drop for StagedCleanup {
        fn drop(&mut self) {
            if !self.0.as_os_str().is_empty() {
                let _ = std::fs::remove_file(&self.0);
            }
        }
    }
    let mut staged_guard = StagedCleanup(staged_sibling.clone());

    std::fs::copy(new_appimage, &staged_sibling)
        .map_err(|e| format!("Failed staging new AppImage: {e}"))?;
    std::fs::set_permissions(&staged_sibling, std::fs::Permissions::from_mode(target_mode))
        .map_err(|e| format!("Failed setting executable permission: {e}"))?;
    std::fs::rename(&staged_sibling, &current_appimage)
        .map_err(|e| format!("Failed replacing AppImage: {e}"))?;
    staged_guard.0 = PathBuf::new();

    let _ = std::fs::remove_dir_all(temp_root);

    // Scrub dying old-AppImage FUSE mount variables before relaunching the new AppImage
    let old_appdir = std::env::var("APPDIR").ok().filter(|s| !s.is_empty());
    let mut cmd = std::process::Command::new(&current_appimage);
    for key in ["APPIMAGE", "APPDIR", "OWD", "ARGV0"] {
        cmd.env_remove(key);
    }
    if let Some(ref appdir) = old_appdir {
        for var in [
            "LD_LIBRARY_PATH",
            "PATH",
            "XDG_DATA_DIRS",
            "GTK_PATH",
            "GDK_PIXBUF_MODULE_FILE",
            "GIO_EXTRA_MODULES",
            "GSETTINGS_SCHEMA_DIR",
        ] {
            if let Ok(val) = std::env::var(var) {
                let filtered: Vec<&str> = val
                    .split(':')
                    .filter(|seg| !seg.is_empty() && !seg.starts_with(appdir))
                    .collect();
                if filtered.is_empty() {
                    cmd.env_remove(var);
                } else {
                    cmd.env(var, filtered.join(":"));
                }
            }
        }
    }

    cmd.spawn()
        .map_err(|e| format!("Updated AppImage, but failed to relaunch: {e}"))?;
    Ok((
        true,
        tr_ui(
            "AppImage 校验通过，已替换并正在重启 Mizar...",
            "AppImage 校驗通過，已替換並正在重新啟動 Mizar...",
            "AppImage verified and replaced. Restarting Mizar...",
            "AppImage の検証と置換が完了しました。Mizar を再起動しています...",
        ),
    ))
}

#[cfg(not(all(unix, not(target_os = "macos"))))]
fn launch_linux_appimage(_new_appimage: &Path, _temp_root: &Path) -> Result<(bool, String), String> {
    Err("Linux AppImage updater is only supported on Linux".to_string())
}

#[allow(dead_code)]
fn _keep_platform_import_used() {
    let _ = platform::capabilities();
}
