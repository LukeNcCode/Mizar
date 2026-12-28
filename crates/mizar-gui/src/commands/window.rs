use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use mizar_core::legacy::detect_legacy_format;
use tauri::{AppHandle, Manager, State, WebviewWindow, Window};

use crate::dto::{
    ExternalLocaleDto, InitResponse, PickedScopeResult, ScopeCandidateDto, ToggleShellResponse,
};
use crate::i18n_backend::UiLang;
use crate::password_vault::SavedPasswordDto;
use crate::platform;
use crate::startup::StartupPayload;
use crate::state::{
    current_ui_lang, is_mizar_file, open_with_os_default, set_active_ui_lang, tr_ui, AppState,
    CmdError,
};
use crate::window_state::{
    apply_compact_window_layout, apply_full_window_layout, apply_native_window_theme,
    resolve_system_dark, save_window_prefs, ShellMenuPrefs,
};

#[tauri::command]
pub fn get_init_state(window: WebviewWindow, state: State<'_, AppState>) -> InitResponse {
    state.frontend_ready.store(true, Ordering::Relaxed);
    let startup = state
        .startup
        .lock()
        .map(|mut g| std::mem::replace(&mut *g, StartupPayload::None))
        .unwrap_or(StartupPayload::None);
    let (
        dark,
        theme_mode,
        shell_menu,
        remember_passwords,
        smart_extract_in_gui,
        auto_check_updates,
        update_mirror,
        custom_update_mirror,
        skipped_update_version,
    ) = state
        .prefs
        .lock()
        .map(|g| {
            let mode = g.effective_theme_mode();
            let is_dark = if mode == "system" {
                resolve_system_dark(&window)
            } else {
                g.resolve_is_dark()
            };
            (
                is_dark,
                mode.to_string(),
                g.shell_menu.clone(),
                g.remember_passwords,
                g.smart_extract_in_gui,
                g.auto_check_updates,
                g.update_mirror.clone(),
                g.custom_update_mirror.clone(),
                g.skipped_update_version.clone(),
            )
        })
        .unwrap_or_else(|_| {
            (
                false,
                "system".to_string(),
                ShellMenuPrefs::default(),
                false,
                true,
                true,
                "auto".to_string(),
                String::new(),
                None,
            )
        });
    let saved_password_count = state
        .vault
        .lock()
        .map(|mut v| {
            // Avoid blocking Unix startup on a locked OS keyring; Windows DPAPI is instant in-process.
            #[cfg(windows)]
            {
                v.list_dtos().len()
            }
            #[cfg(not(windows))]
            {
                if v.is_loaded() {
                    v.list_dtos().len()
                } else {
                    0
                }
            }
        })
        .unwrap_or(0);
    let compact_mode = state.compact_mode.load(Ordering::Relaxed);
    let caps = platform::capabilities();
    let install_mode = crate::commands::updater::detect_install_mode();
    InitResponse {
        startup,
        preview_pane_enabled: platform::is_shell_integration_enabled(),
        shell_menu,
        remember_passwords: caps.supports_secret_storage && remember_passwords,
        smart_extract_in_gui,
        saved_password_count,
        auto_check_updates,
        update_mirror,
        custom_update_mirror,
        skipped_update_version,
        install_mode: install_mode.code(),
        version: env!("CARGO_PKG_VERSION"),
        dark,
        theme_mode,
        compact_mode,
        platform: caps.platform,
        supports_shell_integration: caps.supports_shell_integration,
        supports_virtual_mount: caps.supports_virtual_mount,
        supports_drag_out: caps.supports_drag_out,
        supports_secret_storage: caps.supports_secret_storage,
    }
}

const DOCS_BASE_URL: &str = "https://lukenccode.github.io/Mizar";

pub fn build_docs_url(subpath: Option<&str>) -> Result<String, String> {
    let raw = subpath.unwrap_or("").trim();
    if raw.is_empty() {
        return Ok(format!("{DOCS_BASE_URL}/"));
    }
    if raw.contains("://")
        || raw.contains("..")
        || raw.contains('\\')
        || raw.starts_with("//")
        || !raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.' | '#'))
    {
        return Err(tr_ui(
            "无效的文档路径",
            "無效的文件路徑",
            "Invalid documentation path",
            "無効なドキュメントパスです",
        ));
    }
    let clean = raw.trim_start_matches('/');
    if clean.is_empty() {
        Ok(format!("{DOCS_BASE_URL}/"))
    } else {
        Ok(format!("{DOCS_BASE_URL}/{clean}"))
    }
}

#[tauri::command]
pub fn open_docs_url(subpath: Option<String>) -> Result<String, CmdError> {
    let url = build_docs_url(subpath.as_deref()).map_err(CmdError::plain)?;
    open_with_os_default(Path::new(&url)).map_err(CmdError::plain)?;
    Ok(url)
}

#[tauri::command]
pub fn set_window_theme(
    window: WebviewWindow,
    state: State<'_, AppState>,
    dark: bool,
    mode: Option<String>,
) -> Result<bool, CmdError> {
    let next_mode_str = match mode.as_deref() {
        Some("system") => "system",
        Some("light") => "light",
        Some("dark") => "dark",
        _ => if dark { "dark" } else { "light" },
    };
    let follow_system = next_mode_str == "system";
    if follow_system {
        // Unpin any explicit theme override first so non-Windows `window.theme()`
        // reports the live OS preference instead of the previously pinned override.
        let _ = window.set_theme(None);
    }
    let resolved_dark = if follow_system {
        resolve_system_dark(&window)
    } else {
        next_mode_str == "dark"
    };
    apply_native_window_theme(&window, resolved_dark, follow_system);
    if let Ok(mut prefs) = state.prefs.lock() {
        let next_mode = Some(next_mode_str.to_string());
        if prefs.dark != resolved_dark || prefs.theme_mode != next_mode {
            prefs.dark = resolved_dark;
            prefs.theme_mode = next_mode;
            save_window_prefs(&prefs);
        }
    }
    Ok(resolved_dark)
}

#[tauri::command]
pub fn set_ui_lang(state: State<'_, AppState>, lang: String) {
    let parsed = UiLang::from_code(Some(&lang));
    set_active_ui_lang(parsed);
    let menu_prefs = if let Ok(mut prefs) = state.prefs.lock() {
        if prefs.lang.as_deref() != Some(lang.as_str()) {
            prefs.lang = Some(lang);
            save_window_prefs(&prefs);
        }
        Some(prefs.shell_menu.clone())
    } else {
        None
    };
    // Keep already-registered context menu labels in sync when the user switches UI language!
    if let Some(menu) = menu_prefs {
        if platform::capabilities().supports_shell_integration
            && platform::is_shell_integration_enabled()
        {
            let _ = platform::apply_shell_integration(true, &menu, parsed);
        }
    }
}

#[tauri::command]
pub fn set_window_mode(
    window: WebviewWindow,
    state: State<'_, AppState>,
    mode: String,
    width: Option<u32>,
    height: Option<u32>,
) -> Result<(), CmdError> {
    if mode == "compact" {
        let was_compact = state.compact_mode.swap(true, Ordering::Relaxed);
        apply_compact_window_layout(
            &window,
            width.unwrap_or(460),
            height.unwrap_or(210),
            !was_compact,
        );
    } else {
        state.compact_mode.store(false, Ordering::Relaxed);
        let prefs = state
            .prefs
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        apply_full_window_layout(&window, &prefs);
    }
    Ok(())
}

#[tauri::command]
pub fn set_window_title(window: Window, title: String) -> Result<(), CmdError> {
    window
        .set_title(&title)
        .map_err(|e| CmdError::plain(e.to_string()))
}

fn user_locales_dir() -> Option<PathBuf> {
    platform::user_locales_dir()
}

fn scan_locale_dir(
    dir: &Path,
    source: &'static str,
    out: &mut std::collections::BTreeMap<String, ExternalLocaleDto>,
) {
    const MAX_LOCALE_FILE_BYTES: u64 = 512 * 1024;
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if !p.is_file() {
            continue;
        }
        let is_json = p
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("json"))
            .unwrap_or(false);
        if !is_json {
            continue;
        }
        let Some(stem) = p.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if stem.eq_ignore_ascii_case("index")
            || stem.is_empty()
            || stem.len() > 24
            || !stem
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            continue;
        }
        let Ok(meta) = ent.metadata() else {
            continue;
        };
        if meta.len() == 0 || meta.len() > MAX_LOCALE_FILE_BYTES {
            continue;
        }
        let Ok(raw) = std::fs::read_to_string(&p) else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
            continue;
        };
        let Some(obj) = val.as_object() else {
            continue;
        };
        let mut strings = std::collections::BTreeMap::new();
        let mut custom_name: Option<String> = None;
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                if k == "_language_name" {
                    if !s.trim().is_empty() {
                        custom_name = Some(s.trim().to_string());
                    }
                } else {
                    strings.insert(k.clone(), s.to_string());
                }
            }
        }
        if strings.is_empty() {
            continue;
        }
        let code = stem.replace('_', "-");
        out.insert(
            code.clone(),
            ExternalLocaleDto {
                code,
                name: custom_name,
                source,
                strings,
            },
        );
    }
}

#[tauri::command]
pub fn list_external_locales() -> Vec<ExternalLocaleDto> {
    let mut map = std::collections::BTreeMap::new();
    // 1. Portable installation directory: <exe_dir>/locales/*.json
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            scan_locale_dir(&dir.join("locales"), "portable", &mut map);
        }
    }
    // 2. Per-user override directory: %APPDATA%/Mizar/locales/*.json (highest priority)
    if let Some(user_dir) = user_locales_dir() {
        scan_locale_dir(&user_dir, "user", &mut map);
    }
    map.into_values().collect()
}

#[tauri::command]
pub fn open_locales_dir() -> Result<String, CmdError> {
    let Some(dir) = user_locales_dir() else {
        return Err(CmdError::plain("Unable to locate user config directory"));
    };
    std::fs::create_dir_all(&dir).map_err(|e| CmdError::plain(e.to_string()))?;
    let readme = dir.join("README.txt");
    if !readme.exists() {
        let _ = std::fs::write(
            &readme,
            "Mizar Custom Locales Directory\r\n\
             ==============================\r\n\
             Drop any BCP 47 JSON translation file here (e.g., de.json, fr.json, ko.json, zh-CN.json)\r\n\
             to preview or override UI translations live without recompiling.\r\n\
             \r\n\
             Format: flat UTF-8 JSON object mapping keys from ui/locales/en.json to translated strings.\r\n\
             Optional display name key: \"_language_name\": \"Deutsch\"\r\n\
             \r\n\
             After editing, click \"Reload translations\" in Mizar's language menu.\r\n",
        );
    }
    open_with_os_default(&dir).map_err(CmdError::plain)?;
    Ok(dir.to_string_lossy().into_owned())
}

#[tauri::command]
pub fn toggle_preview_pane(state: State<'_, AppState>) -> Result<ToggleShellResponse, CmdError> {
    let menu_prefs = state
        .prefs
        .lock()
        .map(|g| g.shell_menu.clone())
        .unwrap_or_default();
    let outcome = platform::toggle_shell_integration(&menu_prefs, current_ui_lang())
        .map_err(CmdError::plain)?;
    Ok(ToggleShellResponse {
        enabled: outcome.enabled,
        message: outcome.message,
    })
}

#[tauri::command]
pub fn apply_shell_settings(
    state: State<'_, AppState>,
    enabled: bool,
    config: ShellMenuPrefs,
) -> Result<ToggleShellResponse, CmdError> {
    let outcome = platform::apply_shell_integration(enabled, &config, current_ui_lang())
        .map_err(CmdError::plain)?;
    if let Ok(mut prefs) = state.prefs.lock() {
        prefs.shell_menu = config;
        save_window_prefs(&prefs);
    }
    Ok(ToggleShellResponse {
        enabled: outcome.enabled,
        message: outcome.message,
    })
}

#[tauri::command]
pub fn set_general_prefs(
    state: State<'_, AppState>,
    remember_passwords: bool,
    smart_extract_in_gui: bool,
) -> Result<(), CmdError> {
    if let Ok(mut prefs) = state.prefs.lock() {
        prefs.remember_passwords = remember_passwords;
        prefs.smart_extract_in_gui = smart_extract_in_gui;
        save_window_prefs(&prefs);
    }
    Ok(())
}

#[tauri::command]
pub fn list_saved_passwords(state: State<'_, AppState>) -> Vec<SavedPasswordDto> {
    state
        .vault
        .lock()
        .map(|mut v| v.list_dtos())
        .unwrap_or_default()
}

#[tauri::command]
pub fn reveal_saved_password(state: State<'_, AppState>, id: u64) -> Result<String, CmdError> {
    let mut guard = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .reveal_password(id)
        .map(|pw| pw.to_string())
        .ok_or_else(|| {
            CmdError::loc(
                "未找到该已保存的密码记录",
                "找不到該已儲存的密碼記錄",
                "Saved password entry not found",
                "保存済みのパスワードが見つかりません",
            )
        })
}

#[tauri::command]
pub fn add_saved_password(
    state: State<'_, AppState>,
    password: String,
    hint: Option<String>,
) -> Result<Vec<SavedPasswordDto>, CmdError> {
    if !platform::capabilities().supports_secret_storage {
        return Err(CmdError::loc(
            "当前系统暂未适配安全密码存储",
            "目前系統暫未適配安全密碼儲存",
            "Secure OS password storage is not yet available on this platform",
            "このプラットフォームでは安全なパスワード保存にまだ対応していません",
        ));
    }
    if password.is_empty() {
        return Err(CmdError::loc(
            "密码不能为空",
            "密碼不能為空",
            "Password cannot be empty",
            "パスワードを入力してください",
        ));
    }
    let mut guard = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .record(&password, None, hint.as_deref())
        .map_err(CmdError::plain)?;
    Ok(guard.list_dtos())
}

#[tauri::command]
pub fn delete_saved_password(
    state: State<'_, AppState>,
    id: u64,
) -> Result<Vec<SavedPasswordDto>, CmdError> {
    let mut guard = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    guard.delete(id).map_err(CmdError::plain)?;
    Ok(guard.list_dtos())
}

#[tauri::command]
pub fn clear_saved_passwords(state: State<'_, AppState>) -> Result<(), CmdError> {
    let mut guard = state.vault.lock().unwrap_or_else(|e| e.into_inner());
    guard.clear().map_err(CmdError::plain)
}

#[tauri::command]
pub async fn pick_open_archive() -> Option<String> {
    let title = tr_ui("打开压缩包", "開啟壓縮包", "Open Archive", "アーカイブを開く");
    let f_all = tr_ui(
        "所有支持的压缩包 (*.mzf, *.mzb, *.mzx, *.zip, *.7z, *.rar, *.tar.*, *.apk, *.jar...)",
        "所有支援的壓縮包 (*.mzf, *.mzb, *.mzx, *.zip, *.7z, *.rar, *.tar.*, *.apk, *.jar...)",
        "Supported Archives (*.mzf, *.mzb, *.mzx, *.zip, *.7z, *.rar, *.tar.*, *.apk, *.jar...)",
        "対応アーカイブ (*.mzf, *.mzb, *.mzx, *.zip, *.7z, *.rar, *.tar.*, *.apk, *.jar...)",
    );
    let f_mizar = tr_ui(
        "Mizar 压缩包与分卷 (*.mzf, *.mzb, *.mzx, *.001)",
        "Mizar 壓縮包與分卷 (*.mzf, *.mzb, *.mzx, *.001)",
        "Mizar Archives & Volumes (*.mzf, *.mzb, *.mzx, *.001)",
        "Mizar アーカイブ (*.mzf, *.mzb, *.mzx, *.001)",
    );
    let f_legacy = tr_ui(
        "传统压缩包与安装包 (*.zip, *.7z, *.rar, *.tar.*, *.apk, *.jar, *.ipa, *.epub, *.cbz...)",
        "傳統壓縮包與安裝包 (*.zip, *.7z, *.rar, *.tar.*, *.apk, *.jar, *.ipa, *.epub, *.cbz...)",
        "Standard & Package Archives (*.zip, *.7z, *.rar, *.tar.*, *.apk, *.jar, *.ipa, *.epub, *.cbz...)",
        "従来形式・パッケージ (*.zip, *.7z, *.rar, *.tar.*, *.apk, *.jar, *.ipa, *.epub, *.cbz...)",
    );
    let f_any = tr_ui("所有文件", "所有檔案", "All Files", "すべてのファイル");
    tauri::async_runtime::spawn_blocking(move || {
        rfd::FileDialog::new()
            .set_title(&title)
            .add_filter(
                &f_all,
                &[
                    "mzf", "mzb", "mzx", "001", "zip", "7z", "rar", "tar", "gz", "tgz", "xz",
                    "txz", "zst", "tzst", "apk", "apks", "aab", "jar", "war", "ear", "ipa", "xpi",
                    "epub", "cbz", "cbr", "whl", "nupkg", "vsix", "crx",
                ],
            )
            .add_filter(&f_mizar, &["mzf", "mzb", "mzx", "001"])
            .add_filter(
                &f_legacy,
                &[
                    "zip", "7z", "rar", "tar", "gz", "tgz", "xz", "txz", "zst", "tzst", "apk",
                    "apks", "aab", "jar", "war", "ear", "ipa", "xpi", "epub", "cbz", "cbr", "whl",
                    "nupkg", "vsix", "crx",
                ],
            )
            .add_filter(&f_any, &["*"])
            .pick_file()
            .map(|p| p.to_string_lossy().into_owned())
    })
    .await
    .ok()
    .flatten()
}

#[tauri::command]
pub async fn pick_pack_files() -> Vec<String> {
    let title = tr_ui(
        "选择要添加的文件",
        "選擇要加入的檔案",
        "Select Files to Add",
        "追加するファイルを選択",
    );
    tauri::async_runtime::spawn_blocking(move || {
        rfd::FileDialog::new()
            .set_title(&title)
            .pick_files()
            .unwrap_or_default()
            .into_iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect()
    })
    .await
    .unwrap_or_default()
}

#[tauri::command]
pub async fn pick_pack_folder() -> Option<String> {
    let title = tr_ui(
        "选择要添加的文件夹",
        "選擇要加入的資料夾",
        "Select Folder to Add",
        "追加するフォルダを選択",
    );
    tauri::async_runtime::spawn_blocking(move || {
        rfd::FileDialog::new()
            .set_title(&title)
            .pick_folder()
            .map(|p| p.to_string_lossy().into_owned())
    })
    .await
    .ok()
    .flatten()
}

fn format_ext_for_pack_code(code: &str) -> &'static str {
    match code.trim().to_ascii_lowercase().as_str() {
        "fast" | "mzf" => "mzf",
        "balanced" | "mzb" => "mzb",
        "extreme" | "mzx" => "mzx",
        "zip" => "zip",
        "7z" | "7zip" | "sevenz" => "7z",
        "targz" | "tar.gz" | "tgz" => "tar.gz",
        _ => "mzb",
    }
}

fn replace_pack_output_ext(path: &Path, new_ext: &str) -> PathBuf {
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("archive");
    let low = fname.to_ascii_lowercase();
    let mut stem = fname;
    for suf in [
        ".tar.gz", ".tgz", ".mzf", ".mzb", ".mzx", ".zip", ".7z", ".tar",
    ] {
        if low.ends_with(suf) && fname.len() > suf.len() {
            stem = &fname[..fname.len() - suf.len()];
            break;
        }
    }
    let next_name = format!("{stem}.{new_ext}");
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(next_name),
        _ => PathBuf::from(next_name),
    }
}

#[tauri::command]
pub async fn pick_save_archive(tier: String, suggested: Option<String>) -> Option<String> {
    let ext = format_ext_for_pack_code(&tier);
    let filter_ext = if ext == "tar.gz" { "gz" } else { ext };
    let title = tr_ui(
        "选择输出压缩包路径",
        "選擇輸出壓縮包路徑",
        "Save Archive As",
        "アーカイブの保存先",
    );
    let filter_name = match ext {
        "zip" => "ZIP (*.zip)".to_string(),
        "7z" => "7-Zip (*.7z)".to_string(),
        "tar.gz" => "TAR.GZ (*.tar.gz)".to_string(),
        _ => tr_ui("Mizar 压缩包", "Mizar 壓縮包", "Mizar Archive", "Mizar アーカイブ"),
    };
    tauri::async_runtime::spawn_blocking(move || {
        let mut dlg = rfd::FileDialog::new()
            .set_title(&title)
            .add_filter(&filter_name, &[filter_ext]);
        if let Some(ref s) = suggested {
            let p = Path::new(s);
            if let Some(dir) = p.parent() {
                if dir.exists() {
                    dlg = dlg.set_directory(dir);
                }
            }
            if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                dlg = dlg.set_file_name(name);
            }
        }
        dlg.save_file().map(|p| {
            let low = p.to_string_lossy().to_ascii_lowercase();
            let suffix = format!(".{ext}");
            if low.ends_with(&suffix) {
                p.to_string_lossy().into_owned()
            } else {
                replace_pack_output_ext(&p, ext).to_string_lossy().into_owned()
            }
        })
    })
    .await
    .ok()
    .flatten()
}

#[tauri::command]
pub async fn pick_extract_dir() -> Option<String> {
    pick_folder_in(None, Some("extract".to_string())).await
}

#[tauri::command]
pub async fn pick_folder_in(initial_dir: Option<String>, purpose: Option<String>) -> Option<String> {
    let title = match purpose.as_deref() {
        Some("pack") => tr_ui(
            "选择压缩包保存文件夹",
            "選擇壓縮包儲存資料夾",
            "Select Output Folder",
            "保存先フォルダを選択",
        ),
        Some("convert") => tr_ui(
            "选择转换输出文件夹",
            "選擇轉換輸出資料夾",
            "Select Output Folder",
            "変換先のフォルダを選択",
        ),
        _ => tr_ui(
            "选择解压目标文件夹",
            "選擇解壓目標資料夾",
            "Select Extraction Folder",
            "展開先フォルダを選択",
        ),
    };
    tauri::async_runtime::spawn_blocking(move || {
        let mut dlg = rfd::FileDialog::new().set_title(&title);
        if let Some(ref d) = initial_dir {
            let p = Path::new(d.trim());
            if p.is_dir() {
                dlg = dlg.set_directory(p);
            }
        }
        dlg.pick_folder()
            .map(|p| p.to_string_lossy().into_owned())
    })
    .await
    .ok()
    .flatten()
}

#[tauri::command]
pub fn default_pack_output(first_input: String, tier: String) -> String {
    let p = Path::new(&first_input);
    let ext = format_ext_for_pack_code(&tier);
    let stem = if p.is_dir() { p.file_name() } else { p.file_stem() }
        .and_then(|s| s.to_str())
        .unwrap_or("archive");
    let parent = p.parent().unwrap_or_else(|| Path::new("."));
    parent.join(format!("{stem}.{ext}")).to_string_lossy().into_owned()
}

#[tauri::command]
pub fn sync_output_tier_ext(current_output: String, tier: String) -> String {
    let trimmed = current_output.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let new_ext = format_ext_for_pack_code(&tier);
    replace_pack_output_ext(Path::new(trimmed), new_ext)
        .to_string_lossy()
        .into_owned()
}

#[tauri::command]
pub fn is_supported_archive_path(path: String) -> bool {
    let p = Path::new(&path);
    p.is_file() && (is_mizar_file(p) || detect_legacy_format(p).is_some())
}

#[tauri::command]
pub fn preview_pack_scope_candidates(inputs: Vec<String>) -> Vec<ScopeCandidateDto> {
    use std::collections::BTreeMap;
    let mut map: BTreeMap<String, bool> = BTreeMap::new();
    let paths: Vec<PathBuf> = inputs
        .into_iter()
        .map(|s| PathBuf::from(s.trim()))
        .filter(|p| p.exists())
        .collect();

    if paths.len() == 1 {
        let p = &paths[0];
        if p.is_dir() {
            if let Ok(rd) = std::fs::read_dir(p) {
                for ent in rd.flatten() {
                    if let Some(name) = ent.file_name().to_str() {
                        if !name.is_empty() {
                            let is_dir = ent.file_type().map(|t| t.is_dir()).unwrap_or(false);
                            map.insert(name.to_string(), is_dir);
                        }
                    }
                }
            }
        } else if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
            map.insert(name.to_string(), false);
        }
    } else {
        for p in &paths {
            if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                if !name.is_empty() {
                    map.insert(name.to_string(), p.is_dir());
                }
            }
        }
    }

    let mut out: Vec<ScopeCandidateDto> = map
        .into_iter()
        .map(|(path, is_dir)| ScopeCandidateDto { path, is_dir })
        .collect();
    out.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.path.cmp(&b.path)));
    out.truncate(60);
    out
}

fn rel_path_to_slash(rel: &Path) -> Option<String> {
    let mut parts = Vec::new();
    for comp in rel.components() {
        if let std::path::Component::Normal(os) = comp {
            let s = os.to_str()?;
            if !s.is_empty() {
                parts.push(s);
            }
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

#[tauri::command]
pub async fn pick_scope_targets(
    inputs: Vec<String>,
    pick_folders: bool,
) -> Result<PickedScopeResult, CmdError> {
    let input_paths: Vec<PathBuf> = inputs
        .into_iter()
        .map(|s| PathBuf::from(s.trim()))
        .filter(|p| p.exists())
        .collect();
    if input_paths.is_empty() {
        return Err(CmdError::loc(
            "请先在上方添加至少一个待压缩的文件夹或文件，再通过资源管理器选择授权范围",
            "請先在上方新增至少一個待壓縮的資料夾或檔案，再透過檔案總管選擇授權範圍",
            "Add at least one source folder or file above before picking authorized scopes",
            "先に上のリストへ対象フォルダまたはファイルを追加してください",
        ));
    }

    let initial_dir: Option<PathBuf> = if input_paths.len() == 1 {
        let p = &input_paths[0];
        if p.is_dir() {
            Some(p.clone())
        } else {
            p.parent().map(Path::to_path_buf)
        }
    } else {
        input_paths
            .first()
            .and_then(|p| p.parent().map(Path::to_path_buf))
    };

    let picked = tauri::async_runtime::spawn_blocking(move || {
        let mut dlg = rfd::FileDialog::new();
        if let Some(ref dir) = initial_dir {
            if dir.is_dir() {
                dlg = dlg.set_directory(dir);
            }
        }
        if pick_folders {
            dlg.set_title(&tr_ui(
                "选择授权给该钥匙的文件夹（可按 Ctrl 多选）",
                "選擇授權給該金鑰的資料夾（可按 Ctrl 多選）",
                "Select Authorized Folders for This Key",
                "このキーに許可するフォルダを選択",
            ))
            .pick_folders()
        } else {
            dlg.set_title(&tr_ui(
                "选择授权给该钥匙的文件（可按 Ctrl 多选）",
                "選擇授權給該金鑰的檔案（可按 Ctrl 多選）",
                "Select Authorized Files for This Key",
                "このキーに許可するファイルを選択",
            ))
            .pick_files()
        }
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?;

    let Some(picked_list) = picked else {
        return Ok(PickedScopeResult {
            scopes: Vec::new(),
            ignored_outside: 0,
        });
    };

    let canon_inputs: Vec<(PathBuf, PathBuf)> = input_paths
        .iter()
        .map(|p| {
            let c = std::fs::canonicalize(p).unwrap_or_else(|_| p.clone());
            (p.clone(), c)
        })
        .collect();

    let mut seen = std::collections::BTreeSet::new();
    let mut scopes = Vec::new();
    let mut ignored_outside = 0usize;

    for p in picked_list {
        let c_p = std::fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
        let is_dir = p.is_dir();
        let mut matched = false;

        if canon_inputs.len() == 1 {
            let (orig_inp, c_inp) = &canon_inputs[0];
            if orig_inp.is_dir() {
                if c_p == *c_inp {
                    // User picked the root input directory itself: expand to its direct entries
                    if let Ok(rd) = std::fs::read_dir(orig_inp) {
                        for ent in rd.flatten() {
                            if let Some(name) = ent.file_name().to_str() {
                                if !name.is_empty() && seen.insert(name.to_string()) {
                                    let ent_dir = ent.file_type().map(|t| t.is_dir()).unwrap_or(false);
                                    scopes.push(ScopeCandidateDto {
                                        path: name.to_string(),
                                        is_dir: ent_dir,
                                    });
                                }
                            }
                        }
                    }
                    matched = true;
                } else if let Ok(rel) = c_p.strip_prefix(c_inp) {
                    if let Some(rel_str) = rel_path_to_slash(rel) {
                        if seen.insert(rel_str.clone()) {
                            scopes.push(ScopeCandidateDto {
                                path: rel_str,
                                is_dir,
                            });
                        }
                        matched = true;
                    }
                }
            } else if c_p == *c_inp {
                if let Some(name) = orig_inp.file_name().and_then(|n| n.to_str()) {
                    if seen.insert(name.to_string()) {
                        scopes.push(ScopeCandidateDto {
                            path: name.to_string(),
                            is_dir: false,
                        });
                    }
                    matched = true;
                }
            }
        } else {
            for (orig_inp, c_inp) in &canon_inputs {
                let Some(base_name) = orig_inp.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if orig_inp.is_dir() {
                    if c_p == *c_inp {
                        if seen.insert(base_name.to_string()) {
                            scopes.push(ScopeCandidateDto {
                                path: base_name.to_string(),
                                is_dir: true,
                            });
                        }
                        matched = true;
                        break;
                    } else if let Ok(rel) = c_p.strip_prefix(c_inp) {
                        if let Some(rel_str) = rel_path_to_slash(rel) {
                            let full = format!("{base_name}/{rel_str}");
                            if seen.insert(full.clone()) {
                                scopes.push(ScopeCandidateDto {
                                    path: full,
                                    is_dir,
                                });
                            }
                            matched = true;
                            break;
                        }
                    }
                } else if c_p == *c_inp {
                    if seen.insert(base_name.to_string()) {
                        scopes.push(ScopeCandidateDto {
                            path: base_name.to_string(),
                            is_dir: false,
                        });
                    }
                    matched = true;
                    break;
                }
            }
        }

        if !matched {
            ignored_outside += 1;
        }
    }

    Ok(PickedScopeResult {
        scopes,
        ignored_outside,
    })
}

#[tauri::command]
pub fn close_app_window(app: AppHandle, window: Window) {
    if let Some(state) = app.try_state::<AppState>() {
        state.cleanup();
    }
    if window.close().is_err() {
        app.exit(0);
    }
}
