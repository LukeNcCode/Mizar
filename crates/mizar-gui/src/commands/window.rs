use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use mizar_core::legacy::detect_legacy_format;
use mizar_format::Tier;
use tauri::{AppHandle, Manager, State, WebviewWindow, Window};

use crate::dto::{
    ExternalLocaleDto, InitResponse, PickedScopeResult, ScopeCandidateDto, ToggleShellResponse,
};
use crate::i18n_backend::UiLang;
use crate::platform;
use crate::startup::StartupPayload;
use crate::state::{
    current_ui_lang, is_mizar_file, open_with_os_default, set_active_ui_lang, tr_ui, AppState,
    CmdError,
};
use crate::window_state::{
    apply_compact_window_layout, apply_full_window_layout, apply_native_window_theme,
    save_window_prefs,
};

#[tauri::command]
pub fn get_init_state(state: State<'_, AppState>) -> InitResponse {
    state.frontend_ready.store(true, Ordering::Relaxed);
    let startup = state
        .startup
        .lock()
        .map(|mut g| std::mem::replace(&mut *g, StartupPayload::None))
        .unwrap_or(StartupPayload::None);
    let dark = state.prefs.lock().map(|g| g.dark).unwrap_or(false);
    let compact_mode = state.compact_mode.load(Ordering::Relaxed);
    let caps = platform::capabilities();
    InitResponse {
        startup,
        preview_pane_enabled: platform::is_shell_integration_enabled(),
        version: env!("CARGO_PKG_VERSION"),
        dark,
        compact_mode,
        platform: caps.platform,
        supports_shell_integration: caps.supports_shell_integration,
        supports_virtual_mount: caps.supports_virtual_mount,
        supports_drag_out: caps.supports_drag_out,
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
        || !raw.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.' | '#' | '%')
        })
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
) -> Result<(), CmdError> {
    apply_native_window_theme(&window, dark);
    if let Ok(mut prefs) = state.prefs.lock() {
        if prefs.dark != dark {
            prefs.dark = dark;
            save_window_prefs(&prefs);
        }
    }
    Ok(())
}

#[tauri::command]
pub fn set_ui_lang(state: State<'_, AppState>, lang: String) {
    let parsed = UiLang::from_code(Some(&lang));
    set_active_ui_lang(parsed);
    if let Ok(mut prefs) = state.prefs.lock() {
        if prefs.lang.as_deref() != Some(lang.as_str()) {
            prefs.lang = Some(lang);
            save_window_prefs(&prefs);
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
        state.compact_mode.store(true, Ordering::Relaxed);
        apply_compact_window_layout(&window, width.unwrap_or(460), height.unwrap_or(210));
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
pub fn toggle_preview_pane() -> Result<ToggleShellResponse, CmdError> {
    let outcome = platform::toggle_shell_integration(current_ui_lang()).map_err(CmdError::plain)?;
    Ok(ToggleShellResponse {
        enabled: outcome.enabled,
        message: outcome.message,
    })
}

#[tauri::command]
pub async fn pick_open_archive() -> Option<String> {
    let title = tr_ui("打开压缩包", "開啟壓縮包", "Open Archive", "アーカイブを開く");
    let f_all = tr_ui(
        "所有支持的压缩包 (*.mzf, *.mzb, *.mzx, *.001, *.zip, *.7z, *.rar, *.tar.gz)",
        "所有支援的壓縮包 (*.mzf, *.mzb, *.mzx, *.001, *.zip, *.7z, *.rar, *.tar.gz)",
        "Supported Archives (*.mzf, *.mzb, *.mzx, *.001, *.zip, *.7z, *.rar, *.tar.gz)",
        "対応アーカイブ (*.mzf, *.mzb, *.mzx, *.001, *.zip, *.7z, *.rar, *.tar.gz)",
    );
    let f_mizar = tr_ui(
        "Mizar 压缩包与分卷 (*.mzf, *.mzb, *.mzx, *.001)",
        "Mizar 壓縮包與分卷 (*.mzf, *.mzb, *.mzx, *.001)",
        "Mizar Archives & Volumes (*.mzf, *.mzb, *.mzx, *.001)",
        "Mizar アーカイブ (*.mzf, *.mzb, *.mzx, *.001)",
    );
    let f_legacy = tr_ui(
        "传统压缩包 (*.zip, *.7z, *.rar, *.tar.gz)",
        "傳統壓縮包 (*.zip, *.7z, *.rar, *.tar.gz)",
        "Legacy Archives (*.zip, *.7z, *.rar, *.tar.gz)",
        "従来形式 (*.zip, *.7z, *.rar, *.tar.gz)",
    );
    let f_any = tr_ui("所有文件", "所有檔案", "All Files", "すべてのファイル");
    tauri::async_runtime::spawn_blocking(move || {
        rfd::FileDialog::new()
            .set_title(&title)
            .add_filter(
                &f_all,
                &["mzf", "mzb", "mzx", "001", "zip", "7z", "rar", "tar", "gz", "tgz"],
            )
            .add_filter(&f_mizar, &["mzf", "mzb", "mzx", "001"])
            .add_filter(&f_legacy, &["zip", "7z", "rar", "tar", "gz", "tgz"])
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

#[tauri::command]
pub async fn pick_save_archive(tier: String, suggested: Option<String>) -> Option<String> {
    let parsed_tier = tier.parse::<Tier>().unwrap_or(Tier::Balanced);
    let ext = parsed_tier.extension().to_string();
    let title = tr_ui(
        "选择输出压缩包路径",
        "選擇輸出壓縮包路徑",
        "Save Archive As",
        "アーカイブの保存先",
    );
    let filter_name = tr_ui("Mizar 压缩包", "Mizar 壓縮包", "Mizar Archive", "Mizar アーカイブ");
    tauri::async_runtime::spawn_blocking(move || {
        let mut dlg = rfd::FileDialog::new()
            .set_title(&title)
            .add_filter(&filter_name, &[ext.as_str()]);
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
        dlg.save_file()
            .map(|p| parsed_tier.resolve_output_path(&p).to_string_lossy().into_owned())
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
    let parsed_tier = tier.parse::<Tier>().unwrap_or(Tier::Balanced);
    let ext = parsed_tier.extension();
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
    let parsed_tier = tier.parse::<Tier>().unwrap_or(Tier::Balanced);
    let p = PathBuf::from(trimmed);
    let new_ext = parsed_tier.extension();
    let replaced = match p.extension().and_then(|e| e.to_str()) {
        Some(e) if matches!(e.to_ascii_lowercase().as_str(), "mzf" | "mzb" | "mzx") => {
            p.with_extension(new_ext)
        }
        _ => parsed_tier.resolve_output_path(&p),
    };
    replaced.to_string_lossy().into_owned()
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
