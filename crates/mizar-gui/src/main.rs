#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod commands;
mod dto;
mod i18n_backend;
mod password_vault;
mod platform;
mod startup;
mod state;
mod window_state;

use std::sync::atomic::Ordering;

use mizar_core::sweep_stale_mounts;
use tauri::{DragDropEvent, Emitter, Manager, RunEvent, WindowEvent};

use crate::dto::DragDropPayload;
use crate::i18n_backend::UiLang;
use crate::startup::{parse_startup_payload, StartupPayload};
use crate::state::{set_active_ui_lang, sweep_stale_ephemeral_roots, AppState};
use crate::window_state::{
    apply_compact_window_layout, apply_full_window_layout, apply_native_window_theme,
    load_window_prefs, resolve_system_dark, save_window_prefs,
};

fn main() {
    sweep_stale_ephemeral_roots();
    sweep_stale_mounts();
    let startup = parse_startup_payload();
    let compact_dims: Option<(u32, u32)> = match startup {
        StartupPayload::QuickExtract { .. }
        | StartupPayload::QuickPack { .. }
        | StartupPayload::QuickPackLegacy { .. }
        | StartupPayload::QuickConvert { .. } => Some((460, 215)),
        StartupPayload::ExtractToDialog { .. } => Some((510, 465)),
        StartupPayload::PackToDialog { .. } => Some((530, 520)),
        StartupPayload::ConvertToDialog { source_encrypted, .. } => {
            Some((530, if source_encrypted { 548 } else { 515 }))
        }
        _ => None,
    };
    let is_compact = compact_dims.is_some();
    let prefs = load_window_prefs();
    set_active_ui_lang(UiLang::from_code(prefs.lang.as_deref()));
    let initial_prefs = prefs.clone();

    let app = tauri::Builder::default()
        .manage(AppState::new(startup, prefs, is_compact))
        .setup(move |app| {
            if let Some(win) = app.get_webview_window("main") {
                let follow_sys = initial_prefs.effective_theme_mode() == "system";
                let init_dark = if follow_sys {
                    resolve_system_dark(&win)
                } else {
                    initial_prefs.resolve_is_dark()
                };
                apply_native_window_theme(&win, init_dark, follow_sys);
                if let Some((cw, ch)) = compact_dims {
                    apply_compact_window_layout(&win, cw, ch, true);
                } else {
                    apply_full_window_layout(&win, &initial_prefs);
                }
                let _ = win.show();
                // Re-apply DWM attributes once visible so Windows 11 commits the exact caption bar color
                apply_native_window_theme(&win, init_dark, follow_sys);
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            match event {
                WindowEvent::DragDrop(dd) => {
                    if let Some(st) = window.try_state::<AppState>() {
                        if st.is_dragging_out.load(Ordering::Relaxed) {
                            return;
                        }
                    }
                    match dd {
                        DragDropEvent::Enter { .. } | DragDropEvent::Over { .. } => {
                            let _ = window.emit(
                                "mizar-drag-drop",
                                DragDropPayload {
                                    kind: "over",
                                    paths: Vec::new(),
                                },
                            );
                        }
                        DragDropEvent::Leave => {
                            let _ = window.emit(
                                "mizar-drag-drop",
                                DragDropPayload {
                                    kind: "leave",
                                    paths: Vec::new(),
                                },
                            );
                        }
                        DragDropEvent::Drop { paths, .. } => {
                            let list = paths
                                .iter()
                                .map(|p| p.to_string_lossy().into_owned())
                                .collect();
                            let _ = window.emit(
                                "mizar-drag-drop",
                                DragDropPayload {
                                    kind: "drop",
                                    paths: list,
                                },
                            );
                        }
                        _ => {}
                    }
                }
                WindowEvent::Moved(_) | WindowEvent::Resized(_) => {
                    if let Some(st) = window.try_state::<AppState>() {
                        if !st.compact_mode.load(Ordering::Relaxed) {
                            let minimized = window.is_minimized().unwrap_or(false);
                            if !minimized {
                                let maximized = window.is_maximized().unwrap_or(false);
                                if let Ok(mut prefs) = st.prefs.lock() {
                                    prefs.maximized = maximized;
                                    if !maximized {
                                        if let Ok(sz) = window.inner_size() {
                                            let scale = window.scale_factor().unwrap_or(1.0).clamp(0.5, 4.0);
                                            let lw = ((sz.width as f64) / scale).round() as u32;
                                            let lh = ((sz.height as f64) / scale).round() as u32;
                                            if lw >= 820 && lh >= 520 {
                                                prefs.width = lw;
                                                prefs.height = lh;
                                                prefs.logical = true;
                                            }
                                        }
                                        if let Ok(pos) = window.outer_position() {
                                            if pos.x > -16000 && pos.y > -16000 {
                                                prefs.x = Some(pos.x);
                                                prefs.y = Some(pos.y);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                WindowEvent::ThemeChanged(theme) => {
                    if let Some(st) = window.try_state::<AppState>() {
                        let is_dark = matches!(theme, tauri::Theme::Dark);
                        let follow_sys = st
                            .prefs
                            .lock()
                            .map(|mut p| {
                                if p.effective_theme_mode() == "system" {
                                    p.dark = is_dark;
                                    true
                                } else {
                                    false
                                }
                            })
                            .unwrap_or(false);
                        if follow_sys {
                            if let Some(w) = window.app_handle().get_webview_window(window.label()) {
                                platform::apply_titlebar_theme(&w, is_dark);
                            }
                            let _ = window.emit(
                                "mizar-os-theme-changed",
                                serde_json::json!({ "dark": is_dark }),
                            );
                        }
                    }
                }
                WindowEvent::CloseRequested { .. } => {
                    if let Some(st) = window.try_state::<AppState>() {
                        if !st.compact_mode.load(Ordering::Relaxed) {
                            if let Ok(prefs) = st.prefs.lock() {
                                save_window_prefs(&prefs);
                            }
                        }
                    }
                }
                _ => {}
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::window::get_init_state,
            commands::window::close_app_window,
            commands::window::open_docs_url,
            commands::window::set_window_theme,
            commands::window::set_ui_lang,
            commands::window::set_window_mode,
            commands::window::set_window_title,
            commands::extract::start_drag_out,
            commands::window::list_external_locales,
            commands::window::open_locales_dir,
            commands::window::toggle_preview_pane,
            commands::window::apply_shell_settings,
            commands::window::set_general_prefs,
            commands::window::list_saved_passwords,
            commands::window::reveal_saved_password,
            commands::window::add_saved_password,
            commands::window::delete_saved_password,
            commands::window::clear_saved_passwords,
            commands::window::pick_open_archive,
            commands::window::pick_pack_files,
            commands::window::pick_pack_folder,
            commands::window::pick_save_archive,
            commands::window::pick_extract_dir,
            commands::window::pick_folder_in,
            commands::window::default_pack_output,
            commands::window::sync_output_tier_ext,
            commands::window::is_supported_archive_path,
            commands::window::preview_pack_scope_candidates,
            commands::window::pick_scope_targets,
            commands::archive::open_archive,
            commands::archive::open_remote_archive,
            commands::archive::get_remote_stats,
            commands::archive::reload_archive,
            commands::archive::get_archive_info,
            commands::pack::pack_archive,
            commands::pack::quick_pack,
            commands::pack::quick_pack_legacy,
            commands::pack::pack_legacy_custom,
            commands::pack::convert_legacy,
            commands::pack::convert_archive_to,
            commands::extract::extract_archive,
            commands::extract::extract_single_file,
            commands::snapshot::append_files,
            commands::snapshot::remove_selected,
            commands::snapshot::list_snapshots,
            commands::snapshot::diff_snapshots,
            commands::snapshot::switch_snapshot,
            commands::snapshot::compact_archive,
            commands::snapshot::verify_archive,
            commands::archive::search_archive,
            commands::preview::preview_text,
            commands::preview::preview_image,
            commands::preview::open_native,
            commands::pack::split_current_archive,
            commands::pack::merge_volume_archive,
            commands::security::change_archive_password,
            commands::security::list_archive_keys,
            commands::security::add_archive_key,
            commands::security::revoke_archive_key,
            commands::security::reset_archive_key_password,
            commands::archive::multi_search_archives,
            commands::security::list_free_drives,
            commands::security::mount_current_archive,
            commands::security::unmount_current_archive,
            commands::security::open_drive_in_explorer,
            commands::updater::get_update_settings,
            commands::updater::save_update_settings,
            commands::updater::skip_update_version,
            commands::updater::test_update_mirrors,
            commands::updater::check_for_update,
            commands::updater::download_and_install_update,
            commands::updater::cancel_update_download,
            commands::updater::open_release_url,
        ])
        .build(tauri::generate_context!())
        .expect("failed to build Mizar Tauri application");

    app.run(|app_handle, event| match event {
        RunEvent::Exit => {
            if let Some(state) = app_handle.try_state::<AppState>() {
                state.cleanup();
            }
        }
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        RunEvent::Opened { urls } => {
            use std::path::Path;
            use mizar_core::legacy::detect_legacy_format;
            use crate::state::is_mizar_file;
            let paths: Vec<String> = urls
                .into_iter()
                .filter_map(|u| u.to_file_path().ok())
                .map(|p| p.to_string_lossy().into_owned())
                .collect();
            if paths.is_empty() {
                return;
            }
            if let Some(state) = app_handle.try_state::<AppState>() {
                if !state.frontend_ready.load(Ordering::Relaxed) {
                    if let Ok(mut startup) = state.startup.lock() {
                        if matches!(*startup, StartupPayload::None) {
                            if paths.len() == 1 {
                                let p = Path::new(&paths[0]);
                                if p.is_file()
                                    && (is_mizar_file(p) || detect_legacy_format(p).is_some())
                                {
                                    *startup = StartupPayload::Open {
                                        path: paths[0].clone(),
                                    };
                                    return;
                                }
                            }
                            *startup = StartupPayload::PackDialog {
                                paths,
                                from_context_menu: false,
                            };
                            return;
                        }
                    }
                }
            }
            if let Some(win) = app_handle.get_webview_window("main") {
                let _ = win.unminimize();
                let _ = win.set_focus();
                let _ = win.emit("mizar-open-files", paths);
            }
        }
        _ => {}
    });
}

#[cfg(test)]
mod locale_tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::PathBuf;

    fn extract_placeholders(s: &str) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        let bytes = s.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'{' {
                if let Some(rel_end) = s[i + 1..].find('}') {
                    let token = &s[i + 1..i + 1 + rel_end];
                    if !token.is_empty()
                        && token
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '_')
                    {
                        out.insert(token.to_string());
                    }
                    i += rel_end + 2;
                    continue;
                }
            }
            i += 1;
        }
        out
    }

    #[test]
    fn builtin_locales_are_valid_and_in_parity_with_en() {
        let locales_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("ui").join("locales");
        let index_raw = std::fs::read_to_string(locales_dir.join("index.json"))
            .expect("ui/locales/index.json must exist");
        let index: Vec<serde_json::Value> =
            serde_json::from_str(&index_raw).expect("index.json must be a JSON array");
        assert!(index.len() >= 2, "expected at least en and zh-CN built-in locales");

        let en_raw = std::fs::read_to_string(locales_dir.join("en.json"))
            .expect("ui/locales/en.json must exist");
        let en_map: BTreeMap<String, String> =
            serde_json::from_str(&en_raw).expect("en.json must be a flat string map");
        assert!(!en_map.is_empty(), "en.json must not be empty");

        let en_keys: BTreeSet<&String> = en_map.keys().collect();
        let mut seen_codes = BTreeSet::new();

        for entry in &index {
            let code = entry["code"].as_str().expect("locale entry missing code");
            let file = entry["file"].as_str().expect("locale entry missing file");
            assert!(seen_codes.insert(code.to_string()), "duplicate locale code {code}");
            assert!(
                entry["nativeName"].as_str().map(|s| !s.is_empty()).unwrap_or(false),
                "locale {code} missing nativeName"
            );

            let raw = std::fs::read_to_string(locales_dir.join(file))
                .unwrap_or_else(|e| panic!("failed reading {file}: {e}"));
            assert!(
                !raw.contains("开阳星"),
                "locale file {file} must not contain removed Chinese alias"
            );
            let map: BTreeMap<String, String> = serde_json::from_str(&raw)
                .unwrap_or_else(|e| panic!("{file} must be a flat string JSON object: {e}"));

            let keys: BTreeSet<&String> = map.keys().collect();
            let missing: Vec<_> = en_keys.difference(&keys).copied().collect();
            let extra: Vec<_> = keys.difference(&en_keys).copied().collect();
            assert!(
                missing.is_empty(),
                "locale {code} ({file}) is missing keys from en.json: {missing:?}"
            );
            assert!(
                extra.is_empty(),
                "locale {code} ({file}) has extra keys not in en.json: {extra:?}"
            );

            for (k, en_val) in &en_map {
                let tr_val = &map[k];
                assert!(
                    !tr_val.trim().is_empty(),
                    "locale {code} ({file}) has empty translation for key '{k}'"
                );
                let en_ph = extract_placeholders(en_val);
                let tr_ph = extract_placeholders(tr_val);
                assert_eq!(
                    en_ph, tr_ph,
                    "placeholder mismatch in locale {code} ({file}) for key '{k}': en={en_ph:?} vs {code}={tr_ph:?}"
                );
            }
        }
        assert!(seen_codes.contains("en"), "index.json must include canonical 'en'");
        assert!(seen_codes.contains("zh-CN"), "index.json must include 'zh-CN'");
    }

    #[test]
    fn native_open_allowlist_blocks_executables_scripts_and_macros() {
        for safe in [
            "docs/report.docx",
            "docs/sheet.xlsx",
            "docs/slides.pptx",
            "manual.pdf",
            "photo.png",
            "clip.mp4",
            "readme.md",
            "notes.txt",
        ] {
            assert!(
                crate::commands::preview::is_safe_native_open_ext(safe),
                "expected safe native preview extension: {safe}"
            );
        }
        for dangerous in [
            "invoice.pdf.exe",
            "setup.msi",
            "run.bat",
            "script.cmd",
            "drop.ps1",
            "evil.vbs",
            "payload.js",
            "trap.hta",
            "shortcut.lnk",
            "macro.docm",
            "macro.xlsm",
            "macro.pptm",
            "page.html",
            "config.xml",
            "vector.svg",
            "disk.iso",
            "lib.dll",
            "no_extension",
        ] {
            assert!(
                !crate::commands::preview::is_safe_native_open_ext(dangerous),
                "expected blocked dangerous extension: {dangerous}"
            );
        }
        for reserved in ["CON", "nul", "Prn", "AUX", "COM1", "com9", "LPT1", "lpt9"] {
            assert!(
                crate::commands::preview::is_windows_reserved_stem(reserved),
                "expected reserved Windows device stem: {reserved}"
            );
        }
        assert!(!crate::commands::preview::is_windows_reserved_stem("config"));
        assert!(!crate::commands::preview::is_windows_reserved_stem("report"));
    }

    #[test]
    fn docs_url_builder_allows_safe_subpaths_and_rejects_unsafe_input() {
        assert_eq!(
            crate::commands::window::build_docs_url(None).unwrap(),
            "https://lukenccode.github.io/Mizar/"
        );
        assert_eq!(
            crate::commands::window::build_docs_url(Some("guide/remote#auth")).unwrap(),
            "https://lukenccode.github.io/Mizar/guide/remote#auth"
        );
        assert_eq!(
            crate::commands::window::build_docs_url(Some("/en/guide/remote#auth")).unwrap(),
            "https://lukenccode.github.io/Mizar/en/guide/remote#auth"
        );
        for bad in [
            "https://evil.example.com",
            "javascript:alert(1)",
            "//evil.example.com",
            "../secret",
            "guide/%2e%2e/secret",
            "guide/remote?x=1&cmd=calc",
            "guide/remote\" & calc",
        ] {
            assert!(
                crate::commands::window::build_docs_url(Some(bad)).is_err(),
                "expected docs url builder to reject: {bad}"
            );
        }
    }

    #[test]
    fn frontend_i18n_and_tauri_invokes_match_exports() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let js_dir = manifest_dir.join("ui").join("js");
        let mut files: Vec<PathBuf> = std::fs::read_dir(&js_dir)
            .expect("ui/js must be readable")
            .filter_map(|e| e.ok().map(|x| x.path()))
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("js"))
            .collect();
        files.sort();
        assert!(!files.is_empty(), "ui/js must contain .js modules");
        let mut app_js = String::new();
        for f in files {
            app_js.push_str(
                &std::fs::read_to_string(&f)
                    .unwrap_or_else(|e| panic!("failed reading {}: {e}", f.display())),
            );
            app_js.push('\n');
        }
        let i18n_js = std::fs::read_to_string(manifest_dir.join("ui").join("i18n.js"))
            .expect("ui/i18n.js must exist");
        let main_rs = std::fs::read_to_string(manifest_dir.join("src").join("main.rs"))
            .expect("src/main.rs must exist");

        // 1. Every `i18n.<method>` referenced in ui/js/*.js must exist in window.MizarI18n exports
        let export_block = i18n_js
            .split("window.MizarI18n = {")
            .nth(1)
            .expect("MizarI18n export block missing");
        let mut exported_i18n = BTreeSet::new();
        for line in export_block.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("};") {
                break;
            }
            if let Some(ident) = trimmed
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .next()
                .filter(|s| !s.is_empty())
            {
                exported_i18n.insert(ident.to_string());
            }
        }
        let mut rest = app_js.as_str();
        while let Some(pos) = rest.find("i18n.") {
            rest = &rest[pos + 5..];
            let method: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !method.is_empty() {
                assert!(
                    exported_i18n.contains(&method),
                    "ui/js/*.js calls undefined i18n.{method} (exports: {exported_i18n:?})"
                );
            }
        }

        // 2. Every `invoke('<cmd>'` in ui/js/*.js must be registered in generate_handler!
        let handler_block = main_rs
            .split("tauri::generate_handler![")
            .nth(1)
            .and_then(|s| s.split(']').next())
            .expect("generate_handler! block missing");
        let registered: BTreeSet<String> = handler_block
            .split(',')
            .filter_map(|s| {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.rsplit("::").next().unwrap_or(trimmed).to_string())
                }
            })
            .collect();
        let mut r2 = app_js.as_str();
        while let Some(pos) = r2.find("invoke('") {
            r2 = &r2[pos + 8..];
            if let Some(end) = r2.find('\'') {
                let cmd = &r2[..end];
                assert!(
                    registered.contains(cmd),
                    "ui/js/*.js invokes unregistered Tauri command '{cmd}'"
                );
            }
        }
    }
}
