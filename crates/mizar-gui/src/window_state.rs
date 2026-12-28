use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use tauri::{LogicalSize, PhysicalPosition, PhysicalSize, Position, Size, Theme, WebviewWindow};

use crate::platform;

fn default_true() -> bool {
    true
}

fn default_update_mirror() -> String {
    "auto".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShellMenuPrefs {
    #[serde(default = "default_true")]
    pub enable_preview_pane: bool,
    #[serde(default = "default_true")]
    pub enable_pack_menu: bool,
    #[serde(default = "default_true")]
    pub hide_pack_on_archive: bool,
    #[serde(default = "default_true")]
    pub enable_extract_menu: bool,
    #[serde(default = "default_true")]
    pub pack_to: bool,
    #[serde(default = "default_true")]
    pub pack_fast: bool,
    #[serde(default = "default_true")]
    pub pack_balanced: bool,
    #[serde(default = "default_true")]
    pub pack_extreme: bool,
    #[serde(default = "default_true")]
    pub pack_zip: bool,
    #[serde(default = "default_true")]
    pub pack_7z: bool,
    #[serde(default = "default_true")]
    pub pack_targz: bool,
    #[serde(default = "default_true")]
    pub pack_dialog: bool,
    #[serde(default = "default_true")]
    pub extract_smart: bool,
    #[serde(default = "default_true")]
    pub extract_here: bool,
    #[serde(default = "default_true")]
    pub extract_folder: bool,
    #[serde(default = "default_true")]
    pub extract_to: bool,
    #[serde(default = "default_true")]
    pub convert_to: bool,
    #[serde(default = "default_true")]
    pub convert_mzb: bool,
    #[serde(default = "default_true")]
    pub convert_mzx: bool,
    #[serde(default = "default_true")]
    pub open_gui: bool,
}

impl Default for ShellMenuPrefs {
    fn default() -> Self {
        Self {
            enable_preview_pane: true,
            enable_pack_menu: true,
            hide_pack_on_archive: true,
            enable_extract_menu: true,
            pack_to: true,
            pack_fast: true,
            pack_balanced: true,
            pack_extreme: true,
            pack_zip: true,
            pack_7z: true,
            pack_targz: true,
            pack_dialog: true,
            extract_smart: true,
            extract_here: true,
            extract_folder: true,
            extract_to: true,
            convert_to: true,
            convert_mzb: true,
            convert_mzx: true,
            open_gui: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowPrefs {
    #[serde(default = "default_width")]
    pub width: u32,
    #[serde(default = "default_height")]
    pub height: u32,
    #[serde(default)]
    pub logical: bool,
    #[serde(default)]
    pub x: Option<i32>,
    #[serde(default)]
    pub y: Option<i32>,
    #[serde(default)]
    pub maximized: bool,
    #[serde(default)]
    pub dark: bool,
    #[serde(default)]
    pub theme_mode: Option<String>,
    #[serde(default)]
    pub lang: Option<String>,
    #[serde(default = "default_true")]
    pub remember_passwords: bool,
    #[serde(default = "default_true")]
    pub smart_extract_in_gui: bool,
    #[serde(default)]
    pub shell_menu: ShellMenuPrefs,
    #[serde(default = "default_true")]
    pub auto_check_updates: bool,
    #[serde(default = "default_update_mirror")]
    pub update_mirror: String,
    #[serde(default)]
    pub custom_update_mirror: String,
    #[serde(default)]
    pub skipped_update_version: Option<String>,
}

fn default_width() -> u32 {
    1120
}

fn default_height() -> u32 {
    720
}

impl Default for WindowPrefs {
    fn default() -> Self {
        Self {
            width: default_width(),
            height: default_height(),
            logical: true,
            x: None,
            y: None,
            maximized: false,
            dark: false,
            theme_mode: Some("system".to_string()),
            lang: None,
            remember_passwords: true,
            smart_extract_in_gui: true,
            shell_menu: ShellMenuPrefs::default(),
            auto_check_updates: true,
            update_mirror: default_update_mirror(),
            custom_update_mirror: String::new(),
            skipped_update_version: None,
        }
    }
}

impl WindowPrefs {
    pub fn effective_theme_mode(&self) -> &'static str {
        match self.theme_mode.as_deref() {
            Some("dark") => "dark",
            Some("light") => "light",
            Some("system") => "system",
            _ => {
                if self.dark {
                    "dark"
                } else {
                    "system"
                }
            }
        }
    }

    pub fn resolve_is_dark(&self) -> bool {
        match self.effective_theme_mode() {
            "dark" => true,
            "light" => false,
            _ => platform::system_prefers_dark(),
        }
    }
}

pub fn prefs_file_path() -> Option<PathBuf> {
    platform::config_dir().map(|dir| dir.join("window_state.json"))
}

pub fn load_window_prefs() -> WindowPrefs {
    let Some(path) = prefs_file_path() else {
        return WindowPrefs::default();
    };
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return WindowPrefs::default();
    };
    let mut prefs: WindowPrefs = serde_json::from_str(&raw).unwrap_or_default();
    prefs.width = prefs.width.clamp(820, 7680);
    prefs.height = prefs.height.clamp(520, 4320);
    prefs
}

pub fn save_window_prefs(prefs: &WindowPrefs) {
    let Some(path) = prefs_file_path() else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = crate::state::create_private_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(prefs) {
        let salt = mizar_crypto::generate_salt();
        let nonce = u64::from_le_bytes(salt[..8].try_into().unwrap());
        let tmp = path.with_extension(format!("tmp.{}.{:016x}", std::process::id(), nonce));
        if std::fs::write(&tmp, &json).is_ok() {
            #[cfg(windows)]
            {
                use std::os::windows::ffi::OsStrExt;
                #[link(name = "kernel32")]
                extern "system" {
                    fn MoveFileExW(
                        lp_existing_file_name: *const u16,
                        lp_new_file_name: *const u16,
                        dw_flags: u32,
                    ) -> i32;
                }
                let s: Vec<u16> = tmp.as_os_str().encode_wide().chain(Some(0)).collect();
                let d: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
                if unsafe { MoveFileExW(s.as_ptr(), d.as_ptr(), 0x1 | 0x8) } == 0 {
                    let _ = std::fs::remove_file(&tmp);
                }
            }
            #[cfg(not(windows))]
            {
                if std::fs::rename(&tmp, &path).is_err() {
                    let _ = std::fs::remove_file(&tmp);
                }
            }
        }
    }
}

/// Applies both Tauri's window theme and any OS-specific native titlebar styling.
/// When `follow_system` is true, passes `None` to Tauri's `set_theme` so the WebView tracks
/// OS `prefers-color-scheme` and emits `WindowEvent::ThemeChanged` live instead of being pinned.
pub fn apply_native_window_theme(window: &WebviewWindow, dark: bool, follow_system: bool) {
    if follow_system {
        let _ = window.set_theme(None);
    } else {
        let theme = if dark { Theme::Dark } else { Theme::Light };
        let _ = window.set_theme(Some(theme));
    }
    platform::apply_titlebar_theme(window, dark);
}

/// Resolves the live OS dark-mode preference using platform native detection with Tauri's
/// `window.theme()` fallback (so macOS / Linux also report true OS Dark mode accurately).
pub fn resolve_system_dark(window: &WebviewWindow) -> bool {
    #[cfg(windows)]
    {
        let _ = window;
        platform::system_prefers_dark()
    }
    #[cfg(not(windows))]
    {
        window
            .theme()
            .map(|t| matches!(t, Theme::Dark))
            .unwrap_or_else(|_| platform::system_prefers_dark())
    }
}

fn is_rect_visible_on_any_monitor(
    window: &WebviewWindow,
    x: i32,
    y: i32,
    w: u32,
    h: u32,
) -> bool {
    let Ok(monitors) = window.available_monitors() else {
        return false;
    };
    if monitors.is_empty() {
        return false;
    }
    let win_right = x.saturating_add(w as i32);
    let win_bottom = y.saturating_add(h as i32);
    for m in monitors {
        let pos = m.position();
        let sz = m.size();
        let m_left = pos.x;
        let m_top = pos.y;
        let m_right = pos.x.saturating_add(sz.width as i32);
        let m_bottom = pos.y.saturating_add(sz.height as i32);
        let overlap_w = win_right.min(m_right) - x.max(m_left);
        let overlap_h = win_bottom.min(m_bottom) - y.max(m_top);
        // Require at least 120x80 visible pixels and titlebar top inside monitor
        if overlap_w >= 120 && overlap_h >= 80 && y >= m_top - 16 && y < m_bottom - 40 {
            return true;
        }
    }
    false
}

pub fn apply_compact_window_layout(
    window: &WebviewWindow,
    width: u32,
    height: u32,
    recenter: bool,
) {
    let w = width.clamp(380, 1440);
    let h = height.clamp(170, 1080);
    let _ = window.unmaximize();
    let _ = window.set_min_size(Some(Size::Logical(LogicalSize::new(380.0, 170.0))));
    let _ = window.set_resizable(false);
    let _ = window.set_maximizable(false);
    let _ = window.set_size(Size::Logical(LogicalSize::new(w as f64, h as f64)));
    if recenter {
        let _ = window.center();
    }
}

pub fn apply_full_window_layout(window: &WebviewWindow, prefs: &WindowPrefs) {
    let _ = window.set_maximizable(true);
    let _ = window.set_resizable(true);
    let _ = window.set_min_size(Some(Size::Logical(LogicalSize::new(820.0, 520.0))));
    let w = prefs.width.clamp(820, 7680);
    let h = prefs.height.clamp(520, 4320);
    let scale = window.scale_factor().unwrap_or(1.0).clamp(0.5, 4.0);
    let (phys_w, phys_h) = if prefs.logical {
        let _ = window.set_size(Size::Logical(LogicalSize::new(w as f64, h as f64)));
        (
            ((w as f64) * scale).round() as u32,
            ((h as f64) * scale).round() as u32,
        )
    } else {
        let _ = window.set_size(Size::Physical(PhysicalSize::new(w, h)));
        (w, h)
    };
    if let (Some(x), Some(y)) = (prefs.x, prefs.y) {
        if is_rect_visible_on_any_monitor(window, x, y, phys_w, phys_h) {
            let _ = window.set_position(Position::Physical(PhysicalPosition::new(x, y)));
        } else {
            let _ = window.center();
        }
    } else {
        let _ = window.center();
    }
    if prefs.maximized {
        let _ = window.maximize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_prefs_backward_compat_theme_and_shell_defaults() {
        let legacy_dark: WindowPrefs = serde_json::from_str(r#"{"dark": true}"#).unwrap();
        assert_eq!(legacy_dark.effective_theme_mode(), "dark");
        assert!(legacy_dark.shell_menu.enable_preview_pane);
        assert!(legacy_dark.shell_menu.hide_pack_on_archive);
        assert!(legacy_dark.shell_menu.pack_zip);
        assert!(legacy_dark.shell_menu.pack_7z);

        let fresh: WindowPrefs = serde_json::from_str(r#"{}"#).unwrap();
        assert_eq!(fresh.effective_theme_mode(), "system");

        let explicit_light: WindowPrefs =
            serde_json::from_str(r#"{"dark": false, "theme_mode": "light"}"#).unwrap();
        assert_eq!(explicit_light.effective_theme_mode(), "light");
        assert!(!explicit_light.resolve_is_dark());
    }
}
