use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use tauri::{LogicalSize, PhysicalPosition, PhysicalSize, Position, Size, Theme, WebviewWindow};

use crate::platform;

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
    pub lang: Option<String>,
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
            lang: None,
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
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(prefs) {
        let _ = std::fs::write(&path, json);
    }
}

/// Applies both Tauri's window theme and any OS-specific native titlebar styling so
/// the top caption bar matches Mizar's light/dark surface immediately on startup
/// and on every theme toggle.
pub fn apply_native_window_theme(window: &WebviewWindow, dark: bool) {
    let theme = if dark { Theme::Dark } else { Theme::Light };
    let _ = window.set_theme(Some(theme));
    platform::apply_titlebar_theme(window, dark);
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

pub fn apply_compact_window_layout(window: &WebviewWindow, width: u32, height: u32) {
    let _ = window.unmaximize();
    let _ = window.set_min_size(Some(Size::Logical(LogicalSize::new(380.0, 170.0))));
    let _ = window.set_resizable(false);
    let _ = window.set_maximizable(false);
    let _ = window.set_size(Size::Logical(LogicalSize::new(width as f64, height as f64)));
    let _ = window.center();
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
