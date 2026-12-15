use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tauri::{LogicalSize, PhysicalPosition, PhysicalSize, Position, Size, Theme, WebviewWindow};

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
    #[cfg(windows)]
    {
        std::env::var_os("APPDATA").map(|p| PathBuf::from(p).join("Mizar").join("window_state.json"))
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME").map(|h| {
            PathBuf::from(h)
                .join("Library")
                .join("Application Support")
                .join("Mizar")
                .join("window_state.json")
        })
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
            .map(|p| p.join("mizar").join("window_state.json"))
    }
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

/// Applies both Tauri's theme and explicit Windows DWM titlebar colors so the native
/// top caption bar always matches Mizar's light/dark main surface immediately on startup
/// and on every theme toggle (even when Windows OS itself uses the opposite color mode).
pub fn apply_native_window_theme(window: &WebviewWindow, dark: bool) {
    let theme = if dark { Theme::Dark } else { Theme::Light };
    let _ = window.set_theme(Some(theme));

    #[cfg(windows)]
    {
        use windows::Win32::Foundation::HWND;
        use windows::Win32::Graphics::Dwm::{
            DwmSetWindowAttribute, DWMWINDOWATTRIBUTE, DWMWA_CAPTION_COLOR, DWMWA_TEXT_COLOR,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
        };
        use windows::Win32::UI::WindowsAndMessaging::{
            SetWindowPos, SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER,
        };

        if let Ok(raw_hwnd) = window.hwnd() {
            let hwnd = HWND(raw_hwnd.0);
            let dark_val: i32 = if dark { 1 } else { 0 };
            // COLORREF is 0x00BBGGRR
            let caption_color: u32 = if dark { 0x00202020 } else { 0x00FFFFFF };
            let text_color: u32 = if dark { 0x00F3F3F3 } else { 0x001A1A1A };
            unsafe {
                // DWMWA_USE_IMMERSIVE_DARK_MODE (20) + legacy Win10 1903 attribute (19) fallback
                let _ = DwmSetWindowAttribute(
                    hwnd,
                    DWMWA_USE_IMMERSIVE_DARK_MODE,
                    &dark_val as *const i32 as *const _,
                    std::mem::size_of::<i32>() as u32,
                );
                let _ = DwmSetWindowAttribute(
                    hwnd,
                    DWMWINDOWATTRIBUTE(19),
                    &dark_val as *const i32 as *const _,
                    std::mem::size_of::<i32>() as u32,
                );
                // Windows 11 explicit caption & title text color so OS Dark/Accent never bleeds in
                let _ = DwmSetWindowAttribute(
                    hwnd,
                    DWMWA_CAPTION_COLOR,
                    &caption_color as *const u32 as *const _,
                    std::mem::size_of::<u32>() as u32,
                );
                let _ = DwmSetWindowAttribute(
                    hwnd,
                    DWMWA_TEXT_COLOR,
                    &text_color as *const u32 as *const _,
                    std::mem::size_of::<u32>() as u32,
                );
                let _ = SetWindowPos(
                    hwnd,
                    None,
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
                );
            }
        }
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
        (((w as f64) * scale).round() as u32, ((h as f64) * scale).round() as u32)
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

#[cfg(windows)]
mod win_drag {
    use std::path::Path;
    use windows::core::{implement, Result as WinResult, HRESULT, PCWSTR};
    use windows::Win32::Foundation::{DRAGDROP_S_CANCEL, DRAGDROP_S_DROP, DRAGDROP_S_USEDEFAULTCURSORS};
    use windows::Win32::System::Com::{CoTaskMemFree, IDataObject};
    use windows::Win32::System::Ole::{
        DoDragDrop, IDropSource, IDropSource_Impl, OleInitialize, OleUninitialize, DROPEFFECT,
        DROPEFFECT_COPY,
    };
    use windows::Win32::System::SystemServices::{MK_LBUTTON, MODIFIERKEYS_FLAGS};
    use windows::Win32::UI::Shell::Common::ITEMIDLIST;
    use windows::Win32::UI::Shell::{ILFindLastID, SHCreateDataObject, SHParseDisplayName};

    #[implement(IDropSource)]
    struct SimpleDropSource;

    impl IDropSource_Impl for SimpleDropSource_Impl {
        fn QueryContinueDrag(
            &self,
            fescapepressed: windows::Win32::Foundation::BOOL,
            grfkeystate: MODIFIERKEYS_FLAGS,
        ) -> HRESULT {
            if fescapepressed.as_bool() {
                return DRAGDROP_S_CANCEL;
            }
            if (grfkeystate.0 & MK_LBUTTON.0) == 0 {
                return DRAGDROP_S_DROP;
            }
            HRESULT(0) // S_OK
        }

        fn GiveFeedback(&self, _dweffect: DROPEFFECT) -> HRESULT {
            DRAGDROP_S_USEDEFAULTCURSORS
        }
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn strip_verbatim(p: &Path) -> String {
        let abs = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        let s = abs.to_string_lossy();
        s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
    }

    /// Starts a native Windows Shell OLE drag-and-drop operation for one or more extracted
    /// files/folders sharing `parent_dir`, allowing users to drop them directly onto Desktop,
    /// File Explorer, or other desktop apps. Must be invoked on the UI thread.
    pub fn start_shell_drag(parent_dir: &Path, child_paths: &[std::path::PathBuf]) -> Result<bool, String> {
        if child_paths.is_empty() {
            return Err("No staged files to drag".to_string());
        }
        unsafe {
            let init_hr = OleInitialize(None);
            let did_ole_init = init_hr.is_ok();

            struct PidlGuard(*mut ITEMIDLIST);
            impl Drop for PidlGuard {
                fn drop(&mut self) {
                    if !self.0.is_null() {
                        unsafe { CoTaskMemFree(Some(self.0 as *const _)) };
                    }
                }
            }

            let run = (|| -> WinResult<bool> {
                let parent_w = to_wide(&strip_verbatim(parent_dir));
                let mut parent_pidl: *mut ITEMIDLIST = std::ptr::null_mut();
                SHParseDisplayName(PCWSTR(parent_w.as_ptr()), None, &mut parent_pidl, 0, None)?;
                let _parent_guard = PidlGuard(parent_pidl);

                let mut full_child_guards: Vec<PidlGuard> = Vec::with_capacity(child_paths.len());
                let mut rel_ptrs: Vec<*const ITEMIDLIST> = Vec::with_capacity(child_paths.len());

                for cp in child_paths {
                    let cp_w = to_wide(&strip_verbatim(cp));
                    let mut full_pidl: *mut ITEMIDLIST = std::ptr::null_mut();
                    SHParseDisplayName(PCWSTR(cp_w.as_ptr()), None, &mut full_pidl, 0, None)?;
                    let last = ILFindLastID(full_pidl);
                    rel_ptrs.push(last as *const ITEMIDLIST);
                    full_child_guards.push(PidlGuard(full_pidl));
                }

                let data_obj: IDataObject =
                    SHCreateDataObject(Some(parent_pidl as *const _), Some(&rel_ptrs), None)?;
                let drop_source: IDropSource = SimpleDropSource.into();
                let mut effect = DROPEFFECT(0);
                let hr = DoDragDrop(&data_obj, &drop_source, DROPEFFECT_COPY, &mut effect);
                Ok(hr == DRAGDROP_S_DROP && effect.0 != 0)
            })();

            if did_ole_init {
                OleUninitialize();
            }

            run.map_err(|e| format!("Windows OLE drag-out failed: {e}"))
        }
    }
}

pub fn start_windows_file_drag(parent_dir: &Path, child_paths: &[PathBuf]) -> Result<bool, String> {
    #[cfg(windows)]
    {
        win_drag::start_shell_drag(parent_dir, child_paths)
    }
    #[cfg(not(windows))]
    {
        let _ = (parent_dir, child_paths);
        Err("Native drag-out is currently supported on Windows".to_string())
    }
}
