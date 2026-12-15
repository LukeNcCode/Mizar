//! OS-specific desktop integration layer for `mizar-gui`.
//!
//! Each target platform lives in its own module so platform maintainers can evolve
//! native shell integration, drag-out extraction, and system hooks without touching
//! cross-platform UI or archive logic in `main.rs`:
//! - `windows.rs`: DWM titlebar colors, OLE drag-out, HKCU Preview Pane & context menus, MOTW
//! - `macos.rs`: `~/Library/Application Support/Mizar`, `open`, Finder Quick Actions hook
//! - `linux.rs`: XDG config dir, `xdg-open`, `/proc` liveness, file-manager integration hook

use std::path::PathBuf;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as imp;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
use macos as imp;

#[cfg(all(not(windows), not(target_os = "macos")))]
mod linux;
#[cfg(all(not(windows), not(target_os = "macos")))]
use linux as imp;

#[derive(Debug, Clone, Copy)]
pub struct PlatformCapabilities {
    pub platform: &'static str,
    pub supports_shell_integration: bool,
    pub supports_virtual_mount: bool,
    pub supports_drag_out: bool,
}

#[derive(Debug, Clone)]
pub struct ShellToggleOutcome {
    pub enabled: bool,
    pub message: String,
}

pub use imp::{
    apply_mark_of_the_web, apply_titlebar_theme, capabilities, config_dir, is_process_alive,
    is_shell_integration_enabled, open_with_os_default, schedule_delete_on_reboot,
    start_native_file_drag, toggle_shell_integration,
};

pub fn user_locales_dir() -> Option<PathBuf> {
    config_dir().map(|dir| dir.join("locales"))
}
