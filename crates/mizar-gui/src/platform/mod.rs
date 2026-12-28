//! OS-specific desktop integration layer for `mizar-gui`.
//!
//! Each target platform lives in its own module and implements [`PlatformIntegration`].
//! Optional desktop hooks carry safe default fallbacks right here in the trait, so adding
//! a new platform capability on Windows never requires editing `macos.rs` or `linux.rs` to
//! keep cross-platform CI green — macOS / Linux maintainers can override the trait method
//! and flip the corresponding flag on [`PlatformCapabilities`] whenever they implement it.
//!
//! - `windows.rs`: DWM titlebar colors, OLE drag-out, HKCU Preview Pane & context menus, MOTW
//! - `macos.rs`: `~/Library/Application Support/Mizar`, `open`, Finder Quick Actions hook
//! - `linux.rs`: XDG config dir, `xdg-open`, `/proc` liveness, file-manager integration hook

use std::path::{Path, PathBuf};

use tauri::WebviewWindow;
use zeroize::Zeroizing;

use crate::i18n_backend::UiLang;
use crate::window_state::ShellMenuPrefs;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as imp;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
use macos as imp;

#[cfg(unix)]
mod unix_vault;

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
    pub supports_secret_storage: bool,
}

impl PlatformCapabilities {
    /// Creates a baseline capability set with all optional native capabilities disabled.
    /// Platforms opt in individually via `.with_*()` so adding future fields never breaks
    /// other platforms.
    pub const fn new(platform: &'static str) -> Self {
        Self {
            platform,
            supports_shell_integration: false,
            supports_virtual_mount: false,
            supports_drag_out: false,
            supports_secret_storage: false,
        }
    }

    #[allow(dead_code)]
    pub const fn with_shell_integration(mut self, enabled: bool) -> Self {
        self.supports_shell_integration = enabled;
        self
    }

    #[allow(dead_code)]
    pub const fn with_virtual_mount(mut self, enabled: bool) -> Self {
        self.supports_virtual_mount = enabled;
        self
    }

    #[allow(dead_code)]
    pub const fn with_drag_out(mut self, enabled: bool) -> Self {
        self.supports_drag_out = enabled;
        self
    }

    #[allow(dead_code)]
    pub const fn with_secret_storage(mut self, enabled: bool) -> Self {
        self.supports_secret_storage = enabled;
        self
    }
}

#[derive(Debug, Clone)]
pub struct ShellToggleOutcome {
    pub enabled: bool,
    pub message: String,
}

/// Platform integration contract implemented by `windows::Platform`, `macos::Platform`,
/// and `linux::Platform`.
///
/// New optional capabilities should always be added here with a safe default implementation
/// so every platform continues to compile cleanly until its maintainer opts in.
pub trait PlatformIntegration {
    fn capabilities(&self) -> PlatformCapabilities;
    fn config_dir(&self) -> Option<PathBuf>;
    fn open_with_os_default(&self, path: &Path, lang: UiLang) -> Result<(), String>;
    fn is_process_alive(&self, pid: u32) -> bool;

    fn apply_titlebar_theme(&self, _window: &WebviewWindow, _dark: bool) {}
    fn system_prefers_dark(&self) -> bool {
        false
    }
    fn protect_secret_bytes(&self, _plaintext: &[u8]) -> Result<Vec<u8>, String> {
        Err("Secure OS password storage is not implemented on this platform".to_string())
    }
    fn unprotect_secret_bytes(&self, _blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        Err("Secure OS password storage is not implemented on this platform".to_string())
    }
    fn apply_mark_of_the_web(&self, _path: &Path) {}
    fn schedule_delete_on_reboot(&self, _path: &Path) {}

    fn is_shell_integration_enabled(&self) -> bool {
        false
    }

    fn apply_shell_integration(
        &self,
        _enabled: bool,
        _prefs: &ShellMenuPrefs,
        lang: UiLang,
    ) -> Result<ShellToggleOutcome, String> {
        Err(lang
            .tr(
                "当前平台暂未适配系统集成",
                "目前平台暫未適配系統整合",
                "System shell integration is not yet implemented on this platform",
                "このプラットフォームではシェル統合が未実装です",
            )
            .to_string())
    }

    fn toggle_shell_integration(
        &self,
        prefs: &ShellMenuPrefs,
        lang: UiLang,
    ) -> Result<ShellToggleOutcome, String> {
        let next = !self.is_shell_integration_enabled();
        self.apply_shell_integration(next, prefs, lang)
    }

    fn start_native_file_drag(
        &self,
        _window: &WebviewWindow,
        _parent_dir: &Path,
        _child_paths: &[PathBuf],
        done_tx: std::sync::mpsc::Sender<Result<bool, String>>,
    ) {
        let _ = done_tx.send(Err(
            "Native drag-out is not implemented on this platform".to_string()
        ));
    }
}

const CURRENT: imp::Platform = imp::Platform;

pub fn capabilities() -> PlatformCapabilities {
    CURRENT.capabilities()
}

pub fn config_dir() -> Option<PathBuf> {
    CURRENT.config_dir()
}

pub fn apply_titlebar_theme(window: &WebviewWindow, dark: bool) {
    CURRENT.apply_titlebar_theme(window, dark)
}

pub fn system_prefers_dark() -> bool {
    CURRENT.system_prefers_dark()
}

pub fn protect_secret_bytes(plaintext: &[u8]) -> Result<Vec<u8>, String> {
    CURRENT.protect_secret_bytes(plaintext)
}

pub fn unprotect_secret_bytes(blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    CURRENT.unprotect_secret_bytes(blob)
}

pub fn apply_mark_of_the_web(path: &Path) {
    CURRENT.apply_mark_of_the_web(path)
}

pub fn open_with_os_default(path: &Path, lang: UiLang) -> Result<(), String> {
    CURRENT.open_with_os_default(path, lang)
}

pub fn is_process_alive(pid: u32) -> bool {
    CURRENT.is_process_alive(pid)
}

pub fn schedule_delete_on_reboot(path: &Path) {
    CURRENT.schedule_delete_on_reboot(path)
}

pub fn is_shell_integration_enabled() -> bool {
    CURRENT.is_shell_integration_enabled()
}

pub fn apply_shell_integration(
    enabled: bool,
    prefs: &ShellMenuPrefs,
    lang: UiLang,
) -> Result<ShellToggleOutcome, String> {
    CURRENT.apply_shell_integration(enabled, prefs, lang)
}

pub fn toggle_shell_integration(
    prefs: &ShellMenuPrefs,
    lang: UiLang,
) -> Result<ShellToggleOutcome, String> {
    CURRENT.toggle_shell_integration(prefs, lang)
}

pub fn start_native_file_drag(
    window: &WebviewWindow,
    parent_dir: &Path,
    child_paths: &[PathBuf],
    done_tx: std::sync::mpsc::Sender<Result<bool, String>>,
) {
    CURRENT.start_native_file_drag(window, parent_dir, child_paths, done_tx)
}

pub fn user_locales_dir() -> Option<PathBuf> {
    config_dir().map(|dir| dir.join("locales"))
}
