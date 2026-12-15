//! Linux (and other Unix) desktop integration module.
//!
//! Extension points for Linux platform maintainers:
//! - `toggle_shell_integration` / `is_shell_integration_enabled`: Nautilus scripts, KDE Dolphin
//!   ServiceMenus (`~/.local/share/kio/servicemenus/`), or Thunar custom actions.
//! - `start_native_file_drag`: GTK / XDG drag-out support from the file list.
//! - `apply_titlebar_theme`: GTK dark-theme / portal preference integration if needed.

use std::path::{Path, PathBuf};

use tauri::WebviewWindow;

use crate::i18n_backend::UiLang;

use super::{PlatformCapabilities, ShellToggleOutcome};

pub fn capabilities() -> PlatformCapabilities {
    PlatformCapabilities {
        platform: "linux",
        supports_shell_integration: false,
        supports_virtual_mount: false,
        supports_drag_out: false,
    }
}

pub fn config_dir() -> Option<PathBuf> {
    // Per XDG Base Directory Specification, empty or relative XDG_CONFIG_HOME must be ignored.
    std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|h| h.join(".config"))
        })
        .map(|p| p.join("mizar"))
}

pub fn apply_titlebar_theme(_window: &WebviewWindow, _dark: bool) {
    // Tauri's `window.set_theme(...)` handles GTK theme hints.
}

pub fn apply_mark_of_the_web(_path: &Path) {}

pub fn open_with_os_default(path: &Path, lang: UiLang) -> Result<(), String> {
    let safe_arg = sanitize_unix_open_arg(path);
    let mut child = std::process::Command::new("xdg-open")
        .arg(&safe_arg)
        .spawn()
        .map_err(|e| {
            format!(
                "{}{e}",
                lang.tr(
                    "调用系统默认程序失败：",
                    "呼叫系統預設程式失敗：",
                    "Failed to open with system default application: ",
                    "システムの既定アプリ起動に失敗しました: ",
                )
            )
        })?;
    // Reap `xdg-open` on a background thread so repeated native opens do not leave zombie processes.
    let _ = std::thread::Builder::new()
        .name("mizar-reap-xdg".into())
        .spawn(move || {
            let _ = child.wait();
        });
    Ok(())
}

fn sanitize_unix_open_arg(path: &Path) -> std::ffi::OsString {
    let raw = path.to_string_lossy();
    if !raw.starts_with("http://")
        && !raw.starts_with("https://")
        && raw.starts_with('-')
    {
        return Path::new(".").join(path).into_os_string();
    }
    path.as_os_str().to_os_string()
}

pub fn is_process_alive(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        Path::new(&format!("/proc/{pid}")).exists()
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        let Ok(p) = i32::try_from(pid) else {
            return false;
        };
        if p <= 0 {
            return false;
        }
        let rc = unsafe { kill(p, 0) };
        if rc == 0 {
            true
        } else {
            std::io::Error::last_os_error().raw_os_error() == Some(1)
        }
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

pub fn schedule_delete_on_reboot(_path: &Path) {}

pub fn is_shell_integration_enabled() -> bool {
    false
}

pub fn toggle_shell_integration(lang: UiLang) -> Result<ShellToggleOutcome, String> {
    Err(lang
        .tr(
            "系统预览窗格集成仅支持 Windows",
            "系統預覽窗格整合僅支援 Windows",
            "Explorer shell integration is only supported on Windows",
            "シェル統合は Windows のみ対応しています",
        )
        .to_string())
}

pub fn start_native_file_drag(
    _parent_dir: &Path,
    _child_paths: &[PathBuf],
) -> Result<bool, String> {
    Err("Native drag-out is currently supported on Windows".to_string())
}
