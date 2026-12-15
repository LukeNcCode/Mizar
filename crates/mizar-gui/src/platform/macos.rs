//! macOS desktop integration module.
//!
//! Optional methods on [`PlatformIntegration`] (such as `toggle_shell_integration`,
//! `is_shell_integration_enabled`, `start_native_file_drag`, `apply_titlebar_theme`) inherit
//! safe default fallbacks from `platform/mod.rs`. To implement a capability for macOS:
//! 1. Override the method inside `impl PlatformIntegration for Platform` below.
//! 2. Enable the corresponding `.with_*()` flag in `capabilities()`.
//!
//! Recommended extension points for macOS maintainers:
//! - `toggle_shell_integration` / `is_shell_integration_enabled`: install/uninstall Finder
//!   Quick Actions (`~/Library/Services/*.workflow`) without requiring a paid Apple Developer cert.
//! - `start_native_file_drag`: AppKit `NSDraggingSession` drag-out from the file list to Finder.
//! - `apply_titlebar_theme`: optional NSWindow appearance / unified toolbar refinements.

use std::path::{Path, PathBuf};

use crate::i18n_backend::UiLang;

use super::{PlatformCapabilities, PlatformIntegration};

pub struct Platform;

impl PlatformIntegration for Platform {
    fn capabilities(&self) -> PlatformCapabilities {
        PlatformCapabilities::new("macos")
    }

    fn config_dir(&self) -> Option<PathBuf> {
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .map(|h| {
                h.join("Library")
                    .join("Application Support")
                    .join("Mizar")
            })
    }

    fn open_with_os_default(&self, path: &Path, lang: UiLang) -> Result<(), String> {
        let safe_arg = sanitize_unix_open_arg(path);
        let mut child = std::process::Command::new("open")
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
        // Reap the short-lived `open` launcher on a background thread so no <defunct> zombies accumulate.
        let _ = std::thread::Builder::new()
            .name("mizar-reap-open".into())
            .spawn(move || {
                let _ = child.wait();
            });
        Ok(())
    }

    fn is_process_alive(&self, pid: u32) -> bool {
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
            // EPERM (1) means the process exists but is owned by another user.
            std::io::Error::last_os_error().raw_os_error() == Some(1)
        }
    }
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
