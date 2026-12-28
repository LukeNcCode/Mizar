//! macOS desktop integration module.
//!
//! Provides:
//! - Native AppKit `NSDraggingSession` drag-out extraction via `drag::start_drag`
//! - Encrypted local password vault backed by macOS Login Keychain + ChaCha20-Poly1305
//! - Live macOS Dark Mode detection (`AppleInterfaceStyle`)
//! - `~/Library/Application Support/Mizar`, `open`, and POSIX process liveness checks

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use tauri::WebviewWindow;
use zeroize::Zeroizing;

use crate::i18n_backend::UiLang;

use super::{unix_vault, PlatformCapabilities, PlatformIntegration};

const DRAG_ICON_PNG: &[u8] = include_bytes!("../../../../assets/icons/32x32.png");

pub struct Platform;

impl PlatformIntegration for Platform {
    fn capabilities(&self) -> PlatformCapabilities {
        PlatformCapabilities::new("macos")
            .with_drag_out(true)
            .with_secret_storage(true)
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

    fn system_prefers_dark(&self) -> bool {
        std::process::Command::new("/usr/bin/defaults")
            .args(["read", "-g", "AppleInterfaceStyle"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().eq_ignore_ascii_case("dark"))
            .unwrap_or(false)
    }

    fn protect_secret_bytes(&self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        unix_vault::protect(plaintext, self.config_dir())
    }

    fn unprotect_secret_bytes(&self, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        unix_vault::unprotect(blob, self.config_dir())
    }

    fn start_native_file_drag(
        &self,
        window: &WebviewWindow,
        _parent_dir: &Path,
        child_paths: &[PathBuf],
        done_tx: std::sync::mpsc::Sender<Result<bool, String>>,
    ) {
        let abs_paths: Vec<PathBuf> = child_paths
            .iter()
            .map(|p| std::fs::canonicalize(p).unwrap_or_else(|_| p.clone()))
            .filter(|p| p.exists())
            .collect();
        if abs_paths.is_empty() {
            let _ = done_tx.send(Ok(false));
            return;
        }

        let tx_slot = Arc::new(Mutex::new(Some(done_tx)));
        let tx_cb = tx_slot.clone();
        let res = drag::start_drag(
            window,
            drag::DragItem::Files(abs_paths),
            drag::Image::Raw(DRAG_ICON_PNG.to_vec()),
            move |result, _cursor| {
                if let Some(tx) = tx_cb.lock().ok().and_then(|mut g| g.take()) {
                    let dropped = matches!(result, drag::DragResult::Dropped);
                    let _ = tx.send(Ok(dropped));
                }
            },
            drag::Options {
                skip_animatation_on_cancel_or_failure: false,
                mode: drag::DragMode::Copy,
            },
        );
        if let Err(e) = res {
            if let Some(tx) = tx_slot.lock().ok().and_then(|mut g| g.take()) {
                let _ = tx.send(Err(format!("Failed to start macOS drag session: {e}")));
            }
        }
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
