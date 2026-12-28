//! Linux (and other Unix) desktop integration module.
//!
//! Provides:
//! - Native GTK3 drag-out extraction (`text/uri-list`) via `drag::start_drag`
//! - Encrypted local password vault backed by Secret Service (`secret-tool`) / `0o600` key + ChaCha20-Poly1305
//! - Live desktop dark-theme detection (`gsettings` / `GTK_THEME`)
//! - XDG config dir, `xdg-open`, and `/proc` process liveness checks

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
        PlatformCapabilities::new("linux")
            .with_drag_out(true)
            .with_secret_storage(true)
    }

    fn config_dir(&self) -> Option<PathBuf> {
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

    fn system_prefers_dark(&self) -> bool {
        if let Ok(theme) = std::env::var("GTK_THEME") {
            if theme.to_ascii_lowercase().contains("dark") {
                return true;
            }
        }
        if let Ok(out) = std::process::Command::new("gsettings")
            .args(["get", "org.gnome.desktop.interface", "color-scheme"])
            .output()
        {
            if out.status.success() {
                let s = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
                if s.contains("prefer-dark") {
                    return true;
                }
                if s.contains("prefer-light") || s.contains("default") {
                    return false;
                }
            }
        }
        if let Ok(out) = std::process::Command::new("gsettings")
            .args(["get", "org.gnome.desktop.interface", "gtk-theme"])
            .output()
        {
            if out.status.success() {
                return String::from_utf8_lossy(&out.stdout)
                    .to_ascii_lowercase()
                    .contains("dark");
            }
        }
        false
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

        let gtk_win = match window.gtk_window() {
            Ok(w) => w,
            Err(e) => {
                let _ = done_tx.send(Err(format!("Failed to access GTK window handle: {e}")));
                return;
            }
        };

        let tx_slot = Arc::new(Mutex::new(Some(done_tx)));
        let tx_cb = tx_slot.clone();
        let res = drag::start_drag(
            &gtk_win,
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
                let _ = tx.send(Err(format!("Failed to start Linux GTK drag session: {e}")));
            }
        }
    }

    fn open_with_os_default(&self, path: &Path, lang: UiLang) -> Result<(), String> {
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
        let _ = std::thread::Builder::new()
            .name("mizar-reap-xdg".into())
            .spawn(move || {
                let _ = child.wait();
            });
        Ok(())
    }

    fn is_process_alive(&self, pid: u32) -> bool {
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
