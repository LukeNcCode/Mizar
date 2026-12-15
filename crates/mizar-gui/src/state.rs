use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use mizar_core::legacy::{
    detect_legacy_format, is_legacy_archive_encrypted, LegacyFileEntry, LegacyFormat,
};
use mizar_core::{
    is_split_volume_path, parse_split_volume_path, MizarArchive, MizarError, MountedDrive,
    ProgressEvent, RemoteOptions,
};
use serde::Serialize;
use tauri::{AppHandle, Emitter};
use zeroize::Zeroizing;

use crate::dto::ProgressPayload;
use crate::i18n_backend::{classify_mizar_error, UiLang};
use crate::platform;
use crate::startup::StartupPayload;
use crate::window_state::WindowPrefs;

static ACTIVE_UI_LANG: AtomicU8 = AtomicU8::new(0);

fn encode_ui_lang(lang: UiLang) -> u8 {
    match lang {
        UiLang::ZhCn => 0,
        UiLang::ZhTw => 1,
        UiLang::En => 2,
        UiLang::Ja => 3,
    }
}

pub fn current_ui_lang() -> UiLang {
    match ACTIVE_UI_LANG.load(Ordering::Relaxed) {
        0 => UiLang::ZhCn,
        1 => UiLang::ZhTw,
        2 => UiLang::En,
        3 => UiLang::Ja,
        _ => UiLang::En,
    }
}

pub fn set_active_ui_lang(lang: UiLang) {
    ACTIVE_UI_LANG.store(encode_ui_lang(lang), Ordering::Relaxed);
}

pub fn tr_ui(zh_cn: &str, zh_tw: &str, en: &str, ja: &str) -> String {
    current_ui_lang().tr(zh_cn, zh_tw, en, ja).to_string()
}


#[derive(Clone)]
pub struct LegacyArchiveView {
    pub path: PathBuf,
    pub format: LegacyFormat,
    pub entries: Vec<LegacyFileEntry>,
    pub password: Option<Zeroizing<String>>,
}

pub struct SessionState {
    pub archive_path: Option<PathBuf>,
    pub remote_url: Option<String>,
    pub remote_opts: Option<RemoteOptions>,
    pub archive_password: Option<Zeroizing<String>>,
    pub latest_archive: Option<Arc<MizarArchive>>,
    pub archive: Option<Arc<MizarArchive>>,
    pub active_version: usize,
    pub total_snapshots: usize,
    pub legacy: Option<LegacyArchiveView>,
    pub mounted: Option<MountedDrive>,
    pub ephemeral_root: PathBuf,
    pub ephemeral_seq: u64,
    pub ephemeral_files: Vec<PathBuf>,
}

impl SessionState {
    pub fn new() -> Self {
        Self {
            archive_path: None,
            remote_url: None,
            remote_opts: None,
            archive_password: None,
            latest_archive: None,
            archive: None,
            active_version: 1,
            total_snapshots: 1,
            legacy: None,
            mounted: None,
            ephemeral_root: std::env::temp_dir().join(format!("mizar-view-{}", std::process::id())),
            ephemeral_seq: 0,
            ephemeral_files: Vec::new(),
        }
    }

    pub fn unmount_if_active(&mut self) {
        if let Some(mut m) = self.mounted.take() {
            let _ = m.unmount();
        }
    }

    pub fn cleanup_ephemeral_views(&mut self) {
        self.unmount_if_active();
        for p in self.ephemeral_files.drain(..) {
            if std::fs::remove_file(&p).is_err() && p.exists() {
                platform::schedule_delete_on_reboot(&p);
            }
            if let Some(parent) = p.parent() {
                let _ = std::fs::remove_dir(parent);
            }
        }
        if self.ephemeral_root.exists() {
            let _ = std::fs::remove_dir_all(&self.ephemeral_root);
        }
    }
}

pub struct AppState {
    pub session: Mutex<SessionState>,
    pub startup: Mutex<StartupPayload>,
    pub prefs: Mutex<WindowPrefs>,
    pub compact_mode: AtomicBool,
    pub is_dragging_out: AtomicBool,
    pub frontend_ready: AtomicBool,
}

impl AppState {
    pub fn new(startup: StartupPayload, prefs: WindowPrefs, compact: bool) -> Self {
        Self {
            session: Mutex::new(SessionState::new()),
            startup: Mutex::new(startup),
            prefs: Mutex::new(prefs),
            compact_mode: AtomicBool::new(compact),
            is_dragging_out: AtomicBool::new(false),
            frontend_ready: AtomicBool::new(false),
        }
    }

    pub fn cleanup(&self) {
        if let Ok(mut s) = self.session.lock() {
            s.cleanup_ephemeral_views();
        }
    }
}

#[derive(Debug, Serialize)]
pub struct CmdError {
    pub code: &'static str,
    pub message: String,
}

impl CmdError {
    pub fn plain(msg: impl Into<String>) -> Self {
        Self {
            code: "ERROR",
            message: msg.into(),
        }
    }

    pub fn loc(zh_cn: &str, zh_tw: &str, en: &str, ja: &str) -> Self {
        Self::plain(tr_ui(zh_cn, zh_tw, en, ja))
    }

    pub fn from_mizar(e: MizarError) -> Self {
        let (code, message) = classify_mizar_error(current_ui_lang(), e);
        Self { code, message }
    }
}

pub fn emit_progress_factory(
    app: AppHandle,
    title: String,
    started_at: Instant,
) -> impl Fn(ProgressEvent) + Send + Sync + 'static {
    let last_emit = Mutex::new(Instant::now() - std::time::Duration::from_millis(100));
    move |ev: ProgressEvent| {
        let now = Instant::now();
        let should_send = {
            let mut guard = last_emit.lock().unwrap_or_else(|e| e.into_inner());
            if ev.fraction >= 0.999 || now.duration_since(*guard).as_millis() >= 45 {
                *guard = now;
                true
            } else {
                false
            }
        };
        if should_send {
            let _ = app.emit(
                "mizar-progress",
                ProgressPayload {
                    title: title.clone(),
                    phase: ev.phase,
                    fraction: ev.fraction.clamp(0.0, 1.0),
                    done_bytes: ev.done_bytes,
                    total_bytes: ev.total_bytes,
                    detail: ev.detail,
                    elapsed_ms: started_at.elapsed().as_millis() as u64,
                },
            );
        }
    }
}

pub fn detect_archive_encrypted(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    if is_mizar_file(path) {
        return match MizarArchive::open(path, None) {
            Ok(arc) => arc.header().encryption_mode.is_encrypted(),
            Err(MizarError::PasswordRequired)
            | Err(MizarError::Crypto(mizar_crypto::CryptoError::DecryptionFailed)) => true,
            Err(_) => false,
        };
    }
    is_legacy_archive_encrypted(path)
}

pub fn detect_source_format_code(path: &Path) -> String {
    let lower = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if lower.ends_with(".mzf") || lower.contains(".mzf.part") {
        return "fast".to_string();
    }
    if lower.ends_with(".mzb") || lower.contains(".mzb.part") {
        return "balanced".to_string();
    }
    if lower.ends_with(".mzx") || lower.contains(".mzx.part") {
        return "extreme".to_string();
    }
    match detect_legacy_format(path) {
        Some(LegacyFormat::Zip) => "zip".to_string(),
        Some(LegacyFormat::SevenZ) => "7z".to_string(),
        Some(LegacyFormat::TarGz) => "targz".to_string(),
        Some(LegacyFormat::Rar) => "rar".to_string(),
        Some(LegacyFormat::Tar) => "tar".to_string(),
        None => String::new(),
    }
}

pub fn paths_refer_to_same_file(a: &Path, b: &Path) -> bool {
    if let (Ok(ca), Ok(cb)) = (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        if ca == cb {
            return true;
        }
    }
    let norm = |p: &Path| {
        let s = p.to_string_lossy().replace('/', "\\");
        #[cfg(windows)]
        {
            s.to_ascii_lowercase()
        }
        #[cfg(not(windows))]
        {
            s
        }
    };
    norm(a) == norm(b)
}

pub fn open_with_os_default(path: &Path) -> Result<(), String> {
    platform::open_with_os_default(path, current_ui_lang())
}


pub fn create_private_dir_all(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
    }
}

pub fn sweep_stale_ephemeral_roots() {
    let my_pid = std::process::id();
    let temp = std::env::temp_dir();
    if let Ok(entries) = std::fs::read_dir(&temp) {
        for ent in entries.flatten() {
            let name = ent.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            let Some(pid_str) = name_str.strip_prefix("mizar-view-") else {
                continue;
            };
            let Ok(pid) = pid_str.parse::<u32>() else {
                continue;
            };
            if pid != my_pid && !platform::is_process_alive(pid) {
                let _ = std::fs::remove_dir_all(ent.path());
            }
        }
    }
}

pub fn unique_output_path(desired: &Path) -> PathBuf {
    if !desired.exists() {
        return desired.to_path_buf();
    }
    let parent = desired.parent().unwrap_or_else(|| Path::new("."));
    let stem = desired
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("archive");
    let ext = desired.extension().and_then(|e| e.to_str());
    for i in 1..=9999 {
        let candidate = match ext {
            Some(e) => parent.join(format!("{stem} ({i}).{e}")),
            None => parent.join(format!("{stem} ({i})")),
        };
        if !candidate.exists() {
            return candidate;
        }
    }
    desired.to_path_buf()
}

pub fn strip_archive_stem(path: &Path) -> String {
    if let Some((base, _, _)) = parse_split_volume_path(path) {
        return base
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("archive")
            .to_string();
    }
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("archive");
    let lower = fname.to_ascii_lowercase();
    if lower.ends_with(".tar.gz") && fname.len() > 7 {
        fname[..fname.len() - 7].to_string()
    } else {
        path.file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("archive")
            .to_string()
    }
}

pub fn is_mizar_file(path: &Path) -> bool {
    if is_split_volume_path(path) {
        return true;
    }
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| matches!(e.to_ascii_lowercase().as_str(), "mzf" | "mzb" | "mzx"))
        .unwrap_or(false)
}
