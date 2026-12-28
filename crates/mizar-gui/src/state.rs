use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use mizar_core::legacy::{
    detect_legacy_format, is_legacy_archive_encrypted, list_legacy_with_meta,
    read_legacy_file_prefix, LegacyArchiveListing, LegacyFileEntry, LegacyFormat,
};
use mizar_core::updater::UpdateCheckResult;
use mizar_core::{
    is_split_volume_path, parse_split_volume_path, MizarArchive, MizarError, MountedDrive,
    ProgressEvent, RemoteOptions,
};
use mizar_format::{FileHeader, HEADER_SIZE};
use serde::Serialize;
use tauri::{AppHandle, Emitter};
use zeroize::Zeroizing;

use crate::dto::ProgressPayload;
use crate::i18n_backend::{classify_mizar_error, UiLang};
use crate::password_vault::PasswordVault;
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
    pub archive_comment: Option<String>,
    pub password: Option<Zeroizing<String>>,
}

pub struct SessionState {
    pub session_gen: u64,
    pub archive_path: Option<PathBuf>,
    pub remote_url: Option<String>,
    pub remote_opts: Option<RemoteOptions>,
    pub pending_remote: Option<(String, RemoteOptions)>,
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
        let salt = mizar_crypto::generate_salt();
        let nonce = u64::from_le_bytes(salt[..8].try_into().unwrap());
        Self {
            session_gen: 0,
            archive_path: None,
            remote_url: None,
            remote_opts: None,
            pending_remote: None,
            archive_password: None,
            latest_archive: None,
            archive: None,
            active_version: 1,
            total_snapshots: 1,
            legacy: None,
            mounted: None,
            ephemeral_root: std::env::temp_dir()
                .join(format!("mizar-view-{}-{:016x}", std::process::id(), nonce)),
            ephemeral_seq: 0,
            ephemeral_files: Vec::new(),
        }
    }

    pub fn bump_gen(&mut self) -> u64 {
        self.session_gen = self.session_gen.wrapping_add(1);
        self.session_gen
    }

    pub fn take_mount_for_unmount(&mut self) -> Option<MountedDrive> {
        self.mounted.take()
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

#[derive(Clone)]
pub struct CachedUpdateCheck {
    pub result: UpdateCheckResult,
    pub checked_at: Instant,
    pub mirror_mode: String,
    pub custom_mirror: String,
}

pub struct AppState {
    pub session: Mutex<SessionState>,
    pub startup: Mutex<StartupPayload>,
    pub prefs: Mutex<WindowPrefs>,
    pub vault: Mutex<PasswordVault>,
    pub last_update_check: Mutex<Option<CachedUpdateCheck>>,
    pub update_in_progress: AtomicBool,
    pub update_cancel: Arc<AtomicBool>,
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
            vault: Mutex::new(PasswordVault::load_deferred()),
            last_update_check: Mutex::new(None),
            update_in_progress: AtomicBool::new(false),
            update_cancel: Arc::new(AtomicBool::new(false)),
            compact_mode: AtomicBool::new(compact),
            is_dragging_out: AtomicBool::new(false),
            frontend_ready: AtomicBool::new(false),
        }
    }

    pub fn remember_passwords_enabled(&self) -> bool {
        if !platform::capabilities().supports_secret_storage {
            return false;
        }
        // Fail closed if the preferences mutex was ever poisoned.
        self.prefs
            .lock()
            .map(|p| p.remember_passwords)
            .unwrap_or(false)
    }

    pub fn password_candidates(&self, path: &Path, max_fallback: usize) -> Vec<Zeroizing<String>> {
        if !self.remember_passwords_enabled() {
            return Vec::new();
        }
        self.vault
            .lock()
            .map(|mut v| v.candidates_for(path, max_fallback))
            .unwrap_or_default()
    }

    pub fn record_password_if_allowed(
        &self,
        password: &str,
        archive_path: Option<&Path>,
        explicit_remember: Option<bool>,
    ) {
        if password.is_empty() || !platform::capabilities().supports_secret_storage {
            return;
        }
        let global_enabled = self.remember_passwords_enabled();
        let allow = match explicit_remember {
            Some(false) => false,
            Some(true) => true,
            None => global_enabled,
        };
        if !allow {
            return;
        }
        if let Ok(mut v) = self.vault.lock() {
            let _ = v.record(password, archive_path, None);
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
            | Err(MizarError::Crypto(mizar_crypto::CryptoError::WrongPassword))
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
        Some(LegacyFormat::TarXz) => "tarxz".to_string(),
        Some(LegacyFormat::TarZst) => "tarzst".to_string(),
        Some(LegacyFormat::Rar) => "rar".to_string(),
        Some(LegacyFormat::Tar) => "tar".to_string(),
        None => String::new(),
    }
}

pub fn is_auth_err(err: &MizarError) -> bool {
    matches!(
        err,
        MizarError::PasswordRequired
            | MizarError::Crypto(mizar_crypto::CryptoError::WrongPassword)
            | MizarError::Crypto(mizar_crypto::CryptoError::DecryptionFailed)
    )
}

/// Checks whether a Mizar archive's KDF parameters are within a safe cost ceiling for automatic
/// password-vault probing (skipping adversarial headers declaring up to 2 GiB / 64 iterations).
pub fn mizar_within_auto_probe_budget(path: &Path) -> bool {
    use std::io::Read;
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let mut buf = [0u8; HEADER_SIZE];
    if f.read_exact(&mut buf).is_err() {
        return false;
    }
    match FileHeader::decode(&buf) {
        Ok(hdr) => hdr.kdf_mem_kib <= 256 * 1024 && hdr.kdf_iters <= 4,
        Err(_) => false,
    }
}

/// Safely probes saved vault candidates against a Mizar archive, stopping on time budget and
/// immediately propagating non-auth errors (such as `IntegrityFailed` / `InvalidKdfParams`).
pub fn probe_mizar_candidates(
    path: &Path,
    candidates: &[Zeroizing<String>],
) -> Result<Option<(MizarArchive, Zeroizing<String>)>, MizarError> {
    if candidates.is_empty() || !mizar_within_auto_probe_budget(path) {
        return Ok(None);
    }
    let started = Instant::now();
    for (idx, cand) in candidates.iter().enumerate() {
        if idx > 0 && started.elapsed().as_millis() >= 900 {
            break;
        }
        match MizarArchive::open(path, Some(cand.as_str())) {
            Ok(arc) => return Ok(Some((arc, cand.clone()))),
            Err(err) if is_auth_err(&err) => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(None)
}

/// Safely probes saved vault candidates against a legacy archive.
/// - When `existing_listing` is `Some` (e.g. ZIP / unencrypted-header 7z or RAR), ONLY probes
///   an entry that is actually marked `is_encrypted` (never falsely unlocking on unencrypted files
///   or empty archives!) and reads up to 64 KiB so small entries verify full CRC/HMAC.
/// - When `existing_listing` is `None` (encrypted-header 7z/RAR), probes `list_legacy_with_meta`.
/// - Immediately propagates non-auth errors (such as `IntegrityFailed` or `ZipBombDetected`).
pub fn probe_legacy_candidates(
    path: &Path,
    existing_listing: Option<&LegacyArchiveListing>,
    candidates: &[Zeroizing<String>],
) -> Result<Option<(LegacyArchiveListing, Zeroizing<String>)>, MizarError> {
    if candidates.is_empty() {
        return Ok(None);
    }
    let fmt = detect_legacy_format(path);
    let max_tries = match fmt {
        Some(LegacyFormat::SevenZ | LegacyFormat::Rar) => 4,
        _ => 10,
    };
    let started = Instant::now();
    if let Some(lst) = existing_listing {
        let Some(probe) = lst
            .entries
            .iter()
            .filter(|e| e.is_encrypted)
            .min_by_key(|e| if e.size == 0 { u64::MAX } else { e.size })
        else {
            return Ok(None);
        };
        for (idx, cand) in candidates.iter().take(max_tries).enumerate() {
            if idx > 0 && started.elapsed().as_millis() >= 900 {
                break;
            }
            match read_legacy_file_prefix(path, &probe.path, Some(cand.as_str()), 65_536) {
                Ok(_) => return Ok(Some((lst.clone(), cand.clone()))),
                Err(err) if is_auth_err(&err) => continue,
                Err(err) => return Err(err),
            }
        }
        Ok(None)
    } else {
        for (idx, cand) in candidates.iter().take(max_tries).enumerate() {
            if idx > 0 && started.elapsed().as_millis() >= 900 {
                break;
            }
            match list_legacy_with_meta(path, Some(cand.as_str())) {
                Ok(lst) => return Ok(Some((lst, cand.clone()))),
                Err(err) if is_auth_err(&err) => continue,
                Err(err) => return Err(err),
            }
        }
        Ok(None)
    }
}

/// Returns `true` if `output` resolves to the same file as any input or lies inside any input directory.
pub fn output_overlaps_inputs(output: &Path, inputs: &[PathBuf]) -> bool {
    let out_resolved = if let Ok(c) = std::fs::canonicalize(output) {
        c
    } else if let (Some(parent), Some(fname)) = (output.parent(), output.file_name()) {
        std::fs::canonicalize(parent)
            .map(|cp| cp.join(fname))
            .unwrap_or_else(|_| output.to_path_buf())
    } else {
        output.to_path_buf()
    };
    for inp in inputs {
        if paths_refer_to_same_file(&out_resolved, inp) {
            return true;
        }
        if inp.is_dir() {
            let inp_c = std::fs::canonicalize(inp).unwrap_or_else(|_| inp.clone());
            if out_resolved.starts_with(&inp_c) {
                return true;
            }
        }
    }
    false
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
        if let Ok(meta) = std::fs::symlink_metadata(dir) {
            if meta.file_type().is_symlink() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "refusing to use symlinked private directory",
                ));
            }
            if meta.is_dir() {
                let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
                return Ok(());
            }
        }
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(dir)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
    }
}

pub fn sweep_stale_ephemeral_roots() {
    use std::time::{Duration, SystemTime};
    let my_pid = std::process::id();
    let temp = std::env::temp_dir();
    let now = SystemTime::now();

    let is_older_than = |path: &Path, min_age: Duration| -> bool {
        std::fs::symlink_metadata(path)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|mt| now.duration_since(mt).ok())
            .map(|age| age >= min_age)
            .unwrap_or(false)
    };

    if let Ok(entries) = std::fs::read_dir(&temp) {
        for ent in entries.flatten() {
            let name = ent.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            let path = ent.path();
            if let Some(rest) = name_str
                .strip_prefix("mizar-view-")
                .or_else(|| name_str.strip_prefix("mizar-conv-"))
            {
                let pid_part = rest.split('-').next().unwrap_or(rest);
                if let Ok(pid) = pid_part.parse::<u32>() {
                    if pid != my_pid && !platform::is_process_alive(pid) {
                        let _ = std::fs::remove_dir_all(&path);
                    }
                }
            } else if let Some(rest) = name_str.strip_prefix("mizar-update-") {
                // Never delete active portable/setup staging mid-upgrade: require dead parent PID
                // AND at least 15 minutes of inactivity so apply_update.ps1 / setup.exe always finish safely.
                let pid_part = rest.split('-').next().unwrap_or(rest);
                if let Ok(pid) = pid_part.parse::<u32>() {
                    if pid != my_pid
                        && !platform::is_process_alive(pid)
                        && is_older_than(&path, Duration::from_secs(15 * 60))
                    {
                        let _ = std::fs::remove_dir_all(&path);
                    }
                }
            } else if let Some(rest) = name_str.strip_prefix("mizar-drag-") {
                // Keep drag-out folders briefly after drop so Finder/Nautilus/Explorer can finish async copy.
                let pid_part = rest.split('-').next().unwrap_or(rest);
                if let Ok(pid) = pid_part.parse::<u32>() {
                    let expired_dead = pid != my_pid
                        && !platform::is_process_alive(pid)
                        && is_older_than(&path, Duration::from_secs(10 * 60));
                    let expired_old = is_older_than(&path, Duration::from_secs(30 * 60));
                    if expired_dead || expired_old {
                        let _ = std::fs::remove_dir_all(&path);
                    }
                }
            }
        }
    }

    // Best-effort cleanup of stale Windows portable `.old.*` backup binaries from prior upgrades
    #[cfg(windows)]
    {
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                if let Ok(entries) = std::fs::read_dir(dir) {
                    for ent in entries.flatten() {
                        let name = ent.file_name();
                        let s = name.to_string_lossy();
                        if s.contains(".old.") && is_older_than(&ent.path(), Duration::from_secs(30)) {
                            let _ = std::fs::remove_file(ent.path());
                        }
                    }
                }
            }
        }
    }
}

pub fn unique_output_path(desired: &Path) -> PathBuf {
    if !desired.exists() {
        return desired.to_path_buf();
    }
    let parent = desired.parent().unwrap_or_else(|| Path::new("."));
    let fname = desired
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("archive");
    let lower = fname.to_ascii_lowercase();
    let (stem, ext_suffix): (&str, Option<&str>) = {
        let mut found = None;
        for compound in [".tar.gz", ".tar.xz", ".tar.zst"] {
            if lower.ends_with(compound) && fname.len() > compound.len() {
                found = Some((&fname[..fname.len() - compound.len()], Some(&fname[fname.len() - compound.len()..])));
                break;
            }
        }
        if let Some(pair) = found {
            pair
        } else {
            let s = desired
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("archive");
            let e = desired.extension().and_then(|e| e.to_str());
            (s, e)
        }
    };
    for i in 1..=9999 {
        let candidate = match ext_suffix {
            Some(e) if e.starts_with('.') => parent.join(format!("{stem} ({i}){e}")),
            Some(e) => parent.join(format!("{stem} ({i}).{e}")),
            None => parent.join(format!("{stem} ({i})")),
        };
        if !candidate.exists() {
            return candidate;
        }
    }
    let salt = mizar_crypto::generate_salt();
    let nonce = u32::from_le_bytes(salt[..4].try_into().unwrap());
    match ext_suffix {
        Some(e) if e.starts_with('.') => parent.join(format!("{stem}_{nonce:08x}{e}")),
        Some(e) => parent.join(format!("{stem}_{nonce:08x}.{e}")),
        None => parent.join(format!("{stem}_{nonce:08x}")),
    }
}

/// Allocates a collision-free directory name without splitting dotted names (e.g. `app.v2.0` -> `app.v2.0 (1)`).
pub fn unique_dir_path(desired: &Path) -> PathBuf {
    if !desired.exists() {
        return desired.to_path_buf();
    }
    let parent = desired.parent().unwrap_or_else(|| Path::new("."));
    let name = desired
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("archive");
    for i in 1..=9999 {
        let candidate = parent.join(format!("{name} ({i})"));
        if !candidate.exists() {
            return candidate;
        }
    }
    let salt = mizar_crypto::generate_salt();
    let nonce = u32::from_le_bytes(salt[..4].try_into().unwrap());
    parent.join(format!("{name}_{nonce:08x}"))
}

fn sanitize_single_folder_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') || c.is_control() {
                '_'
            } else {
                c
            }
        })
        .collect();
    let trimmed = cleaned.trim().trim_end_matches(['.', ' ']);
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return "archive".to_string();
    }
    let head = trimmed.split('.').next().unwrap_or(trimmed).trim_end();
    let upper = head.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL"
            | "COM1" | "COM2" | "COM3" | "COM4" | "COM5" | "COM6" | "COM7" | "COM8" | "COM9"
            | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9"
    ) {
        return format!("_{trimmed}");
    }
    trimmed.to_string()
}

pub fn strip_archive_stem(path: &Path) -> String {
    let raw = if let Some((base, _, _)) = parse_split_volume_path(path) {
        base.file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("archive")
            .to_string()
    } else {
        let fname = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("archive");
        let lower = fname.to_ascii_lowercase();
        let mut compound_stem = None;
        for compound in [".tar.gz", ".tar.xz", ".tar.zst"] {
            if lower.ends_with(compound) && fname.len() > compound.len() {
                compound_stem = Some(fname[..fname.len() - compound.len()].to_string());
                break;
            }
        }
        compound_stem.unwrap_or_else(|| {
            path.file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("archive")
                .to_string()
        })
    };
    sanitize_single_folder_name(&raw)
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
