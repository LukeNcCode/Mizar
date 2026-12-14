#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use base64::Engine as _;
use mizar_core::legacy::{
    convert_legacy_to_mizar_with_progress, detect_legacy_format, extract_legacy_with_progress,
    list_legacy, pack_legacy_with_progress, read_legacy_file, read_legacy_file_prefix,
    LegacyFileEntry, LegacyFormat,
};
use mizar_core::{
    add_multi_scope_key, add_multi_scope_key_by_domains, append_paths_with_progress,
    change_archive_password_with_progress,
    compact_archive_with_progress, detect_rich_doc, is_http_url, is_image_file,
    is_native_office_or_pdf, is_split_volume_path, list_free_drive_letters, list_multi_scope_keys,
    merge_archive_volumes_with_progress, mount_archive_drive, pack_paths_with_progress,
    parse_split_volume_path, parse_volume_size, remove_paths_with_progress,
    reset_multi_scope_key_password,
    revoke_multi_scope_key, search_multiple_archives, split_archive_volumes_with_progress,
    sweep_stale_mounts, DiffKind, ExtractOptions, MizarArchive, MizarError, MountedDrive,
    MultiSearchOptions, PackOptions, ProgressEvent, RemoteAuth, RemoteOptions, RemoteStats,
    RichDocKind, ScopeKeySpec, SearchOptions,
};
use mizar_crypto::KdfPreset;
use mizar_format::{EncryptionMode, FormatError, Tier};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, DragDropEvent, Emitter, Manager, RunEvent, State, Theme, Window, WindowEvent};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum StartupPayload {
    None,
    Open { path: String },
    PackDialog { paths: Vec<String>, from_context_menu: bool },
    QuickPack { tier: String, target: String },
    QuickPackLegacy { format: String, target: String },
    QuickExtract { archive: String, to_subfolder: bool },
    QuickConvert { tier: String, input: String },
}

fn parse_startup_payload() -> StartupPayload {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        return StartupPayload::None;
    }
    match args[0].as_str() {
        "--quick-pack" if args.len() >= 3 => StartupPayload::QuickPack {
            tier: args[1].clone(),
            target: args[2].clone(),
        },
        "--quick-pack-legacy" if args.len() >= 3 => StartupPayload::QuickPackLegacy {
            format: args[1].clone(),
            target: args[2].clone(),
        },
        "--pack-dialog" if args.len() >= 2 => StartupPayload::PackDialog {
            paths: args[1..].to_vec(),
            from_context_menu: true,
        },
        "--quick-extract-here" if args.len() >= 2 => StartupPayload::QuickExtract {
            archive: args[1].clone(),
            to_subfolder: false,
        },
        "--quick-extract-folder" if args.len() >= 2 => StartupPayload::QuickExtract {
            archive: args[1].clone(),
            to_subfolder: true,
        },
        "--quick-convert" if args.len() >= 3 => StartupPayload::QuickConvert {
            tier: args[1].clone(),
            input: args[2].clone(),
        },
        _ => {
            if args.len() == 1 {
                let p = Path::new(&args[0]);
                if is_http_url(&args[0])
                    || (p.is_file() && (is_mizar_file(p) || detect_legacy_format(p).is_some()))
                {
                    return StartupPayload::Open {
                        path: args[0].clone(),
                    };
                }
            }
            // Dragging a folder, non-archive file, or multiple items onto the Mizar app/desktop icon
            // opens the Pack dialog pre-filled with all dragged paths!
            StartupPayload::PackDialog {
                paths: args,
                from_context_menu: false,
            }
        }
    }
}

#[derive(Clone)]
struct LegacyArchiveView {
    path: PathBuf,
    format: LegacyFormat,
    entries: Vec<LegacyFileEntry>,
    password: Option<Zeroizing<String>>,
}

struct SessionState {
    archive_path: Option<PathBuf>,
    remote_url: Option<String>,
    remote_opts: Option<RemoteOptions>,
    archive_password: Option<Zeroizing<String>>,
    latest_archive: Option<Arc<MizarArchive>>,
    archive: Option<Arc<MizarArchive>>,
    active_version: usize,
    total_snapshots: usize,
    legacy: Option<LegacyArchiveView>,
    mounted: Option<MountedDrive>,
    ephemeral_root: PathBuf,
    ephemeral_seq: u64,
    ephemeral_files: Vec<PathBuf>,
}

impl SessionState {
    fn new() -> Self {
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

    fn unmount_if_active(&mut self) {
        if let Some(mut m) = self.mounted.take() {
            let _ = m.unmount();
        }
    }

    fn cleanup_ephemeral_views(&mut self) {
        self.unmount_if_active();
        for p in self.ephemeral_files.drain(..) {
            if std::fs::remove_file(&p).is_err() && p.exists() {
                schedule_delete_on_reboot(&p);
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

struct AppState {
    session: Mutex<SessionState>,
    startup: Mutex<StartupPayload>,
}

impl AppState {
    fn new(startup: StartupPayload) -> Self {
        Self {
            session: Mutex::new(SessionState::new()),
            startup: Mutex::new(startup),
        }
    }

    fn cleanup(&self) {
        if let Ok(mut s) = self.session.lock() {
            s.cleanup_ephemeral_views();
        }
    }
}

#[derive(Debug, Serialize)]
struct CmdError {
    code: &'static str,
    message: String,
}

impl CmdError {
    fn plain(msg: impl Into<String>) -> Self {
        Self {
            code: "ERROR",
            message: msg.into(),
        }
    }

    fn from_mizar(e: MizarError) -> Self {
        match e {
            MizarError::PasswordRequired => Self {
                code: "PASSWORD_REQUIRED",
                message: "此压缩包已加密，请输入密码解锁".to_string(),
            },
            MizarError::Crypto(_) => Self {
                code: "WRONG_PASSWORD",
                message: "密码错误或压缩包数据校验未通过，请重新输入".to_string(),
            },
            MizarError::ZipBombDetected(detail) => Self {
                code: "ZIP_BOMB",
                message: detail,
            },
            MizarError::InvalidArchive(detail) => Self {
                code: "INVALID_ARCHIVE",
                message: detail,
            },
            MizarError::IntegrityFailed(detail) => Self {
                code: "INTEGRITY_FAILED",
                message: detail,
            },
            MizarError::Format(fe) => match fe {
                FormatError::UnsafePath(pe) => Self {
                    code: "SECURITY_BLOCK",
                    message: pe.to_string(),
                },
                FormatError::SectionTooLarge(_, _) | FormatError::ChunkTooLarge(_, _) => Self {
                    code: "ZIP_BOMB",
                    message: fe.to_string(),
                },
                FormatError::HeaderCrcMismatch | FormatError::FooterCrcMismatch => Self {
                    code: "INTEGRITY_FAILED",
                    message: fe.to_string(),
                },
                FormatError::Io(io_e) => Self {
                    code: "ERROR",
                    message: io_e.to_string(),
                },
                other => Self {
                    code: "INVALID_ARCHIVE",
                    message: other.to_string(),
                },
            },
            MizarError::Chunk(ce) => {
                let msg = ce.to_string();
                let low = msg.to_ascii_lowercase();
                let code = if low.contains("zip-bomb")
                    || low.contains("size mismatch")
                    || low.contains("exceed")
                {
                    "ZIP_BOMB"
                } else {
                    "INVALID_ARCHIVE"
                };
                Self { code, message: msg }
            }
            other => Self {
                code: "ERROR",
                message: other.to_string(),
            },
        }
    }
}

#[derive(Serialize)]
struct InitResponse {
    startup: StartupPayload,
    preview_pane_enabled: bool,
    version: &'static str,
}

#[derive(Serialize)]
struct ToggleShellResponse {
    enabled: bool,
    message: String,
}

#[derive(Clone, Serialize)]
struct FileEntryDto {
    path: String,
    size: u64,
    is_text: bool,
    file_kind: &'static str,
    type_label: &'static str,
}

#[derive(Clone, Serialize)]
struct RemoteStatsDto {
    total_size: u64,
    requests: u64,
    bytes_downloaded: u64,
    cache_hits: u64,
}

impl From<RemoteStats> for RemoteStatsDto {
    fn from(s: RemoteStats) -> Self {
        Self {
            total_size: s.total_size,
            requests: s.requests,
            bytes_downloaded: s.bytes_downloaded,
            cache_hits: s.cache_hits,
        }
    }
}

#[derive(Deserialize)]
struct OpenRemoteRequest {
    url: String,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    http_user: Option<String>,
    #[serde(default)]
    http_pass: Option<String>,
    #[serde(default)]
    http_token: Option<String>,
    #[serde(default)]
    proxy: Option<String>,
    #[serde(default)]
    reuse_session_auth: bool,
}

#[derive(Serialize)]
struct ExternalLocaleDto {
    code: String,
    name: Option<String>,
    source: &'static str,
    strings: std::collections::BTreeMap<String, String>,
}

#[derive(Serialize)]
struct ArchivePayload {
    kind: &'static str, // "mizar" | "legacy"
    path: String,
    name: String,
    tier: String,
    tier_code: &'static str,
    tier_ext: String,
    encryption: String,
    encryption_mode: &'static str,
    is_encrypted: bool,
    is_remote: bool,
    remote_stats: Option<RemoteStatsDto>,
    volume_count: usize,
    mounted_drive: Option<String>,
    is_multi_scope: bool,
    access_label: Option<String>,
    access_is_master: bool,
    access_scopes: Vec<String>,
    has_index: bool,
    archive_size: u64,
    raw_total: u64,
    chunk_count: usize,
    active_version: usize,
    total_snapshots: usize,
    viewing_latest: bool,
    files: Vec<FileEntryDto>,
}

#[derive(Serialize)]
struct ArchiveInfoDto {
    kind: &'static str,
    path: String,
    name: String,
    tier: String,
    tier_code: &'static str,
    encryption: String,
    encryption_mode: &'static str,
    is_remote: bool,
    remote_stats: Option<RemoteStatsDto>,
    volume_count: usize,
    mounted_drive: Option<String>,
    is_multi_scope: bool,
    access_label: Option<String>,
    access_is_master: bool,
    access_scopes: Vec<String>,
    has_index: bool,
    file_count: usize,
    chunk_count: usize,
    raw_total: u64,
    archive_size: u64,
    total_snapshots: usize,
    active_version: usize,
}

#[derive(Clone, Serialize)]
struct ProgressPayload {
    title: String,
    phase: String,
    fraction: f32,
    done_bytes: u64,
    total_bytes: u64,
    detail: String,
    elapsed_ms: u64,
}

#[derive(Clone, Serialize)]
struct DragDropPayload {
    kind: &'static str,
    paths: Vec<String>,
}

#[derive(Deserialize)]
struct ScopeKeyReq {
    label: String,
    password: String,
    scopes: Vec<String>,
}

#[derive(Serialize)]
struct ScopeCandidateDto {
    path: String,
    is_dir: bool,
}

#[derive(Serialize)]
struct PickedScopeResult {
    scopes: Vec<ScopeCandidateDto>,
    ignored_outside: usize,
}

#[derive(Deserialize)]
struct PackRequest {
    inputs: Vec<String>,
    output_path: String,
    tier: String,
    enable_encrypt: bool,
    stealth_mode: bool,
    #[serde(default)]
    multi_scope: bool,
    #[serde(default)]
    scope_keys: Vec<ScopeKeyReq>,
    kdf_high: bool,
    password: String,
    build_index: bool,
    #[serde(default)]
    split_size: Option<String>,
}

#[derive(Serialize)]
struct SplitResultDto {
    part_paths: Vec<String>,
    total_bytes: u64,
    part_size: u64,
    elapsed_ms: u64,
}

#[derive(Serialize)]
struct MergeResultDto {
    output_path: String,
    parts_merged: usize,
    total_bytes: u64,
    elapsed_ms: u64,
}

#[derive(Serialize)]
struct KeySlotSummaryDto {
    slot_id: u16,
    label: String,
    is_master: bool,
    scopes: Vec<String>,
}

#[derive(Serialize)]
struct CompartmentOverviewDto {
    domain_id: u32,
    file_count: usize,
    top_prefixes: Vec<String>,
    display_scopes: Vec<String>,
}

#[derive(Serialize)]
struct KeyRingOverviewDto {
    slots: Vec<KeySlotSummaryDto>,
    compartments: Vec<CompartmentOverviewDto>,
}

#[derive(Serialize)]
struct RekeyResultDto {
    zero_data_rewrite: bool,
    slot_count: usize,
    elapsed_ms: u64,
}

#[derive(Serialize)]
struct MultiArchiveHitDto {
    archive_path: String,
    archive_name: String,
    path: String,
    line_number: usize,
    line_text: String,
    file_kind: &'static str,
    is_native_doc: bool,
}

#[derive(Serialize)]
struct MultiSearchReportDto {
    query: String,
    archives_discovered: usize,
    archives_searched: usize,
    archives_matched: usize,
    archives_skipped_locked: usize,
    candidate_chunks: usize,
    total_chunks: usize,
    elapsed_ms: u64,
    hits: Vec<MultiArchiveHitDto>,
}

#[derive(Serialize)]
struct MountInfoDto {
    drive_letter: String,
    drive_root: String,
    file_count: usize,
    archive_label: String,
}

#[derive(Serialize)]
struct PackResultDto {
    output_path: String,
    files_packed: usize,
    raw_bytes: u64,
    archive_bytes: u64,
    deduplicated_refs: usize,
    elapsed_ms: u64,
}

#[derive(Deserialize)]
struct ExtractRequest {
    dest_dir: Option<String>,
    selected_paths: Vec<String>,
    quick_archive: Option<String>,
    quick_to_subfolder: Option<bool>,
    password: Option<String>,
}

#[derive(Serialize)]
struct ExtractResultDto {
    dest_dir: String,
    files_extracted: usize,
    bytes_extracted: u64,
    elapsed_ms: u64,
}

#[derive(Serialize)]
struct AppendResultDto {
    archive_path: String,
    new_version: usize,
    files_added: usize,
    files_modified: usize,
    files_unchanged: usize,
    bytes_appended: u64,
    elapsed_ms: u64,
}

#[derive(Serialize)]
struct RemoveResultDto {
    archive_path: String,
    new_version: usize,
    files_removed: usize,
    files_remaining: usize,
    elapsed_ms: u64,
}

#[derive(Serialize)]
struct CompactResultDto {
    old_archive_bytes: u64,
    new_archive_bytes: u64,
    bytes_reclaimed: u64,
    chunks_kept_raw: usize,
    chunks_repacked: usize,
    chunks_dropped: usize,
    elapsed_ms: u64,
    archive: ArchivePayload,
}

#[derive(Serialize)]
struct SnapshotDto {
    version: usize,
    file_count: usize,
    raw_bytes: u64,
    chunk_count: usize,
}

#[derive(Serialize)]
struct SnapshotListDto {
    snapshots: Vec<SnapshotDto>,
    active_version: usize,
}

#[derive(Serialize)]
struct DiffEntryDto {
    kind: &'static str,
    path: String,
    old_size: Option<u64>,
    new_size: Option<u64>,
}

#[derive(Serialize)]
struct VerifyResultDto {
    chunks_checked: usize,
    files_checked: usize,
    tier: String,
    tier_code: &'static str,
    encryption: String,
    encryption_mode: &'static str,
    elapsed_ms: u64,
}

#[derive(Serialize)]
struct SearchHitDto {
    path: String,
    line_number: usize,
    line_text: String,
    file_kind: &'static str,
    is_native_doc: bool,
}

#[derive(Serialize)]
struct SearchReportDto {
    query: String,
    used_index: bool,
    candidate_chunks: usize,
    total_chunks: usize,
    elapsed_us: u64,
    hits: Vec<SearchHitDto>,
}

#[derive(Serialize)]
struct TextPreviewDto {
    path: String,
    lines: Vec<String>,
    total_size: u64,
    truncated: bool,
    highlight_line: Option<usize>,
}

#[derive(Serialize)]
struct ImagePreviewDto {
    path: String,
    data_uri: String,
    width: u32,
    height: u32,
    file_bytes: usize,
}

fn classify_file_kind(path: &str, is_text: bool) -> &'static str {
    if let Some(kind) = detect_rich_doc(path) {
        return match kind {
            RichDocKind::WordDocx => "word",
            RichDocKind::ExcelXlsx => "excel",
            RichDocKind::PowerPointPptx => "ppt",
            RichDocKind::Pdf => "pdf",
        };
    }
    if is_native_office_or_pdf(path) {
        let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
        return match ext.as_str() {
            "doc" | "wps" | "rtf" | "odt" => "word",
            "xls" | "et" | "ods" => "excel",
            "ppt" | "dps" | "odp" => "ppt",
            _ => "doc",
        };
    }
    if is_image_file(path) {
        return "image";
    }
    if is_text {
        "text"
    } else {
        "binary"
    }
}

fn file_type_label(path: &str, is_text: bool) -> &'static str {
    if let Some(kind) = detect_rich_doc(path) {
        return kind.display_name();
    }
    if is_native_office_or_pdf(path) {
        let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
        return match ext.as_str() {
            "doc" | "wps" | "rtf" | "odt" => "Word 文档",
            "xls" | "et" | "ods" => "Excel 表格",
            "ppt" | "dps" | "odp" => "PPT 演示",
            _ => "办公文档",
        };
    }
    if is_image_file(path) {
        return "图片";
    }
    if is_text {
        "文本"
    } else {
        "二进制"
    }
}

fn tier_code_str(tier: Tier) -> &'static str {
    match tier {
        Tier::Fast => "fast",
        Tier::Balanced => "balanced",
        Tier::Extreme => "extreme",
    }
}

fn legacy_tier_code(fmt: LegacyFormat) -> &'static str {
    match fmt {
        LegacyFormat::Zip => "zip",
        LegacyFormat::SevenZ => "7z",
        LegacyFormat::Tar => "tar",
        LegacyFormat::TarGz => "tar.gz",
    }
}

fn encryption_mode_code(mode: EncryptionMode) -> &'static str {
    match mode {
        EncryptionMode::None => "none",
        EncryptionMode::ContentOnly => "content",
        EncryptionMode::FullStealth => "stealth",
        EncryptionMode::MultiScope => "multi",
    }
}

fn encryption_display(mode: EncryptionMode) -> String {
    match mode {
        EncryptionMode::None => "未加密".to_string(),
        EncryptionMode::ContentOnly => "内容加密".to_string(),
        EncryptionMode::FullStealth => "隐身加密".to_string(),
        EncryptionMode::MultiScope => "多密码分权限".to_string(),
    }
}

fn build_mizar_payload(
    path: &Path,
    arc: &MizarArchive,
    active_version: usize,
    total_snapshots: usize,
    viewing_latest: bool,
) -> ArchivePayload {
    let display_path = path.to_string_lossy().into_owned();
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("archive")
        .to_string();
    build_mizar_payload_named(
        display_path,
        name,
        arc,
        active_version,
        total_snapshots,
        viewing_latest,
    )
}

fn build_mizar_payload_named(
    display_path: String,
    name: String,
    arc: &MizarArchive,
    active_version: usize,
    total_snapshots: usize,
    viewing_latest: bool,
) -> ArchivePayload {
    let h = arc.header();
    let scope_info = arc.access_scope();
    let remote_stats = arc.remote_stats().map(RemoteStatsDto::from);
    let is_remote = remote_stats.is_some();
    let files: Vec<FileEntryDto> = arc
        .files()
        .iter()
        .map(|f| FileEntryDto {
            path: f.path.clone(),
            size: f.size,
            is_text: f.is_text,
            file_kind: classify_file_kind(&f.path, f.is_text),
            type_label: file_type_label(&f.path, f.is_text),
        })
        .collect();
    let raw_total: u64 = files.iter().map(|f| f.size).sum();

    ArchivePayload {
        kind: "mizar",
        path: display_path,
        name,
        tier: h.tier.display_name().to_string(),
        tier_code: tier_code_str(h.tier),
        tier_ext: format!(".{}", h.tier.extension()),
        encryption: encryption_display(h.encryption_mode),
        encryption_mode: encryption_mode_code(h.encryption_mode),
        is_encrypted: h.encryption_mode.is_encrypted(),
        is_remote,
        remote_stats,
        volume_count: arc.volume_count(),
        mounted_drive: None,
        is_multi_scope: h.encryption_mode.is_multi_scope(),
        access_label: scope_info.map(|s| s.label.clone()),
        access_is_master: scope_info.map(|s| s.is_master).unwrap_or(false),
        access_scopes: scope_info.map(|s| s.scopes.clone()).unwrap_or_default(),
        has_index: h.has_search_index(),
        archive_size: arc.archive_size(),
        raw_total,
        chunk_count: arc.chunk_count(),
        active_version,
        total_snapshots,
        viewing_latest,
        files,
    }
}

fn remote_display_name(url: &str) -> String {
    let without_query = url.split('?').next().unwrap_or(url);
    let seg = without_query
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or("remote.mzb");
    let decoded = percent_decode_str(seg);
    if decoded.is_empty() {
        "remote.mzb".to_string()
    } else {
        decoded
    }
}

fn percent_decode_str(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let h = (bytes[i + 1] as char).to_digit(16);
            let l = (bytes[i + 2] as char).to_digit(16);
            if let (Some(hv), Some(lv)) = (h, l) {
                out.push(((hv << 4) | lv) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn build_legacy_payload(view: &LegacyArchiveView) -> ArchivePayload {
    let name = view
        .path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("archive")
        .to_string();
    let files: Vec<FileEntryDto> = view
        .entries
        .iter()
        .map(|e| FileEntryDto {
            path: e.path.clone(),
            size: e.size,
            is_text: e.is_text,
            file_kind: classify_file_kind(&e.path, e.is_text),
            type_label: file_type_label(&e.path, e.is_text),
        })
        .collect();
    let raw_total: u64 = files.iter().map(|f| f.size).sum();
    let archive_size = std::fs::metadata(&view.path).map(|m| m.len()).unwrap_or(0);

    ArchivePayload {
        kind: "legacy",
        path: view.path.to_string_lossy().into_owned(),
        name,
        tier: format!("传统 {}", view.format.display_name()),
        tier_code: legacy_tier_code(view.format),
        tier_ext: view.format.display_name().to_string(),
        encryption: if view.password.is_some() {
            "已解锁".to_string()
        } else {
            "传统格式".to_string()
        },
        encryption_mode: if view.password.is_some() {
            "legacy_unlocked"
        } else {
            "legacy"
        },
        is_encrypted: view.password.is_some(),
        is_remote: false,
        remote_stats: None,
        volume_count: 1,
        mounted_drive: None,
        is_multi_scope: false,
        access_label: None,
        access_is_master: false,
        access_scopes: Vec::new(),
        has_index: false,
        archive_size,
        raw_total,
        chunk_count: 0,
        active_version: 1,
        total_snapshots: 1,
        viewing_latest: true,
        files,
    }
}

fn emit_progress_factory(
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

#[tauri::command]
fn get_init_state(state: State<'_, AppState>) -> InitResponse {
    let startup = state
        .startup
        .lock()
        .map(|mut g| std::mem::replace(&mut *g, StartupPayload::None))
        .unwrap_or(StartupPayload::None);
    InitResponse {
        startup,
        preview_pane_enabled: is_preview_pane_registered(),
        version: env!("CARGO_PKG_VERSION"),
    }
}

const DOCS_BASE_URL: &str = "https://lukenccode.github.io/Mizar";

fn build_docs_url(subpath: Option<&str>) -> Result<String, String> {
    let raw = subpath.unwrap_or("").trim();
    if raw.is_empty() {
        return Ok(format!("{DOCS_BASE_URL}/"));
    }
    if raw.contains("://")
        || raw.contains("..")
        || raw.contains('\\')
        || raw.starts_with("//")
        || !raw.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.' | '#' | '%')
        })
    {
        return Err("无效的文档路径".to_string());
    }
    let clean = raw.trim_start_matches('/');
    if clean.is_empty() {
        Ok(format!("{DOCS_BASE_URL}/"))
    } else {
        Ok(format!("{DOCS_BASE_URL}/{clean}"))
    }
}

#[tauri::command]
fn open_docs_url(subpath: Option<String>) -> Result<String, CmdError> {
    let url = build_docs_url(subpath.as_deref()).map_err(CmdError::plain)?;
    open_with_os_default(Path::new(&url)).map_err(CmdError::plain)?;
    Ok(url)
}

#[tauri::command]
fn set_window_theme(window: Window, dark: bool) -> Result<(), CmdError> {
    let theme = if dark { Theme::Dark } else { Theme::Light };
    window
        .set_theme(Some(theme))
        .map_err(|e| CmdError::plain(e.to_string()))
}

#[tauri::command]
fn set_window_title(window: Window, title: String) -> Result<(), CmdError> {
    window
        .set_title(&title)
        .map_err(|e| CmdError::plain(e.to_string()))
}

fn user_locales_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("APPDATA").map(|p| PathBuf::from(p).join("Mizar").join("locales"))
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
            .map(|p| p.join("mizar").join("locales"))
    }
}

fn scan_locale_dir(
    dir: &Path,
    source: &'static str,
    out: &mut std::collections::BTreeMap<String, ExternalLocaleDto>,
) {
    const MAX_LOCALE_FILE_BYTES: u64 = 512 * 1024;
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if !p.is_file() {
            continue;
        }
        let is_json = p
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("json"))
            .unwrap_or(false);
        if !is_json {
            continue;
        }
        let Some(stem) = p.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if stem.eq_ignore_ascii_case("index")
            || stem.is_empty()
            || stem.len() > 24
            || !stem
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            continue;
        }
        let Ok(meta) = ent.metadata() else {
            continue;
        };
        if meta.len() == 0 || meta.len() > MAX_LOCALE_FILE_BYTES {
            continue;
        }
        let Ok(raw) = std::fs::read_to_string(&p) else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
            continue;
        };
        let Some(obj) = val.as_object() else {
            continue;
        };
        let mut strings = std::collections::BTreeMap::new();
        let mut custom_name: Option<String> = None;
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                if k == "_language_name" {
                    if !s.trim().is_empty() {
                        custom_name = Some(s.trim().to_string());
                    }
                } else {
                    strings.insert(k.clone(), s.to_string());
                }
            }
        }
        if strings.is_empty() {
            continue;
        }
        let code = stem.replace('_', "-");
        out.insert(
            code.clone(),
            ExternalLocaleDto {
                code,
                name: custom_name,
                source,
                strings,
            },
        );
    }
}

#[tauri::command]
fn list_external_locales() -> Vec<ExternalLocaleDto> {
    let mut map = std::collections::BTreeMap::new();
    // 1. Portable installation directory: <exe_dir>/locales/*.json
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            scan_locale_dir(&dir.join("locales"), "portable", &mut map);
        }
    }
    // 2. Per-user override directory: %APPDATA%/Mizar/locales/*.json (highest priority)
    if let Some(user_dir) = user_locales_dir() {
        scan_locale_dir(&user_dir, "user", &mut map);
    }
    map.into_values().collect()
}

#[tauri::command]
fn open_locales_dir() -> Result<String, CmdError> {
    let Some(dir) = user_locales_dir() else {
        return Err(CmdError::plain("Unable to locate user config directory"));
    };
    std::fs::create_dir_all(&dir).map_err(|e| CmdError::plain(e.to_string()))?;
    let readme = dir.join("README.txt");
    if !readme.exists() {
        let _ = std::fs::write(
            &readme,
            "Mizar Custom Locales Directory\r\n\
             ==============================\r\n\
             Drop any BCP 47 JSON translation file here (e.g., de.json, fr.json, ko.json, zh-CN.json)\r\n\
             to preview or override UI translations live without recompiling.\r\n\
             \r\n\
             Format: flat UTF-8 JSON object mapping keys from ui/locales/en.json to translated strings.\r\n\
             Optional display name key: \"_language_name\": \"Deutsch\"\r\n\
             \r\n\
             After editing, click \"Reload translations\" in Mizar's language menu.\r\n",
        );
    }
    open_with_os_default(&dir).map_err(CmdError::plain)?;
    Ok(dir.to_string_lossy().into_owned())
}

#[tauri::command]
fn toggle_preview_pane() -> Result<ToggleShellResponse, CmdError> {
    #[cfg(windows)]
    {
        use mizar_preview::register::win::{register_current_user, unregister_current_user};
        if is_preview_pane_registered() {
            unregister_current_user().map_err(CmdError::plain)?;
            Ok(ToggleShellResponse {
                enabled: false,
                message: "已关闭 Windows 资源管理器预览窗格与右键菜单集成".to_string(),
            })
        } else {
            let exe = std::env::current_exe().unwrap_or_default();
            let dir = exe.parent().unwrap_or_else(|| Path::new("."));
            let dll = dir.join("mizar_preview.dll");
            register_current_user(&dll, Some(&exe)).map_err(CmdError::plain)?;
            Ok(ToggleShellResponse {
                enabled: true,
                message: "已开启系统集成（资源管理器右侧预览窗格 + 右键菜单 + 三挡文件图标）"
                    .to_string(),
            })
        }
    }
    #[cfg(not(windows))]
    {
        Err(CmdError::plain("系统预览窗格集成仅支持 Windows"))
    }
}

#[tauri::command]
async fn pick_open_archive() -> Option<String> {
    tauri::async_runtime::spawn_blocking(|| {
        rfd::FileDialog::new()
            .set_title("打开压缩包")
            .add_filter(
                "所有支持的压缩包 (*.mzf, *.mzb, *.mzx, *.001, *.zip, *.7z, *.tar.gz)",
                &["mzf", "mzb", "mzx", "001", "zip", "7z", "tar", "gz", "tgz"],
            )
            .add_filter(
                "Mizar 压缩包与分卷 (*.mzf, *.mzb, *.mzx, *.001)",
                &["mzf", "mzb", "mzx", "001"],
            )
            .add_filter("传统压缩包 (*.zip, *.7z, *.tar.gz)", &["zip", "7z", "tar", "gz", "tgz"])
            .add_filter("所有文件", &["*"])
            .pick_file()
            .map(|p| p.to_string_lossy().into_owned())
    })
    .await
    .ok()
    .flatten()
}

#[tauri::command]
async fn pick_pack_files() -> Vec<String> {
    tauri::async_runtime::spawn_blocking(|| {
        rfd::FileDialog::new()
            .set_title("选择要添加的文件")
            .pick_files()
            .unwrap_or_default()
            .into_iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect()
    })
    .await
    .unwrap_or_default()
}

#[tauri::command]
async fn pick_pack_folder() -> Option<String> {
    tauri::async_runtime::spawn_blocking(|| {
        rfd::FileDialog::new()
            .set_title("选择要添加的文件夹")
            .pick_folder()
            .map(|p| p.to_string_lossy().into_owned())
    })
    .await
    .ok()
    .flatten()
}

#[tauri::command]
async fn pick_save_archive(tier: String, suggested: Option<String>) -> Option<String> {
    let parsed_tier = tier.parse::<Tier>().unwrap_or(Tier::Balanced);
    let ext = parsed_tier.extension().to_string();
    tauri::async_runtime::spawn_blocking(move || {
        let mut dlg = rfd::FileDialog::new()
            .set_title("选择输出压缩包路径")
            .add_filter("Mizar 压缩包", &[ext.as_str()]);
        if let Some(ref s) = suggested {
            let p = Path::new(s);
            if let Some(dir) = p.parent() {
                if dir.exists() {
                    dlg = dlg.set_directory(dir);
                }
            }
            if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                dlg = dlg.set_file_name(name);
            }
        }
        dlg.save_file()
            .map(|p| parsed_tier.resolve_output_path(&p).to_string_lossy().into_owned())
    })
    .await
    .ok()
    .flatten()
}

#[tauri::command]
async fn pick_extract_dir() -> Option<String> {
    tauri::async_runtime::spawn_blocking(|| {
        rfd::FileDialog::new()
            .set_title("选择解压目标文件夹")
            .pick_folder()
            .map(|p| p.to_string_lossy().into_owned())
    })
    .await
    .ok()
    .flatten()
}

#[tauri::command]
fn default_pack_output(first_input: String, tier: String) -> String {
    let p = Path::new(&first_input);
    let parsed_tier = tier.parse::<Tier>().unwrap_or(Tier::Balanced);
    let ext = parsed_tier.extension();
    let stem = if p.is_dir() { p.file_name() } else { p.file_stem() }
        .and_then(|s| s.to_str())
        .unwrap_or("archive");
    let parent = p.parent().unwrap_or_else(|| Path::new("."));
    parent.join(format!("{stem}.{ext}")).to_string_lossy().into_owned()
}

#[tauri::command]
fn sync_output_tier_ext(current_output: String, tier: String) -> String {
    let trimmed = current_output.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let parsed_tier = tier.parse::<Tier>().unwrap_or(Tier::Balanced);
    let p = PathBuf::from(trimmed);
    let new_ext = parsed_tier.extension();
    let replaced = match p.extension().and_then(|e| e.to_str()) {
        Some(e) if matches!(e.to_ascii_lowercase().as_str(), "mzf" | "mzb" | "mzx") => {
            p.with_extension(new_ext)
        }
        _ => parsed_tier.resolve_output_path(&p),
    };
    replaced.to_string_lossy().into_owned()
}

#[tauri::command]
fn is_supported_archive_path(path: String) -> bool {
    let p = Path::new(&path);
    p.is_file() && (is_mizar_file(p) || detect_legacy_format(p).is_some())
}

#[tauri::command]
fn preview_pack_scope_candidates(inputs: Vec<String>) -> Vec<ScopeCandidateDto> {
    use std::collections::BTreeMap;
    let mut map: BTreeMap<String, bool> = BTreeMap::new();
    let paths: Vec<PathBuf> = inputs
        .into_iter()
        .map(|s| PathBuf::from(s.trim()))
        .filter(|p| p.exists())
        .collect();

    if paths.len() == 1 {
        let p = &paths[0];
        if p.is_dir() {
            if let Ok(rd) = std::fs::read_dir(p) {
                for ent in rd.flatten() {
                    if let Some(name) = ent.file_name().to_str() {
                        if !name.is_empty() {
                            let is_dir = ent.file_type().map(|t| t.is_dir()).unwrap_or(false);
                            map.insert(name.to_string(), is_dir);
                        }
                    }
                }
            }
        } else if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
            map.insert(name.to_string(), false);
        }
    } else {
        for p in &paths {
            if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                if !name.is_empty() {
                    map.insert(name.to_string(), p.is_dir());
                }
            }
        }
    }

    let mut out: Vec<ScopeCandidateDto> = map
        .into_iter()
        .map(|(path, is_dir)| ScopeCandidateDto { path, is_dir })
        .collect();
    out.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.path.cmp(&b.path)));
    out.truncate(60);
    out
}

fn rel_path_to_slash(rel: &Path) -> Option<String> {
    let mut parts = Vec::new();
    for comp in rel.components() {
        if let std::path::Component::Normal(os) = comp {
            let s = os.to_str()?;
            if !s.is_empty() {
                parts.push(s);
            }
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

#[tauri::command]
async fn pick_scope_targets(
    inputs: Vec<String>,
    pick_folders: bool,
) -> Result<PickedScopeResult, CmdError> {
    let input_paths: Vec<PathBuf> = inputs
        .into_iter()
        .map(|s| PathBuf::from(s.trim()))
        .filter(|p| p.exists())
        .collect();
    if input_paths.is_empty() {
        return Err(CmdError::plain(
            "请先在上方添加至少一个待压缩的文件夹或文件，再通过资源管理器选择授权范围",
        ));
    }

    let initial_dir: Option<PathBuf> = if input_paths.len() == 1 {
        let p = &input_paths[0];
        if p.is_dir() {
            Some(p.clone())
        } else {
            p.parent().map(Path::to_path_buf)
        }
    } else {
        input_paths
            .first()
            .and_then(|p| p.parent().map(Path::to_path_buf))
    };

    let picked = tauri::async_runtime::spawn_blocking(move || {
        let mut dlg = rfd::FileDialog::new();
        if let Some(ref dir) = initial_dir {
            if dir.is_dir() {
                dlg = dlg.set_directory(dir);
            }
        }
        if pick_folders {
            dlg.set_title("选择授权给该钥匙的文件夹（可按 Ctrl 多选）")
                .pick_folders()
        } else {
            dlg.set_title("选择授权给该钥匙的文件（可按 Ctrl 多选）")
                .pick_files()
        }
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?;

    let Some(picked_list) = picked else {
        return Ok(PickedScopeResult {
            scopes: Vec::new(),
            ignored_outside: 0,
        });
    };

    let canon_inputs: Vec<(PathBuf, PathBuf)> = input_paths
        .iter()
        .map(|p| {
            let c = std::fs::canonicalize(p).unwrap_or_else(|_| p.clone());
            (p.clone(), c)
        })
        .collect();

    let mut seen = std::collections::BTreeSet::new();
    let mut scopes = Vec::new();
    let mut ignored_outside = 0usize;

    for p in picked_list {
        let c_p = std::fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
        let is_dir = p.is_dir();
        let mut matched = false;

        if canon_inputs.len() == 1 {
            let (orig_inp, c_inp) = &canon_inputs[0];
            if orig_inp.is_dir() {
                if c_p == *c_inp {
                    // User picked the root input directory itself: expand to its direct entries
                    if let Ok(rd) = std::fs::read_dir(orig_inp) {
                        for ent in rd.flatten() {
                            if let Some(name) = ent.file_name().to_str() {
                                if !name.is_empty() && seen.insert(name.to_string()) {
                                    let ent_dir = ent.file_type().map(|t| t.is_dir()).unwrap_or(false);
                                    scopes.push(ScopeCandidateDto {
                                        path: name.to_string(),
                                        is_dir: ent_dir,
                                    });
                                }
                            }
                        }
                    }
                    matched = true;
                } else if let Ok(rel) = c_p.strip_prefix(c_inp) {
                    if let Some(rel_str) = rel_path_to_slash(rel) {
                        if seen.insert(rel_str.clone()) {
                            scopes.push(ScopeCandidateDto {
                                path: rel_str,
                                is_dir,
                            });
                        }
                        matched = true;
                    }
                }
            } else if c_p == *c_inp {
                if let Some(name) = orig_inp.file_name().and_then(|n| n.to_str()) {
                    if seen.insert(name.to_string()) {
                        scopes.push(ScopeCandidateDto {
                            path: name.to_string(),
                            is_dir: false,
                        });
                    }
                    matched = true;
                }
            }
        } else {
            for (orig_inp, c_inp) in &canon_inputs {
                let Some(base_name) = orig_inp.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if orig_inp.is_dir() {
                    if c_p == *c_inp {
                        if seen.insert(base_name.to_string()) {
                            scopes.push(ScopeCandidateDto {
                                path: base_name.to_string(),
                                is_dir: true,
                            });
                        }
                        matched = true;
                        break;
                    } else if let Ok(rel) = c_p.strip_prefix(c_inp) {
                        if let Some(rel_str) = rel_path_to_slash(rel) {
                            let full = format!("{base_name}/{rel_str}");
                            if seen.insert(full.clone()) {
                                scopes.push(ScopeCandidateDto {
                                    path: full,
                                    is_dir,
                                });
                            }
                            matched = true;
                            break;
                        }
                    }
                } else if c_p == *c_inp {
                    if seen.insert(base_name.to_string()) {
                        scopes.push(ScopeCandidateDto {
                            path: base_name.to_string(),
                            is_dir: false,
                        });
                    }
                    matched = true;
                    break;
                }
            }
        }

        if !matched {
            ignored_outside += 1;
        }
    }

    Ok(PickedScopeResult {
        scopes,
        ignored_outside,
    })
}

#[tauri::command]
async fn open_archive(
    window: Window,
    state: State<'_, AppState>,
    path: String,
    password: Option<String>,
) -> Result<ArchivePayload, CmdError> {
    let path_buf = PathBuf::from(path.trim());
    let pw_zero = password
        .filter(|s| !s.is_empty())
        .map(Zeroizing::new);

    if !is_mizar_file(&path_buf) {
        if let Some(fmt) = detect_legacy_format(&path_buf) {
            let p_clone = path_buf.clone();
            let pw_clone = pw_zero.clone();
            let entries = tauri::async_runtime::spawn_blocking(move || {
                list_legacy(&p_clone, pw_clone.as_deref().map(|s| s.as_str()))
            })
            .await
            .map_err(|e| CmdError::plain(e.to_string()))?
            .map_err(CmdError::from_mizar)?;

            let view = LegacyArchiveView {
                path: path_buf.clone(),
                format: fmt,
                entries,
                password: pw_zero,
            };
            let payload = build_legacy_payload(&view);
            let title = format!("{} [{}] — Mizar", payload.name, fmt.display_name());
            let _ = window.set_title(&title);

            let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
            guard.unmount_if_active();
            guard.archive = None;
            guard.latest_archive = None;
            guard.archive_password = None;
            guard.archive_path = Some(path_buf);
            guard.remote_url = None;
            guard.remote_opts = None;
            guard.active_version = 1;
            guard.total_snapshots = 1;
            guard.legacy = Some(view);
            return Ok(payload);
        }
    }

    let p_clone = path_buf.clone();
    let pw_clone = pw_zero.clone();
    let (arc, snap_cnt) = tauri::async_runtime::spawn_blocking(move || {
        let arc = MizarArchive::open(&p_clone, pw_clone.as_deref().map(|s| s.as_str()))?;
        let snaps = arc.list_snapshots().map(|s| s.len()).unwrap_or(1);
        Ok::<_, MizarError>((Arc::new(arc), snaps))
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
    .map_err(CmdError::from_mizar)?;

    let payload = build_mizar_payload(&path_buf, &arc, snap_cnt, snap_cnt, true);
    let win_title = match payload.access_label.as_deref() {
        Some(lbl) => format!("{} [{}] — Mizar", payload.name, lbl),
        None => format!("{} — Mizar", payload.name),
    };
    let _ = window.set_title(&win_title);

    let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
    guard.unmount_if_active();
    guard.latest_archive = Some(arc.clone());
    guard.archive = Some(arc);
    guard.legacy = None;
    guard.archive_path = Some(path_buf);
    guard.remote_url = None;
    guard.remote_opts = None;
    guard.archive_password = pw_zero;
    guard.active_version = snap_cnt;
    guard.total_snapshots = snap_cnt;
    Ok(payload)
}

#[tauri::command]
async fn open_remote_archive(
    window: Window,
    state: State<'_, AppState>,
    req: OpenRemoteRequest,
) -> Result<ArchivePayload, CmdError> {
    let url_trimmed = req.url.trim().to_string();
    if !is_http_url(&url_trimmed) {
        return Err(CmdError::plain(
            "请输入有效的 http:// 或 https:// 压缩包直链 URL",
        ));
    }
    let pw_zero = req.password.filter(|s| !s.is_empty()).map(Zeroizing::new);

    let remote_opts = if req.reuse_session_auth {
        let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        if guard.remote_url.as_deref() == Some(url_trimmed.as_str()) {
            guard.remote_opts.clone().unwrap_or_default()
        } else {
            RemoteOptions::default()
        }
    } else {
        RemoteOptions {
            auth: RemoteAuth {
                username: req.http_user.filter(|s| !s.trim().is_empty()),
                password: req.http_pass.filter(|s| !s.is_empty()).map(Zeroizing::new),
                bearer_token: req
                    .http_token
                    .filter(|s| !s.trim().is_empty())
                    .map(Zeroizing::new),
                extra_headers: Vec::new(),
            },
            proxy: req.proxy.filter(|s| !s.trim().is_empty()),
            ..Default::default()
        }
    };

    // Remember remote URL + credentials before probing so if the archive requests a password
    // (FullStealth / MultiScope), unlocking reuses the same NAS/WebDAV credentials smoothly!
    {
        let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        guard.remote_url = Some(url_trimmed.clone());
        guard.remote_opts = Some(remote_opts.clone());
    }

    let u_clone = url_trimmed.clone();
    let pw_clone = pw_zero.clone();
    let opts_clone = remote_opts.clone();
    let (arc, snap_cnt) = tauri::async_runtime::spawn_blocking(move || {
        let arc = MizarArchive::open_url(
            &u_clone,
            pw_clone.as_deref().map(|s| s.as_str()),
            &opts_clone,
        )?;
        let snaps = arc.list_snapshots().map(|s| s.len()).unwrap_or(1);
        Ok::<_, MizarError>((Arc::new(arc), snaps))
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
    .map_err(CmdError::from_mizar)?;

    let name = remote_display_name(&url_trimmed);
    let payload = build_mizar_payload_named(
        url_trimmed.clone(),
        name,
        &arc,
        snap_cnt,
        snap_cnt,
        true,
    );
    let win_title = match payload.access_label.as_deref() {
        Some(lbl) => format!("{} [HTTP · {}] — Mizar", payload.name, lbl),
        None => format!("{} [HTTP] — Mizar", payload.name),
    };
    let _ = window.set_title(&win_title);

    let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
    guard.unmount_if_active();
    guard.latest_archive = Some(arc.clone());
    guard.archive = Some(arc);
    guard.legacy = None;
    guard.archive_path = None;
    guard.remote_url = Some(url_trimmed);
    guard.remote_opts = Some(remote_opts);
    guard.archive_password = pw_zero;
    guard.active_version = snap_cnt;
    guard.total_snapshots = snap_cnt;
    Ok(payload)
}

#[tauri::command]
fn get_remote_stats(state: State<'_, AppState>) -> Option<RemoteStatsDto> {
    let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .archive
        .as_ref()
        .and_then(|arc| arc.remote_stats())
        .map(RemoteStatsDto::from)
}

#[tauri::command]
async fn reload_archive(state: State<'_, AppState>) -> Result<ArchivePayload, CmdError> {
    let (path_buf, pw_zero) = {
        let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        let Some(p) = guard.archive_path.clone() else {
            return Err(CmdError::plain("当前尚未打开压缩包"));
        };
        (p, guard.archive_password.clone())
    };

    let p_clone = path_buf.clone();
    let pw_clone = pw_zero.clone();
    let (arc, snap_cnt) = tauri::async_runtime::spawn_blocking(move || {
        let arc = MizarArchive::open(&p_clone, pw_clone.as_deref().map(|s| s.as_str()))?;
        let snaps = arc.list_snapshots().map(|s| s.len()).unwrap_or(1);
        Ok::<_, MizarError>((Arc::new(arc), snaps))
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
    .map_err(CmdError::from_mizar)?;

    let payload = build_mizar_payload(&path_buf, &arc, snap_cnt, snap_cnt, true);
    let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
    guard.latest_archive = Some(arc.clone());
    guard.archive = Some(arc);
    guard.active_version = snap_cnt;
    guard.total_snapshots = snap_cnt;
    Ok(payload)
}

#[tauri::command]
fn get_archive_info(state: State<'_, AppState>) -> Result<ArchiveInfoDto, CmdError> {
    let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(ref arc) = guard.archive {
        let (path_str, name) = if let Some(ref url) = guard.remote_url {
            (url.clone(), remote_display_name(url))
        } else {
            let path = guard.archive_path.as_deref().unwrap_or(Path::new(""));
            let n = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("archive")
                .to_string();
            (path.to_string_lossy().into_owned(), n)
        };
        let h = arc.header();
        let scope_info = arc.access_scope();
        let remote_stats = arc.remote_stats().map(RemoteStatsDto::from);
        let raw_total: u64 = arc.files().iter().map(|f| f.size).sum();
        Ok(ArchiveInfoDto {
            kind: "mizar",
            path: path_str,
            name,
            tier: h.tier.display_name().to_string(),
            tier_code: tier_code_str(h.tier),
            encryption: encryption_display(h.encryption_mode),
            encryption_mode: encryption_mode_code(h.encryption_mode),
            is_remote: remote_stats.is_some(),
            remote_stats,
            volume_count: arc.volume_count(),
            mounted_drive: guard.mounted.as_ref().map(|m| m.info().drive_root.clone()),
            is_multi_scope: h.encryption_mode.is_multi_scope(),
            access_label: scope_info.map(|s| s.label.clone()),
            access_is_master: scope_info.map(|s| s.is_master).unwrap_or(false),
            access_scopes: scope_info.map(|s| s.scopes.clone()).unwrap_or_default(),
            has_index: h.has_search_index(),
            file_count: arc.files().len(),
            chunk_count: arc.chunk_count(),
            raw_total,
            archive_size: arc.archive_size(),
            total_snapshots: guard.total_snapshots,
            active_version: guard.active_version,
        })
    } else if let Some(ref leg) = guard.legacy {
        let name = leg
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("archive")
            .to_string();
        let raw_total: u64 = leg.entries.iter().map(|e| e.size).sum();
        let archive_size = std::fs::metadata(&leg.path).map(|m| m.len()).unwrap_or(0);
        Ok(ArchiveInfoDto {
            kind: "legacy",
            path: leg.path.to_string_lossy().into_owned(),
            name,
            tier: format!("传统 {}", leg.format.display_name()),
            tier_code: legacy_tier_code(leg.format),
            encryption: if leg.password.is_some() {
                "已解锁".to_string()
            } else {
                "传统格式".to_string()
            },
            encryption_mode: if leg.password.is_some() {
                "legacy_unlocked"
            } else {
                "legacy"
            },
            is_remote: false,
            remote_stats: None,
            volume_count: 1,
            mounted_drive: None,
            is_multi_scope: false,
            access_label: None,
            access_is_master: false,
            access_scopes: Vec::new(),
            has_index: false,
            file_count: leg.entries.len(),
            chunk_count: 0,
            raw_total,
            archive_size,
            total_snapshots: 1,
            active_version: 1,
        })
    } else {
        Err(CmdError::plain("当前尚未打开任何压缩包"))
    }
}

#[tauri::command]
async fn pack_archive(app: AppHandle, req: PackRequest) -> Result<PackResultDto, CmdError> {
    if req.inputs.is_empty() {
        return Err(CmdError::plain("请先添加至少一个文件或文件夹"));
    }
    if req.output_path.trim().is_empty() {
        return Err(CmdError::plain("请指定输出压缩包路径"));
    }
    let tier = req.tier.parse::<Tier>().unwrap_or(Tier::Balanced);
    let encryption = if req.enable_encrypt {
        if req.password.is_empty() {
            return Err(CmdError::plain(if req.multi_scope {
                "启用多密码分权限时，管理员主密码不能为空"
            } else {
                "启用加密时密码不能为空"
            }));
        }
        if req.multi_scope {
            EncryptionMode::MultiScope
        } else if req.stealth_mode {
            EncryptionMode::FullStealth
        } else {
            EncryptionMode::ContentOnly
        }
    } else {
        EncryptionMode::None
    };

    let scope_keys: Vec<ScopeKeySpec> = if encryption.is_multi_scope() {
        req.scope_keys
            .into_iter()
            .map(|sk| ScopeKeySpec {
                label: sk.label,
                password: Zeroizing::new(sk.password),
                scopes: sk.scopes,
            })
            .collect()
    } else {
        Vec::new()
    };

    let inputs: Vec<PathBuf> = req.inputs.into_iter().map(PathBuf::from).collect();
    let output = PathBuf::from(req.output_path.trim());
    let opts = PackOptions {
        tier,
        encryption,
        password: if encryption.is_encrypted() {
            Some(Zeroizing::new(req.password))
        } else {
            None
        },
        scope_keys,
        kdf_preset: if req.kdf_high {
            KdfPreset::High
        } else {
            KdfPreset::Standard
        },
        build_index: req.build_index,
        ..Default::default()
    };

    let split_bytes = match req.split_size.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(spec) => Some(parse_volume_size(spec).map_err(CmdError::from_mizar)?),
        None => None,
    };

    let title = format!("压缩 — {}", tier.display_name());
    let on_prog = emit_progress_factory(app.clone(), title, Instant::now());

    let stats = tauri::async_runtime::spawn_blocking(move || {
        pack_paths_with_progress(&inputs, &output, &opts, Some(&on_prog))
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
    .map_err(CmdError::from_mizar)?;

    let final_output = if let Some(part_sz) = split_bytes {
        let src_arc = stats.output_path.clone();
        let sp_prog = emit_progress_factory(app, "切分分卷".to_string(), Instant::now());
        let sp = tauri::async_runtime::spawn_blocking(move || {
            split_archive_volumes_with_progress(&src_arc, part_sz, true, Some(&sp_prog))
        })
        .await
        .map_err(|e| CmdError::plain(e.to_string()))?
        .map_err(CmdError::from_mizar)?;
        sp.part_paths
            .first()
            .cloned()
            .unwrap_or(stats.output_path)
    } else {
        stats.output_path
    };

    Ok(PackResultDto {
        output_path: final_output.to_string_lossy().into_owned(),
        files_packed: stats.file_count,
        raw_bytes: stats.raw_bytes,
        archive_bytes: stats.archive_bytes,
        deduplicated_refs: stats.deduplicated_refs,
        elapsed_ms: stats.elapsed_ms as u64,
    })
}

#[tauri::command]
async fn quick_pack(
    app: AppHandle,
    tier: String,
    target: String,
) -> Result<PackResultDto, CmdError> {
    let parsed_tier = tier.parse::<Tier>().unwrap_or(Tier::Balanced);
    let target_pb = PathBuf::from(target.trim());
    let parent = target_pb.parent().unwrap_or_else(|| Path::new("."));
    let stem = if target_pb.is_dir() {
        target_pb.file_name()
    } else {
        target_pb.file_stem().or_else(|| target_pb.file_name())
    }
    .and_then(|s| s.to_str())
    .unwrap_or("archive");
    let desired = parent.join(format!("{stem}.{}", parsed_tier.extension()));
    let output = unique_output_path(&desired);

    let opts = PackOptions {
        tier: parsed_tier,
        encryption: EncryptionMode::None,
        password: None,
        build_index: true,
        ..Default::default()
    };
    let title = format!("压缩 — {}", parsed_tier.display_name());
    let on_prog = emit_progress_factory(app, title, Instant::now());

    let stats = tauri::async_runtime::spawn_blocking(move || {
        pack_paths_with_progress(&[target_pb], &output, &opts, Some(&on_prog))
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
    .map_err(CmdError::from_mizar)?;

    Ok(PackResultDto {
        output_path: stats.output_path.to_string_lossy().into_owned(),
        files_packed: stats.file_count,
        raw_bytes: stats.raw_bytes,
        archive_bytes: stats.archive_bytes,
        deduplicated_refs: stats.deduplicated_refs,
        elapsed_ms: stats.elapsed_ms as u64,
    })
}

#[tauri::command]
async fn quick_pack_legacy(
    app: AppHandle,
    format: String,
    target: String,
) -> Result<PackResultDto, CmdError> {
    let fmt = LegacyFormat::parse(&format)
        .ok_or_else(|| CmdError::plain(format!("不支持的传统压缩包格式：{format}")))?;
    let target_pb = PathBuf::from(target.trim());
    let parent = target_pb.parent().unwrap_or_else(|| Path::new("."));
    let stem = if target_pb.is_dir() {
        target_pb.file_name()
    } else {
        target_pb.file_stem().or_else(|| target_pb.file_name())
    }
    .and_then(|s| s.to_str())
    .unwrap_or("archive");
    let desired = parent.join(format!("{stem}.{}", fmt.extension()));
    let output = unique_output_path(&desired);

    let title = format!("压缩 — {}", fmt.display_name());
    let on_prog = emit_progress_factory(app, title, Instant::now());

    let stats = tauri::async_runtime::spawn_blocking(move || {
        pack_legacy_with_progress(&[target_pb], &output, fmt, Some(&on_prog))
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
    .map_err(CmdError::from_mizar)?;

    Ok(PackResultDto {
        output_path: stats.output_path.to_string_lossy().into_owned(),
        files_packed: stats.file_count,
        raw_bytes: stats.raw_bytes,
        archive_bytes: stats.archive_bytes,
        deduplicated_refs: 0,
        elapsed_ms: stats.elapsed_ms as u64,
    })
}

#[tauri::command]
async fn convert_legacy(
    app: AppHandle,
    state: State<'_, AppState>,
    tier: String,
    input_path: Option<String>,
) -> Result<PackResultDto, CmdError> {
    let parsed_tier = tier.parse::<Tier>().unwrap_or(Tier::Balanced);
    let (src_path, legacy_pw) = if let Some(p) = input_path {
        (PathBuf::from(p), None)
    } else {
        let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        let Some(ref leg) = guard.legacy else {
            return Err(CmdError::plain("当前未打开传统格式压缩包"));
        };
        (leg.path.clone(), leg.password.clone())
    };

    let stem = strip_archive_stem(&src_path);
    let parent = src_path.parent().unwrap_or_else(|| Path::new("."));
    let desired = parent.join(format!("{stem}.{}", parsed_tier.extension()));
    let out_path = unique_output_path(&desired);
    let opts = PackOptions {
        tier: parsed_tier,
        encryption: EncryptionMode::None,
        password: None,
        build_index: true,
        ..Default::default()
    };

    let title = format!("转换为 {}", parsed_tier.display_name());
    let on_prog = emit_progress_factory(app, title, Instant::now());

    let stats = tauri::async_runtime::spawn_blocking(move || {
        convert_legacy_to_mizar_with_progress(
            &src_path,
            &out_path,
            legacy_pw.as_deref().map(|s| s.as_str()),
            &opts,
            Some(&on_prog),
        )
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
    .map_err(CmdError::from_mizar)?;

    Ok(PackResultDto {
        output_path: stats.output_path.to_string_lossy().into_owned(),
        files_packed: stats.file_count,
        raw_bytes: stats.raw_bytes,
        archive_bytes: stats.archive_bytes,
        deduplicated_refs: stats.deduplicated_refs,
        elapsed_ms: stats.elapsed_ms as u64,
    })
}

#[tauri::command]
async fn extract_archive(
    app: AppHandle,
    state: State<'_, AppState>,
    req: ExtractRequest,
) -> Result<ExtractResultDto, CmdError> {
    // Mode 1: Quick extract launched from Explorer context menu
    if let Some(qpath) = req.quick_archive {
        let arc_pb = PathBuf::from(qpath);
        let to_sub = req.quick_to_subfolder.unwrap_or(true);
        let parent = arc_pb.parent().unwrap_or_else(|| Path::new(".")).to_path_buf();
        let dest = if to_sub {
            unique_output_path(&parent.join(strip_archive_stem(&arc_pb)))
        } else {
            parent
        };
        let pw_zero = req.password.filter(|s| !s.is_empty()).map(Zeroizing::new);
        let title = if to_sub {
            "解压到文件夹".to_string()
        } else {
            "解压到当前位置".to_string()
        };
        let on_prog = emit_progress_factory(app, title, Instant::now());

        let (stats, final_dest) = tauri::async_runtime::spawn_blocking(move || {
            let opts = ExtractOptions::default();
            if is_mizar_file(&arc_pb) {
                let arc = MizarArchive::open(&arc_pb, pw_zero.as_deref().map(|s| s.as_str()))?;
                let st = arc.extract_all_with_progress(&dest, &opts, Some(&on_prog))?;
                Ok::<_, MizarError>((st, dest))
            } else {
                let st = extract_legacy_with_progress(
                    &arc_pb,
                    &dest,
                    &opts,
                    pw_zero.as_deref().map(|s| s.as_str()),
                    Some(&on_prog),
                )?;
                Ok((st, dest))
            }
        })
        .await
        .map_err(|e| CmdError::plain(e.to_string()))?
        .map_err(CmdError::from_mizar)?;

        return Ok(ExtractResultDto {
            dest_dir: final_dest.to_string_lossy().into_owned(),
            files_extracted: stats.files_extracted,
            bytes_extracted: stats.bytes_extracted,
            elapsed_ms: stats.elapsed_ms as u64,
        });
    }

    // Mode 2: Interactive extract of currently open archive
    let dest_dir = match req.dest_dir {
        Some(d) if !d.trim().is_empty() => PathBuf::from(d),
        _ => {
            let picked = pick_extract_dir().await;
            let Some(d) = picked else {
                return Err(CmdError {
                    code: "CANCELLED",
                    message: "已取消解压".to_string(),
                });
            };
            PathBuf::from(d)
        }
    };

    let (arc_opt, leg_opt) = {
        let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        (guard.archive.clone(), guard.legacy.clone())
    };

    if let Some(leg) = leg_opt {
        let title = format!("解压 {}", leg.format.display_name());
        let on_prog = emit_progress_factory(app, title, Instant::now());
        let dest_clone = dest_dir.clone();
        let stats = tauri::async_runtime::spawn_blocking(move || {
            extract_legacy_with_progress(
                &leg.path,
                &dest_clone,
                &ExtractOptions::default(),
                leg.password.as_deref().map(|s| s.as_str()),
                Some(&on_prog),
            )
        })
        .await
        .map_err(|e| CmdError::plain(e.to_string()))?
        .map_err(CmdError::from_mizar)?;

        return Ok(ExtractResultDto {
            dest_dir: dest_dir.to_string_lossy().into_owned(),
            files_extracted: stats.files_extracted,
            bytes_extracted: stats.bytes_extracted,
            elapsed_ms: stats.elapsed_ms as u64,
        });
    }

    let Some(arc) = arc_opt else {
        return Err(CmdError::plain("请先打开一个压缩包"));
    };

    let selected = req.selected_paths;
    let title = if !selected.is_empty() {
        format!("提取 {} 项", selected.len())
    } else {
        "解压全部文件".to_string()
    };
    let on_prog = emit_progress_factory(app, title, Instant::now());
    let dest_clone = dest_dir.clone();

    let stats = tauri::async_runtime::spawn_blocking(move || {
        let opts = ExtractOptions::default();
        if selected.is_empty() {
            arc.extract_all_with_progress(&dest_clone, &opts, Some(&on_prog))
        } else {
            arc.extract_selected_with_progress(&selected, &dest_clone, &opts, Some(&on_prog))
        }
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
    .map_err(CmdError::from_mizar)?;

    Ok(ExtractResultDto {
        dest_dir: dest_dir.to_string_lossy().into_owned(),
        files_extracted: stats.files_extracted,
        bytes_extracted: stats.bytes_extracted,
        elapsed_ms: stats.elapsed_ms as u64,
    })
}

#[tauri::command]
async fn extract_single_file(
    state: State<'_, AppState>,
    archive_path: String,
) -> Result<String, CmdError> {
    let default_name = Path::new(&archive_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("extracted.bin")
        .to_string();

    let save_to = tauri::async_runtime::spawn_blocking(move || {
        rfd::FileDialog::new()
            .set_title("提取文件")
            .set_file_name(&default_name)
            .save_file()
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?;

    let Some(save_to) = save_to else {
        return Err(CmdError {
            code: "CANCELLED",
            message: "已取消保存".to_string(),
        });
    };

    let (arc_opt, leg_opt) = {
        let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        (guard.archive.clone(), guard.legacy.clone())
    };

    let out_path = save_to.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let data = if let Some(leg) = leg_opt {
            read_legacy_file(
                &leg.path,
                &archive_path,
                leg.password.as_deref().map(|s| s.as_str()),
            )?
        } else if let Some(arc) = arc_opt {
            arc.read_file(&archive_path)?
        } else {
            return Err(MizarError::InvalidInput("当前未打开压缩包".to_string()));
        };
        std::fs::write(&out_path, data)?;
        Ok::<_, MizarError>(())
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
    .map_err(CmdError::from_mizar)?;

    Ok(save_to.to_string_lossy().into_owned())
}

#[tauri::command]
async fn append_files(
    app: AppHandle,
    state: State<'_, AppState>,
    inputs: Vec<String>,
) -> Result<AppendResultDto, CmdError> {
    if inputs.is_empty() {
        return Err(CmdError::plain("未选择任何待追加的文件或文件夹"));
    }
    let (arc_path, pw) = {
        let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        if guard.remote_url.is_some() {
            return Err(CmdError::plain("网络直读压缩包为只读视图，不支持尾部增量追加"));
        }
        let Some(ref p) = guard.archive_path else {
            return Err(CmdError::plain("请先打开 Mizar 压缩包"));
        };
        if guard.archive.is_none() {
            return Err(CmdError::plain("仅 Mizar 格式支持零重压增量追加"));
        }
        if is_split_volume_path(p) {
            return Err(CmdError::plain("分卷压缩包暂不支持原地增量追加，请先合并为单包"));
        }
        (p.clone(), guard.archive_password.clone())
    };

    let file_paths: Vec<PathBuf> = inputs.into_iter().map(PathBuf::from).collect();
    let on_prog = emit_progress_factory(app, "添加文件".to_string(), Instant::now());

    let stats = tauri::async_runtime::spawn_blocking(move || {
        append_paths_with_progress(
            &arc_path,
            &file_paths,
            pw.as_deref().map(|s| s.as_str()),
            Some(&on_prog),
        )
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
    .map_err(CmdError::from_mizar)?;

    Ok(AppendResultDto {
        archive_path: stats.archive_path.to_string_lossy().into_owned(),
        new_version: stats.new_version,
        files_added: stats.files_added,
        files_modified: stats.files_modified,
        files_unchanged: stats.files_unchanged,
        bytes_appended: stats.bytes_appended,
        elapsed_ms: stats.elapsed_ms as u64,
    })
}

#[tauri::command]
async fn remove_selected(
    app: AppHandle,
    state: State<'_, AppState>,
    targets: Vec<String>,
) -> Result<RemoveResultDto, CmdError> {
    if targets.is_empty() {
        return Err(CmdError::plain("请先勾选要移除的文件或文件夹"));
    }
    let (arc_path, pw) = {
        let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        if guard.remote_url.is_some() {
            return Err(CmdError::plain("网络直读压缩包为只读视图，不支持增量移除"));
        }
        let Some(ref p) = guard.archive_path else {
            return Err(CmdError::plain("请先打开 Mizar 压缩包"));
        };
        if guard.archive.is_none() {
            return Err(CmdError::plain("仅 Mizar 格式支持增量移除"));
        }
        if is_split_volume_path(p) {
            return Err(CmdError::plain("分卷压缩包暂不支持原地增量移除，请先合并为单包"));
        }
        (p.clone(), guard.archive_password.clone())
    };

    let on_prog = emit_progress_factory(app, "移除条目".to_string(), Instant::now());

    let stats = tauri::async_runtime::spawn_blocking(move || {
        remove_paths_with_progress(
            &arc_path,
            &targets,
            pw.as_deref().map(|s| s.as_str()),
            Some(&on_prog),
        )
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
    .map_err(CmdError::from_mizar)?;

    Ok(RemoveResultDto {
        archive_path: stats.archive_path.to_string_lossy().into_owned(),
        new_version: stats.new_version,
        files_removed: stats.files_removed,
        files_remaining: stats.files_remaining,
        elapsed_ms: stats.elapsed_ms as u64,
    })
}

#[tauri::command]
fn list_snapshots(state: State<'_, AppState>) -> Result<SnapshotListDto, CmdError> {
    let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
    let Some(ref arc) = guard.latest_archive else {
        return Err(CmdError::plain("当前未打开 Mizar 压缩包"));
    };
    let snaps = arc
        .list_snapshots()
        .map_err(CmdError::from_mizar)?
        .into_iter()
        .map(|s| SnapshotDto {
            version: s.version,
            file_count: s.file_count,
            raw_bytes: s.raw_bytes,
            chunk_count: s.chunk_count,
        })
        .collect();
    Ok(SnapshotListDto {
        snapshots: snaps,
        active_version: guard.active_version,
    })
}

#[tauri::command]
fn diff_snapshots(
    state: State<'_, AppState>,
    from_ver: usize,
    to_ver: usize,
) -> Result<Vec<DiffEntryDto>, CmdError> {
    let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
    let Some(ref arc) = guard.latest_archive else {
        return Err(CmdError::plain("当前未打开 Mizar 压缩包"));
    };
    let diffs = arc
        .diff_snapshots(from_ver, to_ver)
        .map_err(CmdError::from_mizar)?
        .into_iter()
        .map(|d| DiffEntryDto {
            kind: match d.kind {
                DiffKind::Added => "added",
                DiffKind::Modified => "modified",
                DiffKind::Removed => "removed",
            },
            path: d.path,
            old_size: d.old_size,
            new_size: d.new_size,
        })
        .collect();
    Ok(diffs)
}

#[tauri::command]
fn switch_snapshot(
    state: State<'_, AppState>,
    version: usize,
) -> Result<ArchivePayload, CmdError> {
    let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
    let Some(latest) = guard.latest_archive.clone() else {
        return Err(CmdError::plain("当前未打开 Mizar 压缩包"));
    };
    let (display_path, display_name) = if let Some(ref url) = guard.remote_url {
        (url.clone(), remote_display_name(url))
    } else {
        let p = guard
            .archive_path
            .clone()
            .unwrap_or_else(|| PathBuf::from("archive.mzb"));
        let n = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("archive")
            .to_string();
        (p.to_string_lossy().into_owned(), n)
    };
    let total = guard.total_snapshots;
    guard.unmount_if_active();

    if version >= total {
        guard.archive = Some(latest.clone());
        guard.active_version = total;
        Ok(build_mizar_payload_named(
            display_path,
            display_name,
            &latest,
            total,
            total,
            true,
        ))
    } else {
        let hist = Arc::new(latest.open_snapshot(version).map_err(CmdError::from_mizar)?);
        guard.archive = Some(hist.clone());
        guard.active_version = version;
        Ok(build_mizar_payload_named(
            display_path,
            display_name,
            &hist,
            version,
            total,
            false,
        ))
    }
}

#[tauri::command]
async fn compact_archive(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<CompactResultDto, CmdError> {
    // Release open file handles before atomic replacement on Windows!
    let (arc_path, pw) = {
        let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        if guard.remote_url.is_some() {
            return Err(CmdError::plain("网络直读压缩包为只读视图，不支持整理瘦身"));
        }
        let Some(p) = guard.archive_path.clone() else {
            return Err(CmdError::plain("当前未打开 Mizar 压缩包"));
        };
        if is_split_volume_path(&p) {
            return Err(CmdError::plain("分卷压缩包请先合并为单包后再整理瘦身"));
        }
        guard.unmount_if_active();
        guard.archive = None;
        guard.latest_archive = None;
        (p, guard.archive_password.clone())
    };

    let p_clone = arc_path.clone();
    let pw_clone = pw.clone();
    let on_prog = emit_progress_factory(app, "整理压缩包".to_string(), Instant::now());

    let compact_res = tauri::async_runtime::spawn_blocking(move || {
        compact_archive_with_progress(&p_clone, pw_clone.as_deref().map(|s| s.as_str()), Some(&on_prog))
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?;

    // Reopen archive whether compact succeeded or failed
    let p_reopen = arc_path.clone();
    let pw_reopen = pw.clone();
    let reopened = tauri::async_runtime::spawn_blocking(move || {
        let arc = MizarArchive::open(&p_reopen, pw_reopen.as_deref().map(|s| s.as_str()))?;
        let snaps = arc.list_snapshots().map(|s| s.len()).unwrap_or(1);
        Ok::<_, MizarError>((Arc::new(arc), snaps))
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?;

    if let Ok((ref arc, snaps)) = reopened {
        let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        guard.latest_archive = Some(arc.clone());
        guard.archive = Some(arc.clone());
        guard.active_version = snaps;
        guard.total_snapshots = snaps;
    }

    let stats = compact_res.map_err(CmdError::from_mizar)?;
    let (arc, snaps) = reopened.map_err(CmdError::from_mizar)?;
    let payload = build_mizar_payload(&arc_path, &arc, snaps, snaps, true);

    Ok(CompactResultDto {
        old_archive_bytes: stats.old_archive_bytes,
        new_archive_bytes: stats.new_archive_bytes,
        bytes_reclaimed: stats.bytes_reclaimed,
        chunks_kept_raw: stats.chunks_kept_raw,
        chunks_repacked: stats.chunks_repacked,
        chunks_dropped: stats.chunks_dropped,
        elapsed_ms: stats.elapsed_ms as u64,
        archive: payload,
    })
}

#[tauri::command]
async fn verify_archive(state: State<'_, AppState>) -> Result<VerifyResultDto, CmdError> {
    let arc = {
        let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        guard.archive.clone()
    };
    let Some(arc) = arc else {
        return Err(CmdError::plain("请先打开 Mizar 压缩包"));
    };
    let report = tauri::async_runtime::spawn_blocking(move || arc.verify())
        .await
        .map_err(|e| CmdError::plain(e.to_string()))?
        .map_err(CmdError::from_mizar)?;

    Ok(VerifyResultDto {
        chunks_checked: report.chunks_checked,
        files_checked: report.files_checked,
        tier: report.tier.display_name().to_string(),
        tier_code: tier_code_str(report.tier),
        encryption: encryption_display(report.encryption),
        encryption_mode: encryption_mode_code(report.encryption),
        elapsed_ms: report.elapsed_ms as u64,
    })
}

#[tauri::command]
async fn search_archive(
    state: State<'_, AppState>,
    query: String,
    regex: bool,
    case_insensitive: bool,
) -> Result<SearchReportDto, CmdError> {
    let arc = {
        let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        guard.archive.clone()
    };
    let Some(arc) = arc else {
        return Err(CmdError::plain("仅 Mizar 压缩包支持免解压全文检索"));
    };
    let q_clone = query.clone();
    let report = tauri::async_runtime::spawn_blocking(move || {
        let opts = SearchOptions {
            regex,
            case_insensitive,
            max_matches: Some(2000),
        };
        arc.search(&q_clone, &opts)
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
    .map_err(CmdError::from_mizar)?;

    let hits = report
        .hits
        .into_iter()
        .map(|h| SearchHitDto {
            file_kind: classify_file_kind(&h.path, true),
            is_native_doc: is_native_office_or_pdf(&h.path),
            path: h.path,
            line_number: h.line_number,
            line_text: h.line_text,
        })
        .collect();

    Ok(SearchReportDto {
        query,
        used_index: report.used_index,
        candidate_chunks: report.candidate_chunks,
        total_chunks: report.total_chunks,
        elapsed_us: report.elapsed_us as u64,
        hits,
    })
}

#[tauri::command]
async fn preview_text(
    state: State<'_, AppState>,
    archive_path: String,
    highlight_line: Option<usize>,
) -> Result<TextPreviewDto, CmdError> {
    const PREVIEW_MAX_BYTES: usize = 512 * 1024;
    let (arc_opt, leg_opt) = {
        let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        (guard.archive.clone(), guard.legacy.clone())
    };
    let ap = archive_path.clone();
    let (bytes, total_size) = tauri::async_runtime::spawn_blocking(move || {
        if let Some(leg) = leg_opt {
            read_legacy_file_prefix(
                &leg.path,
                &ap,
                leg.password.as_deref().map(|s| s.as_str()),
                PREVIEW_MAX_BYTES,
            )
        } else if let Some(arc) = arc_opt {
            arc.read_file_prefix(&ap, PREVIEW_MAX_BYTES)
        } else {
            Err(MizarError::InvalidInput("当前未打开压缩包".to_string()))
        }
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
    .map_err(CmdError::from_mizar)?;

    let truncated = total_size > bytes.len() as u64;
    let text = String::from_utf8_lossy(&bytes);
    let lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();

    Ok(TextPreviewDto {
        path: archive_path,
        lines,
        total_size,
        truncated,
        highlight_line,
    })
}

#[tauri::command]
async fn preview_image(
    state: State<'_, AppState>,
    archive_path: String,
) -> Result<ImagePreviewDto, CmdError> {
    const MAX_IMG_BYTES: usize = 32 * 1024 * 1024;
    let (arc_opt, leg_opt) = {
        let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        (guard.archive.clone(), guard.legacy.clone())
    };
    let ap = archive_path.clone();
    tauri::async_runtime::spawn_blocking(move || {
        // Pre-flight size check BEFORE decompressing/reading the image into RAM!
        if let Some(ref leg) = leg_opt {
            if let Some(ent) = leg.entries.iter().find(|e| e.path == ap) {
                if ent.size > MAX_IMG_BYTES as u64 {
                    return Err(CmdError::plain(
                        "图片超过 32 MiB 内存无痕看图上限，请双击调用本机看图软件或单独提取",
                    ));
                }
            }
        } else if let Some(ref arc) = arc_opt {
            if let Some(ent) = arc.files().iter().find(|e| e.path == ap) {
                if ent.size > MAX_IMG_BYTES as u64 {
                    return Err(CmdError::plain(
                        "图片超过 32 MiB 内存无痕看图上限，请双击调用本机看图软件或单独提取",
                    ));
                }
            }
        }

        let bytes = if let Some(leg) = leg_opt {
            read_legacy_file(&leg.path, &ap, leg.password.as_deref().map(|s| s.as_str()))
                .map_err(CmdError::from_mizar)?
        } else if let Some(arc) = arc_opt {
            arc.read_file(&ap).map_err(CmdError::from_mizar)?
        } else {
            return Err(CmdError::plain("当前未打开压缩包"));
        };
        if bytes.len() > MAX_IMG_BYTES {
            return Err(CmdError::plain(
                "图片超过 32 MiB 内存无痕看图上限，请双击调用本机看图软件或单独提取",
            ));
        }
        // Header-only format & dimension verification (immune to multi-GB PNG/GIF pixel bombs!)
        let reader = image::ImageReader::new(std::io::Cursor::new(&bytes))
            .with_guessed_format()
            .map_err(|e| CmdError::plain(format!("图片格式识别失败：{e}")))?;
        let guessed_fmt = reader
            .format()
            .ok_or_else(|| CmdError::plain("不支持的图片格式或文件已损坏"))?;
        let (w, h) = reader
            .into_dimensions()
            .map_err(|e| CmdError::plain(format!("图片头解析失败：{e}")))?;
        if w == 0 || h == 0 || (w as u64).saturating_mul(h as u64) > 64_000_000 {
            return Err(CmdError {
                code: "ZIP_BOMB",
                message: format!("abnormal image dimensions ({w}x{h}) blocked as potential pixel bomb"),
            });
        }

        let mime = match guessed_fmt {
            image::ImageFormat::Png => "image/png",
            image::ImageFormat::Jpeg => "image/jpeg",
            image::ImageFormat::WebP => "image/webp",
            image::ImageFormat::Gif => "image/gif",
            image::ImageFormat::Bmp => "image/bmp",
            image::ImageFormat::Ico => "image/x-icon",
            _ => "image/png",
        };
        let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
        Ok(ImagePreviewDto {
            path: ap,
            data_uri: format!("data:{mime};base64,{b64}"),
            width: w,
            height: h,
            file_bytes: bytes.len(),
        })
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
}

fn is_safe_native_open_ext(archive_path: &str) -> bool {
    let ext = Path::new(archive_path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        ext.as_str(),
        // Safe non-macro Office / WPS / OpenDocument & PDF documents
        "doc" | "docx" | "rtf" | "odt" | "wps"
            | "xls" | "xlsx" | "ods" | "et" | "csv"
            | "ppt" | "pptx" | "odp" | "dps"
            | "pdf" | "epub" | "djvu"
            // Raster images (excludes .svg which can execute scripts in browsers)
            | "png" | "jpg" | "jpeg" | "webp" | "gif" | "bmp" | "ico" | "tif" | "tiff"
            | "heic" | "heif" | "avif" | "psd" | "cr2" | "nef" | "arw"
            // Media
            | "mp3" | "wav" | "flac" | "aac" | "ogg" | "m4a" | "opus"
            | "mp4" | "mkv" | "mov" | "avi" | "webm" | "m4v"
            // Plain text / docs / config (excludes .html/.htm/.js/.vbs/.ps1/.bat/.cmd/.hta/.reg/.inf)
            | "txt" | "md" | "markdown" | "log" | "json" | "xml" | "yaml" | "yml" | "toml"
            | "ini" | "cfg" | "conf" | "sql" | "css" | "rs" | "c" | "h" | "cpp" | "hpp"
            | "go" | "java" | "ts" | "tsx" | "jsx"
    )
}

fn is_windows_reserved_stem(stem: &str) -> bool {
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL"
            | "COM1" | "COM2" | "COM3" | "COM4" | "COM5" | "COM6" | "COM7" | "COM8" | "COM9"
            | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9"
    )
}

#[cfg(windows)]
fn apply_mark_of_the_web(path: &Path) {
    // Tag ephemeral preview files with ZoneId=3 (Internet) so Office Protected View & SmartScreen engage!
    let mut ads = path.as_os_str().to_os_string();
    ads.push(":Zone.Identifier");
    let _ = std::fs::write(PathBuf::from(ads), "[ZoneTransfer]\r\nZoneId=3\r\n");
}

#[cfg(not(windows))]
fn apply_mark_of_the_web(_path: &Path) {}

#[tauri::command]
async fn open_native(
    state: State<'_, AppState>,
    archive_path: String,
) -> Result<String, CmdError> {
    const MAX_NATIVE_OPEN_BYTES: u64 = 256 * 1024 * 1024;
    if !is_safe_native_open_ext(&archive_path) {
        return Err(CmdError {
            code: "SECURITY_BLOCK",
            message: format!("direct launch of '{archive_path}' is blocked (executable, script, macro document, or unverified type); extract manually first"),
        });
    }
    let (arc_opt, leg_opt, sandbox_root, seq) = {
        let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        guard.ephemeral_seq = guard.ephemeral_seq.wrapping_add(1);
        (
            guard.archive.clone(),
            guard.legacy.clone(),
            guard.ephemeral_root.clone(),
            guard.ephemeral_seq,
        )
    };

    let ap = archive_path.clone();
    let temp_file = tauri::async_runtime::spawn_blocking(move || {
        // Pre-flight size check before allocating RAM for ephemeral native launch
        if let Some(ref leg) = leg_opt {
            if let Some(ent) = leg.entries.iter().find(|e| e.path == ap) {
                if ent.size > MAX_NATIVE_OPEN_BYTES {
                    return Err(CmdError::plain(
                        "该文件超过 256 MiB 临时直开上限，请先提取到本地目录后再打开",
                    ));
                }
            }
        } else if let Some(ref arc) = arc_opt {
            if let Some(ent) = arc.files().iter().find(|e| e.path == ap) {
                if ent.size > MAX_NATIVE_OPEN_BYTES {
                    return Err(CmdError::plain(
                        "该文件超过 256 MiB 临时直开上限，请先提取到本地目录后再打开",
                    ));
                }
            }
        }

        let bytes = if let Some(leg) = leg_opt {
            read_legacy_file(&leg.path, &ap, leg.password.as_deref().map(|s| s.as_str()))
                .map_err(CmdError::from_mizar)?
        } else if let Some(arc) = arc_opt {
            arc.read_file(&ap).map_err(CmdError::from_mizar)?
        } else {
            return Err(CmdError::plain("当前未打开压缩包"));
        };
        if (bytes.len() as u64) > MAX_NATIVE_OPEN_BYTES {
            return Err(CmdError::plain(
                "该文件超过 256 MiB 临时直开上限，请先提取到本地目录后再打开",
            ));
        }
        write_and_launch_ephemeral(&sandbox_root, seq, &ap, &bytes).map_err(CmdError::plain)
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))??;

    if let Ok(mut guard) = state.session.lock() {
        guard.ephemeral_files.push(temp_file);
    }
    Ok(archive_path)
}

fn write_and_launch_ephemeral(
    sandbox_root: &Path,
    seq: u64,
    archive_path: &str,
    bytes: &[u8],
) -> Result<PathBuf, String> {
    let raw_name = archive_path.rsplit('/').next().unwrap_or("preview_file");
    let safe_name: String = raw_name
        .chars()
        .map(|c| {
            if matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') || c.is_control() {
                '_'
            } else {
                c
            }
        })
        .collect();
    let safe_name = safe_name.trim().trim_matches('.').to_string();
    let final_name = if safe_name.is_empty() {
        format!("file_{seq}.bin")
    } else {
        let stem = safe_name.split('.').next().unwrap_or(&safe_name);
        if is_windows_reserved_stem(stem) {
            format!("_{safe_name}")
        } else {
            safe_name
        }
    };
    let slot_dir = sandbox_root.join(format!("{seq}"));
    std::fs::create_dir_all(&slot_dir).map_err(|e| format!("创建临时沙箱目录失败：{e}"))?;
    let temp_file = slot_dir.join(final_name);
    std::fs::write(&temp_file, bytes).map_err(|e| format!("写入临时查看文件失败：{e}"))?;
    apply_mark_of_the_web(&temp_file);
    open_with_os_default(&temp_file)?;
    Ok(temp_file)
}

#[cfg(windows)]
fn open_with_os_default(path: &Path) -> Result<(), String> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "ole32")]
    extern "system" {
        fn CoInitializeEx(pv_reserved: *mut c_void, dw_co_init: u32) -> i32;
        fn CoUninitialize();
    }
    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteW(
            hwnd: isize,
            lp_operation: *const u16,
            lp_file: *const u16,
            lp_parameters: *const u16,
            lp_directory: *const u16,
            n_show_cmd: i32,
        ) -> isize;
    }
    const COINIT_APARTMENTTHREADED: u32 = 0x2;
    const COINIT_DISABLE_OLE1DDE: u32 = 0x4;

    let com_hr = unsafe {
        CoInitializeEx(
            std::ptr::null_mut(),
            COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE,
        )
    };
    let should_uninit = com_hr == 0 || com_hr == 1;

    let op: Vec<u16> = "open\0".encode_utf16().collect();
    let file_w: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let rc = unsafe {
        ShellExecuteW(
            0,
            op.as_ptr(),
            file_w.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
        )
    };
    if should_uninit {
        unsafe { CoUninitialize() };
    }
    if rc > 32 {
        Ok(())
    } else {
        Err(format!("系统未找到该文件类型的默认关联软件（错误码 {rc}）"))
    }
}

#[cfg(not(windows))]
fn open_with_os_default(path: &Path) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    let cmd = "open";
    #[cfg(not(target_os = "macos"))]
    let cmd = "xdg-open";
    std::process::Command::new(cmd)
        .arg(path)
        .spawn()
        .map_err(|e| format!("调用本机默认程序失败：{e}"))?;
    Ok(())
}

#[cfg(windows)]
fn is_process_alive(pid: u32) -> bool {
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> isize;
        fn GetExitCodeProcess(process: isize, exit_code: *mut u32) -> i32;
        fn CloseHandle(handle: isize) -> i32;
    }
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const STILL_ACTIVE: u32 = 259;
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h == 0 {
            return false;
        }
        let mut code: u32 = 0;
        let ok = GetExitCodeProcess(h, &mut code) != 0;
        let _ = CloseHandle(h);
        ok && code == STILL_ACTIVE
    }
}

#[cfg(not(windows))]
fn is_process_alive(_pid: u32) -> bool {
    false
}

fn sweep_stale_ephemeral_roots() {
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
            if pid != my_pid && !is_process_alive(pid) {
                let _ = std::fs::remove_dir_all(ent.path());
            }
        }
    }
}

#[cfg(windows)]
fn schedule_delete_on_reboot(path: &Path) {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    extern "system" {
        fn MoveFileExW(
            lp_existing_file_name: *const u16,
            lp_new_file_name: *const u16,
            dw_flags: u32,
        ) -> i32;
    }
    const MOVEFILE_DELAY_UNTIL_REBOOT: u32 = 0x4;
    let file_w: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let _ = MoveFileExW(file_w.as_ptr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT);
    }
}

#[cfg(not(windows))]
fn schedule_delete_on_reboot(_path: &Path) {}

fn is_preview_pane_registered() -> bool {
    #[cfg(windows)]
    {
        mizar_preview::register::win::registered_dll_path()
            .map(|p| p.exists())
            .unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        false
    }
}

fn unique_output_path(desired: &Path) -> PathBuf {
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

fn strip_archive_stem(path: &Path) -> String {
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

fn is_mizar_file(path: &Path) -> bool {
    if is_split_volume_path(path) {
        return true;
    }
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| matches!(e.to_ascii_lowercase().as_str(), "mzf" | "mzb" | "mzx"))
        .unwrap_or(false)
}

#[tauri::command]
async fn split_current_archive(
    app: AppHandle,
    state: State<'_, AppState>,
    size_spec: String,
    keep_original: bool,
) -> Result<SplitResultDto, CmdError> {
    let part_sz = parse_volume_size(&size_spec).map_err(CmdError::from_mizar)?;
    let (arc_path, cached_pw) = {
        let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        if guard.remote_url.is_some() {
            return Err(CmdError::plain("网络直读压缩包不支持本地切分分卷"));
        }
        let Some(p) = guard.archive_path.clone() else {
            return Err(CmdError::plain("请先打开一个本地 Mizar 压缩包"));
        };
        if is_split_volume_path(&p) {
            return Err(CmdError::plain("当前压缩包已经是分卷格式"));
        }
        if !keep_original {
            guard.unmount_if_active();
            guard.archive = None;
            guard.latest_archive = None;
        }
        (p, guard.archive_password.clone())
    };
    let on_prog = emit_progress_factory(app, "切分分卷".to_string(), Instant::now());
    let p_split = arc_path.clone();
    let res = tauri::async_runtime::spawn_blocking(move || {
        split_archive_volumes_with_progress(&p_split, part_sz, !keep_original, Some(&on_prog))
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?;

    let st = match res {
        Ok(s) => s,
        Err(e) => {
            if !keep_original && arc_path.exists() {
                let p_re = arc_path.clone();
                if let Ok(Ok((arc, snaps))) = tauri::async_runtime::spawn_blocking(move || {
                    let a = MizarArchive::open(&p_re, cached_pw.as_deref().map(|s| s.as_str()))?;
                    let s = a.list_snapshots().map(|v| v.len()).unwrap_or(1);
                    Ok::<_, MizarError>((Arc::new(a), s))
                })
                .await
                {
                    let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
                    guard.latest_archive = Some(arc.clone());
                    guard.archive = Some(arc);
                    guard.active_version = snaps;
                    guard.total_snapshots = snaps;
                }
            }
            return Err(CmdError::from_mizar(e));
        }
    };

    Ok(SplitResultDto {
        part_paths: st
            .part_paths
            .into_iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect(),
        total_bytes: st.total_bytes,
        part_size: st.part_size,
        elapsed_ms: st.elapsed_ms as u64,
    })
}

#[tauri::command]
async fn merge_volume_archive(
    app: AppHandle,
    state: State<'_, AppState>,
    part_path: Option<String>,
) -> Result<MergeResultDto, CmdError> {
    let target_part = match part_path.filter(|s| !s.trim().is_empty()) {
        Some(s) => PathBuf::from(s),
        None => {
            let open_part = {
                let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
                guard
                    .archive_path
                    .clone()
                    .filter(|p| is_split_volume_path(p))
            };
            match open_part {
                Some(p) => p,
                None => {
                    let picked = tauri::async_runtime::spawn_blocking(|| {
                        rfd::FileDialog::new()
                            .set_title("选择任意分卷文件（如 *.part001.mzb 或 *.mzb.001）")
                            .add_filter(
                                "Mizar 分卷文件 (*.part001.mzf/.mzb/.mzx, *.001)",
                                &["mzf", "mzb", "mzx", "001", "002", "003"],
                            )
                            .add_filter("所有文件", &["*"])
                            .pick_file()
                    })
                    .await
                    .map_err(|e| CmdError::plain(e.to_string()))?;
                    let Some(p) = picked else {
                        return Err(CmdError {
                            code: "CANCELLED",
                            message: "已取消合卷".to_string(),
                        });
                    };
                    p
                }
            }
        }
    };

    let on_prog = emit_progress_factory(app, "合并分卷压缩包".to_string(), Instant::now());
    let st = tauri::async_runtime::spawn_blocking(move || {
        merge_archive_volumes_with_progress(&target_part, None, Some(&on_prog))
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
    .map_err(CmdError::from_mizar)?;

    Ok(MergeResultDto {
        output_path: st.output_path.to_string_lossy().into_owned(),
        parts_merged: st.parts_merged,
        total_bytes: st.total_bytes,
        elapsed_ms: st.elapsed_ms as u64,
    })
}

#[tauri::command]
async fn change_archive_password(
    app: AppHandle,
    state: State<'_, AppState>,
    old_password: Option<String>,
    new_password: String,
) -> Result<RekeyResultDto, CmdError> {
    let (arc_path, old_pw, cached_pw) = {
        let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        if guard.remote_url.is_some() {
            return Err(CmdError::plain("网络直读压缩包不支持远程改密"));
        }
        let Some(p) = guard.archive_path.clone() else {
            return Err(CmdError::plain("请先打开一个本地加密压缩包"));
        };
        if is_split_volume_path(&p) {
            return Err(CmdError::plain("分卷压缩包请先合卷后再修改密码"));
        }
        let pw = old_password
            .filter(|s| !s.is_empty())
            .map(Zeroizing::new)
            .or_else(|| guard.archive_password.clone())
            .ok_or_else(|| CmdError::plain("请输入原密码"))?;
        let cached = guard.archive_password.clone();
        guard.unmount_if_active();
        guard.archive = None;
        guard.latest_archive = None;
        (p, pw, cached)
    };

    let new_pw = Zeroizing::new(new_password);
    let p_clone = arc_path.clone();
    let new_pw_clone = new_pw.clone();
    let on_prog = emit_progress_factory(app, "更改密码".to_string(), Instant::now());

    let res = tauri::async_runtime::spawn_blocking(move || {
        change_archive_password_with_progress(&p_clone, &old_pw, &new_pw_clone, Some(&on_prog))
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?;

    let st = match res {
        Ok(s) => s,
        Err(e) => {
            // Restore the previously open archive handle so the session stays intact.
            let p_re = arc_path.clone();
            if let Ok(Ok((arc, snaps))) = tauri::async_runtime::spawn_blocking(move || {
                let a = MizarArchive::open(&p_re, cached_pw.as_deref().map(|s| s.as_str()))?;
                let s = a.list_snapshots().map(|v| v.len()).unwrap_or(1);
                Ok::<_, MizarError>((Arc::new(a), s))
            })
            .await
            {
                let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
                guard.latest_archive = Some(arc.clone());
                guard.archive = Some(arc);
                guard.active_version = snaps;
                guard.total_snapshots = snaps;
            }
            return Err(CmdError::from_mizar(e));
        }
    };

    // Reopen seamlessly with the new password!
    let p_reopen = arc_path.clone();
    let npw_reopen = new_pw.clone();
    if let Ok(Ok((arc, snaps))) = tauri::async_runtime::spawn_blocking(move || {
        let a = MizarArchive::open(&p_reopen, Some(&npw_reopen))?;
        let s = a.list_snapshots().map(|v| v.len()).unwrap_or(1);
        Ok::<_, MizarError>((Arc::new(a), s))
    })
    .await
    {
        let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        guard.latest_archive = Some(arc.clone());
        guard.archive = Some(arc);
        guard.archive_password = Some(new_pw);
        guard.active_version = snaps;
        guard.total_snapshots = snaps;
    }

    Ok(RekeyResultDto {
        zero_data_rewrite: st.zero_data_rewrite,
        slot_count: st.slot_count,
        elapsed_ms: st.elapsed_ms as u64,
    })
}

fn resolve_local_master_pw(
    state: &State<'_, AppState>,
    explicit: Option<String>,
) -> Result<(PathBuf, Zeroizing<String>), CmdError> {
    let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
    if guard.remote_url.is_some() {
        return Err(CmdError::plain("网络直读压缩包不支持远程修改钥匙环"));
    }
    let Some(p) = guard.archive_path.clone() else {
        return Err(CmdError::plain("请先打开一个本地多密码分权限压缩包"));
    };
    if is_split_volume_path(&p) {
        return Err(CmdError::plain("分卷压缩包请先合卷后再管理钥匙环"));
    }
    let pw = explicit
        .filter(|s| !s.is_empty())
        .map(Zeroizing::new)
        .or_else(|| guard.archive_password.clone())
        .ok_or_else(|| CmdError::plain("需要管理员主密码才能管理钥匙环"))?;
    Ok((p, pw))
}

#[tauri::command]
async fn list_archive_keys(
    state: State<'_, AppState>,
    master_password: Option<String>,
) -> Result<KeyRingOverviewDto, CmdError> {
    let (p, pw) = resolve_local_master_pw(&state, master_password)?;
    let ov = tauri::async_runtime::spawn_blocking(move || list_multi_scope_keys(&p, &pw))
        .await
        .map_err(|e| CmdError::plain(e.to_string()))?
        .map_err(CmdError::from_mizar)?;
    Ok(KeyRingOverviewDto {
        slots: ov
            .slots
            .into_iter()
            .map(|s| KeySlotSummaryDto {
                slot_id: s.slot_id,
                label: s.label,
                is_master: s.is_master,
                scopes: s.scopes,
            })
            .collect(),
        compartments: ov
            .compartments
            .into_iter()
            .map(|c| CompartmentOverviewDto {
                domain_id: c.domain_id,
                file_count: c.file_count,
                top_prefixes: c.top_prefixes,
                display_scopes: c.display_scopes,
            })
            .collect(),
    })
}

#[tauri::command]
async fn add_archive_key(
    state: State<'_, AppState>,
    master_password: Option<String>,
    label: String,
    password: String,
    scopes: Option<Vec<String>>,
    domain_ids: Option<Vec<u32>>,
) -> Result<RekeyResultDto, CmdError> {
    let (p, mpw) = resolve_local_master_pw(&state, master_password)?;
    let st = if let Some(dids) = domain_ids.filter(|v| !v.is_empty()) {
        let pw_z = Zeroizing::new(password);
        tauri::async_runtime::spawn_blocking(move || {
            add_multi_scope_key_by_domains(&p, &mpw, label, pw_z, &dids)
        })
        .await
        .map_err(|e| CmdError::plain(e.to_string()))?
        .map_err(CmdError::from_mizar)?
    } else {
        let spec = ScopeKeySpec {
            label,
            password: Zeroizing::new(password),
            scopes: scopes.unwrap_or_default(),
        };
        tauri::async_runtime::spawn_blocking(move || add_multi_scope_key(&p, &mpw, spec))
            .await
            .map_err(|e| CmdError::plain(e.to_string()))?
            .map_err(CmdError::from_mizar)?
    };
    Ok(RekeyResultDto {
        zero_data_rewrite: st.zero_data_rewrite,
        slot_count: st.slot_count,
        elapsed_ms: st.elapsed_ms as u64,
    })
}

#[tauri::command]
async fn revoke_archive_key(
    state: State<'_, AppState>,
    master_password: Option<String>,
    slot_id: u16,
) -> Result<RekeyResultDto, CmdError> {
    let (p, mpw) = resolve_local_master_pw(&state, master_password)?;
    let st = tauri::async_runtime::spawn_blocking(move || revoke_multi_scope_key(&p, &mpw, slot_id))
        .await
        .map_err(|e| CmdError::plain(e.to_string()))?
        .map_err(CmdError::from_mizar)?;
    Ok(RekeyResultDto {
        zero_data_rewrite: st.zero_data_rewrite,
        slot_count: st.slot_count,
        elapsed_ms: st.elapsed_ms as u64,
    })
}

#[tauri::command]
async fn reset_archive_key_password(
    state: State<'_, AppState>,
    master_password: Option<String>,
    slot_id: u16,
    new_password: String,
) -> Result<RekeyResultDto, CmdError> {
    let (p, mpw) = resolve_local_master_pw(&state, master_password)?;
    let npw = Zeroizing::new(new_password);
    let st = tauri::async_runtime::spawn_blocking(move || {
        reset_multi_scope_key_password(&p, &mpw, slot_id, &npw)
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
    .map_err(CmdError::from_mizar)?;
    Ok(RekeyResultDto {
        zero_data_rewrite: st.zero_data_rewrite,
        slot_count: st.slot_count,
        elapsed_ms: st.elapsed_ms as u64,
    })
}

#[tauri::command]
async fn multi_search_archives(
    targets: Vec<String>,
    query: String,
    regex: bool,
    case_insensitive: bool,
    recursive: bool,
    passwords: Vec<String>,
) -> Result<MultiSearchReportDto, CmdError> {
    let paths: Vec<PathBuf> = targets
        .into_iter()
        .map(|s| PathBuf::from(s.trim()))
        .filter(|p| p.exists())
        .collect();
    if paths.is_empty() {
        return Err(CmdError::plain("请先选择至少一个包含 Mizar 压缩包的文件夹或文件"));
    }
    let q_clone = query.clone();
    let opts = MultiSearchOptions {
        regex,
        case_insensitive,
        recursive,
        max_matches: Some(2000),
        passwords: passwords
            .into_iter()
            .filter(|s| !s.is_empty())
            .map(Zeroizing::new)
            .collect(),
    };
    let rep = tauri::async_runtime::spawn_blocking(move || {
        search_multiple_archives(&paths, &q_clone, &opts)
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
    .map_err(CmdError::from_mizar)?;

    let hits = rep
        .hits
        .into_iter()
        .map(|h| MultiArchiveHitDto {
            file_kind: classify_file_kind(&h.path, true),
            is_native_doc: is_native_office_or_pdf(&h.path),
            archive_path: h.archive_path.to_string_lossy().into_owned(),
            archive_name: h.archive_name,
            path: h.path,
            line_number: h.line_number,
            line_text: h.line_text,
        })
        .collect();

    Ok(MultiSearchReportDto {
        query,
        archives_discovered: rep.archives_discovered,
        archives_searched: rep.archives_searched,
        archives_matched: rep.archives_matched,
        archives_skipped_locked: rep.archives_skipped_locked,
        candidate_chunks: rep.candidate_chunks,
        total_chunks: rep.total_chunks,
        elapsed_ms: rep.elapsed_ms as u64,
        hits,
    })
}

#[tauri::command]
fn list_free_drives() -> Vec<String> {
    list_free_drive_letters()
        .into_iter()
        .map(|c| c.to_string())
        .collect()
}

#[tauri::command]
async fn mount_current_archive(
    state: State<'_, AppState>,
    drive_letter: Option<String>,
) -> Result<MountInfoDto, CmdError> {
    let (arc, label) = {
        let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        guard.unmount_if_active();
        let Some(arc) = guard.archive.clone() else {
            return Err(CmdError::plain("请先打开一个 Mizar 压缩包"));
        };
        let lbl = if let Some(ref url) = guard.remote_url {
            remote_display_name(url)
        } else {
            guard
                .archive_path
                .as_ref()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .unwrap_or("archive.mzb")
                .to_string()
        };
        (arc, lbl)
    };

    let pref = drive_letter
        .as_deref()
        .and_then(|s| s.trim().chars().next())
        .filter(|c| c.is_ascii_alphabetic());

    let mounted = tauri::async_runtime::spawn_blocking(move || {
        mount_archive_drive(arc, &label, pref)
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
    .map_err(CmdError::from_mizar)?;

    let info = mounted.info().clone();
    let dto = MountInfoDto {
        drive_letter: info.drive_letter.to_string(),
        drive_root: info.drive_root.clone(),
        file_count: info.file_count,
        archive_label: info.archive_label.clone(),
    };
    {
        let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        guard.mounted = Some(mounted);
    }
    let _ = open_with_os_default(Path::new(&dto.drive_root));
    Ok(dto)
}

#[tauri::command]
async fn unmount_current_archive(state: State<'_, AppState>) -> Result<(), CmdError> {
    let mounted_opt = {
        let mut guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        guard.mounted.take()
    };
    if let Some(mut m) = mounted_opt {
        tauri::async_runtime::spawn_blocking(move || m.unmount())
            .await
            .map_err(|e| CmdError::plain(e.to_string()))?
            .map_err(CmdError::from_mizar)?;
    }
    Ok(())
}

#[tauri::command]
fn close_app_window(app: AppHandle, window: Window) {
    if let Some(state) = app.try_state::<AppState>() {
        state.cleanup();
    }
    if window.close().is_err() {
        app.exit(0);
    }
}

#[tauri::command]
fn open_drive_in_explorer(state: State<'_, AppState>) -> Result<(), CmdError> {
    let drive_root = {
        let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .mounted
            .as_ref()
            .map(|m| m.info().drive_root.clone())
            .ok_or_else(|| CmdError::plain("当前没有已挂载的虚拟盘"))?
    };
    open_with_os_default(Path::new(&drive_root)).map_err(CmdError::plain)
}

fn main() {
    sweep_stale_ephemeral_roots();
    sweep_stale_mounts();
    let startup = parse_startup_payload();

    let app = tauri::Builder::default()
        .manage(AppState::new(startup))
        .on_window_event(|window, event| {
            if let WindowEvent::DragDrop(dd) = event {
                match dd {
                    DragDropEvent::Enter { .. } | DragDropEvent::Over { .. } => {
                        let _ = window.emit(
                            "mizar-drag-drop",
                            DragDropPayload {
                                kind: "over",
                                paths: Vec::new(),
                            },
                        );
                    }
                    DragDropEvent::Leave => {
                        let _ = window.emit(
                            "mizar-drag-drop",
                            DragDropPayload {
                                kind: "leave",
                                paths: Vec::new(),
                            },
                        );
                    }
                    DragDropEvent::Drop { paths, .. } => {
                        let list = paths
                            .iter()
                            .map(|p| p.to_string_lossy().into_owned())
                            .collect();
                        let _ = window.emit(
                            "mizar-drag-drop",
                            DragDropPayload {
                                kind: "drop",
                                paths: list,
                            },
                        );
                    }
                    _ => {}
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_init_state,
            close_app_window,
            open_docs_url,
            set_window_theme,
            set_window_title,
            list_external_locales,
            open_locales_dir,
            toggle_preview_pane,
            pick_open_archive,
            pick_pack_files,
            pick_pack_folder,
            pick_save_archive,
            pick_extract_dir,
            default_pack_output,
            sync_output_tier_ext,
            is_supported_archive_path,
            preview_pack_scope_candidates,
            pick_scope_targets,
            open_archive,
            open_remote_archive,
            get_remote_stats,
            reload_archive,
            get_archive_info,
            pack_archive,
            quick_pack,
            quick_pack_legacy,
            convert_legacy,
            extract_archive,
            extract_single_file,
            append_files,
            remove_selected,
            list_snapshots,
            diff_snapshots,
            switch_snapshot,
            compact_archive,
            verify_archive,
            search_archive,
            preview_text,
            preview_image,
            open_native,
            split_current_archive,
            merge_volume_archive,
            change_archive_password,
            list_archive_keys,
            add_archive_key,
            revoke_archive_key,
            reset_archive_key_password,
            multi_search_archives,
            list_free_drives,
            mount_current_archive,
            unmount_current_archive,
            open_drive_in_explorer,
        ])
        .build(tauri::generate_context!())
        .expect("failed to build Mizar Tauri application");

    app.run(|app_handle, event| {
        if let RunEvent::Exit = event {
            if let Some(state) = app_handle.try_state::<AppState>() {
                state.cleanup();
            }
        }
    });
}

#[cfg(test)]
mod locale_tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::PathBuf;

    fn extract_placeholders(s: &str) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        let bytes = s.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'{' {
                if let Some(rel_end) = s[i + 1..].find('}') {
                    let token = &s[i + 1..i + 1 + rel_end];
                    if !token.is_empty()
                        && token
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '_')
                    {
                        out.insert(token.to_string());
                    }
                    i += rel_end + 2;
                    continue;
                }
            }
            i += 1;
        }
        out
    }

    #[test]
    fn builtin_locales_are_valid_and_in_parity_with_en() {
        let locales_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("ui").join("locales");
        let index_raw = std::fs::read_to_string(locales_dir.join("index.json"))
            .expect("ui/locales/index.json must exist");
        let index: Vec<serde_json::Value> =
            serde_json::from_str(&index_raw).expect("index.json must be a JSON array");
        assert!(index.len() >= 2, "expected at least en and zh-CN built-in locales");

        let en_raw = std::fs::read_to_string(locales_dir.join("en.json"))
            .expect("ui/locales/en.json must exist");
        let en_map: BTreeMap<String, String> =
            serde_json::from_str(&en_raw).expect("en.json must be a flat string map");
        assert!(!en_map.is_empty(), "en.json must not be empty");

        let en_keys: BTreeSet<&String> = en_map.keys().collect();
        let mut seen_codes = BTreeSet::new();

        for entry in &index {
            let code = entry["code"].as_str().expect("locale entry missing code");
            let file = entry["file"].as_str().expect("locale entry missing file");
            assert!(seen_codes.insert(code.to_string()), "duplicate locale code {code}");
            assert!(
                entry["nativeName"].as_str().map(|s| !s.is_empty()).unwrap_or(false),
                "locale {code} missing nativeName"
            );

            let raw = std::fs::read_to_string(locales_dir.join(file))
                .unwrap_or_else(|e| panic!("failed reading {file}: {e}"));
            assert!(
                !raw.contains("开阳星"),
                "locale file {file} must not contain removed Chinese alias"
            );
            let map: BTreeMap<String, String> = serde_json::from_str(&raw)
                .unwrap_or_else(|e| panic!("{file} must be a flat string JSON object: {e}"));

            let keys: BTreeSet<&String> = map.keys().collect();
            let missing: Vec<_> = en_keys.difference(&keys).copied().collect();
            let extra: Vec<_> = keys.difference(&en_keys).copied().collect();
            assert!(
                missing.is_empty(),
                "locale {code} ({file}) is missing keys from en.json: {missing:?}"
            );
            assert!(
                extra.is_empty(),
                "locale {code} ({file}) has extra keys not in en.json: {extra:?}"
            );

            for (k, en_val) in &en_map {
                let tr_val = &map[k];
                assert!(
                    !tr_val.trim().is_empty(),
                    "locale {code} ({file}) has empty translation for key '{k}'"
                );
                let en_ph = extract_placeholders(en_val);
                let tr_ph = extract_placeholders(tr_val);
                assert_eq!(
                    en_ph, tr_ph,
                    "placeholder mismatch in locale {code} ({file}) for key '{k}': en={en_ph:?} vs {code}={tr_ph:?}"
                );
            }
        }
        assert!(seen_codes.contains("en"), "index.json must include canonical 'en'");
        assert!(seen_codes.contains("zh-CN"), "index.json must include 'zh-CN'");
    }

    #[test]
    fn native_open_allowlist_blocks_executables_scripts_and_macros() {
        for safe in [
            "docs/report.docx",
            "docs/sheet.xlsx",
            "docs/slides.pptx",
            "manual.pdf",
            "photo.png",
            "clip.mp4",
            "readme.md",
            "notes.txt",
        ] {
            assert!(
                super::is_safe_native_open_ext(safe),
                "expected safe native preview extension: {safe}"
            );
        }
        for dangerous in [
            "invoice.pdf.exe",
            "setup.msi",
            "run.bat",
            "script.cmd",
            "drop.ps1",
            "evil.vbs",
            "payload.js",
            "trap.hta",
            "shortcut.lnk",
            "macro.docm",
            "macro.xlsm",
            "macro.pptm",
            "page.html",
            "vector.svg",
            "disk.iso",
            "lib.dll",
            "no_extension",
        ] {
            assert!(
                !super::is_safe_native_open_ext(dangerous),
                "expected blocked dangerous extension: {dangerous}"
            );
        }
        for reserved in ["CON", "nul", "Prn", "AUX", "COM1", "com9", "LPT1", "lpt9"] {
            assert!(
                super::is_windows_reserved_stem(reserved),
                "expected reserved Windows device stem: {reserved}"
            );
        }
        assert!(!super::is_windows_reserved_stem("config"));
        assert!(!super::is_windows_reserved_stem("report"));
    }

    #[test]
    fn docs_url_builder_allows_safe_subpaths_and_rejects_unsafe_input() {
        assert_eq!(
            super::build_docs_url(None).unwrap(),
            "https://lukenccode.github.io/Mizar/"
        );
        assert_eq!(
            super::build_docs_url(Some("guide/remote#auth")).unwrap(),
            "https://lukenccode.github.io/Mizar/guide/remote#auth"
        );
        assert_eq!(
            super::build_docs_url(Some("/en/guide/remote#auth")).unwrap(),
            "https://lukenccode.github.io/Mizar/en/guide/remote#auth"
        );
        for bad in [
            "https://evil.example.com",
            "javascript:alert(1)",
            "//evil.example.com",
            "../secret",
            "guide/remote?x=1&cmd=calc",
            "guide/remote\" & calc",
        ] {
            assert!(
                super::build_docs_url(Some(bad)).is_err(),
                "expected docs url builder to reject: {bad}"
            );
        }
    }
}
