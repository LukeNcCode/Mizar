#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod i18n_backend;
mod win_ux;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use base64::Engine as _;
use i18n_backend::{classify_mizar_error, UiLang};
use mizar_core::legacy::{
    convert_legacy_to_mizar_with_progress, detect_legacy_format,
    extract_legacy_selected_with_progress, extract_legacy_with_progress,
    is_legacy_archive_encrypted, list_legacy, pack_legacy_with_password_and_progress,
    pack_legacy_with_progress, read_legacy_file, read_legacy_file_prefix, LegacyFileEntry,
    LegacyFormat,
};
use mizar_core::{
    add_multi_scope_key, add_multi_scope_key_by_domains, append_paths_with_progress,
    change_archive_password_with_progress,
    compact_archive_with_progress, detect_rich_doc, is_http_url, is_image_file,
    is_native_office_or_pdf, is_split_volume_path, list_free_drive_letters, list_multi_scope_keys,
    merge_archive_volumes_with_progress, mount_archive_drive, pack_paths_with_progress,
    pack_virtual_entries_with_progress,
    parse_split_volume_path, parse_volume_size, remove_paths_with_progress,
    reset_multi_scope_key_password,
    revoke_multi_scope_key, search_multiple_archives, split_archive_volumes_with_progress,
    sweep_stale_mounts, DiffKind, ExtractOptions, MizarArchive, MizarError, MountedDrive,
    MultiSearchOptions, PackOptions, ProgressEvent, RemoteAuth, RemoteOptions, RemoteStats,
    RichDocKind, ScopeKeySpec, SearchOptions,
};
use mizar_crypto::KdfPreset;
use mizar_format::path_safety::{normalize_archive_path, safe_join_extract_path};
use mizar_format::{EncryptionMode, FormatError, Tier};
use serde::{Deserialize, Serialize};
use tauri::{
    AppHandle, DragDropEvent, Emitter, Manager, RunEvent, State, WebviewWindow, Window, WindowEvent,
};
use win_ux::{
    apply_compact_window_layout, apply_full_window_layout, apply_native_window_theme,
    load_window_prefs, save_window_prefs, start_windows_file_drag, WindowPrefs,
};
use zeroize::Zeroizing;

static ACTIVE_UI_LANG: AtomicU8 = AtomicU8::new(0);

fn encode_ui_lang(lang: UiLang) -> u8 {
    match lang {
        UiLang::ZhCn => 0,
        UiLang::ZhTw => 1,
        UiLang::En => 2,
        UiLang::Ja => 3,
    }
}

fn current_ui_lang() -> UiLang {
    match ACTIVE_UI_LANG.load(Ordering::Relaxed) {
        0 => UiLang::ZhCn,
        1 => UiLang::ZhTw,
        2 => UiLang::En,
        3 => UiLang::Ja,
        _ => UiLang::En,
    }
}

fn set_active_ui_lang(lang: UiLang) {
    ACTIVE_UI_LANG.store(encode_ui_lang(lang), Ordering::Relaxed);
}

fn tr_ui(zh_cn: &str, zh_tw: &str, en: &str, ja: &str) -> String {
    current_ui_lang().tr(zh_cn, zh_tw, en, ja).to_string()
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum StartupPayload {
    None,
    Open { path: String },
    PackDialog { paths: Vec<String>, from_context_menu: bool },
    PackToDialog {
        paths: Vec<String>,
        default_dir: String,
        default_name: String,
    },
    ExtractToDialog {
        archive: String,
        default_dir: String,
        folder_name: String,
    },
    ConvertToDialog {
        archive: String,
        default_dir: String,
        default_name: String,
        source_format: String,
        source_encrypted: bool,
    },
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
        "--pack-to" if args.len() >= 2 => {
            let paths = args[1..].to_vec();
            let first = Path::new(&paths[0]);
            let default_dir = first
                .parent()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            let default_name = if first.is_dir() {
                first.file_name()
            } else {
                first.file_stem().or_else(|| first.file_name())
            }
            .and_then(|s| s.to_str())
            .unwrap_or("archive")
            .to_string();
            StartupPayload::PackToDialog {
                paths,
                default_dir,
                default_name,
            }
        }
        "--extract-to" if args.len() >= 2 => {
            let archive = args[1].clone();
            let arc_pb = Path::new(&archive);
            let default_dir = arc_pb
                .parent()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            let folder_name = strip_archive_stem(arc_pb);
            StartupPayload::ExtractToDialog {
                archive,
                default_dir,
                folder_name,
            }
        }
        "--convert-to" if args.len() >= 2 => {
            let archive = args[1].clone();
            let arc_pb = Path::new(&archive);
            let default_dir = arc_pb
                .parent()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            let default_name = strip_archive_stem(arc_pb);
            let source_format = detect_source_format_code(arc_pb);
            let source_encrypted = detect_archive_encrypted(arc_pb);
            StartupPayload::ConvertToDialog {
                archive,
                default_dir,
                default_name,
                source_format,
                source_encrypted,
            }
        }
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
    prefs: Mutex<WindowPrefs>,
    compact_mode: AtomicBool,
    is_dragging_out: AtomicBool,
    frontend_ready: AtomicBool,
}

impl AppState {
    fn new(startup: StartupPayload, prefs: WindowPrefs, compact: bool) -> Self {
        Self {
            session: Mutex::new(SessionState::new()),
            startup: Mutex::new(startup),
            prefs: Mutex::new(prefs),
            compact_mode: AtomicBool::new(compact),
            is_dragging_out: AtomicBool::new(false),
            frontend_ready: AtomicBool::new(false),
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

    fn loc(zh_cn: &str, zh_tw: &str, en: &str, ja: &str) -> Self {
        Self::plain(tr_ui(zh_cn, zh_tw, en, ja))
    }

    fn from_mizar(e: MizarError) -> Self {
        let (code, message) = classify_mizar_error(current_ui_lang(), e);
        Self { code, message }
    }
}

#[derive(Serialize)]
struct InitResponse {
    startup: StartupPayload,
    preview_pane_enabled: bool,
    version: &'static str,
    dark: bool,
    compact_mode: bool,
    platform: &'static str,
    supports_shell_integration: bool,
    supports_virtual_mount: bool,
    supports_drag_out: bool,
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
    #[serde(default)]
    overwrite: Option<bool>,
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
        LegacyFormat::Rar => "rar",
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

    let enc_detected = view.password.is_some() || is_legacy_archive_encrypted(&view.path);

    ArchivePayload {
        kind: "legacy",
        path: view.path.to_string_lossy().into_owned(),
        name,
        tier: format!("传统 {}", view.format.display_name()),
        tier_code: legacy_tier_code(view.format),
        tier_ext: view.format.display_name().to_string(),
        encryption: if enc_detected {
            "已加密".to_string()
        } else {
            "标准".to_string()
        },
        encryption_mode: if enc_detected {
            "legacy_unlocked"
        } else {
            "legacy"
        },
        is_encrypted: enc_detected,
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
    state.frontend_ready.store(true, Ordering::Relaxed);
    let startup = state
        .startup
        .lock()
        .map(|mut g| std::mem::replace(&mut *g, StartupPayload::None))
        .unwrap_or(StartupPayload::None);
    let dark = state.prefs.lock().map(|g| g.dark).unwrap_or(false);
    let compact_mode = state.compact_mode.load(Ordering::Relaxed);
    let platform = if cfg!(windows) {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    };
    InitResponse {
        startup,
        preview_pane_enabled: is_preview_pane_registered(),
        version: env!("CARGO_PKG_VERSION"),
        dark,
        compact_mode,
        platform,
        supports_shell_integration: cfg!(windows),
        supports_virtual_mount: cfg!(windows),
        supports_drag_out: cfg!(windows),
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
        return Err(tr_ui(
            "无效的文档路径",
            "無效的文件路徑",
            "Invalid documentation path",
            "無効なドキュメントパスです",
        ));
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
fn set_window_theme(
    window: WebviewWindow,
    state: State<'_, AppState>,
    dark: bool,
) -> Result<(), CmdError> {
    apply_native_window_theme(&window, dark);
    if let Ok(mut prefs) = state.prefs.lock() {
        if prefs.dark != dark {
            prefs.dark = dark;
            save_window_prefs(&prefs);
        }
    }
    Ok(())
}

#[tauri::command]
fn set_ui_lang(state: State<'_, AppState>, lang: String) {
    let parsed = UiLang::from_code(Some(&lang));
    set_active_ui_lang(parsed);
    if let Ok(mut prefs) = state.prefs.lock() {
        if prefs.lang.as_deref() != Some(lang.as_str()) {
            prefs.lang = Some(lang);
            save_window_prefs(&prefs);
        }
    }
}

#[tauri::command]
fn set_window_mode(
    window: WebviewWindow,
    state: State<'_, AppState>,
    mode: String,
    width: Option<u32>,
    height: Option<u32>,
) -> Result<(), CmdError> {
    if mode == "compact" {
        state.compact_mode.store(true, Ordering::Relaxed);
        apply_compact_window_layout(&window, width.unwrap_or(460), height.unwrap_or(210));
    } else {
        state.compact_mode.store(false, Ordering::Relaxed);
        let prefs = state
            .prefs
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        apply_full_window_layout(&window, &prefs);
    }
    Ok(())
}

#[tauri::command]
async fn start_drag_out(
    app: AppHandle,
    state: State<'_, AppState>,
    paths: Vec<String>,
    base_dir: Option<String>,
) -> Result<bool, CmdError> {
    let clean_paths: Vec<String> = paths
        .into_iter()
        .map(|s| s.trim().trim_matches('/').trim_matches('\\').to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if clean_paths.is_empty() {
        return Ok(false);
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
    if arc_opt.is_none() && leg_opt.is_none() {
        return Err(CmdError::loc(
            "当前尚未打开压缩包",
            "目前尚未開啟壓縮包",
            "No archive is currently open",
            "アーカイブが開かれていません",
        ));
    }

    let stage_dir = sandbox_root.join(format!("drag-{seq}"));
    let paths_for_ext = clean_paths.clone();
    let stage_for_ext = stage_dir.clone();
    let base_clean = base_dir
        .unwrap_or_default()
        .trim()
        .trim_matches('/')
        .trim_matches('\\')
        .to_string();

    let (parent_dir, child_paths) = tauri::async_runtime::spawn_blocking(move || {
        create_private_dir_all(&sandbox_root).map_err(|e| CmdError::plain(e.to_string()))?;
        create_private_dir_all(&stage_for_ext).map_err(|e| CmdError::plain(e.to_string()))?;
        let opts = ExtractOptions {
            overwrite: true,
            ..Default::default()
        };
        if let Some(leg) = leg_opt {
            extract_legacy_selected_with_progress(
                &leg.path,
                &paths_for_ext,
                &stage_for_ext,
                &opts,
                leg.password.as_deref().map(|s| s.as_str()),
                None,
            )
            .map_err(CmdError::from_mizar)?;
        } else if let Some(arc) = arc_opt {
            arc.extract_selected_with_progress(&paths_for_ext, &stage_for_ext, &opts, None)
                .map_err(CmdError::from_mizar)?;
        }

        let parent = if base_clean.is_empty() {
            stage_for_ext.clone()
        } else {
            let norm_base = normalize_archive_path(&base_clean)
                .map_err(|e| CmdError::from_mizar(MizarError::Format(FormatError::from(e))))?;
            safe_join_extract_path(&stage_for_ext, &norm_base)
                .map_err(|e| CmdError::from_mizar(MizarError::Format(FormatError::from(e))))?
        };

        let mut children = Vec::new();
        for rel in &paths_for_ext {
            let norm_rel = normalize_archive_path(rel)
                .map_err(|e| CmdError::from_mizar(MizarError::Format(FormatError::from(e))))?;
            let full = safe_join_extract_path(&stage_for_ext, &norm_rel)
                .map_err(|e| CmdError::from_mizar(MizarError::Format(FormatError::from(e))))?;
            if full.exists() {
                children.push(full);
            }
        }
        Ok::<_, CmdError>((parent, children))
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))??;

    if child_paths.is_empty() || !parent_dir.exists() {
        let _ = std::fs::remove_dir_all(&stage_dir);
        return Ok(false);
    }

    state.is_dragging_out.store(true, Ordering::SeqCst);
    let (tx, rx) = std::sync::mpsc::channel::<Result<bool, String>>();
    let p_clone = parent_dir.clone();
    let c_clone = child_paths.clone();
    let dispatch_res = app.run_on_main_thread(move || {
        let res = start_windows_file_drag(&p_clone, &c_clone);
        let _ = tx.send(res);
    });
    let drag_result = match dispatch_res {
        Ok(()) => tauri::async_runtime::spawn_blocking(move || {
            rx.recv().unwrap_or_else(|e| Err(e.to_string()))
        })
        .await
        .map_err(|e| CmdError::plain(e.to_string()))?,
        Err(e) => Err(e.to_string()),
    };
    state.is_dragging_out.store(false, Ordering::SeqCst);

    match drag_result {
        Ok(dropped) => Ok(dropped),
        Err(msg) => Err(CmdError::plain(msg)),
    }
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
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME").map(|h| {
            PathBuf::from(h)
                .join("Library")
                .join("Application Support")
                .join("Mizar")
                .join("locales")
        })
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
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
                message: tr_ui(
                    "已关闭 Windows 资源管理器预览窗格与右键菜单集成",
                    "已關閉 Windows 檔案總管預覽窗格與右鍵選單整合",
                    "Disabled Windows Explorer Preview Pane and context menu integration",
                    "エクスプローラーのプレビューと右クリックメニューを無効にしました",
                ),
            })
        } else {
            let exe = std::env::current_exe().unwrap_or_default();
            let dir = exe.parent().unwrap_or_else(|| Path::new("."));
            let dll = dir.join("mizar_preview.dll");
            register_current_user(&dll, Some(&exe)).map_err(CmdError::plain)?;
            Ok(ToggleShellResponse {
                enabled: true,
                message: tr_ui(
                    "已开启系统集成（资源管理器右侧预览窗格 + 右键菜单 + 文件图标）",
                    "已開啟系統整合（檔案總管右側預覽窗格 + 右鍵選單 + 檔案圖示）",
                    "Enabled Windows Explorer Preview Pane, context menu, and file icons",
                    "エクスプローラーのプレビュー、右クリックメニュー、アイコンを有効にしました",
                ),
            })
        }
    }
    #[cfg(not(windows))]
    {
        Err(CmdError::loc(
            "系统预览窗格集成仅支持 Windows",
            "系統預覽窗格整合僅支援 Windows",
            "Explorer shell integration is only supported on Windows",
            "シェル統合は Windows のみ対応しています",
        ))
    }
}

#[tauri::command]
async fn pick_open_archive() -> Option<String> {
    let title = tr_ui("打开压缩包", "開啟壓縮包", "Open Archive", "アーカイブを開く");
    let f_all = tr_ui(
        "所有支持的压缩包 (*.mzf, *.mzb, *.mzx, *.001, *.zip, *.7z, *.rar, *.tar.gz)",
        "所有支援的壓縮包 (*.mzf, *.mzb, *.mzx, *.001, *.zip, *.7z, *.rar, *.tar.gz)",
        "Supported Archives (*.mzf, *.mzb, *.mzx, *.001, *.zip, *.7z, *.rar, *.tar.gz)",
        "対応アーカイブ (*.mzf, *.mzb, *.mzx, *.001, *.zip, *.7z, *.rar, *.tar.gz)",
    );
    let f_mizar = tr_ui(
        "Mizar 压缩包与分卷 (*.mzf, *.mzb, *.mzx, *.001)",
        "Mizar 壓縮包與分卷 (*.mzf, *.mzb, *.mzx, *.001)",
        "Mizar Archives & Volumes (*.mzf, *.mzb, *.mzx, *.001)",
        "Mizar アーカイブ (*.mzf, *.mzb, *.mzx, *.001)",
    );
    let f_legacy = tr_ui(
        "传统压缩包 (*.zip, *.7z, *.rar, *.tar.gz)",
        "傳統壓縮包 (*.zip, *.7z, *.rar, *.tar.gz)",
        "Legacy Archives (*.zip, *.7z, *.rar, *.tar.gz)",
        "従来形式 (*.zip, *.7z, *.rar, *.tar.gz)",
    );
    let f_any = tr_ui("所有文件", "所有檔案", "All Files", "すべてのファイル");
    tauri::async_runtime::spawn_blocking(move || {
        rfd::FileDialog::new()
            .set_title(&title)
            .add_filter(
                &f_all,
                &["mzf", "mzb", "mzx", "001", "zip", "7z", "rar", "tar", "gz", "tgz"],
            )
            .add_filter(&f_mizar, &["mzf", "mzb", "mzx", "001"])
            .add_filter(&f_legacy, &["zip", "7z", "rar", "tar", "gz", "tgz"])
            .add_filter(&f_any, &["*"])
            .pick_file()
            .map(|p| p.to_string_lossy().into_owned())
    })
    .await
    .ok()
    .flatten()
}

#[tauri::command]
async fn pick_pack_files() -> Vec<String> {
    let title = tr_ui(
        "选择要添加的文件",
        "選擇要加入的檔案",
        "Select Files to Add",
        "追加するファイルを選択",
    );
    tauri::async_runtime::spawn_blocking(move || {
        rfd::FileDialog::new()
            .set_title(&title)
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
    let title = tr_ui(
        "选择要添加的文件夹",
        "選擇要加入的資料夾",
        "Select Folder to Add",
        "追加するフォルダを選択",
    );
    tauri::async_runtime::spawn_blocking(move || {
        rfd::FileDialog::new()
            .set_title(&title)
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
    let title = tr_ui(
        "选择输出压缩包路径",
        "選擇輸出壓縮包路徑",
        "Save Archive As",
        "アーカイブの保存先",
    );
    let filter_name = tr_ui("Mizar 压缩包", "Mizar 壓縮包", "Mizar Archive", "Mizar アーカイブ");
    tauri::async_runtime::spawn_blocking(move || {
        let mut dlg = rfd::FileDialog::new()
            .set_title(&title)
            .add_filter(&filter_name, &[ext.as_str()]);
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
    pick_folder_in(None, Some("extract".to_string())).await
}

#[tauri::command]
async fn pick_folder_in(initial_dir: Option<String>, purpose: Option<String>) -> Option<String> {
    let title = match purpose.as_deref() {
        Some("pack") => tr_ui(
            "选择压缩包保存文件夹",
            "選擇壓縮包儲存資料夾",
            "Select Output Folder",
            "保存先フォルダを選択",
        ),
        Some("convert") => tr_ui(
            "选择转换输出文件夹",
            "選擇轉換輸出資料夾",
            "Select Output Folder",
            "変換先のフォルダを選択",
        ),
        _ => tr_ui(
            "选择解压目标文件夹",
            "選擇解壓目標資料夾",
            "Select Extraction Folder",
            "展開先フォルダを選択",
        ),
    };
    tauri::async_runtime::spawn_blocking(move || {
        let mut dlg = rfd::FileDialog::new().set_title(&title);
        if let Some(ref d) = initial_dir {
            let p = Path::new(d.trim());
            if p.is_dir() {
                dlg = dlg.set_directory(p);
            }
        }
        dlg.pick_folder()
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
        return Err(CmdError::loc(
            "请先在上方添加至少一个待压缩的文件夹或文件，再通过资源管理器选择授权范围",
            "請先在上方新增至少一個待壓縮的資料夾或檔案，再透過檔案總管選擇授權範圍",
            "Add at least one source folder or file above before picking authorized scopes",
            "先に上のリストへ対象フォルダまたはファイルを追加してください",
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
            dlg.set_title(&tr_ui(
                "选择授权给该钥匙的文件夹（可按 Ctrl 多选）",
                "選擇授權給該金鑰的資料夾（可按 Ctrl 多選）",
                "Select Authorized Folders for This Key",
                "このキーに許可するフォルダを選択",
            ))
            .pick_folders()
        } else {
            dlg.set_title(&tr_ui(
                "选择授权给该钥匙的文件（可按 Ctrl 多选）",
                "選擇授權給該金鑰的檔案（可按 Ctrl 多選）",
                "Select Authorized Files for This Key",
                "このキーに許可するファイルを選択",
            ))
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
            return Err(CmdError::loc(
                "当前尚未打开压缩包",
                "目前尚未開啟壓縮包",
                "No archive is currently open",
                "アーカイブが開かれていません",
            ));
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
        Err(CmdError::loc(
            "当前尚未打开任何压缩包",
            "目前尚未開啟任何壓縮包",
            "No archive is currently open",
            "アーカイブが開かれていません",
        ))
    }
}

#[tauri::command]
async fn pack_archive(app: AppHandle, req: PackRequest) -> Result<PackResultDto, CmdError> {
    if req.inputs.is_empty() {
        return Err(CmdError::loc(
            "请先添加至少一个文件或文件夹",
            "請先新增至少一個檔案或資料夾",
            "Add at least one file or folder",
            "ファイルまたはフォルダを1つ以上追加してください",
        ));
    }
    if req.output_path.trim().is_empty() {
        return Err(CmdError::loc(
            "请指定输出压缩包路径",
            "請指定輸出壓縮包路徑",
            "Specify an output archive path",
            "出力先アーカイブのパスを指定してください",
        ));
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
        let sp_prog = emit_progress_factory(
            app,
            tr_ui("切分分卷", "分割分卷", "Splitting volumes", "ボリューム分割中"),
            Instant::now(),
        );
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
    let fmt = LegacyFormat::parse(&format).ok_or_else(|| {
        CmdError::plain(format!(
            "{}{format}",
            tr_ui(
                "不支持的传统压缩包格式：",
                "不支援的傳統壓縮包格式：",
                "Unsupported legacy archive format: ",
                "未対応のアーカイブ形式: ",
            )
        ))
    })?;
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
async fn pack_legacy_custom(
    app: AppHandle,
    inputs: Vec<String>,
    output_path: String,
    format: String,
) -> Result<PackResultDto, CmdError> {
    if inputs.is_empty() {
        return Err(CmdError::loc(
            "请先添加至少一个文件或文件夹",
            "請先新增至少一個檔案或資料夾",
            "Add at least one file or folder",
            "ファイルまたはフォルダを1つ以上追加してください",
        ));
    }
    if output_path.trim().is_empty() {
        return Err(CmdError::loc(
            "请指定输出压缩包路径",
            "請指定輸出壓縮包路徑",
            "Specify an output archive path",
            "出力先アーカイブのパスを指定してください",
        ));
    }
    let fmt = LegacyFormat::parse(&format).ok_or_else(|| {
        CmdError::plain(format!(
            "{}{format}",
            tr_ui(
                "不支持的传统压缩包格式：",
                "不支援的傳統壓縮包格式：",
                "Unsupported legacy archive format: ",
                "未対応のアーカイブ形式: ",
            )
        ))
    })?;
    let input_pbs: Vec<PathBuf> = inputs.into_iter().map(|s| PathBuf::from(s.trim())).collect();
    let out_pb = PathBuf::from(output_path.trim());
    let title = tr_ui(
        &format!("压缩 — {}", fmt.display_name()),
        &format!("壓縮 — {}", fmt.display_name()),
        &format!("Compressing ({})", fmt.display_name()),
        &format!("圧縮中 ({})", fmt.display_name()),
    );
    let on_prog = emit_progress_factory(app, title, Instant::now());

    let stats = tauri::async_runtime::spawn_blocking(move || {
        pack_legacy_with_progress(&input_pbs, &out_pb, fmt, Some(&on_prog))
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
    password: Option<String>,
) -> Result<PackResultDto, CmdError> {
    let parsed_tier = tier.parse::<Tier>().unwrap_or(Tier::Balanced);
    let supplied_pw = password.filter(|s| !s.is_empty()).map(Zeroizing::new);
    let (src_path, legacy_pw) = if let Some(p) = input_path {
        (PathBuf::from(p), supplied_pw)
    } else {
        let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        let Some(ref leg) = guard.legacy else {
            return Err(CmdError::loc(
                "当前未打开传统格式压缩包",
                "目前未開啟傳統格式壓縮包",
                "No legacy archive is currently open",
                "従来形式のアーカイブが開かれていません",
            ));
        };
        (leg.path.clone(), supplied_pw.or_else(|| leg.password.clone()))
    };

    let stem = strip_archive_stem(&src_path);
    let parent = src_path.parent().unwrap_or_else(|| Path::new("."));
    let desired = parent.join(format!("{stem}.{}", parsed_tier.extension()));
    let out_path = unique_output_path(&desired);
    let src_encrypted = legacy_pw.is_some() || is_legacy_archive_encrypted(&src_path);
    let (encryption, pack_pw) = if src_encrypted {
        match legacy_pw.clone() {
            Some(pw) => (EncryptionMode::FullStealth, Some(pw)),
            None => (EncryptionMode::None, None),
        }
    } else {
        (EncryptionMode::None, None)
    };
    let opts = PackOptions {
        tier: parsed_tier,
        encryption,
        password: pack_pw,
        build_index: true,
        ..Default::default()
    };

    let title = tr_ui(
        &format!("转换为 .{}", parsed_tier.extension()),
        &format!("轉換為 .{}", parsed_tier.extension()),
        &format!("Converting to .{}", parsed_tier.extension()),
        &format!(".{} へ変換中", parsed_tier.extension()),
    );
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

fn detect_archive_encrypted(path: &Path) -> bool {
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

fn detect_source_format_code(path: &Path) -> String {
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

fn paths_refer_to_same_file(a: &Path, b: &Path) -> bool {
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

#[derive(Deserialize)]
struct ConvertArchiveRequest {
    input_path: String,
    output_path: String,
    target_format: String,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    overwrite: Option<bool>,
    #[serde(default)]
    preserve_password: Option<bool>,
}

#[tauri::command]
async fn convert_archive_to(
    app: AppHandle,
    state: State<'_, AppState>,
    req: ConvertArchiveRequest,
) -> Result<PackResultDto, CmdError> {
    let src_str = req.input_path.trim();
    let out_str = req.output_path.trim();
    if src_str.is_empty() {
        return Err(CmdError::loc(
            "源压缩包路径不能为空",
            "來源壓縮包路徑不能為空",
            "Source archive path is empty",
            "変換元アーカイブのパスが空です",
        ));
    }
    if out_str.is_empty() {
        return Err(CmdError::loc(
            "请指定输出文件路径",
            "請指定輸出檔案路徑",
            "Specify an output file path",
            "出力先ファイルパスを指定してください",
        ));
    }

    let src_pb = PathBuf::from(src_str);
    if !src_pb.is_file() {
        return Err(CmdError::loc(
            "源压缩包文件不存在",
            "來源壓縮包檔案不存在",
            "Source archive file does not exist",
            "変換元アーカイブが見つかりません",
        ));
    }
    let out_pb = PathBuf::from(out_str);
    if paths_refer_to_same_file(&src_pb, &out_pb) {
        return Err(CmdError::loc(
            "输出路径不能与源压缩包相同，请更换格式、文件名或保存目录",
            "輸出路徑不能與來源壓縮包相同，請更換格式、檔名或儲存資料夾",
            "Output file cannot be the same as the source archive",
            "出力先は変換元アーカイブと同じファイルにできません",
        ));
    }
    let overwrite = req.overwrite.unwrap_or(false);
    if out_pb.exists() && !overwrite {
        return Err(CmdError::loc(
            "目标文件已存在，请更改文件名或勾选「覆盖已存在的同名文件」",
            "目標檔案已存在，請更改檔名或勾選「覆蓋已存在的同名檔案」",
            "Target file already exists. Rename it or enable overwrite.",
            "出力先ファイルが既に存在します。名前を変更するか上書きを有効にしてください。",
        ));
    }

    enum TargetFmt {
        Mizar(Tier),
        Legacy(LegacyFormat),
    }

    let target_fmt = match req.target_format.trim().to_ascii_lowercase().as_str() {
        "fast" | "mzf" => TargetFmt::Mizar(Tier::Fast),
        "balanced" | "mzb" => TargetFmt::Mizar(Tier::Balanced),
        "extreme" | "mzx" => TargetFmt::Mizar(Tier::Extreme),
        "zip" => TargetFmt::Legacy(LegacyFormat::Zip),
        "7z" => TargetFmt::Legacy(LegacyFormat::SevenZ),
        "targz" | "tar.gz" | "tgz" => TargetFmt::Legacy(LegacyFormat::TarGz),
        other => {
            return Err(CmdError::plain(format!(
                "{}{other}",
                tr_ui(
                    "不支持的目标转换格式：",
                    "不支援的目標轉換格式：",
                    "Unsupported target format: ",
                    "未対応の変換先形式: ",
                )
            )));
        }
    };

    let session_pw = {
        let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        let same_open = guard
            .archive_path
            .as_ref()
            .map(|p| paths_refer_to_same_file(p, &src_pb))
            .unwrap_or(false);
        if same_open {
            guard
                .archive_password
                .clone()
                .or_else(|| guard.legacy.as_ref().and_then(|l| l.password.clone()))
        } else {
            None
        }
    };
    let pw_zero = req
        .password
        .filter(|s| !s.is_empty())
        .map(Zeroizing::new)
        .or(session_pw);
    let preserve_password = req.preserve_password.unwrap_or(true);
    let src_detected_encrypted = detect_archive_encrypted(&src_pb);
    if preserve_password
        && src_detected_encrypted
        && matches!(target_fmt, TargetFmt::Legacy(LegacyFormat::Tar | LegacyFormat::TarGz))
    {
        return Err(CmdError::loc(
            "TAR.GZ 格式不支持密码加密。如需保留密码，请选择 .mzf / .mzb / .mzx / .zip / .7z；若确认转为无密码的 .tar.gz，请取消勾选「保留原密码」。",
            "TAR.GZ 格式不支援密碼加密。如需保留密碼，請選擇 .mzf / .mzb / .mzx / .zip / .7z；若確認轉為無密碼的 .tar.gz，請取消勾選「保留原密碼」。",
            "TAR.GZ does not support password encryption. Choose .mzf / .mzb / .mzx / .zip / .7z to keep the password, or uncheck \"Keep original password\" to output unencrypted TAR.GZ.",
            "TAR.GZ 形式はパスワード暗号化に対応していません。パスワードを維持するには .mzf / .mzb / .mzx / .zip / .7z を選択するか、「元のパスワードを維持」のチェックを外してください。",
        ));
    }

    let title = match &target_fmt {
        TargetFmt::Mizar(t) => tr_ui(
            &format!("转换为 .{}", t.extension()),
            &format!("轉換為 .{}", t.extension()),
            &format!("Converting to .{}", t.extension()),
            &format!(".{} へ変換中", t.extension()),
        ),
        TargetFmt::Legacy(f) => tr_ui(
            &format!("转换为 {}", f.display_name()),
            &format!("轉換為 {}", f.display_name()),
            &format!("Converting to {}", f.display_name()),
            &format!("{} へ変換中", f.display_name()),
        ),
    };
    let on_prog = emit_progress_factory(app, title, Instant::now());

    let res = tauri::async_runtime::spawn_blocking(move || -> Result<PackResultDto, MizarError> {
        let src_is_mizar = is_mizar_file(&src_pb);
        let pw_ref = pw_zero.as_deref().map(|s| s.as_str());
        if preserve_password && src_detected_encrypted && pw_ref.is_none() {
            return Err(MizarError::PasswordRequired);
        }

        // Fast streaming path: legacy archive -> Mizar archive (zero-temp in RAM up to 512 MiB)
        if !src_is_mizar {
            if let TargetFmt::Mizar(tier) = target_fmt {
                let (out_enc, out_pw) = if preserve_password && src_detected_encrypted {
                    match pw_zero.clone() {
                        Some(pw) => (EncryptionMode::FullStealth, Some(pw)),
                        None => (EncryptionMode::None, None),
                    }
                } else {
                    (EncryptionMode::None, None)
                };
                let pack_opts = PackOptions {
                    tier,
                    encryption: out_enc,
                    password: out_pw,
                    build_index: true,
                    ..Default::default()
                };
                let stats = convert_legacy_to_mizar_with_progress(
                    &src_pb,
                    &out_pb,
                    pw_ref,
                    &pack_opts,
                    Some(&on_prog),
                )?;
                return Ok(PackResultDto {
                    output_path: stats.output_path.to_string_lossy().into_owned(),
                    files_packed: stats.file_count,
                    raw_bytes: stats.raw_bytes,
                    archive_bytes: stats.archive_bytes,
                    deduplicated_refs: stats.deduplicated_refs,
                    elapsed_ms: stats.elapsed_ms as u64,
                });
            }
        }

        // General path: Mizar -> Mizar, Mizar -> Legacy, or Legacy -> Legacy via private temp stage
        let salt = mizar_crypto::generate_salt();
        let nonce = u64::from_le_bytes(salt[..8].try_into().unwrap());
        let stage_dir = std::env::temp_dir().join(format!(
            "mizar-conv-{}-{:016x}",
            std::process::id(),
            nonce
        ));
        create_private_dir_all(&stage_dir)?;
        struct StageGuard(PathBuf);
        impl Drop for StageGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _stage_guard = StageGuard(stage_dir.clone());

        let guard_opts = ExtractOptions {
            overwrite: true,
            ..Default::default()
        };
        let ext_cb = |ev: ProgressEvent| {
            on_prog(ProgressEvent {
                phase: ev.phase,
                fraction: 0.45 * ev.fraction.clamp(0.0, 1.0),
                done_bytes: ev.done_bytes,
                total_bytes: ev.total_bytes,
                detail: ev.detail,
            });
        };
        let (src_was_encrypted, src_mizar_enc_mode) = if src_is_mizar {
            let arc = MizarArchive::open(&src_pb, pw_ref)?;
            let mode = arc.header().encryption_mode;
            if mode.is_encrypted() && preserve_password && pw_ref.is_none() {
                return Err(MizarError::PasswordRequired);
            }
            arc.extract_all_with_progress(&stage_dir, &guard_opts, Some(&ext_cb))?;
            (mode.is_encrypted(), mode)
        } else {
            extract_legacy_with_progress(&src_pb, &stage_dir, &guard_opts, pw_ref, Some(&ext_cb))?;
            (src_detected_encrypted, EncryptionMode::FullStealth)
        };

        let transfer_pw: Option<Zeroizing<String>> = if preserve_password && src_was_encrypted {
            pw_zero.clone()
        } else {
            None
        };

        let pack_cb = |ev: ProgressEvent| {
            on_prog(ProgressEvent {
                phase: ev.phase,
                fraction: 0.45 + 0.55 * ev.fraction.clamp(0.0, 1.0),
                done_bytes: ev.done_bytes,
                total_bytes: ev.total_bytes,
                detail: ev.detail,
            });
        };
        let is_empty = std::fs::read_dir(&stage_dir)?
            .next()
            .is_none();

        match target_fmt {
            TargetFmt::Mizar(tier) => {
                let target_enc = if transfer_pw.is_some() {
                    match src_mizar_enc_mode {
                        EncryptionMode::ContentOnly => EncryptionMode::ContentOnly,
                        _ => EncryptionMode::FullStealth,
                    }
                } else {
                    EncryptionMode::None
                };
                let pack_opts = PackOptions {
                    tier,
                    encryption: target_enc,
                    password: transfer_pw,
                    build_index: true,
                    ..Default::default()
                };
                let stats = if is_empty {
                    pack_virtual_entries_with_progress(
                        Vec::new(),
                        &out_pb,
                        &pack_opts,
                        Some(&pack_cb),
                    )?
                } else {
                    pack_paths_with_progress(
                        std::slice::from_ref(&stage_dir),
                        &out_pb,
                        &pack_opts,
                        Some(&pack_cb),
                    )?
                };
                Ok(PackResultDto {
                    output_path: stats.output_path.to_string_lossy().into_owned(),
                    files_packed: stats.file_count,
                    raw_bytes: stats.raw_bytes,
                    archive_bytes: stats.archive_bytes,
                    deduplicated_refs: stats.deduplicated_refs,
                    elapsed_ms: stats.elapsed_ms as u64,
                })
            }
            TargetFmt::Legacy(fmt) => {
                let stats = pack_legacy_with_password_and_progress(
                    std::slice::from_ref(&stage_dir),
                    &out_pb,
                    fmt,
                    transfer_pw.as_deref().map(|s| s.as_str()),
                    Some(&pack_cb),
                )?;
                Ok(PackResultDto {
                    output_path: stats.output_path.to_string_lossy().into_owned(),
                    files_packed: stats.file_count,
                    raw_bytes: stats.raw_bytes,
                    archive_bytes: stats.archive_bytes,
                    deduplicated_refs: 0,
                    elapsed_ms: stats.elapsed_ms as u64,
                })
            }
        }
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?
    .map_err(CmdError::from_mizar)?;

    Ok(res)
}

#[tauri::command]
async fn extract_archive(
    app: AppHandle,
    state: State<'_, AppState>,
    req: ExtractRequest,
) -> Result<ExtractResultDto, CmdError> {
    // Mode 1: Quick extract (or "Extract To...") launched from Explorer context menu
    if let Some(qpath) = req.quick_archive {
        let arc_pb = PathBuf::from(qpath);
        let to_sub = req.quick_to_subfolder.unwrap_or(true);
        let overwrite = req.overwrite.unwrap_or(false);
        let base_dir = req
            .dest_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| arc_pb.parent().unwrap_or_else(|| Path::new(".")).to_path_buf());
        let dest = if to_sub {
            let sub = base_dir.join(strip_archive_stem(&arc_pb));
            if overwrite {
                sub
            } else {
                unique_output_path(&sub)
            }
        } else {
            base_dir
        };
        let pw_zero = req.password.filter(|s| !s.is_empty()).map(Zeroizing::new);
        let title = if to_sub {
            tr_ui("解压到文件夹", "解壓至資料夾", "Extracting to folder", "フォルダへ展開中")
        } else {
            tr_ui("解压到选定文件夹", "解壓至選定資料夾", "Extracting to folder", "指定フォルダへ展開中")
        };
        let on_prog = emit_progress_factory(app, title, Instant::now());

        let (stats, final_dest) = tauri::async_runtime::spawn_blocking(move || {
            let opts = ExtractOptions {
                overwrite,
                ..Default::default()
            };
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
                    message: tr_ui("已取消解压", "已取消解壓", "Extraction cancelled", "展開をキャンセルしました"),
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
        let selected = req.selected_paths;
        let title = if !selected.is_empty() {
            tr_ui(
                &format!("提取 {} 项", selected.len()),
                &format!("擷取 {} 項", selected.len()),
                &format!("Extracting {} item(s)", selected.len()),
                &format!("{} 項目を展開中", selected.len()),
            )
        } else {
            tr_ui(
                &format!("解压 {}", leg.format.display_name()),
                &format!("解壓 {}", leg.format.display_name()),
                &format!("Extracting {}", leg.format.display_name()),
                &format!("{} を展開中", leg.format.display_name()),
            )
        };
        let on_prog = emit_progress_factory(app, title, Instant::now());
        let dest_clone = dest_dir.clone();
        let stats = tauri::async_runtime::spawn_blocking(move || {
            let opts = ExtractOptions::default();
            let pw = leg.password.as_deref().map(|s| s.as_str());
            if selected.is_empty() {
                extract_legacy_with_progress(&leg.path, &dest_clone, &opts, pw, Some(&on_prog))
            } else {
                extract_legacy_selected_with_progress(
                    &leg.path,
                    &selected,
                    &dest_clone,
                    &opts,
                    pw,
                    Some(&on_prog),
                )
            }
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
        return Err(CmdError::loc(
            "请先打开一个压缩包",
            "請先開啟一個壓縮包",
            "Open an archive first",
            "先にアーカイブを開いてください",
        ));
    };

    let selected = req.selected_paths;
    let title = if !selected.is_empty() {
        let n = selected.len();
        tr_ui(
            &format!("提取 {n} 项"),
            &format!("擷取 {n} 項"),
            &format!("Extracting {n} items"),
            &format!("{n} 件を展開中"),
        )
    } else {
        tr_ui("解压全部文件", "解壓全部檔案", "Extracting all files", "すべて展開中")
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

    let dlg_title = tr_ui("提取文件", "擷取檔案", "Extract file", "ファイルを展開");
    let save_to = tauri::async_runtime::spawn_blocking(move || {
        rfd::FileDialog::new()
            .set_title(&dlg_title)
            .set_file_name(&default_name)
            .save_file()
    })
    .await
    .map_err(|e| CmdError::plain(e.to_string()))?;

    let Some(save_to) = save_to else {
        return Err(CmdError {
            code: "CANCELLED",
            message: tr_ui("已取消保存", "已取消儲存", "Save cancelled", "保存をキャンセルしました"),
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
            return Err(MizarError::InvalidInput(tr_ui(
                "当前未打开压缩包",
                "目前未開啟壓縮包",
                "No archive is currently open",
                "アーカイブが開かれていません",
            )));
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
        return Err(CmdError::loc(
            "未选择任何待追加的文件或文件夹",
            "未選擇任何待加入的檔案或資料夾",
            "No files or folders selected to add",
            "追加するファイルまたはフォルダが選択されていません",
        ));
    }
    let (arc_path, pw) = {
        let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        if guard.remote_url.is_some() {
            return Err(CmdError::loc(
                "网络直读压缩包为只读视图，不支持尾部增量追加",
                "網路直讀壓縮包為唯讀檢視，不支援增量加入",
                "Remote archives are read-only and cannot be modified",
                "リモートアーカイブは読み取り専用です",
            ));
        }
        let Some(ref p) = guard.archive_path else {
            return Err(CmdError::loc(
                "请先打开 Mizar 压缩包",
                "請先開啟 Mizar 壓縮包",
                "Open a Mizar archive first",
                "先に Mizar アーカイブを開いてください",
            ));
        };
        if guard.archive.is_none() {
            return Err(CmdError::loc(
                "仅 Mizar 格式支持增量追加",
                "僅 Mizar 格式支援增量加入",
                "Only native Mizar archives support incremental append",
                "増分追加は Mizar 形式のみ対応しています",
            ));
        }
        if is_split_volume_path(p) {
            return Err(CmdError::loc(
                "分卷压缩包暂不支持增量追加，请先合并为单包",
                "分卷壓縮包暫不支援增量加入，請先合併為單檔",
                "Merge split volumes before adding files",
                "ファイルを追加する前に分割ボリュームを結合してください",
            ));
        }
        (p.clone(), guard.archive_password.clone())
    };

    let file_paths: Vec<PathBuf> = inputs.into_iter().map(PathBuf::from).collect();
    let on_prog = emit_progress_factory(
        app,
        tr_ui("添加文件", "加入檔案", "Adding files", "ファイルを追加中"),
        Instant::now(),
    );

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
        return Err(CmdError::loc(
            "请先勾选要移除的文件或文件夹",
            "請先勾選要移除的檔案或資料夾",
            "Select files or folders to remove first",
            "削除するファイルまたはフォルダを選択してください",
        ));
    }
    let (arc_path, pw) = {
        let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        if guard.remote_url.is_some() {
            return Err(CmdError::loc(
                "网络直读压缩包为只读视图，不支持增量移除",
                "網路直讀壓縮包為唯讀檢視，不支援增量移除",
                "Remote archives are read-only and cannot be modified",
                "リモートアーカイブは読み取り専用です",
            ));
        }
        let Some(ref p) = guard.archive_path else {
            return Err(CmdError::loc(
                "请先打开 Mizar 压缩包",
                "請先開啟 Mizar 壓縮包",
                "Open a Mizar archive first",
                "先に Mizar アーカイブを開いてください",
            ));
        };
        if guard.archive.is_none() {
            return Err(CmdError::loc(
                "仅 Mizar 格式支持增量移除",
                "僅 Mizar 格式支援增量移除",
                "Only native Mizar archives support removing entries",
                "項目の削除は Mizar 形式のみ対応しています",
            ));
        }
        if is_split_volume_path(p) {
            return Err(CmdError::loc(
                "分卷压缩包暂不支持增量移除，请先合并为单包",
                "分卷壓縮包暫不支援增量移除，請先合併為單檔",
                "Merge split volumes before removing entries",
                "項目を削除する前に分割ボリュームを結合してください",
            ));
        }
        (p.clone(), guard.archive_password.clone())
    };

    let on_prog = emit_progress_factory(
        app,
        tr_ui("移除条目", "移除項目", "Removing items", "項目を削除中"),
        Instant::now(),
    );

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
        return Err(CmdError::loc(
            "当前未打开 Mizar 压缩包",
            "目前未開啟 Mizar 壓縮包",
            "No Mizar archive is currently open",
            "Mizar アーカイブが開かれていません",
        ));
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
        return Err(CmdError::loc(
            "当前未打开 Mizar 压缩包",
            "目前未開啟 Mizar 壓縮包",
            "No Mizar archive is currently open",
            "Mizar アーカイブが開かれていません",
        ));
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
        return Err(CmdError::loc(
            "当前未打开 Mizar 压缩包",
            "目前未開啟 Mizar 壓縮包",
            "No Mizar archive is currently open",
            "Mizar アーカイブが開かれていません",
        ));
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
            return Err(CmdError::loc(
                "网络直读压缩包为只读视图，不支持整理瘦身",
                "網路直讀壓縮包為唯讀檢視，不支援整理瘦身",
                "Remote archives are read-only and cannot be compacted",
                "リモートアーカイブは読み取り専用のため最適化できません",
            ));
        }
        let Some(p) = guard.archive_path.clone() else {
            return Err(CmdError::loc(
                "当前未打开 Mizar 压缩包",
                "目前未開啟 Mizar 壓縮包",
                "No Mizar archive is currently open",
                "Mizar アーカイブが開かれていません",
            ));
        };
        if is_split_volume_path(&p) {
            return Err(CmdError::loc(
                "分卷压缩包请先合并为单包后再整理瘦身",
                "分卷壓縮包請先合併為單檔後再整理瘦身",
                "Merge split volumes before compacting",
                "最適化する前に分割ボリュームを結合してください",
            ));
        }
        guard.unmount_if_active();
        guard.archive = None;
        guard.latest_archive = None;
        (p, guard.archive_password.clone())
    };

    let p_clone = arc_path.clone();
    let pw_clone = pw.clone();
    let on_prog = emit_progress_factory(
        app,
        tr_ui("整理压缩包", "整理壓縮包", "Compacting archive", "アーカイブを最適化中"),
        Instant::now(),
    );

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
        return Err(CmdError::loc(
            "请先打开 Mizar 压缩包",
            "請先開啟 Mizar 壓縮包",
            "Open a Mizar archive first",
            "先に Mizar アーカイブを開いてください",
        ));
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
        return Err(CmdError::loc(
            "仅 Mizar 压缩包支持免解压全文检索",
            "僅 Mizar 壓縮包支援免解壓全文搜尋",
            "Zero-extract full-text search is only supported for Mizar archives",
            "展開なしの全文検索は Mizar アーカイブのみ対応しています",
        ));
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
            return Err(CmdError::loc(
                "当前未打开压缩包",
                "目前未開啟壓縮包",
                "No archive is currently open",
                "アーカイブが開かれていません",
            ));
        };
        if bytes.len() > MAX_IMG_BYTES {
            return Err(CmdError::loc(
                "图片超过 32 MiB 内存预览上限，请双击调用本机看图软件或单独提取",
                "圖片超過 32 MiB 記憶體預覽上限，請雙擊使用預設程式開啟或單獨擷取",
                "Image exceeds 32 MiB in-memory preview limit; double-click to open with the default app or extract it",
                "画像が 32 MiB のメモリプレビュー上限を超えています。外部アプリで開くか展開してください",
            ));
        }
        // Header-only format & dimension verification (immune to multi-GB PNG/GIF pixel bombs!)
        let reader = image::ImageReader::new(std::io::Cursor::new(&bytes))
            .with_guessed_format()
            .map_err(|e| CmdError::plain(format!("{}: {e}", tr_ui("图片格式识别失败", "圖片格式識別失敗", "Failed to detect image format", "画像形式の判別に失敗"))))?;
        let guessed_fmt = reader.format().ok_or_else(|| {
            CmdError::loc(
                "不支持的图片格式或文件已损坏",
                "不支援的圖片格式或檔案已損壞",
                "Unsupported or corrupted image file",
                "未対応または破損した画像ファイルです",
            )
        })?;
        let (w, h) = reader
            .into_dimensions()
            .map_err(|e| CmdError::plain(format!("{}: {e}", tr_ui("图片头解析失败", "圖片標頭解析失敗", "Failed to read image dimensions", "画像サイズの解析に失敗"))))?;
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
                    return Err(CmdError::loc(
                        "该文件超过 256 MiB 临时打开上限，请先提取到本地目录后再打开",
                        "該檔案超過 256 MiB 暫時開啟上限，請先擷取至本機資料夾後再開啟",
                        "File exceeds the 256 MiB ephemeral open limit; extract it locally first",
                        "ファイルが 256 MiB の一時展開上限を超えています。先に展開してから開いてください",
                    ));
                }
            }
        } else if let Some(ref arc) = arc_opt {
            if let Some(ent) = arc.files().iter().find(|e| e.path == ap) {
                if ent.size > MAX_NATIVE_OPEN_BYTES {
                    return Err(CmdError::loc(
                        "该文件超过 256 MiB 临时打开上限，请先提取到本地目录后再打开",
                        "該檔案超過 256 MiB 暫時開啟上限，請先擷取至本機資料夾後再開啟",
                        "File exceeds the 256 MiB ephemeral open limit; extract it locally first",
                        "ファイルが 256 MiB の一時展開上限を超えています。先に展開してから開いてください",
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
            return Err(CmdError::loc(
                "当前未打开压缩包",
                "目前未開啟壓縮包",
                "No archive is currently open",
                "アーカイブが開かれていません",
            ));
        };
        if (bytes.len() as u64) > MAX_NATIVE_OPEN_BYTES {
            return Err(CmdError::loc(
                "该文件超过 256 MiB 临时打开上限，请先提取到本地目录后再打开",
                "該檔案超過 256 MiB 暫時開啟上限，請先擷取至本機資料夾後再開啟",
                "File exceeds the 256 MiB ephemeral open limit; extract it locally first",
                "ファイルが 256 MiB の一時展開上限を超えています。先に展開してから開いてください",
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

fn create_private_dir_all(dir: &Path) -> std::io::Result<()> {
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
    create_private_dir_all(sandbox_root).map_err(|e| {
        format!(
            "{}{e}",
            tr_ui(
                "创建临时沙箱目录失败：",
                "建立暫時沙箱資料夾失敗：",
                "Failed to create temporary preview directory: ",
                "一時プレビューディレクトリの作成に失敗しました: ",
            )
        )
    })?;
    let slot_dir = sandbox_root.join(format!("{seq}"));
    create_private_dir_all(&slot_dir).map_err(|e| {
        format!(
            "{}{e}",
            tr_ui(
                "创建临时沙箱目录失败：",
                "建立暫時沙箱資料夾失敗：",
                "Failed to create temporary preview directory: ",
                "一時プレビューディレクトリの作成に失敗しました: ",
            )
        )
    })?;
    let temp_file = slot_dir.join(final_name);
    std::fs::write(&temp_file, bytes).map_err(|e| {
        format!(
            "{}{e}",
            tr_ui(
                "写入临时查看文件失败：",
                "寫入暫時檢視檔案失敗：",
                "Failed to write temporary preview file: ",
                "一時プレビューファイルの書き込みに失敗しました: ",
            )
        )
    })?;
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
        Err(tr_ui(
            &format!("系统未找到该文件类型的默认关联软件（错误码 {rc}）"),
            &format!("系統未找到該檔案類型的預設關聯軟體（錯誤碼 {rc}）"),
            &format!("No default application is associated with this file type (error {rc})"),
            &format!("このファイル形式の既定アプリが見つかりません (エラー {rc})"),
        ))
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
        .map_err(|e| {
            format!(
                "{}{e}",
                tr_ui(
                    "调用系统默认程序失败：",
                    "呼叫系統預設程式失敗：",
                    "Failed to open with system default application: ",
                    "システムの既定アプリ起動に失敗しました: ",
                )
            )
        })?;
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

#[cfg(target_os = "linux")]
fn is_process_alive(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

#[cfg(all(unix, not(target_os = "linux")))]
fn is_process_alive(pid: u32) -> bool {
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

#[cfg(all(not(windows), not(unix)))]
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
            return Err(CmdError::loc(
                "远程压缩包不支持本地切分分卷",
                "遠端壓縮包不支援本機切分分卷",
                "Remote archives cannot be split locally",
                "リモートアーカイブは分割できません",
            ));
        }
        let Some(p) = guard.archive_path.clone() else {
            return Err(CmdError::loc(
                "请先打开一个本地 Mizar 压缩包",
                "請先開啟一個本機 Mizar 壓縮包",
                "Open a local Mizar archive first",
                "ローカルの Mizar アーカイブを開いてください",
            ));
        };
        if is_split_volume_path(&p) {
            return Err(CmdError::loc(
                "当前压缩包已经是分卷格式",
                "目前壓縮包已經是分卷格式",
                "This archive is already split into volumes",
                "このアーカイブはすでに分割されています",
            ));
        }
        if !keep_original {
            guard.unmount_if_active();
            guard.archive = None;
            guard.latest_archive = None;
        }
        (p, guard.archive_password.clone())
    };
    let on_prog = emit_progress_factory(
        app,
        tr_ui("切分分卷", "分割分卷", "Splitting volumes", "ボリューム分割中"),
        Instant::now(),
    );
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
                    let dlg_title = tr_ui(
                        "选择任意分卷文件（如 *.part001.mzb 或 *.mzb.001）",
                        "選擇任意分卷檔案（如 *.part001.mzb 或 *.mzb.001）",
                        "Select any volume file (e.g. *.part001.mzb or *.mzb.001)",
                        "分割ボリュームを選択 (*.part001.mzb / *.mzb.001)",
                    );
                    let f_vol = tr_ui(
                        "Mizar 分卷文件 (*.part001.mzf/.mzb/.mzx, *.001)",
                        "Mizar 分卷檔案 (*.part001.mzf/.mzb/.mzx, *.001)",
                        "Mizar Split Volumes (*.part001.mzf/.mzb/.mzx, *.001)",
                        "Mizar 分割ボリューム (*.part001.mzf/.mzb/.mzx, *.001)",
                    );
                    let f_all = tr_ui("所有文件", "所有檔案", "All Files", "すべてのファイル");
                    let picked = tauri::async_runtime::spawn_blocking(move || {
                        rfd::FileDialog::new()
                            .set_title(&dlg_title)
                            .add_filter(&f_vol, &["mzf", "mzb", "mzx", "001", "002", "003"])
                            .add_filter(&f_all, &["*"])
                            .pick_file()
                    })
                    .await
                    .map_err(|e| CmdError::plain(e.to_string()))?;
                    let Some(p) = picked else {
                        return Err(CmdError {
                            code: "CANCELLED",
                            message: tr_ui(
                                "已取消合卷",
                                "已取消合併分卷",
                                "Volume merge cancelled",
                                "ボリューム結合をキャンセルしました",
                            ),
                        });
                    };
                    p
                }
            }
        }
    };

    let on_prog = emit_progress_factory(
        app,
        tr_ui("合并分卷压缩包", "合併分卷壓縮包", "Merging volumes", "ボリュームを結合中"),
        Instant::now(),
    );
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
            return Err(CmdError::loc(
                "远程压缩包不支持修改密码",
                "遠端壓縮包不支援修改密碼",
                "Password cannot be changed on remote archives",
                "リモートアーカイブのパスワードは変更できません",
            ));
        }
        let Some(p) = guard.archive_path.clone() else {
            return Err(CmdError::loc(
                "请先打开一个本地加密压缩包",
                "請先開啟一個本機加密壓縮包",
                "Open a local encrypted archive first",
                "ローカルの暗号化アーカイブを開いてください",
            ));
        };
        if is_split_volume_path(&p) {
            return Err(CmdError::loc(
                "分卷压缩包请先合并后再修改密码",
                "分卷壓縮包請先合併後再修改密碼",
                "Merge split volumes before changing passwords",
                "パスワードを変更する前に分割ボリュームを結合してください",
            ));
        }
        let pw = old_password
            .filter(|s| !s.is_empty())
            .map(Zeroizing::new)
            .or_else(|| guard.archive_password.clone())
            .ok_or_else(|| {
                CmdError::loc(
                    "请输入原密码",
                    "請輸入目前密碼",
                    "Enter the current password",
                    "現在のパスワードを入力してください",
                )
            })?;
        let cached = guard.archive_password.clone();
        guard.unmount_if_active();
        guard.archive = None;
        guard.latest_archive = None;
        (p, pw, cached)
    };

    let new_pw = Zeroizing::new(new_password);
    let p_clone = arc_path.clone();
    let new_pw_clone = new_pw.clone();
    let on_prog = emit_progress_factory(
        app,
        tr_ui("更改密码", "變更密碼", "Changing password", "パスワード変更中"),
        Instant::now(),
    );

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
        return Err(CmdError::loc(
            "网络直读压缩包不支持远程修改钥匙环",
            "網路直讀壓縮包不支援遠端修改鑰匙圈",
            "Remote archives do not support modifying key rings",
            "リモートアーカイブのキーリングは変更できません",
        ));
    }
    let Some(p) = guard.archive_path.clone() else {
        return Err(CmdError::loc(
            "请先打开一个本地多密码分权限压缩包",
            "請先開啟一個本機多密碼分權限壓縮包",
            "Open a local multi-key archive first",
            "ローカルのマルチキーアーカイブを開いてください",
        ));
    };
    if is_split_volume_path(&p) {
        return Err(CmdError::loc(
            "分卷压缩包请先合卷后再管理钥匙环",
            "分卷壓縮包請先合併後再管理鑰匙圈",
            "Merge split volumes before managing keys",
            "キーを管理する前に分割ボリュームを結合してください",
        ));
    }
    let pw = explicit
        .filter(|s| !s.is_empty())
        .map(Zeroizing::new)
        .or_else(|| guard.archive_password.clone())
        .ok_or_else(|| {
            CmdError::loc(
                "需要管理员主密码才能管理钥匙环",
                "需要管理員主密碼才能管理鑰匙圈",
                "Master password is required to manage keys",
                "キーを管理するにはマスターパスワードが必要です",
            )
        })?;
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
        return Err(CmdError::loc(
            "请先选择至少一个包含 Mizar 压缩包的文件夹或文件",
            "請先選擇至少一個包含 Mizar 壓縮包的資料夾或檔案",
            "Select at least one Mizar archive or folder first",
            "Mizar アーカイブまたはフォルダを1つ以上選択してください",
        ));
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
            return Err(CmdError::loc(
                "请先打开一个 Mizar 压缩包",
                "請先開啟一個 Mizar 壓縮包",
                "Open a Mizar archive first",
                "先に Mizar アーカイブを開いてください",
            ));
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
            .ok_or_else(|| {
                CmdError::loc(
                    "当前没有已挂载的虚拟盘",
                    "目前沒有已掛載的虛擬磁碟機",
                    "No virtual drive is currently mounted",
                    "マウント中の仮想ドライブはありません",
                )
            })?
    };
    open_with_os_default(Path::new(&drive_root)).map_err(CmdError::plain)
}

fn main() {
    sweep_stale_ephemeral_roots();
    sweep_stale_mounts();
    let startup = parse_startup_payload();
    let compact_dims: Option<(u32, u32)> = match startup {
        StartupPayload::QuickExtract { .. }
        | StartupPayload::QuickPack { .. }
        | StartupPayload::QuickPackLegacy { .. }
        | StartupPayload::QuickConvert { .. } => Some((460, 215)),
        StartupPayload::ExtractToDialog { .. } => Some((510, 420)),
        StartupPayload::PackToDialog { .. } => Some((530, 480)),
        StartupPayload::ConvertToDialog { source_encrypted, .. } => {
            Some((530, if source_encrypted { 548 } else { 515 }))
        }
        _ => None,
    };
    let is_compact = compact_dims.is_some();
    let prefs = load_window_prefs();
    set_active_ui_lang(UiLang::from_code(prefs.lang.as_deref()));
    let initial_prefs = prefs.clone();

    let app = tauri::Builder::default()
        .manage(AppState::new(startup, prefs, is_compact))
        .setup(move |app| {
            if let Some(win) = app.get_webview_window("main") {
                apply_native_window_theme(&win, initial_prefs.dark);
                if let Some((cw, ch)) = compact_dims {
                    apply_compact_window_layout(&win, cw, ch);
                } else {
                    apply_full_window_layout(&win, &initial_prefs);
                }
                let _ = win.show();
                // Re-apply DWM attributes once visible so Windows 11 commits the exact caption bar color
                apply_native_window_theme(&win, initial_prefs.dark);
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            match event {
                WindowEvent::DragDrop(dd) => {
                    if let Some(st) = window.try_state::<AppState>() {
                        if st.is_dragging_out.load(Ordering::Relaxed) {
                            return;
                        }
                    }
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
                WindowEvent::Moved(_) | WindowEvent::Resized(_) => {
                    if let Some(st) = window.try_state::<AppState>() {
                        if !st.compact_mode.load(Ordering::Relaxed) {
                            let minimized = window.is_minimized().unwrap_or(false);
                            if !minimized {
                                let maximized = window.is_maximized().unwrap_or(false);
                                if let Ok(mut prefs) = st.prefs.lock() {
                                    prefs.maximized = maximized;
                                    if !maximized {
                                        if let Ok(sz) = window.inner_size() {
                                            let scale = window.scale_factor().unwrap_or(1.0).clamp(0.5, 4.0);
                                            let lw = ((sz.width as f64) / scale).round() as u32;
                                            let lh = ((sz.height as f64) / scale).round() as u32;
                                            if lw >= 820 && lh >= 520 {
                                                prefs.width = lw;
                                                prefs.height = lh;
                                                prefs.logical = true;
                                            }
                                        }
                                        if let Ok(pos) = window.outer_position() {
                                            if pos.x > -16000 && pos.y > -16000 {
                                                prefs.x = Some(pos.x);
                                                prefs.y = Some(pos.y);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                WindowEvent::CloseRequested { .. } => {
                    if let Some(st) = window.try_state::<AppState>() {
                        if !st.compact_mode.load(Ordering::Relaxed) {
                            if let Ok(prefs) = st.prefs.lock() {
                                save_window_prefs(&prefs);
                            }
                        }
                    }
                }
                _ => {}
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_init_state,
            close_app_window,
            open_docs_url,
            set_window_theme,
            set_ui_lang,
            set_window_mode,
            set_window_title,
            start_drag_out,
            list_external_locales,
            open_locales_dir,
            toggle_preview_pane,
            pick_open_archive,
            pick_pack_files,
            pick_pack_folder,
            pick_save_archive,
            pick_extract_dir,
            pick_folder_in,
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
            pack_legacy_custom,
            convert_legacy,
            convert_archive_to,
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

    app.run(|app_handle, event| match event {
        RunEvent::Exit => {
            if let Some(state) = app_handle.try_state::<AppState>() {
                state.cleanup();
            }
        }
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        RunEvent::Opened { urls } => {
            let paths: Vec<String> = urls
                .into_iter()
                .filter_map(|u| u.to_file_path().ok())
                .map(|p| p.to_string_lossy().into_owned())
                .collect();
            if paths.is_empty() {
                return;
            }
            if let Some(state) = app_handle.try_state::<AppState>() {
                if !state.frontend_ready.load(Ordering::Relaxed) {
                    if let Ok(mut startup) = state.startup.lock() {
                        if matches!(*startup, StartupPayload::None) {
                            if paths.len() == 1 {
                                let p = Path::new(&paths[0]);
                                if p.is_file()
                                    && (is_mizar_file(p) || detect_legacy_format(p).is_some())
                                {
                                    *startup = StartupPayload::Open {
                                        path: paths[0].clone(),
                                    };
                                    return;
                                }
                            }
                            *startup = StartupPayload::PackDialog {
                                paths,
                                from_context_menu: false,
                            };
                            return;
                        }
                    }
                }
            }
            if let Some(win) = app_handle.get_webview_window("main") {
                let _ = win.unminimize();
                let _ = win.set_focus();
                let _ = win.emit("mizar-open-files", paths);
            }
        }
        _ => {}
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

    #[test]
    fn frontend_i18n_and_tauri_invokes_match_exports() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let app_js = std::fs::read_to_string(manifest_dir.join("ui").join("app.js"))
            .expect("ui/app.js must exist");
        let i18n_js = std::fs::read_to_string(manifest_dir.join("ui").join("i18n.js"))
            .expect("ui/i18n.js must exist");
        let main_rs = std::fs::read_to_string(manifest_dir.join("src").join("main.rs"))
            .expect("src/main.rs must exist");

        // 1. Every `i18n.<method>` referenced in app.js must exist in window.MizarI18n exports
        let export_block = i18n_js
            .split("window.MizarI18n = {")
            .nth(1)
            .expect("MizarI18n export block missing");
        let mut exported_i18n = BTreeSet::new();
        for line in export_block.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("};") {
                break;
            }
            if let Some(ident) = trimmed
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .next()
                .filter(|s| !s.is_empty())
            {
                exported_i18n.insert(ident.to_string());
            }
        }
        let mut rest = app_js.as_str();
        while let Some(pos) = rest.find("i18n.") {
            rest = &rest[pos + 5..];
            let method: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !method.is_empty() {
                assert!(
                    exported_i18n.contains(&method),
                    "ui/app.js calls undefined i18n.{method} (exports: {exported_i18n:?})"
                );
            }
        }

        // 2. Every `invoke('<cmd>'` in app.js must be registered in generate_handler!
        let handler_block = main_rs
            .split("tauri::generate_handler![")
            .nth(1)
            .and_then(|s| s.split(']').next())
            .expect("generate_handler! block missing");
        let registered: BTreeSet<String> = handler_block
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let mut r2 = app_js.as_str();
        while let Some(pos) = r2.find("invoke('") {
            r2 = &r2[pos + 8..];
            if let Some(end) = r2.find('\'') {
                let cmd = &r2[..end];
                assert!(
                    registered.contains(cmd),
                    "ui/app.js invokes unregistered Tauri command '{cmd}'"
                );
            }
        }
    }
}
