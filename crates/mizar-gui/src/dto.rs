use std::path::Path;

use mizar_core::legacy::{
    detect_legacy_display_name, is_legacy_archive_encrypted, LegacyFormat,
};
use mizar_core::{
    detect_rich_doc, is_image_file, is_native_office_or_pdf, MizarArchive, RemoteStats, RichDocKind,
};
use mizar_format::{Codec, EncryptionMode, Tier};
use serde::{Deserialize, Serialize};

use crate::startup::StartupPayload;
use crate::state::LegacyArchiveView;
use crate::window_state::ShellMenuPrefs;

#[derive(Serialize)]
pub struct InitResponse {
    pub startup: StartupPayload,
    pub preview_pane_enabled: bool,
    pub shell_menu: ShellMenuPrefs,
    pub remember_passwords: bool,
    pub smart_extract_in_gui: bool,
    pub saved_password_count: usize,
    pub auto_check_updates: bool,
    pub update_mirror: String,
    pub custom_update_mirror: String,
    pub skipped_update_version: Option<String>,
    pub install_mode: &'static str,
    pub version: &'static str,
    pub dark: bool,
    pub theme_mode: String,
    pub compact_mode: bool,
    pub platform: &'static str,
    pub supports_shell_integration: bool,
    pub supports_virtual_mount: bool,
    pub supports_drag_out: bool,
    pub supports_secret_storage: bool,
}

#[derive(Serialize)]
pub struct ToggleShellResponse {
    pub enabled: bool,
    pub message: String,
}

#[derive(Clone, Serialize)]
pub struct FileEntryDto {
    pub path: String,
    pub size: u64,
    pub compressed_size: Option<u64>,
    pub compressed_is_solid: bool,
    pub mtime: i64,
    pub mtime_local: Option<String>,
    pub crc32: Option<String>,
    pub checksum: Option<String>,
    pub checksum_algo: Option<&'static str>,
    pub comment: Option<String>,
    pub extra_info: Option<String>,
    pub is_text: bool,
    pub file_kind: &'static str,
    pub type_label: &'static str,
}

#[derive(Clone, Serialize)]
pub struct RemoteStatsDto {
    pub total_size: u64,
    pub requests: u64,
    pub bytes_downloaded: u64,
    pub cache_hits: u64,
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
pub struct OpenRemoteRequest {
    pub url: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub http_user: Option<String>,
    #[serde(default)]
    pub http_pass: Option<String>,
    #[serde(default)]
    pub http_token: Option<String>,
    #[serde(default)]
    pub proxy: Option<String>,
    #[serde(default)]
    pub reuse_session_auth: bool,
}

#[derive(Serialize)]
pub struct ExternalLocaleDto {
    pub code: String,
    pub name: Option<String>,
    pub source: &'static str,
    pub strings: std::collections::BTreeMap<String, String>,
}

#[derive(Serialize)]
pub struct ArchivePayload {
    pub kind: &'static str, // "mizar" | "legacy"
    pub path: String,
    pub name: String,
    pub tier: String,
    pub tier_code: &'static str,
    pub tier_ext: String,
    pub encryption: String,
    pub encryption_mode: &'static str,
    pub is_encrypted: bool,
    pub is_unlocked: bool,
    pub is_remote: bool,
    pub remote_stats: Option<RemoteStatsDto>,
    pub volume_count: usize,
    pub mounted_drive: Option<String>,
    pub is_multi_scope: bool,
    pub access_label: Option<String>,
    pub access_is_master: bool,
    pub access_scopes: Vec<String>,
    pub has_index: bool,
    pub archive_size: u64,
    pub raw_total: u64,
    pub chunk_count: usize,
    pub active_version: usize,
    pub total_snapshots: usize,
    pub viewing_latest: bool,
    pub auto_unlocked: bool,
    pub comment: Option<String>,
    pub files: Vec<FileEntryDto>,
}

#[derive(Serialize)]
pub struct ArchiveInfoDto {
    pub kind: &'static str,
    pub path: String,
    pub name: String,
    pub tier: String,
    pub tier_code: &'static str,
    pub encryption: String,
    pub encryption_mode: &'static str,
    pub is_remote: bool,
    pub remote_stats: Option<RemoteStatsDto>,
    pub volume_count: usize,
    pub mounted_drive: Option<String>,
    pub is_multi_scope: bool,
    pub access_label: Option<String>,
    pub access_is_master: bool,
    pub access_scopes: Vec<String>,
    pub has_index: bool,
    pub file_count: usize,
    pub chunk_count: usize,
    pub raw_total: u64,
    pub archive_size: u64,
    pub total_snapshots: usize,
    pub active_version: usize,
    pub comment: Option<String>,
}

#[derive(Clone, Serialize)]
pub struct ProgressPayload {
    pub title: String,
    pub phase: String,
    pub fraction: f32,
    pub done_bytes: u64,
    pub total_bytes: u64,
    pub detail: String,
    pub elapsed_ms: u64,
}

#[derive(Clone, Serialize)]
pub struct DragDropPayload {
    pub kind: &'static str,
    pub paths: Vec<String>,
}

#[derive(Deserialize)]
pub struct ScopeKeyReq {
    pub label: String,
    pub password: String,
    pub scopes: Vec<String>,
}

#[derive(Serialize)]
pub struct ScopeCandidateDto {
    pub path: String,
    pub is_dir: bool,
}

#[derive(Serialize)]
pub struct PickedScopeResult {
    pub scopes: Vec<ScopeCandidateDto>,
    pub ignored_outside: usize,
}

#[derive(Deserialize)]
pub struct PackRequest {
    pub inputs: Vec<String>,
    pub output_path: String,
    pub tier: String,
    pub enable_encrypt: bool,
    pub stealth_mode: bool,
    #[serde(default)]
    pub multi_scope: bool,
    #[serde(default)]
    pub scope_keys: Vec<ScopeKeyReq>,
    pub kdf_high: bool,
    pub password: String,
    pub build_index: bool,
    #[serde(default)]
    pub split_size: Option<String>,
}

#[derive(Serialize)]
pub struct SplitResultDto {
    pub part_paths: Vec<String>,
    pub total_bytes: u64,
    pub part_size: u64,
    pub elapsed_ms: u64,
}

#[derive(Serialize)]
pub struct MergeResultDto {
    pub output_path: String,
    pub parts_merged: usize,
    pub total_bytes: u64,
    pub elapsed_ms: u64,
}

#[derive(Serialize)]
pub struct KeySlotSummaryDto {
    pub slot_id: u16,
    pub label: String,
    pub is_master: bool,
    pub scopes: Vec<String>,
}

#[derive(Serialize)]
pub struct CompartmentOverviewDto {
    pub domain_id: u32,
    pub file_count: usize,
    pub top_prefixes: Vec<String>,
    pub display_scopes: Vec<String>,
}

#[derive(Serialize)]
pub struct KeyRingOverviewDto {
    pub slots: Vec<KeySlotSummaryDto>,
    pub compartments: Vec<CompartmentOverviewDto>,
}

#[derive(Serialize)]
pub struct RekeyResultDto {
    pub zero_data_rewrite: bool,
    pub slot_count: usize,
    pub elapsed_ms: u64,
}

#[derive(Serialize)]
pub struct MultiArchiveHitDto {
    pub archive_path: String,
    pub archive_name: String,
    pub path: String,
    pub line_number: usize,
    pub line_text: String,
    pub match_spans: Vec<(usize, usize)>,
    pub file_kind: &'static str,
    pub is_native_doc: bool,
}

#[derive(Serialize)]
pub struct MultiSearchReportDto {
    pub query: String,
    pub archives_discovered: usize,
    pub archives_searched: usize,
    pub archives_matched: usize,
    pub archives_skipped_locked: usize,
    pub candidate_chunks: usize,
    pub total_chunks: usize,
    pub elapsed_ms: u64,
    pub hits: Vec<MultiArchiveHitDto>,
}

#[derive(Serialize)]
pub struct MountInfoDto {
    pub drive_letter: String,
    pub drive_root: String,
    pub file_count: usize,
    pub archive_label: String,
}

#[derive(Serialize)]
pub struct PackResultDto {
    pub output_path: String,
    pub files_packed: usize,
    pub raw_bytes: u64,
    pub archive_bytes: u64,
    pub deduplicated_refs: usize,
    pub elapsed_ms: u64,
}

#[derive(Deserialize)]
pub struct ExtractRequest {
    pub dest_dir: Option<String>,
    pub selected_paths: Vec<String>,
    pub quick_archive: Option<String>,
    pub quick_to_subfolder: Option<bool>,
    #[serde(default)]
    pub extract_mode: Option<String>,
    pub password: Option<String>,
    #[serde(default)]
    pub remember_password: Option<bool>,
    #[serde(default)]
    pub overwrite: Option<bool>,
}

#[derive(Serialize)]
pub struct ExtractResultDto {
    pub dest_dir: String,
    pub files_extracted: usize,
    pub bytes_extracted: u64,
    pub elapsed_ms: u64,
}

#[derive(Serialize)]
pub struct AppendResultDto {
    pub archive_path: String,
    pub new_version: usize,
    pub files_added: usize,
    pub files_modified: usize,
    pub files_unchanged: usize,
    pub bytes_appended: u64,
    pub elapsed_ms: u64,
}

#[derive(Serialize)]
pub struct RemoveResultDto {
    pub archive_path: String,
    pub new_version: usize,
    pub files_removed: usize,
    pub files_remaining: usize,
    pub elapsed_ms: u64,
}

#[derive(Serialize)]
pub struct CompactResultDto {
    pub old_archive_bytes: u64,
    pub new_archive_bytes: u64,
    pub bytes_reclaimed: u64,
    pub chunks_kept_raw: usize,
    pub chunks_repacked: usize,
    pub chunks_dropped: usize,
    pub elapsed_ms: u64,
    pub archive: ArchivePayload,
}

#[derive(Serialize)]
pub struct SnapshotDto {
    pub version: usize,
    pub file_count: usize,
    pub raw_bytes: u64,
    pub chunk_count: usize,
}

#[derive(Serialize)]
pub struct SnapshotListDto {
    pub snapshots: Vec<SnapshotDto>,
    pub active_version: usize,
}

#[derive(Serialize)]
pub struct DiffEntryDto {
    pub kind: &'static str,
    pub path: String,
    pub old_size: Option<u64>,
    pub new_size: Option<u64>,
}

#[derive(Serialize)]
pub struct VerifyResultDto {
    pub chunks_checked: usize,
    pub files_checked: usize,
    pub tier: String,
    pub tier_code: &'static str,
    pub encryption: String,
    pub encryption_mode: &'static str,
    pub elapsed_ms: u64,
}

#[derive(Serialize)]
pub struct SearchHitDto {
    pub path: String,
    pub line_number: usize,
    pub line_text: String,
    pub match_spans: Vec<(usize, usize)>,
    pub file_kind: &'static str,
    pub is_native_doc: bool,
}

#[derive(Serialize)]
pub struct SearchReportDto {
    pub query: String,
    pub used_index: bool,
    pub candidate_chunks: usize,
    pub total_chunks: usize,
    pub elapsed_us: u64,
    pub hits: Vec<SearchHitDto>,
}

#[derive(Serialize)]
pub struct TextPreviewDto {
    pub path: String,
    pub lines: Vec<String>,
    pub total_size: u64,
    pub truncated: bool,
    pub highlight_line: Option<usize>,
}

#[derive(Serialize)]
pub struct ImagePreviewDto {
    pub path: String,
    pub data_uri: String,
    pub width: u32,
    pub height: u32,
    pub file_bytes: usize,
}

#[derive(Deserialize)]
pub struct ConvertArchiveRequest {
    pub input_path: String,
    pub output_path: String,
    pub target_format: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub remember_password: Option<bool>,
    #[serde(default)]
    pub overwrite: Option<bool>,
    #[serde(default)]
    pub preserve_password: Option<bool>,
    #[serde(default)]
    pub zip_encryption: Option<String>,
}

pub fn classify_file_kind(path: &str, is_text: bool) -> &'static str {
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

pub fn file_type_label(path: &str, is_text: bool) -> &'static str {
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

pub fn tier_code_str(tier: Tier) -> &'static str {
    match tier {
        Tier::Fast => "fast",
        Tier::Balanced => "balanced",
        Tier::Extreme => "extreme",
    }
}

pub fn legacy_tier_code(fmt: LegacyFormat) -> &'static str {
    match fmt {
        LegacyFormat::Zip => "zip",
        LegacyFormat::SevenZ => "7z",
        LegacyFormat::Tar => "tar",
        LegacyFormat::TarGz => "tar.gz",
        LegacyFormat::TarXz => "tar.xz",
        LegacyFormat::TarZst => "tar.zst",
        LegacyFormat::Rar => "rar",
    }
}

pub fn encryption_mode_code(mode: EncryptionMode) -> &'static str {
    match mode {
        EncryptionMode::None => "none",
        EncryptionMode::ContentOnly => "content",
        EncryptionMode::FullStealth => "stealth",
        EncryptionMode::MultiScope => "multi",
    }
}

pub fn encryption_display(mode: EncryptionMode) -> String {
    match mode {
        EncryptionMode::None => "未加密".to_string(),
        EncryptionMode::ContentOnly => "内容加密".to_string(),
        EncryptionMode::FullStealth => "隐身加密".to_string(),
        EncryptionMode::MultiScope => "多密码分权限".to_string(),
    }
}

pub fn build_mizar_payload(
    path: &Path,
    arc: &MizarArchive,
    active_version: usize,
    total_snapshots: usize,
    viewing_latest: bool,
    has_password: bool,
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
        has_password,
    )
}

fn hex_upper(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn codec_label(codec: Codec) -> &'static str {
    match codec {
        Codec::Store => "Store",
        Codec::Lz4 => "LZ4",
        Codec::Zstd => "Zstd",
        Codec::Lzma2 => "LZMA2",
    }
}

pub fn build_mizar_payload_named(
    display_path: String,
    name: String,
    arc: &MizarArchive,
    active_version: usize,
    total_snapshots: usize,
    viewing_latest: bool,
    has_password: bool,
) -> ArchivePayload {
    let h = arc.header();
    let scope_info = arc.access_scope();
    let remote_stats = arc.remote_stats().map(RemoteStatsDto::from);
    let is_remote = remote_stats.is_some();
    let has_index = h.has_search_index();
    let is_enc = h.encryption_mode.is_encrypted();
    let files: Vec<FileEntryDto> = arc
        .files()
        .iter()
        .map(|f| {
            let (comp_sz, is_solid) = arc.file_compressed_size(f);
            let codecs = arc.file_codecs(f);
            let mut extra_parts: Vec<String> = Vec::new();
            if !codecs.is_empty() {
                let names: Vec<&'static str> = codecs.into_iter().map(codec_label).collect();
                extra_parts.push(names.join("+"));
            }
            if is_solid {
                extra_parts.push("Solid".to_string());
            }
            let n_ext = f.extents.len();
            if n_ext > 1 {
                extra_parts.push(format!("{n_ext} chunks"));
            }
            if is_enc {
                extra_parts.push("XChaCha20-Poly1305".to_string());
            }
            if has_index && (f.is_text || detect_rich_doc(&f.path).is_some()) {
                extra_parts.push("Indexed".to_string());
            }
            let perm = f.mode & 0o7777;
            if perm != 0 {
                extra_parts.push(format!("{perm:04o}"));
            }
            FileEntryDto {
                path: f.path.clone(),
                size: f.size,
                compressed_size: Some(comp_sz),
                compressed_is_solid: is_solid,
                mtime: f.mtime,
                mtime_local: None,
                crc32: None,
                checksum: Some(hex_upper(&f.file_blake3)),
                checksum_algo: Some("BLAKE3"),
                comment: None,
                extra_info: if extra_parts.is_empty() {
                    None
                } else {
                    Some(extra_parts.join(" · "))
                },
                is_text: f.is_text,
                file_kind: classify_file_kind(&f.path, f.is_text),
                type_label: file_type_label(&f.path, f.is_text),
            }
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
        is_unlocked: !h.encryption_mode.is_encrypted() || has_password,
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
        auto_unlocked: false,
        comment: None,
        files,
    }
}

pub fn remote_display_name(url: &str) -> String {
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

pub fn build_legacy_payload(view: &LegacyArchiveView) -> ArchivePayload {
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
            compressed_size: e.compressed_size,
            compressed_is_solid: e.compressed_is_solid,
            mtime: e.mtime,
            mtime_local: e.mtime_local.clone(),
            crc32: e.crc32.map(|c| format!("{c:08X}")),
            checksum: e.checksum_hex.clone(),
            checksum_algo: e.checksum_algo,
            comment: e.comment.clone(),
            extra_info: e.extra_info.clone(),
            is_text: e.is_text,
            file_kind: classify_file_kind(&e.path, e.is_text),
            type_label: file_type_label(&e.path, e.is_text),
        })
        .collect();
    let raw_total: u64 = files.iter().map(|f| f.size).sum();
    let archive_size = std::fs::metadata(&view.path).map(|m| m.len()).unwrap_or(0);

    let enc_detected = view.password.is_some() || is_legacy_archive_encrypted(&view.path);
    let display_fmt = detect_legacy_display_name(&view.path, view.format);

    ArchivePayload {
        kind: "legacy",
        path: view.path.to_string_lossy().into_owned(),
        name,
        tier: display_fmt.clone(),
        tier_code: legacy_tier_code(view.format),
        tier_ext: display_fmt,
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
        is_unlocked: !enc_detected || view.password.is_some(),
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
        auto_unlocked: false,
        comment: view.archive_comment.clone(),
        files,
    }
}
