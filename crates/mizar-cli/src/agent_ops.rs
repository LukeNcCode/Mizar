//! Shared archive inspection, search, bounded reading, and JSON DTOs
//! used by both the Agent-friendly CLI (`--json`, `--lines`, `--prefix`)
//! and the stateful `mizar mcp` server.

use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

use anyhow::{bail, Result};
use mizar_core::legacy::{
    convert_legacy_to_mizar_with_progress, detect_legacy_display_name, detect_legacy_format,
    extract_legacy_selected_with_progress, extract_legacy_with_progress,
    is_legacy_archive_encrypted, list_legacy_with_meta, pack_legacy_with_options_and_progress,
    read_legacy_file_prefix, LegacyFormat, ZipEncryptionMode,
};
use mizar_core::{
    detect_rich_doc, extract_document_text, is_http_url, pack_paths, search_multiple_archives,
    split_archive_volumes_with_progress, DiffKind, ExtractOptions, MizarArchive,
    MultiSearchOptions, PackOptions, RemoteStats, ScopeKeySpec, SearchOptions, MAX_RICH_DOC_BYTES,
};
use mizar_crypto::KdfPreset;
use mizar_format::path_safety::normalize_archive_path;
use mizar_format::{Codec, EncryptionMode, Tier};
use serde::Serialize;
use url::Url;
use zeroize::Zeroizing;

/// Upper bound when loading a single text/document entry into RAM for line slicing (32 MiB).
pub const MAX_SNIPPET_READ_BYTES: usize = 32 * 1024 * 1024;
/// Default byte budget returned by MCP `archive_read_file` (64 KiB).
pub const DEFAULT_MCP_MAX_BYTES: usize = 64 * 1024;
/// Hard ceiling for MCP `archive_read_file` response size (512 KiB).
pub const HARD_MCP_MAX_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct AccessScopeDto {
    pub label: String,
    pub is_master: bool,
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RemoteStatsDto {
    pub total_size: u64,
    pub requests: u64,
    pub bytes_downloaded: u64,
    pub cache_hits: u64,
    pub saved_pct: f64,
}

impl From<RemoteStats> for RemoteStatsDto {
    fn from(st: RemoteStats) -> Self {
        let saved_pct = if st.total_size > 0 {
            ((1.0 - (st.bytes_downloaded as f64 / st.total_size as f64)).clamp(0.0, 1.0)) * 100.0
        } else {
            0.0
        };
        Self {
            total_size: st.total_size,
            requests: st.requests,
            bytes_downloaded: st.bytes_downloaded,
            cache_hits: st.cache_hits,
            saved_pct: (saved_pct * 100.0).round() / 100.0,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ListEntryDto {
    pub path: String,
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compressed_size: Option<u64>,
    pub compressed_is_solid: bool,
    pub mtime: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crc32: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blake3: Option<String>,
    pub is_text: bool,
    pub is_rich_doc: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extra_info: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ListReportJson {
    pub kind: &'static str,
    pub archive: String,
    pub format: String,
    pub total_files: usize,
    pub matching_files: usize,
    pub offset: usize,
    pub returned_files: usize,
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_scope: Option<AccessScopeDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_stats: Option<RemoteStatsDto>,
    pub entries: Vec<ListEntryDto>,
}

#[derive(Debug, Clone, Serialize)]
pub struct KdfInfoDto {
    pub algorithm: &'static str,
    pub mem_mib: u32,
    pub iterations: u32,
    pub lanes: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct InfoReportJson {
    pub kind: &'static str,
    pub archive: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format_version: Option<String>,
    pub format: String,
    pub encryption: String,
    pub is_encrypted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kdf: Option<KdfInfoDto>,
    pub has_search_index: bool,
    pub file_count: usize,
    pub chunk_count: usize,
    pub raw_bytes: u64,
    pub archive_bytes: u64,
    pub compression_ratio_pct: f64,
    pub volume_count: usize,
    pub snapshot_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_scope: Option<AccessScopeDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_stats: Option<RemoteStatsDto>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SearchHitJson {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archive_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archive_path: Option<String>,
    pub path: String,
    pub line_number: usize,
    pub line_text: String,
    pub is_rich_doc: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SearchReportJson {
    pub mode: &'static str,
    pub target: String,
    pub query: String,
    pub regex: bool,
    pub case_insensitive: bool,
    pub used_index: bool,
    pub candidate_chunks: usize,
    pub total_chunks: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archives_discovered: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archives_searched: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archives_matched: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archives_skipped_locked: Option<usize>,
    pub hit_count: usize,
    pub elapsed_ms: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_stats: Option<RemoteStatsDto>,
    pub hits: Vec<SearchHitJson>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReadSnippetJson {
    pub kind: &'static str,
    pub archive: String,
    pub path: String,
    pub total_size: u64,
    pub start_line: usize,
    pub end_line: usize,
    pub returned_lines: usize,
    pub total_lines_scanned: usize,
    pub returned_bytes: usize,
    pub truncated: bool,
    pub is_binary: bool,
    pub extracted_document_text: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_stats: Option<RemoteStatsDto>,
    pub content: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotDto {
    pub version: usize,
    pub file_count: usize,
    pub raw_bytes: u64,
    pub chunk_count: usize,
    pub has_index: bool,
    pub is_latest: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct HistoryReportJson {
    pub archive: String,
    pub snapshot_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_stats: Option<RemoteStatsDto>,
    pub snapshots: Vec<SnapshotDto>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiffEntryJson {
    pub kind: &'static str,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_size: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiffReportJson {
    pub archive: String,
    pub from_version: usize,
    pub to_version: usize,
    pub change_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_stats: Option<RemoteStatsDto>,
    pub changes: Vec<DiffEntryJson>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifyReportJson {
    pub archive: String,
    pub ok: bool,
    pub files_checked: usize,
    pub chunks_checked: usize,
    pub raw_bytes: u64,
    pub archive_bytes: u64,
    pub tier: String,
    pub encryption: String,
    pub elapsed_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_stats: Option<RemoteStatsDto>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExtractReportJson {
    pub kind: &'static str,
    pub archive: String,
    pub dest_dir: String,
    pub files_extracted: usize,
    pub bytes_extracted: u64,
    pub elapsed_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_stats: Option<RemoteStatsDto>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PackReportJson {
    pub kind: &'static str,
    pub output_path: String,
    pub format: String,
    pub encryption: String,
    pub has_search_index: bool,
    pub file_count: usize,
    pub unique_chunks: usize,
    pub deduplicated_refs: usize,
    pub raw_bytes: u64,
    pub archive_bytes: u64,
    pub compression_ratio_pct: f64,
    pub elapsed_ms: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub split_parts: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConvertReportJson {
    pub input_path: String,
    pub output_path: String,
    pub target_kind: &'static str,
    pub target_format: String,
    pub encrypted: bool,
    pub file_count: usize,
    pub raw_bytes: u64,
    pub archive_bytes: u64,
    pub compression_ratio_pct: f64,
    pub elapsed_ms: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub split_parts: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetArchiveFormat {
    Mizar(Tier),
    Legacy(LegacyFormat),
}

impl TargetArchiveFormat {
    pub fn parse(raw: &str) -> Result<Self> {
        let low = raw.trim().to_ascii_lowercase();
        match low.as_str() {
            "fast" | "mzf" | ".mzf" => Ok(Self::Mizar(Tier::Fast)),
            "balanced" | "mzb" | ".mzb" => Ok(Self::Mizar(Tier::Balanced)),
            "extreme" | "mzx" | ".mzx" => Ok(Self::Mizar(Tier::Extreme)),
            "zip" | ".zip" => Ok(Self::Legacy(LegacyFormat::Zip)),
            "7z" | ".7z" | "7zip" | "sevenz" => Ok(Self::Legacy(LegacyFormat::SevenZ)),
            "tar" | ".tar" => Ok(Self::Legacy(LegacyFormat::Tar)),
            "targz" | "tar.gz" | ".tar.gz" | "tgz" | ".tgz" => Ok(Self::Legacy(LegacyFormat::TarGz)),
            other => bail!(
                "unsupported output format '{other}' (expected fast/mzf, balanced/mzb, extreme/mzx, zip, 7z, tar, or tar.gz)"
            ),
        }
    }

    pub fn infer(
        output: &Path,
        explicit_format: Option<&str>,
        explicit_tier: Option<Tier>,
    ) -> Result<Self> {
        let raw_s = output.to_string_lossy();
        if raw_s.trim().is_empty()
            || raw_s.ends_with('/')
            || raw_s.ends_with('\\')
            || output.file_name().is_none()
            || output.is_dir()
        {
            bail!(
                "invalid output archive path '{}': expected a file path, not a directory",
                output.display()
            );
        }
        if let Some(fmt) = explicit_format.map(str::trim).filter(|s| !s.is_empty()) {
            return Self::parse(fmt);
        }
        if let Some(tier) = explicit_tier {
            return Ok(Self::Mizar(tier));
        }
        let lower = output
            .file_name()
            .and_then(|n| n.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
            Ok(Self::Legacy(LegacyFormat::TarGz))
        } else if lower.ends_with(".zip") {
            Ok(Self::Legacy(LegacyFormat::Zip))
        } else if lower.ends_with(".7z") {
            Ok(Self::Legacy(LegacyFormat::SevenZ))
        } else if lower.ends_with(".tar") {
            Ok(Self::Legacy(LegacyFormat::Tar))
        } else if lower.ends_with(".mzf") {
            Ok(Self::Mizar(Tier::Fast))
        } else if lower.ends_with(".mzb") {
            Ok(Self::Mizar(Tier::Balanced))
        } else if lower.ends_with(".mzx") {
            Ok(Self::Mizar(Tier::Extreme))
        } else if [
            ".rar", ".tar.xz", ".txz", ".tar.zst", ".tzst", ".apk", ".apks", ".aab", ".jar",
            ".war", ".ear", ".ipa", ".xpi", ".epub", ".cbz", ".cbr", ".whl", ".nupkg", ".vsix",
            ".crx",
        ]
        .iter()
        .any(|ext| lower.ends_with(ext))
        {
            bail!(
                "unsupported output archive format '{}'; writable formats are .mzf/.mzb/.mzx/.zip/.7z/.tar/.tar.gz",
                output.display()
            );
        } else {
            Ok(Self::Mizar(Tier::Balanced))
        }
    }

    pub fn resolve_output_path(self, raw_out: &Path) -> PathBuf {
        match self {
            Self::Mizar(tier) => {
                let s = raw_out.to_string_lossy();
                let low = s.to_ascii_lowercase();
                let want_ext = tier.extension();
                if low.ends_with(&format!(".{want_ext}")) {
                    return raw_out.to_path_buf();
                }
                for other in ["mzf", "mzb", "mzx"] {
                    if low.ends_with(&format!(".{other}")) {
                        return raw_out.with_extension(want_ext);
                    }
                }
                tier.resolve_output_path(raw_out)
            }
            Self::Legacy(fmt) => {
                let s = raw_out.to_string_lossy();
                let low = s.to_ascii_lowercase();
                let ext = fmt.extension();
                let already_ok = match fmt {
                    LegacyFormat::TarGz => low.ends_with(".tar.gz") || low.ends_with(".tgz"),
                    _ => low.ends_with(&format!(".{ext}")),
                };
                if already_ok {
                    raw_out.to_path_buf()
                } else {
                    let mut os = raw_out.as_os_str().to_os_string();
                    os.push(".");
                    os.push(ext);
                    PathBuf::from(os)
                }
            }
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Mizar(t) => t.display_name(),
            Self::Legacy(f) => f.display_name(),
        }
    }
}

pub fn resolve_env_password(
    explicit: Option<String>,
    env_name: &str,
) -> Option<Zeroizing<String>> {
    explicit
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var(env_name).ok().filter(|s| !s.is_empty()))
        .map(Zeroizing::new)
}

fn is_sensitive_query_key(key: &str) -> bool {
    let low = key.to_ascii_lowercase();
    [
        "token", "auth", "key", "sig", "secret", "pass", "pwd", "cred", "jwt", "session", "sas",
        "sign", "bearer", "q-ak",
    ]
    .iter()
    .any(|needle| low.contains(needle))
}

/// Strips embedded `user:pass@`, fragments, and sensitive query parameters from `http(s)://` URLs
/// before returning them in JSON, CLI, or MCP responses.
pub fn sanitize_archive_display(target: &str) -> String {
    if !is_http_url(target) {
        return target.to_string();
    }
    let Ok(mut u) = Url::parse(target.trim()) else {
        return "<redacted-url>".to_string();
    };
    let _ = u.set_username("");
    let _ = u.set_password(None);
    u.set_fragment(None);
    let kept: Vec<(String, String)> = u
        .query_pairs()
        .filter(|(k, _)| !k.is_empty() && !is_sensitive_query_key(k))
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    if kept.is_empty() {
        u.set_query(None);
    } else {
        u.query_pairs_mut().clear().extend_pairs(kept);
    }
    u.to_string()
}

/// Parses `--lines` specifiers: `"42"`, `"10:80"`, `"10-80"`, `"10:"`, `":80"`.
/// Returns 1-indexed inclusive `(start_line, end_line)`.
pub fn parse_line_range(spec: &str) -> Result<(usize, Option<usize>)> {
    let s = spec.trim();
    if s.is_empty() {
        bail!("--lines cannot be empty (expected e.g. 1:100, 50:, :40, or 42)");
    }
    if s.starts_with('-') {
        bail!("invalid line number '{spec}' (line numbers are 1-indexed; use ':N' for 1..=N)");
    }
    let sep = if s.contains(':') {
        Some(':')
    } else if s.contains('-') {
        Some('-')
    } else {
        None
    };
    if let Some(ch) = sep {
        let mut parts = s.splitn(2, ch);
        let a = parts.next().unwrap_or("").trim();
        let b = parts.next().unwrap_or("").trim();
        let start = if a.is_empty() {
            1usize
        } else {
            a.parse::<usize>()
                .map_err(|_| anyhow::anyhow!("invalid start line '{a}' in --lines '{spec}'"))?
        };
        let end = if b.is_empty() {
            None
        } else {
            Some(
                b.parse::<usize>()
                    .map_err(|_| anyhow::anyhow!("invalid end line '{b}' in --lines '{spec}'"))?,
            )
        };
        if start == 0 {
            bail!("line numbers are 1-indexed (start line cannot be 0)");
        }
        if let Some(e) = end {
            if e < start {
                bail!("end line ({e}) cannot be less than start line ({start})");
            }
        }
        Ok((start, end))
    } else {
        let line = s
            .parse::<usize>()
            .map_err(|_| anyhow::anyhow!("invalid line number '{spec}'"))?;
        if line == 0 {
            bail!("line numbers are 1-indexed (line cannot be 0)");
        }
        Ok((line, Some(line)))
    }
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

fn normalize_prefix(prefix: Option<&str>) -> Option<String> {
    prefix.and_then(|p| {
        let cleaned = p
            .trim()
            .replace('\\', "/")
            .trim_start_matches("./")
            .trim_start_matches('/')
            .to_string();
        if cleaned.is_empty() {
            None
        } else {
            Some(cleaned)
        }
    })
}

fn matches_prefix(path: &str, prefix: &str) -> bool {
    if let Some(p) = prefix.strip_suffix('/') {
        path.starts_with(prefix) || path == p
    } else {
        path == prefix
            || path
                .strip_prefix(prefix)
                .map(|r| r.starts_with('/'))
                .unwrap_or(false)
            || path.starts_with(prefix)
    }
}

pub fn build_mizar_list(
    archive: &str,
    arc: &MizarArchive,
    prefix: Option<&str>,
    offset: usize,
    limit: Option<usize>,
) -> ListReportJson {
    let h = arc.header();
    let has_index = h.has_search_index();
    let is_enc = h.encryption_mode.is_encrypted();
    let total_files = arc.files().len();
    let norm_prefix = normalize_prefix(prefix);

    let filtered: Vec<_> = arc
        .files()
        .iter()
        .filter(|f| {
            norm_prefix
                .as_deref()
                .map(|p| matches_prefix(&f.path, p))
                .unwrap_or(true)
        })
        .collect();
    let matching_files = filtered.len();
    let iter = filtered.into_iter().skip(offset);
    let page: Vec<_> = match limit {
        Some(lim) => iter.take(lim).collect(),
        None => iter.collect(),
    };
    let truncated = offset.saturating_add(page.len()) < matching_files;

    let entries = page
        .into_iter()
        .map(|f| {
            let (comp_sz, is_solid) = arc.file_compressed_size(f);
            let codecs = arc.file_codecs(f);
            let mut extra = Vec::new();
            if !codecs.is_empty() {
                let names: Vec<&'static str> = codecs.into_iter().map(codec_label).collect();
                extra.push(names.join("+"));
            }
            if is_solid {
                extra.push("Solid".to_string());
            }
            if f.extents.len() > 1 {
                extra.push(format!("{} chunks", f.extents.len()));
            }
            if is_enc {
                extra.push("XChaCha20-Poly1305".to_string());
            }
            let is_rich = detect_rich_doc(&f.path).is_some();
            if has_index && (f.is_text || is_rich) {
                extra.push("Indexed".to_string());
            }
            ListEntryDto {
                path: f.path.clone(),
                size: f.size,
                compressed_size: Some(comp_sz),
                compressed_is_solid: is_solid,
                mtime: f.mtime,
                crc32: None,
                blake3: Some(hex_upper(&f.file_blake3)),
                is_text: f.is_text,
                is_rich_doc: is_rich,
                comment: None,
                extra_info: if extra.is_empty() {
                    None
                } else {
                    Some(extra.join(" · "))
                },
            }
        })
        .collect::<Vec<_>>();

    ListReportJson {
        kind: "mizar",
        archive: sanitize_archive_display(archive),
        format: h.tier.display_name().to_string(),
        total_files,
        matching_files,
        offset,
        returned_files: entries.len(),
        truncated,
        access_scope: arc.access_scope().map(|s| AccessScopeDto {
            label: s.label.clone(),
            is_master: s.is_master,
            scopes: s.scopes.clone(),
        }),
        remote_stats: arc.remote_stats().map(RemoteStatsDto::from),
        entries,
    }
}

pub fn build_legacy_list(
    path: &Path,
    password: Option<&str>,
    prefix: Option<&str>,
    offset: usize,
    limit: Option<usize>,
) -> Result<ListReportJson> {
    let fmt = detect_legacy_format(path)
        .ok_or_else(|| anyhow::anyhow!("unsupported legacy archive format: {}", path.display()))?;
    let listing = list_legacy_with_meta(path, password)?;
    let total_files = listing.entries.len();
    let norm_prefix = normalize_prefix(prefix);

    let filtered: Vec<_> = listing
        .entries
        .into_iter()
        .filter(|e| {
            norm_prefix
                .as_deref()
                .map(|p| matches_prefix(&e.path, p))
                .unwrap_or(true)
        })
        .collect();
    let matching_files = filtered.len();
    let iter = filtered.into_iter().skip(offset);
    let page: Vec<_> = match limit {
        Some(lim) => iter.take(lim).collect(),
        None => iter.collect(),
    };
    let truncated = offset.saturating_add(page.len()) < matching_files;

    let entries = page
        .into_iter()
        .map(|e| {
            let is_rich = detect_rich_doc(&e.path).is_some();
            ListEntryDto {
                path: e.path,
                size: e.size,
                compressed_size: e.compressed_size,
                compressed_is_solid: e.compressed_is_solid,
                mtime: e.mtime,
                crc32: e.crc32.map(|c| format!("{c:08X}")),
                blake3: None,
                is_text: e.is_text,
                is_rich_doc: is_rich,
                comment: e.comment,
                extra_info: e.extra_info,
            }
        })
        .collect::<Vec<_>>();

    Ok(ListReportJson {
        kind: "legacy",
        archive: path.to_string_lossy().into_owned(),
        format: detect_legacy_display_name(path, fmt),
        total_files,
        matching_files,
        offset,
        returned_files: entries.len(),
        truncated,
        access_scope: None,
        remote_stats: None,
        entries,
    })
}

pub fn build_mizar_info(archive: &str, arc: &MizarArchive) -> InfoReportJson {
    let h = arc.header();
    let raw_bytes: u64 = arc.files().iter().map(|f| f.size).sum();
    let archive_bytes = arc.archive_size();
    let ratio = if raw_bytes > 0 {
        ((archive_bytes as f64 / raw_bytes as f64) * 1000.0).round() / 10.0
    } else {
        100.0
    };
    let snapshot_count = arc.list_snapshots().map(|v| v.len()).unwrap_or(1);

    InfoReportJson {
        kind: "mizar",
        archive: sanitize_archive_display(archive),
        format_version: Some(format!("{}.{}", h.version_major, h.version_minor)),
        format: h.tier.display_name().to_string(),
        encryption: format!("{:?}", h.encryption_mode),
        is_encrypted: h.encryption_mode.is_encrypted(),
        kdf: if h.encryption_mode.is_encrypted() {
            Some(KdfInfoDto {
                algorithm: "Argon2id",
                mem_mib: h.kdf_mem_kib / 1024,
                iterations: h.kdf_iters,
                lanes: h.kdf_parallel,
            })
        } else {
            None
        },
        has_search_index: h.has_search_index(),
        file_count: arc.files().len(),
        chunk_count: arc.chunk_count(),
        raw_bytes,
        archive_bytes,
        compression_ratio_pct: ratio,
        volume_count: arc.volume_count(),
        snapshot_count,
        comment: None,
        access_scope: arc.access_scope().map(|s| AccessScopeDto {
            label: s.label.clone(),
            is_master: s.is_master,
            scopes: s.scopes.clone(),
        }),
        remote_stats: arc.remote_stats().map(RemoteStatsDto::from),
    }
}

pub fn build_legacy_info(path: &Path, password: Option<&str>) -> Result<InfoReportJson> {
    let fmt = detect_legacy_format(path)
        .ok_or_else(|| anyhow::anyhow!("unsupported legacy archive format: {}", path.display()))?;
    let listing = list_legacy_with_meta(path, password)?;
    let raw_bytes: u64 = listing.entries.iter().map(|e| e.size).sum();
    let archive_bytes = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let ratio = if raw_bytes > 0 {
        ((archive_bytes as f64 / raw_bytes as f64) * 1000.0).round() / 10.0
    } else {
        100.0
    };
    let is_enc = listing.entries.iter().any(|e| e.is_encrypted)
        || is_legacy_archive_encrypted(path);

    Ok(InfoReportJson {
        kind: "legacy",
        archive: path.to_string_lossy().into_owned(),
        format_version: None,
        format: detect_legacy_display_name(path, fmt),
        encryption: if is_enc {
            "Encrypted".to_string()
        } else {
            "None".to_string()
        },
        is_encrypted: is_enc,
        kdf: None,
        has_search_index: false,
        file_count: listing.entries.len(),
        chunk_count: 0,
        raw_bytes,
        archive_bytes,
        compression_ratio_pct: ratio,
        volume_count: 1,
        snapshot_count: 1,
        comment: listing.archive_comment,
        access_scope: None,
        remote_stats: None,
    })
}

pub fn build_single_search(
    archive: &str,
    arc: &MizarArchive,
    query: &str,
    regex: bool,
    case_insensitive: bool,
    limit: Option<usize>,
) -> Result<SearchReportJson> {
    let opts = SearchOptions {
        regex,
        case_insensitive,
        max_matches: limit,
    };
    let rep = arc.search(query, &opts)?;
    let hits: Vec<SearchHitJson> = rep
        .hits
        .into_iter()
        .map(|h| {
            let is_rich = detect_rich_doc(&h.path).is_some();
            SearchHitJson {
                archive_name: None,
                archive_path: None,
                path: h.path,
                line_number: h.line_number,
                line_text: h.line_text,
                is_rich_doc: is_rich,
            }
        })
        .collect();
    Ok(SearchReportJson {
        mode: "single",
        target: sanitize_archive_display(archive),
        query: query.to_string(),
        regex,
        case_insensitive,
        used_index: rep.used_index,
        candidate_chunks: rep.candidate_chunks,
        total_chunks: rep.total_chunks,
        archives_discovered: None,
        archives_searched: None,
        archives_matched: None,
        archives_skipped_locked: None,
        hit_count: hits.len(),
        elapsed_ms: ((rep.elapsed_us as f64 / 1000.0) * 100.0).round() / 100.0,
        remote_stats: arc.remote_stats().map(RemoteStatsDto::from),
        hits,
    })
}

pub fn build_multi_search(
    dir: &Path,
    query: &str,
    regex: bool,
    case_insensitive: bool,
    recursive: bool,
    limit: Option<usize>,
    passwords: Vec<Zeroizing<String>>,
) -> Result<SearchReportJson> {
    let opts = MultiSearchOptions {
        regex,
        case_insensitive,
        recursive,
        max_matches: limit,
        passwords,
    };
    let rep = search_multiple_archives(&[dir.to_path_buf()], query, &opts)?;
    let hits: Vec<SearchHitJson> = rep
        .hits
        .into_iter()
        .map(|h| {
            let is_rich = detect_rich_doc(&h.path).is_some();
            SearchHitJson {
                archive_name: Some(h.archive_name),
                archive_path: Some(h.archive_path.to_string_lossy().into_owned()),
                path: h.path,
                line_number: h.line_number,
                line_text: h.line_text,
                is_rich_doc: is_rich,
            }
        })
        .collect();
    Ok(SearchReportJson {
        mode: "directory",
        target: dir.to_string_lossy().into_owned(),
        query: query.to_string(),
        regex,
        case_insensitive,
        used_index: rep.archives_searched > 0 && rep.total_chunks > 0,
        candidate_chunks: rep.candidate_chunks,
        total_chunks: rep.total_chunks,
        archives_discovered: Some(rep.archives_discovered),
        archives_searched: Some(rep.archives_searched),
        archives_matched: Some(rep.archives_matched),
        archives_skipped_locked: Some(rep.archives_skipped_locked),
        hit_count: hits.len(),
        elapsed_ms: rep.elapsed_ms as f64,
        remote_stats: None,
        hits,
    })
}

fn looks_binary(bytes: &[u8]) -> bool {
    let probe = &bytes[..bytes.len().min(8192)];
    probe.contains(&0u8)
}

pub fn slice_text_lines(
    text: &str,
    source_truncated: bool,
    start_line: usize,
    end_line: Option<usize>,
    max_bytes: usize,
) -> (String, usize, usize, usize, usize, bool) {
    let start = start_line.max(1);
    let mut out = String::new();
    let mut returned_lines = 0usize;
    let mut first_line = start;
    let mut last_line = start.saturating_sub(1);
    let mut total_scanned = 0usize;
    let mut truncated = false;
    let mut saw_past_end = false;

    for (idx, line) in text.lines().enumerate() {
        let ln = idx + 1;
        total_scanned = ln;
        if ln < start {
            continue;
        }
        if let Some(end) = end_line {
            if ln > end {
                saw_past_end = true;
                truncated = true;
                break;
            }
        }
        let need_nl = returned_lines > 0;
        let add_len = line.len() + usize::from(need_nl);
        if max_bytes > 0 && out.len() + add_len > max_bytes {
            let budget = max_bytes.saturating_sub(out.len() + usize::from(need_nl));
            if budget > 0 && returned_lines == 0 {
                let mut cut = budget.min(line.len());
                while cut > 0 && !line.is_char_boundary(cut) {
                    cut -= 1;
                }
                if cut > 0 {
                    out.push_str(&line[..cut]);
                    first_line = ln;
                    last_line = ln;
                    returned_lines = 1;
                }
            }
            truncated = true;
            break;
        }
        if need_nl {
            out.push('\n');
        }
        out.push_str(line);
        if returned_lines == 0 {
            first_line = ln;
        }
        last_line = ln;
        returned_lines += 1;
    }

    if source_truncated {
        // Only clear `truncated` if an explicit `end_line` was followed by at least one more
        // line in the prefix (proving `end_line` was not cut mid-line by the prefix boundary).
        match end_line {
            Some(_) if saw_past_end => {}
            _ => truncated = true,
        }
    }
    if returned_lines == 0 {
        first_line = start;
        last_line = start.saturating_sub(1);
    }
    (
        out,
        first_line,
        last_line,
        returned_lines,
        total_scanned,
        truncated,
    )
}

pub fn read_mizar_snippet(
    archive: &str,
    arc: &MizarArchive,
    file_path: &str,
    start_line: usize,
    end_line: Option<usize>,
    max_bytes: usize,
) -> Result<ReadSnippetJson> {
    let norm_path = normalize_archive_path(file_path)
        .map_err(|e| anyhow::anyhow!("invalid archive path '{file_path}': {e}"))?;
    let entry = arc
        .files()
        .iter()
        .find(|f| f.path == norm_path)
        .ok_or_else(|| anyhow::anyhow!("file not found in archive: {norm_path}"))?;
    let is_rich = detect_rich_doc(&norm_path).is_some();
    let (raw_bytes, total_size, source_truncated) = if is_rich {
        if entry.size > MAX_RICH_DOC_BYTES {
            return Ok(ReadSnippetJson {
                kind: "mizar",
                archive: sanitize_archive_display(archive),
                path: norm_path,
                total_size: entry.size,
                start_line,
                end_line: start_line.saturating_sub(1),
                returned_lines: 0,
                total_lines_scanned: 0,
                returned_bytes: 0,
                truncated: true,
                is_binary: true,
                extracted_document_text: false,
                note: Some(format!(
                    "Rich document exceeds {} MiB in-RAM text extraction limit.",
                    MAX_RICH_DOC_BYTES / (1024 * 1024)
                )),
                remote_stats: arc.remote_stats().map(RemoteStatsDto::from),
                content: String::new(),
            });
        }
        let data = arc.read_file(&norm_path)?;
        let sz = data.len() as u64;
        (data, sz, false)
    } else if start_line <= 1 && max_bytes > 0 {
        let cap = max_bytes
            .saturating_mul(2)
            .max(max_bytes.saturating_add(4096))
            .min(MAX_SNIPPET_READ_BYTES);
        let (buf, total) = arc.read_file_prefix(&norm_path, cap)?;
        let trunc = total > buf.len() as u64;
        (buf, total, trunc)
    } else {
        let (buf, total) = arc.read_file_prefix(&norm_path, MAX_SNIPPET_READ_BYTES)?;
        let trunc = total > buf.len() as u64;
        (buf, total, trunc)
    };

    finalize_snippet_report(
        "mizar",
        sanitize_archive_display(archive),
        &norm_path,
        &raw_bytes,
        total_size,
        source_truncated,
        start_line,
        end_line,
        max_bytes,
        arc.remote_stats().map(RemoteStatsDto::from),
    )
}

pub fn read_legacy_snippet(
    archive_path: &Path,
    password: Option<&str>,
    file_path: &str,
    start_line: usize,
    end_line: Option<usize>,
    max_bytes: usize,
) -> Result<ReadSnippetJson> {
    let norm_path = normalize_archive_path(file_path)
        .map_err(|e| anyhow::anyhow!("invalid archive path '{file_path}': {e}"))?;
    let is_rich = detect_rich_doc(&norm_path).is_some();
    let (raw_bytes, total_size, source_truncated) = if is_rich {
        let cap = (MAX_RICH_DOC_BYTES as usize).saturating_add(1);
        let (buf, total) = read_legacy_file_prefix(archive_path, &norm_path, password, cap)?;
        if total > MAX_RICH_DOC_BYTES || (buf.len() as u64) > MAX_RICH_DOC_BYTES {
            return Ok(ReadSnippetJson {
                kind: "legacy",
                archive: archive_path.to_string_lossy().into_owned(),
                path: norm_path,
                total_size: total.max(buf.len() as u64),
                start_line,
                end_line: start_line.saturating_sub(1),
                returned_lines: 0,
                total_lines_scanned: 0,
                returned_bytes: 0,
                truncated: true,
                is_binary: true,
                extracted_document_text: false,
                note: Some(format!(
                    "Rich document exceeds {} MiB in-RAM text extraction limit.",
                    MAX_RICH_DOC_BYTES / (1024 * 1024)
                )),
                remote_stats: None,
                content: String::new(),
            });
        }
        (buf, total, false)
    } else if start_line <= 1 && max_bytes > 0 {
        let cap = max_bytes
            .saturating_mul(2)
            .max(max_bytes.saturating_add(4096))
            .min(MAX_SNIPPET_READ_BYTES);
        let (buf, total) = read_legacy_file_prefix(archive_path, &norm_path, password, cap)?;
        let trunc = total > buf.len() as u64;
        (buf, total, trunc)
    } else {
        let (buf, total) =
            read_legacy_file_prefix(archive_path, &norm_path, password, MAX_SNIPPET_READ_BYTES)?;
        let trunc = total > buf.len() as u64;
        (buf, total, trunc)
    };

    finalize_snippet_report(
        "legacy",
        archive_path.to_string_lossy().into_owned(),
        &norm_path,
        &raw_bytes,
        total_size,
        source_truncated,
        start_line,
        end_line,
        max_bytes,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn finalize_snippet_report(
    kind: &'static str,
    archive: String,
    file_path: &str,
    raw_bytes: &[u8],
    total_size: u64,
    source_truncated: bool,
    start_line: usize,
    end_line: Option<usize>,
    max_bytes: usize,
    remote_stats: Option<RemoteStatsDto>,
) -> Result<ReadSnippetJson> {
    if detect_rich_doc(file_path).is_some() {
        if let Some(doc_text) = extract_document_text(file_path, raw_bytes) {
            let (content, first_l, last_l, ret_l, scanned, truncated) =
                slice_text_lines(&doc_text, false, start_line, end_line, max_bytes);
            let returned_bytes = content.len();
            return Ok(ReadSnippetJson {
                kind,
                archive,
                path: file_path.to_string(),
                total_size,
                start_line: first_l,
                end_line: last_l,
                returned_lines: ret_l,
                total_lines_scanned: scanned,
                returned_bytes,
                truncated,
                is_binary: false,
                extracted_document_text: true,
                note: None,
                remote_stats,
                content,
            });
        }
        return Ok(ReadSnippetJson {
            kind,
            archive,
            path: file_path.to_string(),
            total_size,
            start_line,
            end_line: start_line.saturating_sub(1),
            returned_lines: 0,
            total_lines_scanned: 0,
            returned_bytes: 0,
            truncated: total_size > 0,
            is_binary: true,
            extracted_document_text: false,
            note: Some(
                "Could not extract readable text from this document (it may be password-protected, scanned/image-only, or malformed)."
                    .to_string(),
            ),
            remote_stats,
            content: String::new(),
        });
    }

    if looks_binary(raw_bytes) {
        return Ok(ReadSnippetJson {
            kind,
            archive,
            path: file_path.to_string(),
            total_size,
            start_line,
            end_line: start_line.saturating_sub(1),
            returned_lines: 0,
            total_lines_scanned: 0,
            returned_bytes: 0,
            truncated: total_size > 0,
            is_binary: true,
            extracted_document_text: false,
            note: Some(
                "File appears to be binary (contains NUL bytes); omit text slicing or extract it to inspect binary contents."
                    .to_string(),
            ),
            remote_stats,
            content: String::new(),
        });
    }

    let text = String::from_utf8_lossy(raw_bytes);
    let (content, first_l, last_l, ret_l, scanned, truncated) =
        slice_text_lines(&text, source_truncated, start_line, end_line, max_bytes);
    let returned_bytes = content.len();
    Ok(ReadSnippetJson {
        kind,
        archive,
        path: file_path.to_string(),
        total_size,
        start_line: first_l,
        end_line: last_l,
        returned_lines: ret_l,
        total_lines_scanned: scanned,
        returned_bytes,
        truncated,
        is_binary: false,
        extracted_document_text: false,
        note: None,
        remote_stats,
        content,
    })
}

pub fn build_history_report(archive: &str, arc: &MizarArchive) -> Result<HistoryReportJson> {
    let snaps = arc.list_snapshots()?;
    let total = snaps.len();
    let snapshots = snaps
        .into_iter()
        .map(|s| SnapshotDto {
            version: s.version,
            file_count: s.file_count,
            raw_bytes: s.raw_bytes,
            chunk_count: s.chunk_count,
            has_index: s.has_index,
            is_latest: s.version == total,
        })
        .collect();
    Ok(HistoryReportJson {
        archive: sanitize_archive_display(archive),
        snapshot_count: total,
        remote_stats: arc.remote_stats().map(RemoteStatsDto::from),
        snapshots,
    })
}

pub fn build_diff_report(
    archive: &str,
    arc: &MizarArchive,
    from: Option<usize>,
    to: Option<usize>,
) -> Result<DiffReportJson> {
    let snaps = arc.list_snapshots()?;
    let count = snaps.len();
    if let Some(v) = from {
        if v == 0 || v > count {
            bail!("from_version ({v}) is out of range (archive has {count} snapshot(s))");
        }
    }
    if let Some(v) = to {
        if v == 0 || v > count {
            bail!("to_version ({v}) is out of range (archive has {count} snapshot(s))");
        }
    }
    if count < 2 {
        return Ok(DiffReportJson {
            archive: sanitize_archive_display(archive),
            from_version: from.unwrap_or(1),
            to_version: to.unwrap_or(count.max(1)),
            change_count: 0,
            remote_stats: arc.remote_stats().map(RemoteStatsDto::from),
            changes: Vec::new(),
        });
    }
    let to_v = to.unwrap_or(snaps.len());
    let from_v = from.unwrap_or_else(|| to_v.saturating_sub(1).max(1));
    let diffs = arc.diff_snapshots(from_v, to_v)?;
    let changes: Vec<DiffEntryJson> = diffs
        .into_iter()
        .map(|d| DiffEntryJson {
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
    Ok(DiffReportJson {
        archive: sanitize_archive_display(archive),
        from_version: from_v,
        to_version: to_v,
        change_count: changes.len(),
        remote_stats: arc.remote_stats().map(RemoteStatsDto::from),
        changes,
    })
}

pub fn build_verify_report(archive: &str, arc: &MizarArchive) -> Result<VerifyReportJson> {
    let rep = arc.verify()?;
    Ok(VerifyReportJson {
        archive: sanitize_archive_display(archive),
        ok: true,
        files_checked: rep.files_checked,
        chunks_checked: rep.chunks_checked,
        raw_bytes: rep.raw_bytes,
        archive_bytes: rep.archive_bytes,
        tier: rep.tier.display_name().to_string(),
        encryption: format!("{:?}", rep.encryption),
        elapsed_ms: rep.elapsed_ms as u64,
        remote_stats: arc.remote_stats().map(RemoteStatsDto::from),
    })
}

pub fn extract_mizar_report(
    archive: &str,
    arc: &MizarArchive,
    dest: &Path,
    select: &[String],
    opts: &ExtractOptions,
) -> Result<ExtractReportJson> {
    let stats = if select.is_empty() {
        arc.extract_all(dest, opts)?
    } else {
        arc.extract_selected_with_progress(select, dest, opts, None)?
    };
    Ok(ExtractReportJson {
        kind: "mizar",
        archive: sanitize_archive_display(archive),
        dest_dir: dest.to_string_lossy().into_owned(),
        files_extracted: stats.files_extracted,
        bytes_extracted: stats.bytes_extracted,
        elapsed_ms: stats.elapsed_ms as u64,
        remote_stats: arc.remote_stats().map(RemoteStatsDto::from),
    })
}

pub fn extract_legacy_report(
    archive_path: &Path,
    dest: &Path,
    select: &[String],
    password: Option<&str>,
    opts: &ExtractOptions,
) -> Result<ExtractReportJson> {
    let stats = if select.is_empty() {
        extract_legacy_with_progress(archive_path, dest, opts, password, None)?
    } else {
        extract_legacy_selected_with_progress(archive_path, select, dest, opts, password, None)?
    };
    Ok(ExtractReportJson {
        kind: "legacy",
        archive: archive_path.to_string_lossy().into_owned(),
        dest_dir: dest.to_string_lossy().into_owned(),
        files_extracted: stats.files_extracted,
        bytes_extracted: stats.bytes_extracted,
        elapsed_ms: stats.elapsed_ms as u64,
        remote_stats: None,
    })
}

fn is_windows_reserved_name(name: &str) -> bool {
    let base = name.split('.').next().unwrap_or("").trim_end();
    let up = base.to_ascii_uppercase();
    matches!(
        up.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

pub fn strip_archive_stem(raw_target: &str) -> String {
    let file_name = if is_http_url(raw_target) {
        Url::parse(raw_target.trim())
            .ok()
            .and_then(|u| {
                u.path_segments()
                    .and_then(|segs| segs.filter(|s| !s.is_empty()).last().map(ToString::to_string))
            })
            .unwrap_or_else(|| "archive".to_string())
    } else {
        Path::new(raw_target)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("archive")
            .to_string()
    };
    let mut stem = file_name;
    // Strip trailing `.001` split suffix first so `backup.mzb.001` strips both `.001` and `.mzb`.
    if stem.to_ascii_lowercase().ends_with(".001") && stem.len() > 4 {
        stem.truncate(stem.len() - 4);
    }
    let lower = stem.to_ascii_lowercase();
    for suf in [
        ".tar.gz", ".tar.xz", ".tar.zst", ".tgz", ".txz", ".tzst", ".mzf", ".mzb", ".mzx", ".zip",
        ".7z", ".rar", ".tar", ".apk", ".apks", ".aab", ".jar", ".war", ".ear", ".ipa", ".xpi",
        ".epub", ".cbz", ".cbr", ".whl", ".nupkg", ".vsix", ".crx",
    ] {
        if lower.ends_with(suf) && stem.len() > suf.len() {
            stem.truncate(stem.len() - suf.len());
            break;
        }
    }
    // Also strip trailing `.part001` from split volumes like `backup.part001.mzb`
    if let Some(dot) = stem.rfind(".part") {
        let digits = &stem[dot + 5..];
        if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) && dot > 0 {
            stem.truncate(dot);
        }
    }
    let cleaned: String = stem
        .chars()
        .map(|c| {
            if matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') || c.is_control() {
                '_'
            } else {
                c
            }
        })
        .collect();
    let trimmed = cleaned
        .trim_matches(|c: char| c == '.' || c.is_whitespace())
        .to_string();
    if trimmed.is_empty() || is_windows_reserved_name(&trimmed) {
        format!("_{}", if trimmed.is_empty() { "extracted" } else { &trimmed })
    } else {
        trimmed
    }
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

/// Applies the exact Smart Extract rule used by the GUI:
/// - `<= 1` distinct top-level entry -> extract directly into `base_dest`
/// - `>= 2` distinct top-level entries -> create archive-stem subfolder under `base_dest`
///   (appending ` (2)`, ` (3)`, ... if the folder already exists and `!overwrite`).
/// Refuses to select or descend into any existing symlink or Windows reparse point.
pub fn resolve_smart_extract_dir(
    archive_target: &str,
    base_dest: &Path,
    entry_paths: &[&str],
    overwrite: bool,
) -> Result<PathBuf> {
    let mut top_roots = HashSet::new();
    for raw in entry_paths {
        let norm = raw.trim().replace('\\', "/");
        let trimmed = norm.trim_start_matches("./").trim_start_matches('/');
        if let Some(first) = trimmed.split('/').next().filter(|s| !s.is_empty()) {
            #[cfg(any(windows, target_os = "macos"))]
            top_roots.insert(first.to_ascii_lowercase());
            #[cfg(not(any(windows, target_os = "macos")))]
            top_roots.insert(first.to_string());
            if top_roots.len() >= 2 {
                break;
            }
        }
    }
    if top_roots.len() <= 1 {
        return Ok(base_dest.to_path_buf());
    }
    let stem = strip_archive_stem(archive_target);
    let candidate = base_dest.join(&stem);
    match fs::symlink_metadata(&candidate) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(candidate),
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                bail!(
                    "refusing to extract into symlink or reparse point '{}'",
                    candidate.display()
                );
            }
            if overwrite && meta.is_dir() {
                return Ok(candidate);
            }
        }
        Err(e) => {
            bail!(
                "cannot inspect smart-extract target '{}': {e}",
                candidate.display()
            );
        }
    }
    for n in 2..=9999 {
        let alt = base_dest.join(format!("{stem} ({n})"));
        if fs::symlink_metadata(&alt).is_err() {
            return Ok(alt);
        }
    }
    bail!(
        "could not find an available smart-extract folder name under '{}' after 9999 attempts",
        base_dest.display()
    )
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !matches!(
                    out.components().next_back(),
                    None | Some(Component::RootDir) | Some(Component::Prefix(_))
                ) {
                    out.pop();
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn canonicalize_approx(p: &Path) -> PathBuf {
    let abs = if p.is_absolute() {
        lexical_normalize(p)
    } else if let Ok(cwd) = std::env::current_dir() {
        lexical_normalize(&cwd.join(p))
    } else {
        lexical_normalize(p)
    };
    if let Ok(c) = fs::canonicalize(&abs) {
        return c;
    }
    let mut probe = abs.as_path();
    let mut tail = Vec::new();
    while !probe.exists() {
        let Some(name) = probe.file_name() else {
            return abs;
        };
        tail.push(name.to_os_string());
        let Some(parent) = probe.parent() else {
            return abs;
        };
        if parent == probe {
            return abs;
        }
        probe = parent;
    }
    let mut resolved = fs::canonicalize(probe).unwrap_or_else(|_| probe.to_path_buf());
    for part in tail.into_iter().rev() {
        resolved.push(part);
    }
    resolved
}

fn path_components_eq(a: &Path, b: &Path) -> bool {
    let mut ia = a.components();
    let mut ib = b.components();
    loop {
        match (ia.next(), ib.next()) {
            (None, None) => return true,
            (Some(ca), Some(cb)) => {
                #[cfg(any(windows, target_os = "macos"))]
                let same = match (ca.as_os_str().to_str(), cb.as_os_str().to_str()) {
                    (Some(sa), Some(sb)) => sa.to_lowercase() == sb.to_lowercase(),
                    _ => ca.as_os_str() == cb.as_os_str(),
                };
                #[cfg(not(any(windows, target_os = "macos")))]
                let same = ca.as_os_str() == cb.as_os_str();
                if !same {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

fn path_starts_with_components(path: &Path, prefix: &Path) -> bool {
    let mut ip = path.components();
    for cp in prefix.components() {
        let Some(c) = ip.next() else {
            return false;
        };
        #[cfg(any(windows, target_os = "macos"))]
        let same = match (c.as_os_str().to_str(), cp.as_os_str().to_str()) {
            (Some(sa), Some(sb)) => sa.to_lowercase() == sb.to_lowercase(),
            _ => c.as_os_str() == cp.as_os_str(),
        };
        #[cfg(not(any(windows, target_os = "macos")))]
        let same = c.as_os_str() == cp.as_os_str();
        if !same {
            return false;
        }
    }
    true
}

pub fn same_local_path(a: &Path, b: &Path) -> bool {
    let ca = canonicalize_approx(a);
    let cb = canonicalize_approx(b);
    path_components_eq(&ca, &cb)
}

pub fn output_overlaps_inputs(output: &Path, inputs: &[PathBuf]) -> bool {
    let out_c = canonicalize_approx(output);
    for inp in inputs {
        let in_c = canonicalize_approx(inp);
        if path_components_eq(&out_c, &in_c)
            || (inp.is_dir() && path_starts_with_components(&out_c, &in_c))
        {
            return true;
        }
    }
    false
}

struct StagingDirGuard(PathBuf);

impl StagingDirGuard {
    fn create_near(preferred_parent: Option<&Path>) -> Result<Self> {
        let base = preferred_parent
            .filter(|p| !p.as_os_str().is_empty() && p.is_dir())
            .map(Path::to_path_buf)
            .unwrap_or_else(std::env::temp_dir);
        let salt = mizar_crypto::generate_salt();
        let tag = u64::from_le_bytes(salt[..8].try_into().unwrap());
        let dir = base.join(format!(
            ".mizar-stage-{}-{tag:016x}",
            std::process::id()
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&dir)?;
        }
        #[cfg(not(unix))]
        {
            fs::create_dir(&dir)?;
        }
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for StagingDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub struct UnifiedPackRequest {
    pub inputs: Vec<PathBuf>,
    pub output: PathBuf,
    pub target_format: TargetArchiveFormat,
    pub encryption: EncryptionMode,
    pub password: Option<Zeroizing<String>>,
    pub scope_keys: Vec<ScopeKeySpec>,
    pub kdf_high: bool,
    pub build_index: bool,
    pub split_bytes: Option<u64>,
    pub zip_encryption: ZipEncryptionMode,
    pub overwrite: bool,
}

pub fn pack_unified(req: UnifiedPackRequest) -> Result<PackReportJson> {
    if req.inputs.is_empty() {
        bail!("at least one input file or directory is required");
    }
    for inp in &req.inputs {
        if !inp.exists() {
            bail!("input path does not exist: {}", inp.display());
        }
    }
    let resolved_out = req.target_format.resolve_output_path(&req.output);
    if output_overlaps_inputs(&resolved_out, &req.inputs) {
        bail!(
            "output archive '{}' overlaps with or is inside an input path",
            resolved_out.display()
        );
    }
    if !req.overwrite && resolved_out.exists() {
        bail!(
            "output archive already exists (pass overwrite=true / --overwrite): {}",
            resolved_out.display()
        );
    }
    if let Some(parent) = resolved_out.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            fs::create_dir_all(parent)?;
        }
    }

    match req.target_format {
        TargetArchiveFormat::Mizar(tier) => {
            let opts = PackOptions {
                tier,
                encryption: req.encryption,
                password: req.password,
                scope_keys: req.scope_keys,
                kdf_preset: if req.kdf_high {
                    KdfPreset::High
                } else {
                    KdfPreset::Standard
                },
                build_index: req.build_index,
                ..Default::default()
            };
            let stats = pack_paths(&req.inputs, &resolved_out, &opts)?;
            let mut split_parts = Vec::new();
            if let Some(part_sz) = req.split_bytes {
                let sp = split_archive_volumes_with_progress(&stats.output_path, part_sz, true, None)?;
                split_parts = sp
                    .part_paths
                    .into_iter()
                    .map(|p| p.to_string_lossy().into_owned())
                    .collect();
            }
            let ratio = if stats.raw_bytes > 0 {
                ((stats.archive_bytes as f64 / stats.raw_bytes as f64) * 1000.0).round() / 10.0
            } else {
                100.0
            };
            Ok(PackReportJson {
                kind: "mizar",
                output_path: stats.output_path.to_string_lossy().into_owned(),
                format: stats.tier.display_name().to_string(),
                encryption: format!("{:?}", stats.encryption),
                has_search_index: stats.has_index,
                file_count: stats.file_count,
                unique_chunks: stats.unique_chunks,
                deduplicated_refs: stats.deduplicated_refs,
                raw_bytes: stats.raw_bytes,
                archive_bytes: stats.archive_bytes,
                compression_ratio_pct: ratio,
                elapsed_ms: stats.elapsed_ms as u64,
                split_parts,
            })
        }
        TargetArchiveFormat::Legacy(fmt) => {
            if req.split_bytes.is_some() {
                bail!("--split is only supported for native Mizar formats (.mzf/.mzb/.mzx)");
            }
            if !req.scope_keys.is_empty() || req.encryption.is_multi_scope() {
                bail!("MultiScope keys are only supported for native Mizar formats (.mzf/.mzb/.mzx)");
            }
            let pw_ref = req
                .password
                .as_deref()
                .map(|s| s.as_str())
                .filter(|s| !s.is_empty());
            if pw_ref.is_some() && matches!(fmt, LegacyFormat::Tar | LegacyFormat::TarGz) {
                bail!(
                    "{} format does not support password encryption; use .mzb, .7z, or .zip instead",
                    fmt.display_name()
                );
            }
            let stats = pack_legacy_with_options_and_progress(
                &req.inputs,
                &resolved_out,
                fmt,
                pw_ref,
                req.zip_encryption,
                None,
            )?;
            let ratio = if stats.raw_bytes > 0 {
                ((stats.archive_bytes as f64 / stats.raw_bytes as f64) * 1000.0).round() / 10.0
            } else {
                100.0
            };
            let enc_label = if pw_ref.is_some() {
                match fmt {
                    LegacyFormat::Zip => match req.zip_encryption {
                        ZipEncryptionMode::ZipCrypto => "ZipCrypto",
                        ZipEncryptionMode::Aes256 => "WinZip AES-256",
                    },
                    LegacyFormat::SevenZ => "7z AES-256-SHA256",
                    _ => "None",
                }
            } else {
                "None"
            };
            Ok(PackReportJson {
                kind: "legacy",
                output_path: stats.output_path.to_string_lossy().into_owned(),
                format: fmt.display_name().to_string(),
                encryption: enc_label.to_string(),
                has_search_index: false,
                file_count: stats.file_count,
                unique_chunks: 0,
                deduplicated_refs: 0,
                raw_bytes: stats.raw_bytes,
                archive_bytes: stats.archive_bytes,
                compression_ratio_pct: ratio,
                elapsed_ms: stats.elapsed_ms as u64,
                split_parts: Vec::new(),
            })
        }
    }
}

pub struct UnifiedConvertRequest {
    pub input: PathBuf,
    pub output: PathBuf,
    pub target_format: TargetArchiveFormat,
    pub input_password: Option<Zeroizing<String>>,
    pub output_password: Option<Zeroizing<String>>,
    pub preserve_password: bool,
    pub require_encrypt: bool,
    pub encrypt_mode: EncryptionMode,
    pub kdf_high: bool,
    pub build_index: bool,
    pub split_bytes: Option<u64>,
    pub zip_encryption: ZipEncryptionMode,
    pub overwrite: bool,
}

pub fn convert_unified(req: UnifiedConvertRequest) -> Result<ConvertReportJson> {
    if !req.input.is_file() {
        bail!("input archive does not exist: {}", req.input.display());
    }
    if req.encrypt_mode.is_multi_scope() {
        bail!("--encrypt-mode multi is not supported in convert; use `mizar pack --scope-key` or `mizar keys add`");
    }
    let resolved_out = req.target_format.resolve_output_path(&req.output);
    if same_local_path(&req.input, &resolved_out) {
        bail!(
            "output archive '{}' cannot be the same file as the input archive",
            resolved_out.display()
        );
    }
    if !req.overwrite && resolved_out.exists() {
        bail!(
            "output archive already exists (pass --overwrite / overwrite=true): {}",
            resolved_out.display()
        );
    }
    if let Some(parent) = resolved_out.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            fs::create_dir_all(parent)?;
        }
    }

    let start = Instant::now();
    let src_is_legacy = detect_legacy_format(&req.input).is_some();

    // Fast path: Legacy -> Mizar zero-temp streaming conversion
    if src_is_legacy {
        if let TargetArchiveFormat::Mizar(tier) = req.target_format {
            let src_encrypted = is_legacy_archive_encrypted(&req.input);
            let out_pw = req.output_password.clone().or_else(|| {
                if req.preserve_password && src_encrypted {
                    req.input_password.clone()
                } else {
                    None
                }
            });
            if req.require_encrypt && out_pw.is_none() {
                bail!(
                    "encryption was requested (--encrypt), but no output password was provided and the source archive is unencrypted"
                );
            }
            let enc_mode = if out_pw.is_some() {
                if req.encrypt_mode == EncryptionMode::None {
                    EncryptionMode::FullStealth
                } else {
                    req.encrypt_mode
                }
            } else {
                EncryptionMode::None
            };
            let opts = PackOptions {
                tier,
                encryption: enc_mode,
                password: out_pw,
                kdf_preset: if req.kdf_high {
                    KdfPreset::High
                } else {
                    KdfPreset::Standard
                },
                build_index: req.build_index,
                ..Default::default()
            };
            let stats = convert_legacy_to_mizar_with_progress(
                &req.input,
                &resolved_out,
                req.input_password.as_deref().map(|s| s.as_str()),
                &opts,
                None,
            )?;
            let mut split_parts = Vec::new();
            if let Some(part_sz) = req.split_bytes {
                let sp = split_archive_volumes_with_progress(&stats.output_path, part_sz, true, None)?;
                split_parts = sp
                    .part_paths
                    .into_iter()
                    .map(|p| p.to_string_lossy().into_owned())
                    .collect();
            }
            let ratio = if stats.raw_bytes > 0 {
                ((stats.archive_bytes as f64 / stats.raw_bytes as f64) * 1000.0).round() / 10.0
            } else {
                100.0
            };
            return Ok(ConvertReportJson {
                input_path: req.input.to_string_lossy().into_owned(),
                output_path: stats.output_path.to_string_lossy().into_owned(),
                target_kind: "mizar",
                target_format: stats.tier.display_name().to_string(),
                encrypted: stats.encryption.is_encrypted(),
                file_count: stats.file_count,
                raw_bytes: stats.raw_bytes,
                archive_bytes: stats.archive_bytes,
                compression_ratio_pct: ratio,
                elapsed_ms: stats.elapsed_ms as u64,
                split_parts,
            });
        }
    }

    // General bidirectional path (Mizar -> Legacy, Mizar -> Mizar, Legacy -> Legacy)
    // via a private RAII staging directory located beside the output file (inside --write-root).
    let stage = StagingDirGuard::create_near(resolved_out.parent())?;
    let extract_opts = ExtractOptions {
        overwrite: true,
        ..Default::default()
    };

    let (src_was_encrypted, src_enc_mode, src_kdf_high) = if src_is_legacy {
        let src_enc = is_legacy_archive_encrypted(&req.input);
        extract_legacy_with_progress(
            &req.input,
            stage.path(),
            &extract_opts,
            req.input_password.as_deref().map(|s| s.as_str()),
            None,
        )?;
        (src_enc, EncryptionMode::FullStealth, false)
    } else {
        let arc = MizarArchive::open(
            &req.input,
            req.input_password.as_deref().map(|s| s.as_str()),
        )?;
        let h = arc.header();
        let mode = h.encryption_mode;
        let kdf_hi = h.kdf_mem_kib >= 256 * 1024;
        if mode.is_multi_scope() {
            if !arc.access_scope().map(|s| s.is_master).unwrap_or(false) {
                bail!(
                    "cannot convert a MultiScope archive opened with a scoped key because inaccessible compartments would be lost; unlock with the Master password first"
                );
            }
            if matches!(req.target_format, TargetArchiveFormat::Mizar(_)) {
                bail!(
                    "refusing to convert a MultiScope Mizar archive into another Mizar tier because scoped keys and compartment isolation would be lost; extract and repack with explicit --scope-key rules instead"
                );
            }
        }
        if mode.is_encrypted() && req.preserve_password && req.input_password.is_none() {
            bail!("source archive is encrypted; provide --input-password or MIZAR_PASSWORD");
        }
        arc.extract_all(stage.path(), &extract_opts)?;
        (mode.is_encrypted(), mode, kdf_hi)
    };

    let final_pw = req.output_password.or_else(|| {
        if req.preserve_password && src_was_encrypted {
            req.input_password
        } else {
            None
        }
    });
    if req.require_encrypt && final_pw.is_none() {
        bail!(
            "encryption was requested (--encrypt), but no output password was provided and the source archive is unencrypted"
        );
    }

    if let TargetArchiveFormat::Legacy(LegacyFormat::Tar | LegacyFormat::TarGz) = req.target_format {
        if final_pw.is_some() {
            bail!(
                "{} format does not support password encryption; disable --preserve-password or choose .mzb / .7z / .zip",
                req.target_format.display_name()
            );
        }
    }

    if fs::read_dir(stage.path())?.next().is_none() {
        bail!("source archive contains no files to convert");
    }

    let mizar_enc_mode = if final_pw.is_some() {
        if req.encrypt_mode != EncryptionMode::None {
            req.encrypt_mode
        } else if src_enc_mode == EncryptionMode::ContentOnly {
            EncryptionMode::ContentOnly
        } else {
            EncryptionMode::FullStealth
        }
    } else {
        EncryptionMode::None
    };

    // Pass `stage.path()` as a single root directory so single-folder archive layouts
    // (e.g. `myproj/README.md`) preserve their exact top-level folder prefix!
    let pack_rep = pack_unified(UnifiedPackRequest {
        inputs: vec![stage.path().to_path_buf()],
        output: resolved_out,
        target_format: req.target_format,
        encryption: mizar_enc_mode,
        password: final_pw.clone(),
        scope_keys: Vec::new(),
        kdf_high: req.kdf_high || src_kdf_high,
        build_index: req.build_index,
        split_bytes: req.split_bytes,
        zip_encryption: req.zip_encryption,
        overwrite: req.overwrite,
    })?;

    Ok(ConvertReportJson {
        input_path: req.input.to_string_lossy().into_owned(),
        output_path: pack_rep.output_path,
        target_kind: pack_rep.kind,
        target_format: pack_rep.format,
        encrypted: final_pw.is_some(),
        file_count: pack_rep.file_count,
        raw_bytes: pack_rep.raw_bytes,
        archive_bytes: pack_rep.archive_bytes,
        compression_ratio_pct: pack_rep.compression_ratio_pct,
        elapsed_ms: start.elapsed().as_millis() as u64,
        split_parts: pack_rep.split_parts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn parses_line_range_variants_and_rejects_invalid() {
        assert_eq!(parse_line_range("42").unwrap(), (42, Some(42)));
        assert_eq!(parse_line_range("10:50").unwrap(), (10, Some(50)));
        assert_eq!(parse_line_range("10-50").unwrap(), (10, Some(50)));
        assert_eq!(parse_line_range("10:").unwrap(), (10, None));
        assert_eq!(parse_line_range(":25").unwrap(), (1, Some(25)));
        assert!(parse_line_range("-5").is_err());
        assert!(parse_line_range("0").is_err());
        assert!(parse_line_range("0:10").is_err());
        assert!(parse_line_range("20:10").is_err());
        assert!(parse_line_range("").is_err());
    }

    #[test]
    fn sanitizes_remote_url_credentials_fragments_and_cloud_tokens() {
        let url = "https://alice:s3cr3t@nas.example.com/dav/docs.mzb?token=abc&X-Goog-Signature=zzz&v=2#access_token=leak";
        assert_eq!(
            sanitize_archive_display(url),
            "https://nas.example.com/dav/docs.mzb?v=2"
        );
        assert_eq!(
            sanitize_archive_display("D:\\Archives\\docs.mzb"),
            "D:\\Archives\\docs.mzb"
        );
        // Pathless URL with credentials must never leak credentials into smart-extract folder name
        assert_eq!(
            strip_archive_stem("https://alice:hunter2@nas.local"),
            "archive"
        );
        assert_eq!(strip_archive_stem("backup.mzb.001"), "backup");
        assert_eq!(strip_archive_stem("CON.backup.mzb"), "_CON.backup");
    }

    #[test]
    fn slices_lines_preserving_leading_blanks_and_utf8_boundaries() {
        let text = "line1\n第二行内容\nline3\nline4\n";
        let (out, s, e, n, scanned, trunc) = slice_text_lines(text, false, 2, Some(3), 1024);
        assert_eq!(out, "第二行内容\nline3");
        assert_eq!((s, e, n, scanned, trunc), (2, 3, 2, 4, true));

        // Leading blank lines must be preserved accurately (M6)
        let blanks = "\n\nhello\n";
        let (b_out, bs, be, bn, _, _) = slice_text_lines(blanks, false, 1, Some(3), 1024);
        assert_eq!(b_out, "\n\nhello");
        assert_eq!((bs, be, bn), (1, 3, 3));

        // Tight byte budget smaller than first UTF-8 char must return 0 lines, not 1 empty line (M6)
        let (out2, s2, e2, n2, _, trunc2) = slice_text_lines(text, false, 2, None, 7);
        assert_eq!(out2, "第二");
        assert_eq!((s2, e2, n2, trunc2), (2, 2, 1, true));
        let (out3, _, _, n3, _, trunc3) = slice_text_lines("中文\n", false, 1, None, 2);
        assert_eq!(out3, "");
        assert_eq!((n3, trunc3), (0, true));

        // Source-truncated prefix ending on line 2 must report truncated=true for end_line=2;
        // non-truncated 2-line input returns truncated=false for end_line=2.
        let (_, _, _, _, _, st_trunc) = slice_text_lines("a\npartial", true, 1, Some(2), 1024);
        assert!(st_trunc);
        let (_, _, _, _, _, exact_end) = slice_text_lines("a\nb", false, 1, Some(2), 1024);
        assert!(!exact_end);
    }

    #[test]
    fn pack_convert_smart_extract_and_overlap_guards_work() {
        let dir = tempdir().unwrap();
        let proj = dir.path().join("myproj");
        fs::create_dir_all(proj.join("sub")).unwrap();
        fs::write(proj.join("README.md"), "hello mizar\n").unwrap();
        fs::write(proj.join("sub").join("code.rs"), "fn main() {}\n").unwrap();

        // H8: Nested non-existent subdir inside input directory MUST be caught as overlap!
        let nested_out = proj.join("deep").join("newdir").join("out.mzb");
        assert!(output_overlaps_inputs(&nested_out, &[proj.clone()]));

        // L3: Explicit --tier overrides extension; unsupported write extension fails cleanly
        assert_eq!(
            TargetArchiveFormat::infer(Path::new("x.mzb"), None, Some(Tier::Extreme)).unwrap(),
            TargetArchiveFormat::Mizar(Tier::Extreme)
        );
        assert!(TargetArchiveFormat::infer(Path::new("x.rar"), None, None).is_err());

        // Pack single-folder archive inside a wrapper so archive has `myproj/README.md` + `myproj/sub/code.rs`
        let wrapper = dir.path().join("wrap");
        fs::create_dir_all(wrapper.join("myproj").join("sub")).unwrap();
        fs::write(wrapper.join("myproj").join("README.md"), "hello\n").unwrap();
        fs::write(wrapper.join("myproj").join("sub").join("code.rs"), "fn main(){}\n").unwrap();

        let mzb = dir.path().join("src.mzb");
        pack_unified(UnifiedPackRequest {
            inputs: vec![wrapper],
            output: mzb.clone(),
            target_format: TargetArchiveFormat::Mizar(Tier::Balanced),
            encryption: EncryptionMode::None,
            password: None,
            scope_keys: Vec::new(),
            kdf_high: false,
            build_index: true,
            split_bytes: None,
            zip_encryption: ZipEncryptionMode::ZipCrypto,
            overwrite: true,
        })
        .unwrap();

        // H3: Converting single-folder Mizar archive -> ZIP MUST preserve `myproj/` folder prefix!
        let zip_out = dir.path().join("converted.zip");
        convert_unified(UnifiedConvertRequest {
            input: mzb.clone(),
            output: zip_out.clone(),
            target_format: TargetArchiveFormat::Legacy(LegacyFormat::Zip),
            input_password: None,
            output_password: None,
            preserve_password: true,
            require_encrypt: false,
            encrypt_mode: EncryptionMode::FullStealth,
            kdf_high: false,
            build_index: true,
            split_bytes: None,
            zip_encryption: ZipEncryptionMode::Aes256,
            overwrite: true,
        })
        .unwrap();
        let lst = build_legacy_list(&zip_out, None, None, 0, None).unwrap();
        assert!(
            lst.entries.iter().any(|e| e.path == "myproj/README.md"),
            "expected preserved top-level folder prefix, got {:?}",
            lst.entries.iter().map(|e| &e.path).collect::<Vec<_>>()
        );

        // H2: require_encrypt=true with no password on unencrypted archive MUST fail closed!
        assert!(convert_unified(UnifiedConvertRequest {
            input: zip_out.clone(),
            output: dir.path().join("must_fail.mzb"),
            target_format: TargetArchiveFormat::Mizar(Tier::Balanced),
            input_password: None,
            output_password: None,
            preserve_password: true,
            require_encrypt: true,
            encrypt_mode: EncryptionMode::FullStealth,
            kdf_high: false,
            build_index: true,
            split_bytes: None,
            zip_encryption: ZipEncryptionMode::Aes256,
            overwrite: true,
        })
        .is_err());

        // Smart extract: 1 top-level root extracts directly; 2+ top-level roots create subfolder
        let d_base = dir.path().join("ext_base");
        fs::create_dir_all(&d_base).unwrap();
        assert_eq!(
            resolve_smart_extract_dir("a.zip", &d_base, &["myproj/a", "myproj/b"], false).unwrap(),
            d_base
        );
        assert_eq!(
            resolve_smart_extract_dir("a.zip", &d_base, &["file1.txt", "file2.txt"], false)
                .unwrap(),
            d_base.join("a")
        );
    }
}
