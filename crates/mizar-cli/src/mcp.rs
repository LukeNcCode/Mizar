//! Built-in stdio Model Context Protocol (MCP) server for Mizar (`mizar mcp`).
//!
//! Design highlights:
//! - Zero extra binary or network dependencies (pure stdio JSON-RPC 2.0 over stdin/stdout).
//! - Stateful bounded LRU `MizarArchive` session cache: avoids repeating Argon2id KDF
//!   derivations on encrypted archives and reuses HTTP Range block caches across calls.
//! - Strictly read-only by default (`archive_extract` requires `--allow-extract` + jail;
//!   `archive_pack` / `archive_convert` require `--allow-write` + jail).
//! - Native MultiScope least-privilege support: inject a scoped key via `MIZAR_PASSWORD`
//!   so the AI agent cryptographically cannot see or decrypt unauthorized folders.

use std::collections::HashMap;
use std::fs;
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use anyhow::{anyhow, bail, Result};
use mizar_core::legacy::{detect_legacy_format, list_legacy, ZipEncryptionMode};
use mizar_core::{
    discover_volume_parts, is_http_url, is_split_volume_path, ExtractOptions, MizarArchive,
    RemoteAuth, RemoteOptions,
};
use mizar_format::EncryptionMode;
use serde_json::{json, Value};
use url::Url;
use zeroize::Zeroizing;

use crate::agent_ops::{
    build_diff_report, build_history_report, build_legacy_info, build_legacy_list,
    build_mizar_info, build_mizar_list, build_multi_search, build_single_search,
    build_verify_report, convert_unified, extract_legacy_report, extract_mizar_report,
    pack_unified, read_legacy_snippet, read_mizar_snippet, resolve_smart_extract_dir,
    same_local_path, sanitize_archive_display, TargetArchiveFormat, UnifiedConvertRequest,
    UnifiedPackRequest, DEFAULT_MCP_MAX_BYTES, HARD_MCP_MAX_BYTES,
};

const MAX_RPC_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_RPC_HEADER_LINES: usize = 32;
const SUPPORTED_PROTOCOL_VERSIONS: [&str; 3] = ["2024-11-05", "2025-03-26", "2025-06-18"];
const DEFAULT_PROTOCOL_VERSION: &str = "2025-03-26";

#[derive(Clone, Copy, PartialEq, Eq)]
enum FramingMode {
    Newline,
    ContentLength,
}

enum ToolErr {
    InvalidParams(String),
    Execution(anyhow::Error),
}

impl From<anyhow::Error> for ToolErr {
    fn from(e: anyhow::Error) -> Self {
        Self::Execution(e)
    }
}

impl From<serde_json::Error> for ToolErr {
    fn from(e: serde_json::Error) -> Self {
        Self::Execution(e.into())
    }
}

impl From<mizar_core::MizarError> for ToolErr {
    fn from(e: mizar_core::MizarError) -> Self {
        Self::Execution(e.into())
    }
}

pub struct McpServerConfig {
    pub allowed_roots: Vec<PathBuf>,
    pub pinned_archive: Option<String>,
    pub allow_remote: bool,
    pub allow_extract: bool,
    pub extract_roots: Vec<PathBuf>,
    pub allow_write: bool,
    pub write_roots: Vec<PathBuf>,
    pub max_sessions: usize,
    pub default_password: Option<Zeroizing<String>>,
    pub remote_options: RemoteOptions,
}

struct CachedArchive {
    target: String,
    archive: Arc<MizarArchive>,
    volume_meta: Option<Vec<(u64, Option<SystemTime>)>>,
    last_used: u64,
}

struct McpRuntime {
    cfg: McpServerConfig,
    canon_roots: Vec<PathBuf>,
    canon_extract_roots: Vec<PathBuf>,
    canon_write_roots: Vec<PathBuf>,
    pinned_canon_local: Option<PathBuf>,
    pinned_remote_origin: Option<(String, String, Option<u16>)>,
    cache: HashMap<String, CachedArchive>,
    clock: u64,
    cache_hits: u64,
}

fn url_origin(raw: &str) -> Option<(String, String, Option<u16>)> {
    let u = Url::parse(raw.trim()).ok()?;
    let host = u.host_str()?.to_ascii_lowercase();
    Some((
        u.scheme().to_ascii_lowercase(),
        host,
        u.port_or_known_default(),
    ))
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

#[cfg(windows)]
fn is_windows_reserved_segment(seg: &str) -> bool {
    let base = seg.split('.').next().unwrap_or("").trim_end();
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

fn collect_local_volume_meta(target: &Path) -> Option<Vec<(u64, Option<SystemTime>)>> {
    if is_split_volume_path(target) {
        if let Ok((_, parts)) = discover_volume_parts(target) {
            let mut out = Vec::with_capacity(parts.len());
            for p in parts {
                let m = fs::metadata(&p).ok()?;
                out.push((m.len(), m.modified().ok()));
            }
            return Some(out);
        }
    }
    let m = fs::metadata(target).ok()?;
    Some(vec![(m.len(), m.modified().ok())])
}

impl McpRuntime {
    fn new(mut cfg: McpServerConfig) -> Result<Self> {
        cfg.max_sessions = cfg.max_sessions.clamp(1, 32);

        let mut canon_roots = Vec::with_capacity(cfg.allowed_roots.len());
        for r in &cfg.allowed_roots {
            let c = fs::canonicalize(r)
                .map_err(|e| anyhow!("invalid --root '{}': {e}", r.display()))?;
            if !c.is_dir() {
                bail!("--root '{}' is not a directory", r.display());
            }
            canon_roots.push(c);
        }

        let mut canon_extract_roots = Vec::with_capacity(cfg.extract_roots.len());
        for r in &cfg.extract_roots {
            let c = fs::canonicalize(r)
                .map_err(|e| anyhow!("invalid --extract-root '{}': {e}", r.display()))?;
            if !c.is_dir() {
                bail!("--extract-root '{}' is not a directory", r.display());
            }
            canon_extract_roots.push(c);
        }
        if cfg.allow_extract {
            if canon_extract_roots.is_empty() {
                canon_extract_roots = canon_roots.clone();
            }
            if canon_extract_roots.is_empty() {
                bail!(
                    "--allow-extract requires --extract-root <DIR> (or --root <DIR>) to sandbox extracted files"
                );
            }
        }

        let mut canon_write_roots = Vec::with_capacity(cfg.write_roots.len());
        for r in &cfg.write_roots {
            let c = fs::canonicalize(r)
                .map_err(|e| anyhow!("invalid --write-root '{}': {e}", r.display()))?;
            if !c.is_dir() {
                bail!("--write-root '{}' is not a directory", r.display());
            }
            canon_write_roots.push(c);
        }
        if cfg.allow_write {
            if canon_write_roots.is_empty() {
                canon_write_roots = canon_roots.clone();
            }
            if canon_write_roots.is_empty() {
                bail!(
                    "--allow-write requires --write-root <DIR> (or --root <DIR>) to sandbox created archives"
                );
            }
        }

        let (pinned_canon_local, pinned_remote_origin) = match &cfg.pinned_archive {
            Some(a) if is_http_url(a) => {
                // SECURITY (C1): Never mutate `cfg.allow_remote = true` here; only the exact
                // pinned remote URL is permitted unless `--allow-remote` was explicitly set.
                let origin = url_origin(a)
                    .ok_or_else(|| anyhow!("invalid pinned remote URL '{}'", sanitize_archive_display(a)))?;
                (None, Some(origin))
            }
            Some(a) => {
                let c = fs::canonicalize(a)
                    .map_err(|e| anyhow!("invalid --archive '{}': {e}", a))?;
                (Some(c), None)
            }
            None => (None, None),
        };

        Ok(Self {
            cfg,
            canon_roots,
            canon_extract_roots,
            canon_write_roots,
            pinned_canon_local,
            pinned_remote_origin,
            cache: HashMap::new(),
            clock: 0,
            cache_hits: 0,
        })
    }

    fn remote_options_for_url(&self, target: &str) -> RemoteOptions {
        let mut opts = self.cfg.remote_options.clone();
        // SECURITY (C1): When pinned to a specific remote archive, never forward its
        // HTTP Basic/Bearer credentials to a different origin even if `--allow-remote` is on.
        if let Some(ref pinned_origin) = self.pinned_remote_origin {
            if url_origin(target).as_ref() != Some(pinned_origin) {
                opts.auth = RemoteAuth::default();
            }
        }
        opts
    }

    fn verify_split_siblings_allowed(&self, canon: &Path, is_pinned_match: bool) -> Result<()> {
        if !is_split_volume_path(canon) {
            return Ok(());
        }
        let Ok((_, parts)) = discover_volume_parts(canon) else {
            return Ok(());
        };
        let pinned_parent = self.pinned_canon_local.as_deref().and_then(Path::parent);
        for part in parts {
            let meta = fs::symlink_metadata(&part).map_err(|e| {
                anyhow!("cannot inspect split volume '{}': {e}", part.display())
            })?;
            if is_symlink_or_reparse(&meta) {
                bail!(
                    "access denied: split volume '{}' is a symlink/reparse point",
                    part.display()
                );
            }
            let cp = fs::canonicalize(&part).map_err(|e| {
                anyhow!("cannot resolve split volume '{}': {e}", part.display())
            })?;
            if is_pinned_match {
                if let Some(pp) = pinned_parent {
                    if !path_within_root(&cp, pp) {
                        bail!(
                            "access denied: split volume '{}' escapes pinned archive directory",
                            part.display()
                        );
                    }
                }
            }
            if !self.canon_roots.is_empty()
                && !is_pinned_match
                && !self.canon_roots.iter().any(|r| path_within_root(&cp, r))
            {
                bail!(
                    "access denied: split volume '{}' is outside allowed --root directories",
                    part.display()
                );
            }
        }
        Ok(())
    }

    fn resolve_target(&self, raw_arg: Option<&str>) -> std::result::Result<String, ToolErr> {
        let target = match raw_arg.map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => s.to_string(),
            None => self.cfg.pinned_archive.clone().ok_or_else(|| {
                ToolErr::InvalidParams("missing required 'archive' argument".to_string())
            })?,
        };

        if is_http_url(&target) {
            if let Some(ref pinned) = self.cfg.pinned_archive {
                if is_http_url(pinned) && pinned.trim() == target.trim() {
                    return Ok(target);
                }
            }
            if !self.cfg.allow_remote {
                return Err(ToolErr::Execution(anyhow!(
                    "remote http(s):// archives are disabled (or restricted to the pinned --archive URL); restart `mizar mcp` with --allow-remote"
                )));
            }
            return Ok(target);
        }

        // SECURITY (C1): If server is pinned to a remote archive and no `--root` was provided,
        // deny ALL local filesystem paths rather than falling through to unconstrained access!
        if self.cfg.pinned_archive.is_some()
            && self.pinned_canon_local.is_none()
            && self.canon_roots.is_empty()
        {
            return Err(ToolErr::Execution(anyhow!(
                "access denied: server is pinned to a remote archive; local filesystem access requires --root"
            )));
        }

        let canon = fs::canonicalize(&target)
            .map_err(|e| ToolErr::Execution(anyhow!("cannot access local path '{}': {e}", target)))?;

        if let Some(ref pinned) = self.pinned_canon_local {
            if &canon == pinned {
                self.verify_split_siblings_allowed(&canon, true)?;
                return Ok(canon.to_string_lossy().into_owned());
            }
            if self.canon_roots.is_empty() {
                return Err(ToolErr::Execution(anyhow!(
                    "access denied: server is pinned to '{}'",
                    pinned.display()
                )));
            }
        }

        if !self.canon_roots.is_empty()
            && !self
                .canon_roots
                .iter()
                .any(|root| path_within_root(&canon, root))
        {
            return Err(ToolErr::Execution(anyhow!(
                "access denied: '{}' is outside allowed --root directories",
                target
            )));
        }

        self.verify_split_siblings_allowed(&canon, false)?;
        Ok(canon.to_string_lossy().into_owned())
    }

    fn resolve_jailed_path_os(
        p: &Path,
        jail_roots: &[PathBuf],
        label: &str,
        must_exist: bool,
        allow_verbatim: bool,
    ) -> Result<PathBuf> {
        if p.as_os_str().is_empty() {
            bail!("'{label}' cannot be empty");
        }
        if jail_roots.is_empty() {
            bail!("'{label}' requires a configured sandbox root directory");
        }

        let mut has_prefix = false;
        let mut has_root = false;
        for c in p.components() {
            match c {
                Component::ParentDir => {
                    bail!("'{label}' must not contain '..' path segments");
                }
                Component::Prefix(pref) => {
                    has_prefix = true;
                    #[cfg(windows)]
                    if !allow_verbatim {
                        use std::path::Prefix;
                        match pref.kind() {
                            Prefix::Verbatim(_)
                            | Prefix::VerbatimUNC(_, _)
                            | Prefix::VerbatimDisk(_)
                            | Prefix::DeviceNS(_) => {
                                bail!(
                                    "'{label}' must not use Windows verbatim or device prefixes"
                                );
                            }
                            _ => {}
                        }
                    }
                    #[cfg(not(windows))]
                    let _ = (pref, allow_verbatim);
                }
                Component::RootDir => {
                    has_root = true;
                }
                Component::Normal(seg) => {
                    let s = seg.to_string_lossy();
                    if s.contains('\0') {
                        bail!("'{label}' contains invalid NUL byte");
                    }
                    #[cfg(windows)]
                    {
                        if s.contains(':') {
                            bail!("'{label}' must not contain NTFS alternate data stream ':'");
                        }
                        if s.ends_with('.') || s.ends_with(' ') {
                            bail!(
                                "'{label}' segment '{}' must not end with a dot or space",
                                s
                            );
                        }
                        if is_windows_reserved_segment(&s) {
                            bail!("'{label}' uses Windows reserved device name '{}'", s);
                        }
                    }
                }
                Component::CurDir => {}
            }
        }

        #[cfg(windows)]
        {
            if (has_prefix && !has_root) || (!has_prefix && has_root) {
                bail!(
                    "'{label}' must be either a full absolute path (e.g. D:\\dir\\...) or a plain relative path"
                );
            }
        }
        #[cfg(not(windows))]
        let _ = (has_prefix, has_root);

        let abs = if p.is_absolute() {
            p.to_path_buf()
        } else {
            jail_roots[0].join(p)
        };

        // Walk up using `symlink_metadata` (never `.exists()`, which follows dangling symlinks!).
        let mut probe = abs.as_path();
        let mut tail_parts = Vec::new();
        loop {
            match fs::symlink_metadata(probe) {
                Ok(meta) => {
                    if is_symlink_or_reparse(&meta) {
                        bail!(
                            "access denied: '{}' traverses or targets a symlink/reparse point",
                            p.display()
                        );
                    }
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    let Some(name) = probe.file_name() else {
                        bail!("cannot resolve path '{}'", abs.display());
                    };
                    tail_parts.push(name.to_os_string());
                    let Some(parent) = probe.parent() else {
                        bail!("cannot resolve parent for '{}'", abs.display());
                    };
                    if parent == probe {
                        bail!("cannot resolve root for '{}'", abs.display());
                    }
                    probe = parent;
                }
                Err(e) => {
                    bail!("cannot inspect '{}': {e}", probe.display());
                }
            }
        }

        if must_exist && !tail_parts.is_empty() {
            bail!("path does not exist: '{}'", p.display());
        }

        // Also ensure no existing ancestor inside the path is a symlink before canonicalization
        let mut resolved = fs::canonicalize(probe)
            .map_err(|e| anyhow!("cannot resolve '{}': {e}", probe.display()))?;
        if !jail_roots
            .iter()
            .any(|root| path_within_root(&resolved, root))
        {
            bail!(
                "access denied: '{}' is outside allowed sandbox directories",
                p.display()
            );
        }
        for part in tail_parts.into_iter().rev() {
            resolved.push(part);
        }
        if !jail_roots
            .iter()
            .any(|root| path_within_root(&resolved, root))
        {
            bail!(
                "access denied: '{}' is outside allowed sandbox directories",
                p.display()
            );
        }
        Ok(resolved)
    }

    fn resolve_extract_dest(&self, raw_dest: &str) -> Result<PathBuf> {
        Self::resolve_jailed_path_os(
            Path::new(raw_dest.trim()),
            &self.canon_extract_roots,
            "dest_dir",
            false,
            false,
        )
    }

    fn resolve_extract_dest_path(&self, dest: &Path) -> Result<PathBuf> {
        Self::resolve_jailed_path_os(dest, &self.canon_extract_roots, "dest_dir", false, true)
    }

    fn resolve_write_output(&self, raw_out: &str) -> Result<PathBuf> {
        Self::resolve_jailed_path_os(
            Path::new(raw_out.trim()),
            &self.canon_write_roots,
            "output_path",
            false,
            false,
        )
    }

    fn resolve_write_output_path(&self, out: &Path) -> Result<PathBuf> {
        Self::resolve_jailed_path_os(out, &self.canon_write_roots, "output_path", false, true)
    }

    fn resolve_local_input(&self, raw_in: &str) -> Result<PathBuf> {
        // SECURITY (C3): `archive_pack` MUST NEVER pack arbitrary host paths when `--root`
        // is absent (even if `--write-root` or `--archive` was set).
        if self.canon_roots.is_empty() {
            bail!(
                "archive_pack requires --root <DIR> to sandbox readable input files (refusing unconstrained filesystem read)"
            );
        }
        Self::resolve_jailed_path_os(
            Path::new(raw_in.trim()),
            &self.canon_roots,
            "inputs",
            true,
            false,
        )
    }

    fn evict_local_target(&mut self, target_path: &Path) {
        self.cache.retain(|_, v| {
            if is_http_url(&v.target) {
                true
            } else {
                !same_local_path(Path::new(&v.target), target_path)
            }
        });
    }

    fn evict_exact_target(&mut self, target: &str) {
        self.cache.retain(|_, v| v.target != target);
    }

    fn effective_password(&self, arg_pw: Option<&str>) -> Option<Zeroizing<String>> {
        arg_pw
            .filter(|s| !s.is_empty())
            .map(|s| Zeroizing::new(s.to_string()))
            .or_else(|| self.cfg.default_password.clone())
    }

    fn cache_key(&self, target: &str, pw: Option<&str>, remote_opts: &RemoteOptions) -> String {
        let mut h = blake3::Hasher::new();
        h.update(target.as_bytes());
        h.update(b"\x00");
        if let Some(p) = pw {
            h.update(b"pw:");
            h.update(p.as_bytes());
        } else {
            h.update(b"nopw");
        }
        if is_http_url(target) {
            h.update(b"\x00");
            if let Some(ref u) = remote_opts.auth.username {
                h.update(u.as_bytes());
            }
            if let Some(ref p) = remote_opts.auth.password {
                h.update(p.as_bytes());
            }
            if let Some(ref t) = remote_opts.auth.bearer_token {
                h.update(t.as_bytes());
            }
            if let Some(ref px) = remote_opts.proxy {
                h.update(px.as_bytes());
            }
        }
        h.finalize().to_hex().to_string()
    }

    fn open_mizar_cached(
        &mut self,
        target: &str,
        pw: Option<&str>,
    ) -> Result<Arc<MizarArchive>> {
        let remote_opts = if is_http_url(target) {
            self.remote_options_for_url(target)
        } else {
            RemoteOptions::default()
        };
        let key = self.cache_key(target, pw, &remote_opts);
        let meta_now = if !is_http_url(target) {
            collect_local_volume_meta(Path::new(target))
        } else {
            None
        };

        if let Some(entry) = self.cache.get_mut(&key) {
            let fresh = match (&meta_now, &entry.volume_meta) {
                (Some(now), Some(cached)) => now == cached,
                (None, None) => true,
                _ => false,
            };
            if fresh {
                self.clock += 1;
                entry.last_used = self.clock;
                self.cache_hits += 1;
                return Ok(entry.archive.clone());
            }
        }

        let arc = if is_http_url(target) {
            MizarArchive::open_url(target, pw, &remote_opts)?
        } else {
            MizarArchive::open(Path::new(target), pw)?
        };
        let arc = Arc::new(arc);

        if self.cache.len() >= self.cfg.max_sessions && !self.cache.contains_key(&key) {
            if let Some(evict_key) = self
                .cache
                .iter()
                .min_by_key(|(_, v)| v.last_used)
                .map(|(k, _)| k.clone())
            {
                self.cache.remove(&evict_key);
            }
        }
        self.clock += 1;
        self.cache.insert(
            key,
            CachedArchive {
                target: target.to_string(),
                archive: arc.clone(),
                volume_meta: meta_now,
                last_used: self.clock,
            },
        );
        Ok(arc)
    }

    fn with_mizar_cached<T, F>(
        &mut self,
        target: &str,
        pw: Option<&str>,
        op: F,
    ) -> Result<T>
    where
        F: FnOnce(&MizarArchive) -> Result<T>,
    {
        let arc = self.open_mizar_cached(target, pw)?;
        match op(&arc) {
            Ok(v) => Ok(v),
            Err(e) => {
                // SECURITY/RELIABILITY (M3): Evict remote session on error so ETag updates
                // or expired CDN tokens never permanently poison the cache.
                if is_http_url(target) {
                    self.evict_exact_target(target);
                }
                Err(e)
            }
        }
    }

    fn tools_list(&self) -> Value {
        let archive_required = self.cfg.pinned_archive.is_none();
        let req_archive = if archive_required {
            json!(["archive"])
        } else {
            json!([])
        };
        let req_search = if archive_required {
            json!(["archive", "query"])
        } else {
            json!(["query"])
        };
        let req_read = if archive_required {
            json!(["archive", "path"])
        } else {
            json!(["path"])
        };
        let ro_annotations = json!({
            "readOnlyHint": true,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": self.cfg.allow_remote
        });

        let mut tools = vec![
            json!({
                "name": "archive_list",
                "description": "List files and metadata inside a local, split-volume, or remote http(s):// archive (.mzf/.mzb/.mzx/.zip/.7z/.rar/.tar.*) without extracting. Supports directory prefix filtering and pagination.",
                "annotations": ro_annotations,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "archive": { "type": "string", "description": "Local archive path, split volume, or http(s):// URL (optional if server was started with --archive)." },
                        "prefix": { "type": "string", "description": "Optional directory or path prefix filter (e.g. 'src/' or 'docs/api')." },
                        "offset": { "type": "integer", "minimum": 0, "default": 0, "description": "Pagination offset." },
                        "limit": { "type": "integer", "minimum": 1, "maximum": 1000, "default": 200, "description": "Maximum number of entries to return (default 200)." },
                        "password": { "type": "string", "description": "Optional archive password or MultiScope key (omit to use server MIZAR_PASSWORD)." }
                    },
                    "required": req_archive
                }
            }),
            json!({
                "name": "archive_info",
                "description": "Inspect archive metadata: format, encryption mode, active MultiScope key & scopes, search index status, file/chunk counts, snapshot count, and HTTP Range transfer stats.",
                "annotations": ro_annotations,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "archive": { "type": "string", "description": "Local archive path or http(s):// URL (optional if --archive is pinned)." },
                        "password": { "type": "string", "description": "Optional archive password." }
                    },
                    "required": req_archive
                }
            }),
            json!({
                "name": "archive_search",
                "description": "Zero-extract full-text or regex search inside a Mizar archive (local, split-volume, or remote http(s):// URL) OR across all Mizar archives in a directory. Searches source code, logs, plain text, and embedded .docx/.xlsx/.pptx/.pdf document text in RAM.",
                "annotations": ro_annotations,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "archive": { "type": "string", "description": "Local Mizar archive path, directory of archives, or http(s):// URL (optional if --archive is pinned)." },
                        "query": { "type": "string", "description": "Literal keyword or Rust regular expression to search for." },
                        "regex": { "type": "boolean", "default": false, "description": "Treat query as a regular expression." },
                        "case_insensitive": { "type": "boolean", "default": true, "description": "Case-insensitive matching (default true)." },
                        "recursive": { "type": "boolean", "default": true, "description": "When archive is a directory, recursively scan subdirectories." },
                        "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 100, "description": "Maximum matching lines to return (default 100)." },
                        "password": { "type": "string", "description": "Optional archive password." }
                    },
                    "required": req_search
                }
            }),
            json!({
                "name": "archive_read_file",
                "description": "Read a bounded line range of a file inside an archive directly in RAM without extracting to disk. Automatically extracts readable text for .docx/.xlsx/.pptx/.pdf documents with line numbers matching archive_search.",
                "annotations": ro_annotations,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "archive": { "type": "string", "description": "Local archive path or http(s):// URL (optional if --archive is pinned)." },
                        "path": { "type": "string", "description": "Internal archive path of the file to read (e.g. 'src/main.rs' or 'docs/spec.pdf')." },
                        "start_line": { "type": "integer", "minimum": 1, "default": 1, "description": "1-indexed starting line number (default 1)." },
                        "end_line": { "type": "integer", "minimum": 1, "description": "Optional 1-indexed inclusive ending line number." },
                        "max_bytes": { "type": "integer", "minimum": 256, "maximum": 524288, "default": 65536, "description": "Maximum UTF-8 bytes to return (default 65536, max 524288)." },
                        "password": { "type": "string", "description": "Optional archive password." }
                    },
                    "required": req_read
                }
            }),
            json!({
                "name": "archive_history",
                "description": "List all append-only historical snapshots stored inside a Mizar archive (.mzf/.mzb/.mzx).",
                "annotations": ro_annotations,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "archive": { "type": "string", "description": "Local Mizar archive path or http(s):// URL (optional if --archive is pinned)." },
                        "password": { "type": "string", "description": "Optional archive password." }
                    },
                    "required": req_archive
                }
            }),
            json!({
                "name": "archive_diff",
                "description": "Compute file-level differences (added, modified, removed) between two historical snapshots in a Mizar archive.",
                "annotations": ro_annotations,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "archive": { "type": "string", "description": "Local Mizar archive path or http(s):// URL (optional if --archive is pinned)." },
                        "from_version": { "type": "integer", "minimum": 1, "description": "Base snapshot version (defaults to latest - 1)." },
                        "to_version": { "type": "integer", "minimum": 1, "description": "Target snapshot version (defaults to latest)." },
                        "password": { "type": "string", "description": "Optional archive password." }
                    },
                    "required": req_archive
                }
            }),
            json!({
                "name": "archive_verify",
                "description": "Cryptographically verify every chunk AEAD/checksum and file integrity hash inside a Mizar archive.",
                "annotations": ro_annotations,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "archive": { "type": "string", "description": "Local Mizar archive path or http(s):// URL (optional if --archive is pinned)." },
                        "password": { "type": "string", "description": "Optional archive password." }
                    },
                    "required": req_archive
                }
            }),
        ];

        if self.cfg.allow_extract {
            let req_extract = if archive_required {
                json!(["archive", "dest_dir"])
            } else {
                json!(["dest_dir"])
            };
            tools.push(json!({
                "name": "archive_extract",
                "description": "Extract selected paths (or all files) from an archive into a destination directory inside the configured --extract-root sandbox, with Zip-Slip and Zip-Bomb guards.",
                "annotations": {
                    "readOnlyHint": false,
                    "destructiveHint": false,
                    "idempotentHint": false,
                    "openWorldHint": self.cfg.allow_remote
                },
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "archive": { "type": "string", "description": "Local archive path or http(s):// URL (optional if --archive is pinned)." },
                        "dest_dir": { "type": "string", "description": "Destination directory inside allowed --extract-root." },
                        "select": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "Optional list of internal file/folder paths to extract selectively."
                        },
                        "overwrite": { "type": "boolean", "default": false, "description": "Overwrite existing files if true (default false)." },
                        "smart": { "type": "boolean", "default": false, "description": "Smart Extract: 1 top-level item extracts directly; 2+ items extract into an archive-named subfolder (ignored when select is non-empty)." },
                        "password": { "type": "string", "description": "Optional archive password." }
                    },
                    "required": req_extract
                }
            }));
        }

        if self.cfg.allow_write {
            let req_conv = if archive_required {
                json!(["archive", "output_path"])
            } else {
                json!(["output_path"])
            };
            if !self.canon_roots.is_empty() {
                tools.push(json!({
                    "name": "archive_pack",
                    "description": "Pack local files/directories inside --root into a new archive (.mzf/.mzb/.mzx/.zip/.7z/.tar/.tar.gz) inside --write-root. Supports optional encryption (.mzf/.mzb/.mzx XChaCha20, .zip ZipCrypto/AES-256, .7z AES-256-SHA256).",
                    "annotations": {
                        "readOnlyHint": false,
                        "destructiveHint": false,
                        "idempotentHint": false,
                        "openWorldHint": false
                    },
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "inputs": {
                                "type": "array",
                                "items": { "type": "string" },
                                "minItems": 1,
                                "description": "Local file or directory paths to pack (must reside inside --root)."
                            },
                            "output_path": { "type": "string", "description": "Output archive path inside --write-root." },
                            "format": {
                                "type": "string",
                                "enum": ["fast", "balanced", "extreme", "zip", "7z", "tar", "tar.gz"],
                                "description": "Target format (inferred from output_path extension if omitted, defaulting to balanced)."
                            },
                            "encrypt": { "type": "boolean", "default": false, "description": "Enable password encryption (not supported for tar/tar.gz)." },
                            "password": { "type": "string", "description": "Optional password when encrypt=true (defaults to server MIZAR_PASSWORD)." },
                            "zip_encryption": {
                                "type": "string",
                                "enum": ["zipcrypto", "aes256"],
                                "default": "zipcrypto",
                                "description": "ZIP encryption mode: zipcrypto (Windows Explorer compatible) or aes256."
                            },
                            "build_index": { "type": "boolean", "default": true, "description": "Build embedded full-text search index for Mizar formats." },
                            "overwrite": { "type": "boolean", "default": false, "description": "Overwrite output_path if it already exists (default false)." }
                        },
                        "required": ["inputs", "output_path"]
                    }
                }));
            }
            tools.push(json!({
                "name": "archive_convert",
                "description": "Convert a local archive between Mizar (.mzf/.mzb/.mzx) and legacy (.zip/.7z/.rar/.tar.*) formats into --write-root, optionally preserving encryption.",
                "annotations": {
                    "readOnlyHint": false,
                    "destructiveHint": false,
                    "idempotentHint": false,
                    "openWorldHint": false
                },
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "archive": { "type": "string", "description": "Local source archive path (optional if --archive is pinned)." },
                        "output_path": { "type": "string", "description": "Output archive path inside --write-root." },
                        "format": {
                            "type": "string",
                            "enum": ["fast", "balanced", "extreme", "zip", "7z", "tar", "tar.gz"],
                            "description": "Target format (inferred from output_path extension if omitted)."
                        },
                        "preserve_password": { "type": "boolean", "default": true, "description": "Preserve source encryption password on converted output (default true)." },
                        "zip_encryption": {
                            "type": "string",
                            "enum": ["aes256", "zipcrypto"],
                            "default": "aes256",
                            "description": "ZIP encryption mode when converting encrypted archives to .zip."
                        },
                        "password": { "type": "string", "description": "Optional source password (defaults to server MIZAR_PASSWORD)." },
                        "overwrite": { "type": "boolean", "default": false, "description": "Overwrite output_path if it already exists (default false)." }
                    },
                    "required": req_conv
                }
            }));
        }

        json!({ "tools": tools })
    }

    fn call_tool(&mut self, name: &str, args: &Value) -> std::result::Result<Value, ToolErr> {
        let Some(map) = args.as_object() else {
            return Err(ToolErr::InvalidParams(
                "'arguments' must be a JSON object".to_string(),
            ));
        };

        let opt_str = |k: &str| -> std::result::Result<Option<&str>, ToolErr> {
            match map.get(k) {
                None | Some(Value::Null) => Ok(None),
                Some(Value::String(s)) => Ok(Some(s.as_str())),
                Some(_) => Err(ToolErr::InvalidParams(format!(
                    "parameter '{k}' must be a string"
                ))),
            }
        };
        let req_str = |k: &str| -> std::result::Result<&str, ToolErr> {
            match opt_str(k)? {
                Some(s) if !s.trim().is_empty() => Ok(s),
                _ => Err(ToolErr::InvalidParams(format!(
                    "missing required non-empty string parameter '{k}'"
                ))),
            }
        };
        let opt_bool = |k: &str, default: bool| -> std::result::Result<bool, ToolErr> {
            match map.get(k) {
                None | Some(Value::Null) => Ok(default),
                Some(Value::Bool(b)) => Ok(*b),
                Some(_) => Err(ToolErr::InvalidParams(format!(
                    "parameter '{k}' must be a boolean"
                ))),
            }
        };
        let opt_usize = |k: &str| -> std::result::Result<Option<usize>, ToolErr> {
            match map.get(k) {
                None | Some(Value::Null) => Ok(None),
                Some(Value::Number(n)) => {
                    let Some(u) = n.as_u64() else {
                        return Err(ToolErr::InvalidParams(format!(
                            "parameter '{k}' must be a non-negative integer"
                        )));
                    };
                    let val = usize::try_from(u).map_err(|_| {
                        ToolErr::InvalidParams(format!("parameter '{k}' is out of range"))
                    })?;
                    Ok(Some(val))
                }
                Some(_) => Err(ToolErr::InvalidParams(format!(
                    "parameter '{k}' must be a non-negative integer"
                ))),
            }
        };
        let opt_string_array = |k: &str| -> std::result::Result<Vec<String>, ToolErr> {
            match map.get(k) {
                None | Some(Value::Null) => Ok(Vec::new()),
                Some(Value::Array(arr)) => {
                    let mut out = Vec::with_capacity(arr.len());
                    for (idx, item) in arr.iter().enumerate() {
                        let Some(s) = item.as_str() else {
                            return Err(ToolErr::InvalidParams(format!(
                                "parameter '{k}[{idx}]' must be a string"
                            )));
                        };
                        out.push(s.to_string());
                    }
                    Ok(out)
                }
                Some(_) => Err(ToolErr::InvalidParams(format!(
                    "parameter '{k}' must be an array of strings"
                ))),
            }
        };

        match name {
            "archive_list" => {
                let target = self.resolve_target(opt_str("archive")?)?;
                let pw = self.effective_password(opt_str("password")?);
                let prefix = opt_str("prefix")?;
                let offset = opt_usize("offset")?.unwrap_or(0);
                let limit = opt_usize("limit")?.unwrap_or(200).clamp(1, 1000);

                if !is_http_url(&target) && detect_legacy_format(Path::new(&target)).is_some() {
                    let rep = build_legacy_list(
                        Path::new(&target),
                        pw.as_deref().map(|s| s.as_str()),
                        prefix,
                        offset,
                        Some(limit),
                    )?;
                    return Ok(serde_json::to_value(rep)?);
                }
                let rep = self.with_mizar_cached(
                    &target,
                    pw.as_deref().map(|s| s.as_str()),
                    |arc| Ok(build_mizar_list(&target, arc, prefix, offset, Some(limit))),
                )?;
                Ok(serde_json::to_value(rep)?)
            }
            "archive_info" => {
                let target = self.resolve_target(opt_str("archive")?)?;
                let pw = self.effective_password(opt_str("password")?);
                if !is_http_url(&target) && detect_legacy_format(Path::new(&target)).is_some() {
                    let rep = build_legacy_info(
                        Path::new(&target),
                        pw.as_deref().map(|s| s.as_str()),
                    )?;
                    return Ok(serde_json::to_value(rep)?);
                }
                let rep = self.with_mizar_cached(
                    &target,
                    pw.as_deref().map(|s| s.as_str()),
                    |arc| Ok(build_mizar_info(&target, arc)),
                )?;
                Ok(serde_json::to_value(rep)?)
            }
            "archive_search" => {
                let target = self.resolve_target(opt_str("archive")?)?;
                let query = req_str("query")?;
                let regex = opt_bool("regex", false)?;
                let case_insensitive = opt_bool("case_insensitive", true)?;
                let recursive = opt_bool("recursive", true)?;
                let limit = opt_usize("limit")?.unwrap_or(100).clamp(1, 500);
                let pw = self.effective_password(opt_str("password")?);

                if !is_http_url(&target) && Path::new(&target).is_dir() {
                    let pws = pw.into_iter().collect();
                    let rep = build_multi_search(
                        Path::new(&target),
                        query,
                        regex,
                        case_insensitive,
                        recursive,
                        Some(limit),
                        pws,
                    )?;
                    return Ok(serde_json::to_value(rep)?);
                }
                if !is_http_url(&target) && detect_legacy_format(Path::new(&target)).is_some() {
                    return Err(ToolErr::Execution(anyhow!(
                        "zero-extract full-text search is only supported on Mizar archives (.mzf/.mzb/.mzx); use archive_list + archive_read_file for legacy archives"
                    )));
                }
                let rep = self.with_mizar_cached(
                    &target,
                    pw.as_deref().map(|s| s.as_str()),
                    |arc| {
                        build_single_search(
                            &target,
                            arc,
                            query,
                            regex,
                            case_insensitive,
                            Some(limit),
                        )
                    },
                )?;
                Ok(serde_json::to_value(rep)?)
            }
            "archive_read_file" => {
                let target = self.resolve_target(opt_str("archive")?)?;
                let file_path = req_str("path")?;
                let start_line = opt_usize("start_line")?.unwrap_or(1);
                if start_line == 0 {
                    return Err(ToolErr::InvalidParams(
                        "parameter 'start_line' must be >= 1".to_string(),
                    ));
                }
                let end_line = opt_usize("end_line")?;
                if let Some(end) = end_line {
                    if end < start_line {
                        return Err(ToolErr::InvalidParams(format!(
                            "parameter 'end_line' ({end}) cannot be less than 'start_line' ({start_line})"
                        )));
                    }
                }
                let max_bytes = opt_usize("max_bytes")?
                    .unwrap_or(DEFAULT_MCP_MAX_BYTES)
                    .clamp(256, HARD_MCP_MAX_BYTES);
                let pw = self.effective_password(opt_str("password")?);

                if !is_http_url(&target) && detect_legacy_format(Path::new(&target)).is_some() {
                    let rep = read_legacy_snippet(
                        Path::new(&target),
                        pw.as_deref().map(|s| s.as_str()),
                        file_path,
                        start_line,
                        end_line,
                        max_bytes,
                    )?;
                    return Ok(serde_json::to_value(rep)?);
                }
                let rep = self.with_mizar_cached(
                    &target,
                    pw.as_deref().map(|s| s.as_str()),
                    |arc| {
                        read_mizar_snippet(
                            &target, arc, file_path, start_line, end_line, max_bytes,
                        )
                    },
                )?;
                Ok(serde_json::to_value(rep)?)
            }
            "archive_history" => {
                let target = self.resolve_target(opt_str("archive")?)?;
                let pw = self.effective_password(opt_str("password")?);
                let rep = self.with_mizar_cached(
                    &target,
                    pw.as_deref().map(|s| s.as_str()),
                    |arc| build_history_report(&target, arc),
                )?;
                Ok(serde_json::to_value(rep)?)
            }
            "archive_diff" => {
                let target = self.resolve_target(opt_str("archive")?)?;
                let from_v = opt_usize("from_version")?;
                let to_v = opt_usize("to_version")?;
                let pw = self.effective_password(opt_str("password")?);
                let rep = self.with_mizar_cached(
                    &target,
                    pw.as_deref().map(|s| s.as_str()),
                    |arc| build_diff_report(&target, arc, from_v, to_v),
                )?;
                Ok(serde_json::to_value(rep)?)
            }
            "archive_verify" => {
                let target = self.resolve_target(opt_str("archive")?)?;
                let pw = self.effective_password(opt_str("password")?);
                let rep = self.with_mizar_cached(
                    &target,
                    pw.as_deref().map(|s| s.as_str()),
                    |arc| build_verify_report(&target, arc),
                )?;
                Ok(serde_json::to_value(rep)?)
            }
            "archive_extract" => {
                if !self.cfg.allow_extract {
                    return Err(ToolErr::Execution(anyhow!(
                        "archive_extract is disabled (server is in read-only mode; restart with --allow-extract)"
                    )));
                }
                let target = self.resolve_target(opt_str("archive")?)?;
                let dest_raw = req_str("dest_dir")?;
                let dest = self.resolve_extract_dest(dest_raw)?;
                let select = opt_string_array("select")?;
                let overwrite = opt_bool("overwrite", false)?;
                let smart = opt_bool("smart", false)?;
                let pw = self.effective_password(opt_str("password")?);
                let opts = ExtractOptions {
                    overwrite,
                    ..Default::default()
                };
                if !is_http_url(&target) && detect_legacy_format(Path::new(&target)).is_some() {
                    let final_dest = if smart && select.is_empty() {
                        let entries = list_legacy(
                            Path::new(&target),
                            pw.as_deref().map(|s| s.as_str()),
                        )?;
                        let paths: Vec<&str> = entries.iter().map(|e| e.path.as_str()).collect();
                        let cand = resolve_smart_extract_dir(&target, &dest, &paths, overwrite)?;
                        // SECURITY (C2): Re-verify computed smart folder against extract jail!
                        self.resolve_extract_dest_path(&cand)?
                    } else {
                        dest
                    };
                    let rep = extract_legacy_report(
                        Path::new(&target),
                        &final_dest,
                        &select,
                        pw.as_deref().map(|s| s.as_str()),
                        &opts,
                    )?;
                    return Ok(serde_json::to_value(rep)?);
                }
                let arc = self.open_mizar_cached(&target, pw.as_deref().map(|s| s.as_str()))?;
                let final_dest = if smart && select.is_empty() {
                    let paths: Vec<&str> = arc.files().iter().map(|f| f.path.as_str()).collect();
                    let cand = resolve_smart_extract_dir(&target, &dest, &paths, overwrite)?;
                    self.resolve_extract_dest_path(&cand)?
                } else {
                    dest
                };
                let rep = match extract_mizar_report(&target, &arc, &final_dest, &select, &opts) {
                    Ok(r) => r,
                    Err(e) => {
                        if is_http_url(&target) {
                            self.evict_exact_target(&target);
                        }
                        return Err(ToolErr::Execution(e));
                    }
                };
                Ok(serde_json::to_value(rep)?)
            }
            "archive_pack" => {
                if !self.cfg.allow_write {
                    return Err(ToolErr::Execution(anyhow!(
                        "archive_pack is disabled (server is in read-only mode; restart with --allow-write)"
                    )));
                }
                let raw_inputs = opt_string_array("inputs")?;
                if raw_inputs.is_empty() {
                    return Err(ToolErr::InvalidParams(
                        "missing required non-empty 'inputs' array".to_string(),
                    ));
                }
                let out_raw = req_str("output_path")?;
                let fmt_opt = opt_str("format")?;
                let encrypt = opt_bool("encrypt", false)?;
                let pw_arg = opt_str("password")?;
                let zip_enc_raw = opt_str("zip_encryption")?.unwrap_or("zipcrypto");
                let zip_enc = ZipEncryptionMode::parse(zip_enc_raw).ok_or_else(|| {
                    ToolErr::InvalidParams(format!(
                        "invalid zip_encryption '{zip_enc_raw}' (expected 'zipcrypto' or 'aes256')"
                    ))
                })?;
                let build_index = opt_bool("build_index", true)?;
                let overwrite = opt_bool("overwrite", false)?;

                let mut inputs = Vec::with_capacity(raw_inputs.len());
                for r in &raw_inputs {
                    inputs.push(self.resolve_local_input(r)?);
                }
                let out_path = self.resolve_write_output(out_raw)?;
                let target_format = TargetArchiveFormat::infer(&out_path, fmt_opt, None)?;
                let final_out = target_format.resolve_output_path(&out_path);
                let final_out = self.resolve_write_output_path(&final_out)?;
                let pw = if encrypt {
                    let p = self.effective_password(pw_arg);
                    if p.is_none() {
                        return Err(ToolErr::Execution(anyhow!(
                            "encrypt=true requires 'password' argument or MIZAR_PASSWORD env var"
                        )));
                    }
                    p
                } else {
                    None
                };

                // SECURITY/RELIABILITY (M3): Release any cached open handle to `final_out` on Windows.
                self.evict_local_target(&final_out);

                let rep = pack_unified(UnifiedPackRequest {
                    inputs,
                    output: final_out,
                    target_format,
                    encryption: if encrypt {
                        EncryptionMode::FullStealth
                    } else {
                        EncryptionMode::None
                    },
                    password: pw,
                    scope_keys: Vec::new(),
                    kdf_high: false,
                    build_index,
                    split_bytes: None,
                    zip_encryption: zip_enc,
                    overwrite,
                })?;
                Ok(serde_json::to_value(rep)?)
            }
            "archive_convert" => {
                if !self.cfg.allow_write {
                    return Err(ToolErr::Execution(anyhow!(
                        "archive_convert is disabled (server is in read-only mode; restart with --allow-write)"
                    )));
                }
                let target = self.resolve_target(opt_str("archive")?)?;
                if is_http_url(&target) {
                    return Err(ToolErr::Execution(anyhow!(
                        "archive_convert only supports local archives"
                    )));
                }
                let out_raw = req_str("output_path")?;
                let out_path = self.resolve_write_output(out_raw)?;
                let target_format =
                    TargetArchiveFormat::infer(&out_path, opt_str("format")?, None)?;
                let final_out = target_format.resolve_output_path(&out_path);
                let final_out = self.resolve_write_output_path(&final_out)?;
                let preserve_password = opt_bool("preserve_password", true)?;
                let zip_enc_raw = opt_str("zip_encryption")?.unwrap_or("aes256");
                let zip_enc = ZipEncryptionMode::parse(zip_enc_raw).ok_or_else(|| {
                    ToolErr::InvalidParams(format!(
                        "invalid zip_encryption '{zip_enc_raw}' (expected 'aes256' or 'zipcrypto')"
                    ))
                })?;
                let overwrite = opt_bool("overwrite", false)?;
                let pw = self.effective_password(opt_str("password")?);

                self.evict_local_target(&final_out);

                let rep = convert_unified(UnifiedConvertRequest {
                    input: PathBuf::from(&target),
                    output: final_out,
                    target_format,
                    input_password: pw,
                    output_password: None,
                    preserve_password,
                    require_encrypt: false,
                    encrypt_mode: EncryptionMode::FullStealth,
                    kdf_high: false,
                    build_index: true,
                    split_bytes: None,
                    zip_encryption: zip_enc,
                    overwrite,
                })?;
                Ok(serde_json::to_value(rep)?)
            }
            other => Err(ToolErr::InvalidParams(format!("unknown MCP tool '{other}'"))),
        }
    }

    fn handle_message(&mut self, msg: Value) -> Option<Value> {
        let Some(obj) = msg.as_object() else {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32600, "message": "Invalid Request: expected JSON object" }
            }));
        };

        let raw_id = obj.get("id");
        // Validate JSON-RPC 2.0 + MCP id constraints: absent = notification; present = string or number (never null/bool/array/object).
        let id = match raw_id {
            None => None,
            Some(v @ (Value::String(_) | Value::Number(_))) => Some(v.clone()),
            Some(_) => {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32600, "message": "Invalid Request: 'id' must be a string or number" }
                }));
            }
        };

        if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": id.unwrap_or(Value::Null),
                "error": { "code": -32600, "message": "Invalid Request: 'jsonrpc' must be \"2.0\"" }
            }));
        }

        let Some(method) = obj
            .get("method")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": id.unwrap_or(Value::Null),
                "error": { "code": -32600, "message": "Invalid Request: missing string 'method'" }
            }));
        };

        // JSON-RPC notifications omit `id` and MUST NOT receive a response.
        let id = id?;

        let params = match obj.get("params") {
            None | Some(Value::Null) => json!({}),
            Some(v @ Value::Object(_)) => v.clone(),
            Some(_) => {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32602, "message": "Invalid params: 'params' must be a JSON object" }
                }));
            }
        };

        match method {
            "initialize" => {
                let req_ver = params
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .unwrap_or(DEFAULT_PROTOCOL_VERSION);
                let negotiated = if SUPPORTED_PROTOCOL_VERSIONS.contains(&req_ver) {
                    req_ver
                } else {
                    DEFAULT_PROTOCOL_VERSION
                };
                let mut instructions = String::from(
                    "Mizar MCP provides zero-extract browsing, full-text/regex search (including .docx/.xlsx/.pptx/.pdf), bounded line reading, snapshot diffs, and integrity checks on local, split-volume, encrypted (including MultiScope), and remote HTTP Range archives. Prefer archive_list / archive_search / archive_read_file before extracting.",
                );
                if let Some(ref pinned) = self.cfg.pinned_archive {
                    instructions.push_str(&format!(
                        " Pinned default archive: {}.",
                        sanitize_archive_display(pinned)
                    ));
                }
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": negotiated,
                        "capabilities": {
                            "tools": {}
                        },
                        "serverInfo": {
                            "name": "mizar",
                            "version": env!("CARGO_PKG_VERSION")
                        },
                        "instructions": instructions
                    }
                }))
            }
            "ping" => Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {}
            })),
            "tools/list" => Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": self.tools_list()
            })),
            "tools/call" => {
                let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
                    return Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32602, "message": "Missing tool 'name' in params" }
                    }));
                };
                let arguments = match params.get("arguments") {
                    None | Some(Value::Null) => json!({}),
                    Some(v @ Value::Object(_)) => v.clone(),
                    Some(_) => {
                        return Some(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": -32602, "message": "Invalid params: 'arguments' must be a JSON object" }
                        }));
                    }
                };
                match self.call_tool(tool_name, &arguments) {
                    Ok(val) => {
                        let text = serde_json::to_string_pretty(&val)
                            .unwrap_or_else(|_| val.to_string());
                        Some(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{ "type": "text", "text": text }],
                                "structuredContent": val,
                                "isError": false
                            }
                        }))
                    }
                    Err(ToolErr::InvalidParams(msg)) => Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32602, "message": msg }
                    })),
                    Err(ToolErr::Execution(e)) => Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": format!("Error: {e}") }],
                            "isError": true
                        }
                    })),
                }
            }
            "resources/list" => Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "resources": [] }
            })),
            "prompts/list" => Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "prompts": [] }
            })),
            _ => Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": -32601,
                    "message": format!("Method not found: {method}")
                }
            })),
        }
    }
}

fn path_within_root(path: &Path, root: &Path) -> bool {
    #[cfg(any(windows, target_os = "macos"))]
    {
        let mut p_it = path.components();
        for r_comp in root.components() {
            let Some(p_comp) = p_it.next() else {
                return false;
            };
            let same = match (p_comp.as_os_str().to_str(), r_comp.as_os_str().to_str()) {
                (Some(ps), Some(rs)) => ps.to_lowercase() == rs.to_lowercase(),
                _ => p_comp.as_os_str() == r_comp.as_os_str(),
            };
            if !same {
                return false;
            }
        }
        true
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        path.starts_with(root)
    }
}

/// Reads a single `\n`-terminated UTF-8 line with a hard byte cap so malformed stdin
/// without newlines can never trigger unbounded RAM allocation.
fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> Result<Option<String>> {
    let mut buf = Vec::new();
    loop {
        let avail = reader.fill_buf()?;
        if avail.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let chunk = &avail[..=pos];
            if buf.len().saturating_add(chunk.len()) > max_bytes {
                reader.consume(pos + 1);
                bail!("incoming JSON-RPC line exceeds {max_bytes} byte limit");
            }
            buf.extend_from_slice(chunk);
            reader.consume(pos + 1);
            break;
        }
        let n = avail.len();
        if buf.len().saturating_add(n) > max_bytes {
            // Drain until next newline or EOF so framing can recover cleanly
            reader.consume(n);
            loop {
                let rem = reader.fill_buf()?;
                if rem.is_empty() {
                    break;
                }
                if let Some(pos) = rem.iter().position(|&b| b == b'\n') {
                    reader.consume(pos + 1);
                    break;
                }
                let rn = rem.len();
                reader.consume(rn);
            }
            bail!("incoming JSON-RPC line exceeds {max_bytes} byte limit");
        }
        buf.extend_from_slice(avail);
        reader.consume(n);
    }
    let s = String::from_utf8(buf).map_err(|_| anyhow!("invalid UTF-8 in JSON-RPC frame"))?;
    Ok(Some(s))
}

#[derive(Debug)]
enum FrameReadErr {
    Recoverable(String),
    Fatal(String),
}

fn looks_like_http_header_line(trimmed: &str) -> bool {
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return false;
    }
    if let Some((name, _)) = trimmed.split_once(':') {
        let n = name.trim();
        !n.is_empty()
            && n.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    } else {
        false
    }
}

fn read_next_message<R: BufRead>(
    reader: &mut R,
) -> std::result::Result<Option<(Value, FramingMode)>, FrameReadErr> {
    loop {
        let line = match read_bounded_line(reader, MAX_RPC_BODY_BYTES) {
            Ok(Some(l)) => l,
            Ok(None) => return Ok(None),
            Err(e) => return Err(FrameReadErr::Recoverable(e.to_string())),
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        // Auto-detect optional LSP/MCP Content-Length header framing (case-insensitive,
        // supporting Content-Type before Content-Length).
        if looks_like_http_header_line(trimmed) {
            let mut content_len: Option<usize> = None;
            let mut header_count = 0usize;
            let mut cur = trimmed.to_string();
            loop {
                header_count += 1;
                if header_count > MAX_RPC_HEADER_LINES {
                    return Err(FrameReadErr::Fatal(
                        "too many JSON-RPC framing headers".to_string(),
                    ));
                }
                if let Some((k, v)) = cur.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        let parsed = v.trim().parse::<usize>().map_err(|_| {
                            FrameReadErr::Fatal("invalid Content-Length header".to_string())
                        })?;
                        content_len = Some(parsed);
                    }
                }
                let next_hdr = match read_bounded_line(reader, 8192) {
                    Ok(Some(l)) => l,
                    Ok(None) => return Ok(None),
                    Err(e) => return Err(FrameReadErr::Fatal(e.to_string())),
                };
                let nt = next_hdr.trim();
                if nt.is_empty() {
                    break;
                }
                cur = nt.to_string();
            }
            let Some(len) = content_len else {
                return Err(FrameReadErr::Fatal(
                    "missing Content-Length header in framed message".to_string(),
                ));
            };
            if len > MAX_RPC_BODY_BYTES {
                return Err(FrameReadErr::Fatal(format!(
                    "Content-Length ({len}) exceeds 4 MiB limit"
                )));
            }
            let mut body = vec![0u8; len];
            match reader.read_exact(&mut body) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
                Err(e) => return Err(FrameReadErr::Fatal(e.to_string())),
            }
            let val: Value = serde_json::from_slice(&body)
                .map_err(|e| FrameReadErr::Recoverable(e.to_string()))?;
            return Ok(Some((val, FramingMode::ContentLength)));
        }

        let val: Value = serde_json::from_str(trimmed)
            .map_err(|e| FrameReadErr::Recoverable(e.to_string()))?;
        return Ok(Some((val, FramingMode::Newline)));
    }
}

fn write_message<W: Write>(writer: &mut W, msg: &Value, mode: FramingMode) -> io::Result<()> {
    let payload = serde_json::to_string(msg).unwrap_or_else(|_| "{}".to_string());
    match mode {
        FramingMode::Newline => {
            writer.write_all(payload.as_bytes())?;
            writer.write_all(b"\n")?;
        }
        FramingMode::ContentLength => {
            write!(writer, "Content-Length: {}\r\n\r\n", payload.len())?;
            writer.write_all(payload.as_bytes())?;
        }
    }
    writer.flush()
}

pub fn run_mcp_stdio(cfg: McpServerConfig) -> Result<()> {
    let mut rt = McpRuntime::new(cfg)?;
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = BufWriter::new(stdout.lock());
    let mut active_mode = FramingMode::Newline;

    loop {
        let next = match read_next_message(&mut reader) {
            Ok(Some(pair)) => pair,
            Ok(None) => break,
            Err(FrameReadErr::Recoverable(msg)) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("Parse error: {msg}") }
                });
                if write_message(&mut writer, &err_resp, active_mode).is_err() {
                    break;
                }
                continue;
            }
            Err(FrameReadErr::Fatal(msg)) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("Framing error: {msg}") }
                });
                let _ = write_message(&mut writer, &err_resp, active_mode);
                break;
            }
        };
        let (msg, mode) = next;
        active_mode = mode;
        if let Some(resp) = rt.handle_message(msg) {
            write_message(&mut writer, &resp, mode)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mizar_core::{pack_paths, PackOptions, ScopeKeySpec};
    use mizar_format::{EncryptionMode, Tier};
    use std::io::Cursor;
    use tempfile::tempdir;

    #[test]
    fn mcp_multiscope_sandbox_session_cache_and_read_only_guards_work() {
        let dir = tempdir().unwrap();
        let src = dir.path().join("project");
        fs::create_dir_all(src.join("docs")).unwrap();
        fs::create_dir_all(src.join("finance")).unwrap();
        fs::write(
            src.join("docs").join("guide.md"),
            "# Mizar Guide\nLine 2: public docs\nLine 3: NEEDLE_ALPHA\nLine 4: end\n",
        )
        .unwrap();
        fs::write(
            src.join("finance").join("payroll.txt"),
            "TOP_SECRET_PAYROLL_999\n",
        )
        .unwrap();

        let arc_path = dir.path().join("vault.mzb");
        pack_paths(
            &[src],
            &arc_path,
            &PackOptions {
                tier: Tier::Balanced,
                encryption: EncryptionMode::MultiScope,
                password: Some(Zeroizing::new("MasterKey#1".to_string())),
                scope_keys: vec![ScopeKeySpec {
                    label: "AI-Docs-Only".to_string(),
                    password: Zeroizing::new("AiScopedKey#1".to_string()),
                    scopes: vec!["docs".to_string()],
                }],
                build_index: true,
                ..Default::default()
            },
        )
        .unwrap();

        let mut rt = McpRuntime::new(McpServerConfig {
            allowed_roots: vec![dir.path().to_path_buf()],
            pinned_archive: Some(arc_path.to_string_lossy().into_owned()),
            allow_remote: false,
            allow_extract: false,
            extract_roots: Vec::new(),
            allow_write: false,
            write_roots: Vec::new(),
            max_sessions: 4,
            default_password: Some(Zeroizing::new("AiScopedKey#1".to_string())),
            remote_options: RemoteOptions::default(),
        })
        .unwrap();

        // 1. Initialize + tools/list (must NOT expose archive_extract or write tools in read-only mode)
        let init = rt
            .handle_message(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2025-03-26" }
            }))
            .unwrap();
        assert_eq!(init["result"]["serverInfo"]["name"], "mizar");

        let list_tools = rt
            .handle_message(json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }))
            .unwrap();
        let names: Vec<&str> = list_tools["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert!(names.contains(&"archive_search"));
        assert!(names.contains(&"archive_read_file"));
        assert!(!names.contains(&"archive_extract"));
        assert!(!names.contains(&"archive_pack"));
        assert!(!names.contains(&"archive_convert"));

        // 2. Notification produces no response
        assert!(rt
            .handle_message(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
            .is_none());

        // 3. List pinned archive (no `archive` or `password` arg needed!)
        let ls_resp = rt
            .handle_message(json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "archive_list", "arguments": {} }
            }))
            .unwrap();
        assert_eq!(ls_resp["result"]["isError"], false);
        let sc = &ls_resp["result"]["structuredContent"];
        assert_eq!(sc["total_files"], 1);
        assert_eq!(sc["entries"][0]["path"], "docs/guide.md");
        assert_eq!(sc["access_scope"]["label"], "AI-Docs-Only");
        assert_eq!(sc["access_scope"]["is_master"], false);

        // 4. Search + read lines reuse cached MizarArchive (zero repeated Argon2id!)
        let search_resp = rt
            .handle_message(json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": { "name": "archive_search", "arguments": { "query": "NEEDLE_ALPHA" } }
            }))
            .unwrap();
        assert_eq!(search_resp["result"]["structuredContent"]["hit_count"], 1);
        assert_eq!(
            search_resp["result"]["structuredContent"]["hits"][0]["line_number"],
            3
        );
        assert!(rt.cache_hits >= 1, "expected cached archive reuse");

        // Unauthorized finance compartment must yield 0 hits
        let secret_resp = rt
            .handle_message(json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": { "name": "archive_search", "arguments": { "query": "PAYROLL" } }
            }))
            .unwrap();
        assert_eq!(secret_resp["result"]["structuredContent"]["hit_count"], 0);

        // Read specific lines 2..=3
        let read_resp = rt
            .handle_message(json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "archive_read_file",
                    "arguments": { "path": "docs/guide.md", "start_line": 2, "end_line": 3 }
                }
            }))
            .unwrap();
        assert_eq!(
            read_resp["result"]["structuredContent"]["content"],
            "Line 2: public docs\nLine 3: NEEDLE_ALPHA"
        );
        assert!(rt.cache_hits >= 3);

        // 5. Remote URL blocked when allow_remote == false
        let ssrf_resp = rt
            .handle_message(json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "archive_info",
                    "arguments": { "archive": "https://example.com/a.mzb" }
                }
            }))
            .unwrap();
        assert_eq!(ssrf_resp["result"]["isError"], true);
    }

    #[test]
    fn security_regressions_pinned_remote_type_validation_and_write_jails() {
        let dir = tempdir().unwrap();
        let in_root = dir.path().join("in_root");
        let write_root = dir.path().join("write_root");
        let outside = dir.path().join("outside");
        fs::create_dir_all(&in_root).unwrap();
        fs::create_dir_all(&write_root).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(in_root.join("a.txt"), "hello world\n").unwrap();
        fs::write(in_root.join("b.txt"), "second file\n").unwrap();
        fs::write(outside.join("secret.txt"), "TOP_SECRET").unwrap();

        // C1: Pinned remote URL must NOT enable arbitrary SSRF or local FS access!
        let pinned_remote = McpRuntime::new(McpServerConfig {
            allowed_roots: Vec::new(),
            pinned_archive: Some("https://internal.example/vault.mzb".to_string()),
            allow_remote: false,
            allow_extract: false,
            extract_roots: Vec::new(),
            allow_write: false,
            write_roots: Vec::new(),
            max_sessions: 4,
            default_password: None,
            remote_options: RemoteOptions {
                auth: RemoteAuth {
                    bearer_token: Some(Zeroizing::new("secret-tok".to_string())),
                    ..Default::default()
                },
                ..Default::default()
            },
        })
        .unwrap();
        assert!(!pinned_remote.cfg.allow_remote);
        assert!(pinned_remote.resolve_target(None).is_ok());
        assert!(pinned_remote
            .resolve_target(Some("https://attacker.example/probe.mzb"))
            .is_err());
        assert!(pinned_remote
            .resolve_target(Some(&outside.join("secret.txt").to_string_lossy()))
            .is_err());
        // Auth token must NOT be forwarded to other origins even if allow_remote were true
        assert!(pinned_remote
            .remote_options_for_url("https://internal.example/other.mzb")
            .auth
            .bearer_token
            .is_some());
        assert!(pinned_remote
            .remote_options_for_url("https://attacker.example/probe.mzb")
            .auth
            .bearer_token
            .is_none());

        // C3: `--allow-write --write-root` WITHOUT `--root` must block `archive_pack`!
        let mut no_root_write = McpRuntime::new(McpServerConfig {
            allowed_roots: Vec::new(),
            pinned_archive: None,
            allow_remote: false,
            allow_extract: false,
            extract_roots: Vec::new(),
            allow_write: true,
            write_roots: vec![write_root.clone()],
            max_sessions: 4,
            default_password: None,
            remote_options: RemoteOptions::default(),
        })
        .unwrap();
        let pack_denied = no_root_write
            .handle_message(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "archive_pack",
                    "arguments": {
                        "inputs": [outside.join("secret.txt").to_string_lossy()],
                        "output_path": "loot.zip"
                    }
                }
            }))
            .unwrap();
        assert_eq!(pack_denied["result"]["isError"], true);

        // H5 + M2: Wrong parameter types and invalid JSON-RPC envelopes return -32602 / -32600
        let mut rw = McpRuntime::new(McpServerConfig {
            allowed_roots: vec![in_root.clone(), write_root.clone()],
            pinned_archive: None,
            allow_remote: false,
            allow_extract: true,
            extract_roots: vec![write_root.clone()],
            allow_write: true,
            write_roots: vec![write_root.clone()],
            max_sessions: 4,
            default_password: Some(Zeroizing::new("EnvPass#1".to_string())),
            remote_options: RemoteOptions::default(),
        })
        .unwrap();

        // String "true" for boolean `encrypt` MUST return -32602 instead of silently writing plaintext!
        let bad_type = rw
            .handle_message(json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "archive_pack",
                    "arguments": {
                        "inputs": ["a.txt"],
                        "output_path": "bad.mzb",
                        "encrypt": "true"
                    }
                }
            }))
            .unwrap();
        assert_eq!(bad_type["error"]["code"], -32602);
        assert!(!write_root.join("bad.mzb").exists());

        // Unknown tool -> -32602; non-object JSON -> -32600; null id -> -32600
        let unk = rw
            .handle_message(json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": { "name": "does_not_exist", "arguments": {} }
            }))
            .unwrap();
        assert_eq!(unk["error"]["code"], -32602);
        assert_eq!(
            rw.handle_message(json!(123)).unwrap()["error"]["code"],
            -32600
        );
        assert_eq!(
            rw.handle_message(json!({ "jsonrpc": "2.0", "id": null, "method": "ping" }))
                .unwrap()["error"]["code"],
            -32600
        );

        // Full write + convert + smart extract roundtrip inside sandbox (with MIZAR_PASSWORD set!)
        // Plain .zip packed inside write_root, then converted to .tar.gz with default preserve_password=true
        // MUST succeed (verifying H4 fix: MIZAR_PASSWORD must NOT falsely mark plain .zip as encrypted!)
        let pack_ok = rw
            .handle_message(json!({
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {
                    "name": "archive_pack",
                    "arguments": {
                        "inputs": ["a.txt", "b.txt"],
                        "output_path": "plain.zip",
                        "format": "zip",
                        "encrypt": false
                    }
                }
            }))
            .unwrap();
        assert_eq!(pack_ok["result"]["isError"], false);

        let conv_ok = rw
            .handle_message(json!({
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {
                    "name": "archive_convert",
                    "arguments": {
                        "archive": write_root.join("plain.zip").to_string_lossy(),
                        "output_path": "plain_out.tar.gz",
                        "format": "tar.gz"
                    }
                }
            }))
            .unwrap();
        assert_eq!(conv_ok["result"]["isError"], false);
        assert_eq!(conv_ok["result"]["structuredContent"]["encrypted"], false);

        // Smart extract on 2-file archive creates archive-stem subfolder inside extract jail
        let ext_ok = rw
            .handle_message(json!({
                "jsonrpc": "2.0",
                "id": 14,
                "method": "tools/call",
                "params": {
                    "name": "archive_extract",
                    "arguments": {
                        "archive": write_root.join("plain.zip").to_string_lossy(),
                        "dest_dir": "extracted",
                        "smart": true
                    }
                }
            }))
            .unwrap();
        assert_eq!(ext_ok["result"]["isError"], false);
        assert!(write_root.join("extracted").join("plain").join("a.txt").is_file());

        // M1: Content-Type before Content-Length + oversized line rejection
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
        let framed = format!(
            "Content-Type: application/vscode-jsonrpc; charset=utf-8\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        let mut cur = Cursor::new(framed.as_bytes());
        let (parsed, mode) = read_next_message(&mut cur).unwrap().unwrap();
        assert!(mode == FramingMode::ContentLength);
        assert_eq!(parsed["method"], "ping");

        let mut big = Cursor::new(vec![b'x'; 200]);
        assert!(read_bounded_line(&mut big, 64).is_err());
    }
}
