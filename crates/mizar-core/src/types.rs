use std::io;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use mizar_chunk::ChunkError;
use mizar_crypto::{CryptoError, KdfPreset};
use mizar_format::{EncryptionMode, FormatError, Tier};
use mizar_index::{IndexError, DEFAULT_NUM_BUCKETS};
use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum MizarError {
    #[error("format error: {0}")]
    Format(#[from] FormatError),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("compression error: {0}")]
    Chunk(#[from] ChunkError),
    #[error("index error: {0}")]
    Index(#[from] IndexError),
    #[error("password required to access this encrypted archive")]
    PasswordRequired,
    #[error("password must not be empty when encryption is enabled")]
    EmptyPassword,
    #[error("archive integrity check failed: {0}")]
    IntegrityFailed(String),
    #[error("zip-bomb security guard triggered: {0}")]
    ZipBombDetected(String),
    #[error("invalid or corrupted archive: {0}")]
    InvalidArchive(String),
    #[error("file not found in archive: {0}")]
    FileNotFound(String),
    #[error("destination file already exists (use --overwrite to replace): {0}")]
    FileAlreadyExists(String),
    #[error("invalid input path: {0}")]
    InvalidInput(String),
    #[error("regex error: {0}")]
    Regex(#[from] regex::Error),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Definition of one scoped access key for `EncryptionMode::MultiScope`.
/// The `label` and `scopes` are stored strictly inside this key slot's AEAD ciphertext.
#[derive(Debug, Clone)]
pub struct ScopeKeySpec {
    pub label: String,
    pub password: Zeroizing<String>,
    /// Allowed archive path prefixes (e.g. `["财务/", "公共/"]`, or `["*"]` for all files).
    pub scopes: Vec<String>,
}

/// Information about the active unlocked key slot when viewing a `MultiScope` archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessScopeInfo {
    pub label: String,
    pub is_master: bool,
    pub scopes: Vec<String>,
    pub compartment_count: usize,
}

#[derive(Debug, Clone)]
pub struct PackOptions {
    pub tier: Tier,
    pub encryption: EncryptionMode,
    pub password: Option<Zeroizing<String>>,
    /// Additional scoped access keys used when `encryption == EncryptionMode::MultiScope`.
    /// `password` acts as the Master/Admin key (unlocks all files); each `ScopeKeySpec` unlocks only matching paths.
    pub scope_keys: Vec<ScopeKeySpec>,
    pub kdf_preset: KdfPreset,
    /// Enabled by default per Mizar product spec (`--no-index` disables).
    pub build_index: bool,
    pub num_index_buckets: u32,
}

impl Default for PackOptions {
    fn default() -> Self {
        Self {
            tier: Tier::Balanced,
            encryption: EncryptionMode::None,
            password: None,
            scope_keys: Vec::new(),
            kdf_preset: KdfPreset::Standard,
            build_index: true,
            num_index_buckets: DEFAULT_NUM_BUCKETS,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PackStats {
    pub output_path: PathBuf,
    pub tier: Tier,
    pub encryption: EncryptionMode,
    pub file_count: usize,
    pub unique_chunks: usize,
    pub deduplicated_refs: usize,
    pub raw_bytes: u64,
    pub archive_bytes: u64,
    pub has_index: bool,
    pub elapsed_ms: u128,
}

#[derive(Debug, Clone)]
pub struct ExtractOptions {
    /// Hard total output byte ceiling (default 100 GiB) against Zip Bombs.
    pub max_total_bytes: u64,
    /// Maximum allowed output/archive expansion ratio once output exceeds 16 MiB.
    pub max_expansion_ratio: f64,
    pub allow_high_ratio: bool,
    pub overwrite: bool,
}

impl Default for ExtractOptions {
    fn default() -> Self {
        Self {
            max_total_bytes: 100 * 1024 * 1024 * 1024,
            max_expansion_ratio: 1000.0,
            allow_high_ratio: false,
            overwrite: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ExtractStats {
    pub files_extracted: usize,
    pub bytes_extracted: u64,
    pub elapsed_ms: u128,
}

#[derive(Debug, Clone)]
pub struct SearchOptions {
    pub regex: bool,
    pub case_insensitive: bool,
    pub max_matches: Option<usize>,
}

impl Default for SearchOptions {
    fn default() -> Self {
        Self {
            regex: false,
            case_insensitive: false,
            max_matches: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchHit {
    pub path: String,
    pub line_number: usize,
    pub line_text: String,
}

#[derive(Debug, Clone)]
pub struct SearchReport {
    pub hits: Vec<SearchHit>,
    pub candidate_chunks: usize,
    pub total_chunks: usize,
    pub used_index: bool,
    pub elapsed_us: u128,
}

#[derive(Debug, Clone)]
pub struct VerifyReport {
    pub tier: Tier,
    pub encryption: EncryptionMode,
    pub files_checked: usize,
    pub chunks_checked: usize,
    pub raw_bytes: u64,
    pub archive_bytes: u64,
    pub elapsed_ms: u128,
}

#[derive(Debug, Clone)]
pub struct SnapshotSummary {
    pub version: usize,
    pub footer_offset: u64,
    pub file_count: usize,
    pub raw_bytes: u64,
    pub chunk_count: usize,
    pub has_index: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffKind {
    Added,
    Modified,
    Removed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffEntry {
    pub kind: DiffKind,
    pub path: String,
    pub old_size: Option<u64>,
    pub new_size: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct AppendStats {
    pub archive_path: PathBuf,
    pub new_version: usize,
    pub files_added: usize,
    pub files_modified: usize,
    pub files_unchanged: usize,
    pub new_chunks_written: usize,
    pub bytes_appended: u64,
    pub total_archive_bytes: u64,
    pub elapsed_ms: u128,
}

#[derive(Debug, Clone)]
pub struct RemoveStats {
    pub archive_path: PathBuf,
    pub new_version: usize,
    pub files_removed: usize,
    pub files_remaining: usize,
    pub bytes_appended: u64,
    pub total_archive_bytes: u64,
    pub elapsed_ms: u128,
}

#[derive(Debug, Clone)]
pub struct CompactStats {
    pub archive_path: PathBuf,
    pub live_files: usize,
    pub chunks_kept_raw: usize,
    pub chunks_repacked: usize,
    pub chunks_dropped: usize,
    pub old_archive_bytes: u64,
    pub new_archive_bytes: u64,
    pub bytes_reclaimed: u64,
    pub elapsed_ms: u128,
}

#[derive(Debug, Clone)]
pub struct ProgressEvent {
    pub phase: String,
    pub fraction: f32,
    pub done_bytes: u64,
    pub total_bytes: u64,
    pub detail: String,
}

pub type ProgressCallback<'a> = &'a (dyn Fn(ProgressEvent) + Send + Sync);

pub(crate) struct ProgressThrottle<'a> {
    cb: Option<ProgressCallback<'a>>,
    last_emit: Mutex<Instant>,
}

impl<'a> ProgressThrottle<'a> {
    pub(crate) fn new(cb: Option<ProgressCallback<'a>>) -> Self {
        Self {
            cb,
            last_emit: Mutex::new(Instant::now() - Duration::from_secs(1)),
        }
    }

    pub(crate) fn emit(&self, force: bool, phase: &str, fraction: f32, done_bytes: u64, total_bytes: u64, detail: impl Into<String>) {
        let Some(cb) = self.cb else {
            return;
        };
        if !force {
            let mut last = self.last_emit.lock().unwrap();
            if last.elapsed() < Duration::from_millis(33) {
                return;
            }
            *last = Instant::now();
        } else {
            *self.last_emit.lock().unwrap() = Instant::now();
        }
        cb(ProgressEvent {
            phase: phase.to_string(),
            fraction: fraction.clamp(0.0, 1.0),
            done_bytes: done_bytes.min(total_bytes),
            total_bytes,
            detail: detail.into(),
        });
    }
}

/// Tracks newly created files and directories during extraction and automatically
/// removes all of them on drop unless [`commit`](Self::commit) is called.

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RemoteStats {
    pub total_size: u64,
    pub requests: u64,
    pub bytes_downloaded: u64,
    pub cache_hits: u64,
}

/// Random-access backing store for `MizarArchive` (supports local files, Windows `IStream` preview handlers, and remote HTTP Range).

#[derive(Debug, Clone)]
pub struct VirtualInputFile {
    pub archive_path: String,
    pub data: Vec<u8>,
    pub mtime: i64,
}

