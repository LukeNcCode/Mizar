pub mod doc_extract;
pub mod legacy;
pub mod mount;
pub mod multi_search;
pub mod rekey;
#[cfg(feature = "remote")]
pub mod remote;
pub(crate) mod sevenz_writer;
pub mod volumes;

pub use doc_extract::{
    detect_rich_doc, extract_document_text, is_image_file, is_native_office_or_pdf,
    is_rich_document, RichDocKind, MAX_RICH_DOC_BYTES,
};
pub use mount::{
    list_free_drive_letters, mount_archive_drive, sweep_stale_mounts, MountInfo, MountedDrive,
};
pub use multi_search::{
    discover_mizar_archives, search_multiple_archives, MultiArchiveHit, MultiSearchOptions,
    MultiSearchReport,
};
pub use rekey::{
    add_multi_scope_key, add_multi_scope_key_by_domains, change_archive_password_with_progress,
    list_multi_scope_keys, reset_multi_scope_key_password, revoke_multi_scope_key,
    CompartmentOverview, KeyRingOverview, RekeyStats,
};
#[cfg(feature = "remote")]
pub use remote::{is_http_url, HttpArchiveReader, RemoteAuth, RemoteOptions};
pub use volumes::{
    discover_volume_parts, is_first_split_volume_path, is_split_volume_path,
    merge_archive_volumes_with_progress, parse_split_volume_path, parse_volume_size,
    split_archive_volumes_with_progress, MergeStats, SplitStats, SplitVolumeArchiveReader,
    MIN_SPLIT_VOLUME_BYTES,
};

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mizar_chunk::{
    compress_block_with_progress, compress_section_block, decompress_block_with_progress,
    decompress_section_block, fastcdc_split, hash_blake3, is_file_effectively_incompressible,
    is_incompressible_extension, is_likely_text, is_native_executable,
    is_native_executable_with_len, is_sample_incompressible, ChunkError,
};
use mizar_crypto::{
    generate_random_key, generate_salt, CryptoError, KdfParams, KdfPreset, MasterKeys, SlotWrapKey,
};
use mizar_format::path_safety::{
    normalize_archive_path, safe_join_extract_path, verify_no_symlink_escape,
};
use mizar_format::{
    decode_chunk_table, encode_chunk_table, ChunkEntry, Codec, CompartmentGrant, EncryptionMode,
    FileEntry, FileExtent, FileHeader, FormatError, IndexBucketRef, IndexDirectory, KeyGrant,
    KeyRing, KeySlot, KeySlotSummary, Manifest, SectionEnvelope, SectionType, SnapshotFooter, Tier,
    FLAG_HAS_SEARCH_INDEX, FOOTER_SIZE, FORMAT_VERSION_MAJOR, FORMAT_VERSION_MINOR, HEADER_SIZE,
    SECTION_ENVELOPE_SIZE,
};
use mizar_index::{IndexBucket, IndexBuilder, IndexError, QueryPlan, DEFAULT_NUM_BUCKETS};
use rayon::prelude::*;
use regex::RegexBuilder;
use thiserror::Error;
use walkdir::WalkDir;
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

struct ProgressThrottle<'a> {
    cb: Option<ProgressCallback<'a>>,
    last_emit: Mutex<Instant>,
}

impl<'a> ProgressThrottle<'a> {
    fn new(cb: Option<ProgressCallback<'a>>) -> Self {
        Self {
            cb,
            last_emit: Mutex::new(Instant::now() - Duration::from_secs(1)),
        }
    }

    fn emit(&self, force: bool, phase: &str, fraction: f32, done_bytes: u64, total_bytes: u64, detail: impl Into<String>) {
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
/// Never removes files or directories that already existed before extraction started.
pub(crate) struct ExtractRollbackGuard {
    inner: Mutex<ExtractRollbackInner>,
}

struct ExtractRollbackInner {
    committed: bool,
    created_files: Vec<PathBuf>,
    created_dirs: Vec<PathBuf>,
    seen_dirs: HashSet<PathBuf>,
}

impl ExtractRollbackGuard {
    pub(crate) fn new() -> Self {
        Self {
            inner: Mutex::new(ExtractRollbackInner {
                committed: false,
                created_files: Vec::new(),
                created_dirs: Vec::new(),
                seen_dirs: HashSet::new(),
            }),
        }
    }

    pub(crate) fn create_dir_all(&self, dir: &Path) -> io::Result<()> {
        if dir.as_os_str().is_empty() || dir.exists() {
            return Ok(());
        }
        let mut missing = Vec::new();
        let mut cur = Some(dir);
        while let Some(p) = cur {
            if p.as_os_str().is_empty() || p.exists() {
                break;
            }
            missing.push(p.to_path_buf());
            cur = p.parent();
        }
        missing.reverse(); // shallowest -> deepest
        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            for d in &missing {
                if g.seen_dirs.insert(d.clone()) {
                    g.created_dirs.push(d.clone());
                }
            }
        }
        fs::create_dir_all(dir)
    }

    pub(crate) fn track_file_if_new(&self, path: &Path) {
        if !path.exists() {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.created_files.push(path.to_path_buf());
        }
    }

    pub(crate) fn commit(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.committed = true;
    }
}

impl Drop for ExtractRollbackGuard {
    fn drop(&mut self) {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.committed {
            return;
        }
        for f in g.created_files.iter().rev() {
            let _ = fs::remove_file(f);
        }
        // Remove deepest newly created directories first; `remove_dir` only removes empty dirs.
        for d in g.created_dirs.iter().rev() {
            let _ = fs::remove_dir(d);
        }
    }
}

/// Transfer & caching statistics for remote HTTP/WebDAV Range archives.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RemoteStats {
    pub total_size: u64,
    pub requests: u64,
    pub bytes_downloaded: u64,
    pub cache_hits: u64,
}

/// Random-access backing store for `MizarArchive` (supports local files, Windows `IStream` preview handlers, and remote HTTP Range).
pub trait ArchiveReader: Send + Sync {
    fn len(&self) -> u64;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()>;
    fn remote_stats(&self) -> Option<RemoteStats> {
        None
    }
    fn volume_count(&self) -> usize {
        1
    }
}

pub(crate) struct FileArchiveReader {
    file: File,
    len: u64,
}

impl FileArchiveReader {
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        let file = File::open(path)?;
        let len = file.metadata()?.len();
        Ok(Self { file, len })
    }
}

impl ArchiveReader for FileArchiveReader {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        #[cfg(windows)]
        {
            use std::os::windows::fs::FileExt;
            let mut filled = 0usize;
            while filled < buf.len() {
                let n = self
                    .file
                    .seek_read(&mut buf[filled..], offset + filled as u64)?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF reading archive file",
                    ));
                }
                filled += n;
            }
            Ok(())
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            self.file.read_exact_at(buf, offset)
        }
        #[cfg(not(any(windows, unix)))]
        {
            let mut cloned = self.file.try_clone()?;
            cloned.seek(SeekFrom::Start(offset))?;
            cloned.read_exact(buf)
        }
    }
}

enum InputDataSource {
    Disk(PathBuf),
    Memory(Vec<u8>),
}

struct InputFileItem {
    source: InputDataSource,
    archive_path: String,
    size: u64,
    mtime: i64,
    incompressible: bool,
    ext_key: String,
}

/// An in-memory file payload for zero-disk-temp streaming conversion into Mizar format.
#[derive(Debug, Clone)]
pub struct VirtualInputFile {
    pub archive_path: String,
    pub data: Vec<u8>,
    pub mtime: i64,
}

struct RawBlock {
    data: Vec<u8>,
    blake3: [u8; 32],
    is_text: bool,
    use_bcj_x86: bool,
    skip_compress: bool,
}

/// Lightweight RAII RAM budget limiter so parallel 64 MiB LZMA2 encoders never OOM on giant archives.
struct MemBudget {
    limit: u64,
    used: Mutex<u64>,
    cvar: Condvar,
}

struct MemPermit<'a> {
    budget: &'a MemBudget,
    amount: u64,
}

impl MemBudget {
    fn new(limit: u64) -> Self {
        Self {
            limit,
            used: Mutex::new(0),
            cvar: Condvar::new(),
        }
    }

    fn acquire(&self, raw_amount: u64) -> MemPermit<'_> {
        let amount = raw_amount.min(self.limit);
        let mut used = self.used.lock().unwrap();
        while *used > 0 && (*used + amount) > self.limit {
            used = self.cvar.wait(used).unwrap();
        }
        *used += amount;
        MemPermit {
            budget: self,
            amount,
        }
    }
}

impl Drop for MemPermit<'_> {
    fn drop(&mut self) {
        let mut used = self.budget.used.lock().unwrap();
        *used = used.saturating_sub(self.amount);
        self.budget.cvar.notify_all();
    }
}

/// Packs a single file or directory into a `.mzf` / `.mzb` / `.mzx` archive atomically.
pub fn pack_path(
    input: &Path,
    output: &Path,
    opts: &PackOptions,
) -> Result<PackStats, MizarError> {
    pack_paths(&[input.to_path_buf()], output, opts)
}

/// Packs one or more files and/or directories into a `.mzf` / `.mzb` / `.mzx` archive atomically.
pub fn pack_paths(
    inputs: &[PathBuf],
    output: &Path,
    opts: &PackOptions,
) -> Result<PackStats, MizarError> {
    pack_paths_with_progress(inputs, output, opts, None)
}

/// Packs one or more files and/or directories into a `.mzf` / `.mzb` / `.mzx` archive atomically with real-time progress callbacks.
pub fn pack_paths_with_progress(
    inputs: &[PathBuf],
    output: &Path,
    opts: &PackOptions,
    progress: Option<ProgressCallback<'_>>,
) -> Result<PackStats, MizarError> {
    let emitter = ProgressThrottle::new(progress);
    emitter.emit(true, "扫描文件", 0.01, 0, 0, "正在扫描待压缩文件与目录...");
    if inputs.is_empty() {
        return Err(MizarError::InvalidInput(
            "no input files or directories provided".into(),
        ));
    }
    for inp in inputs {
        if !inp.exists() {
            return Err(MizarError::InvalidInput(format!(
                "input path does not exist: {}",
                inp.display()
            )));
        }
    }
    let items = collect_multiple_inputs(inputs)?;
    pack_items_with_progress(items, output, opts, progress)
}

/// Packs in-memory virtual files directly into a Mizar archive (zero temporary files on disk).
pub fn pack_virtual_entries_with_progress(
    entries: Vec<VirtualInputFile>,
    output: &Path,
    opts: &PackOptions,
    progress: Option<ProgressCallback<'_>>,
) -> Result<PackStats, MizarError> {
    let mut items = Vec::with_capacity(entries.len());
    let mut seen = BTreeSet::new();
    for entry in entries {
        let norm = normalize_archive_path(&entry.archive_path).map_err(FormatError::from)?;
        if !seen.insert(norm.clone()) {
            continue;
        }
        let ext_key = Path::new(&norm)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let size = entry.data.len() as u64;
        let incompressible = is_incompressible_extension(&norm);
        items.push(InputFileItem {
            source: InputDataSource::Memory(entry.data),
            archive_path: norm,
            size,
            mtime: entry.mtime,
            incompressible,
            ext_key,
        });
    }
    pack_items_with_progress(items, output, opts, progress)
}

const STREAM_LARGE_FILE_THRESHOLD: u64 = 64 * 1024 * 1024;
const INGEST_BATCH_BYTES: u64 = 128 * 1024 * 1024;
const EXTREME_DEDUP_WINDOW_BYTES: usize = 128 * 1024 * 1024;
const STREAM_WAVE_BYTES: usize = 256 * 1024 * 1024;

fn read_exact_or_eof(file: &mut File, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0usize;
    while total < buf.len() {
        match file.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

fn probe_large_disk_file(
    disk_path: &Path,
    archive_path: &str,
    incompressible_ext: bool,
    tier: Tier,
) -> io::Result<(File, u64, bool, bool, bool)> {
    let mut f = File::open(disk_path)?;
    let file_len = f.metadata()?.len();
    let head_len = (file_len.min(64 * 1024)) as usize;
    let mut head = vec![0u8; head_len];
    let n_head = read_exact_or_eof(&mut f, &mut head)?;
    head.truncate(n_head);

    let is_text = !incompressible_ext && is_likely_text(&head);
    let is_exec = !is_text
        && !incompressible_ext
        && is_native_executable_with_len(archive_path, &head, file_len);
    let skip_file = if !is_text
        && !is_exec
        && incompressible_ext
        && tier != Tier::Extreme
        && file_len >= 4096
    {
        let chunk_len = 32 * 1024usize;
        let mut sample = Vec::with_capacity(chunk_len * 3);
        sample.extend_from_slice(&head[..head.len().min(chunk_len)]);
        if file_len > (chunk_len as u64) * 3 {
            let p1 = (file_len * 30 / 100).min(file_len - chunk_len as u64);
            let p2 = (file_len * 65 / 100).min(file_len - chunk_len as u64);
            let mut tmp = vec![0u8; chunk_len];
            if f.seek(SeekFrom::Start(p1)).is_ok() {
                if let Ok(n) = read_exact_or_eof(&mut f, &mut tmp) {
                    sample.extend_from_slice(&tmp[..n]);
                }
            }
            if f.seek(SeekFrom::Start(p2)).is_ok() {
                if let Ok(n) = read_exact_or_eof(&mut f, &mut tmp) {
                    sample.extend_from_slice(&tmp[..n]);
                }
            }
        }
        is_sample_incompressible(archive_path, &sample, file_len, tier)
    } else {
        false
    };

    f.seek(SeekFrom::Start(0))?;
    Ok((f, file_len, is_text, is_exec, skip_file))
}

/// Bounded-RAM streaming chunk compression & disk-write sink.
///
/// Accumulates at most `wave_limit` (default 256 MiB) of unique raw blocks, indexes text chunks
/// incrementally in parallel, compresses & AEAD-encrypts each wave across all CPU cores (with
/// LPT scheduling + Extreme LZMA2 RAM budget), streams payloads sequentially straight to disk,
/// and drops both raw and compressed buffers immediately after every wave.
struct ChunkStreamSink<'a, W: Write> {
    writer: &'a mut W,
    cursor: &'a mut u64,
    tier: Tier,
    master_keys: Option<&'a MasterKeys>,
    next_chunk_id: u32,
    flush_base_cid: u32,
    pending: Vec<(u32, RawBlock)>,
    pending_bytes: usize,
    wave_limit: usize,
    chunk_entries: Vec<ChunkEntry>,
    index_builder: Option<IndexBuilder>,
    indexed_cids: BTreeSet<u32>,
    mem_budget: MemBudget,
    emitter: &'a ProgressThrottle<'a>,
    progress_active: bool,
    done_bytes: &'a AtomicU64,
    done_chunks: &'a AtomicU64,
    total_planned_bytes: u64,
    phase_label: &'a str,
    progress_base: f32,
    progress_span: f32,
    unique_raw_written: u64,
}

impl<'a, W: Write> ChunkStreamSink<'a, W> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        writer: &'a mut W,
        cursor: &'a mut u64,
        tier: Tier,
        master_keys: Option<&'a MasterKeys>,
        base_chunk_id: u32,
        index_builder: Option<IndexBuilder>,
        emitter: &'a ProgressThrottle<'a>,
        progress_active: bool,
        done_bytes: &'a AtomicU64,
        done_chunks: &'a AtomicU64,
        total_planned_bytes: u64,
        phase_label: &'a str,
        progress_base: f32,
        progress_span: f32,
    ) -> Self {
        #[cfg(target_pointer_width = "64")]
        let mem_budget_cap: u64 = 2560 * 1024 * 1024; // 2.5 GiB concurrent 7-Zip LZMA2 budget on 64-bit
        #[cfg(not(target_pointer_width = "64"))]
        let mem_budget_cap: u64 = 768 * 1024 * 1024;

        Self {
            writer,
            cursor,
            tier,
            master_keys,
            next_chunk_id: base_chunk_id,
            flush_base_cid: base_chunk_id,
            pending: Vec::new(),
            pending_bytes: 0,
            wave_limit: STREAM_WAVE_BYTES,
            chunk_entries: Vec::new(),
            index_builder,
            indexed_cids: BTreeSet::new(),
            mem_budget: MemBudget::new(mem_budget_cap),
            emitter,
            progress_active,
            done_bytes,
            done_chunks,
            total_planned_bytes,
            phase_label,
            progress_base,
            progress_span,
            unique_raw_written: 0,
        }
    }

    fn emit_progress(&self, done: u64) {
        if !self.progress_active {
            return;
        }
        let chunks_done = self.done_chunks.load(Ordering::Relaxed);
        let denom = self.total_planned_bytes.max(done).max(1);
        let frac = self.progress_base + self.progress_span * (done as f32 / denom as f32).min(1.0);
        self.emitter.emit(
            false,
            self.phase_label,
            frac,
            done,
            denom,
            format!("已流式落盘 {chunks_done} 块（{}）", self.tier.display_name()),
        );
    }

    fn record_skipped_bytes(&self, len: u64) {
        if len == 0 {
            return;
        }
        let done = self.done_bytes.fetch_add(len, Ordering::Relaxed) + len;
        self.emit_progress(done);
    }

    fn index_extra_text(&mut self, chunk_id: u32, text: &str) {
        if let Some(ref mut builder) = self.index_builder {
            builder.index_batch_parallel(&[(chunk_id, text.as_bytes())]);
            self.indexed_cids.insert(chunk_id);
        }
    }

    fn mark_existing_text(&mut self, existing_cid: u32, raw_bytes: &[u8]) {
        if existing_cid >= self.flush_base_cid {
            let pos = (existing_cid - self.flush_base_cid) as usize;
            if let Some((_, blk)) = self.pending.get_mut(pos) {
                blk.is_text = true;
            }
        } else if self.index_builder.is_some() && self.indexed_cids.insert(existing_cid) {
            self.index_builder
                .as_mut()
                .unwrap()
                .index_batch_parallel(&[(existing_cid, raw_bytes)]);
        }
    }

    fn push_block(&mut self, block: RawBlock) -> Result<u32, MizarError> {
        let cid = self.next_chunk_id;
        self.next_chunk_id = self
            .next_chunk_id
            .checked_add(1)
            .ok_or_else(|| MizarError::IntegrityFailed("chunk count overflow (u32::MAX)".into()))?;
        self.pending_bytes = self.pending_bytes.saturating_add(block.data.len());
        self.pending.push((cid, block));
        if self.pending_bytes >= self.wave_limit {
            self.flush_wave()?;
        }
        Ok(cid)
    }

    fn flush_wave(&mut self) -> Result<(), MizarError> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let wave = std::mem::take(&mut self.pending);
        self.pending_bytes = 0;
        self.flush_base_cid = self.next_chunk_id;

        // 1. Incrementally index all text chunks in this wave in parallel BEFORE dropping raw bytes!
        if let Some(ref mut builder) = self.index_builder {
            let mut text_items: Vec<(u32, &[u8])> = Vec::new();
            for (cid, blk) in &wave {
                if blk.is_text {
                    text_items.push((*cid, blk.data.as_slice()));
                    self.indexed_cids.insert(*cid);
                }
            }
            if !text_items.is_empty() {
                builder.index_batch_parallel(&text_items);
            }
        }

        // 2. Schedule largest blocks FIRST (LPT scheduling) so critical-path solid blocks start at t=0ms!
        let mut work_order: Vec<usize> = (0..wave.len()).collect();
        work_order.sort_by(|&a, &b| wave[b].1.data.len().cmp(&wave[a].1.data.len()));

        let tier = self.tier;
        let master_keys = self.master_keys;
        let mem_budget = &self.mem_budget;
        let emitter = self.emitter;
        let progress_active = self.progress_active;
        let done_bytes = self.done_bytes;
        let done_chunks = self.done_chunks;
        let total_planned_bytes = self.total_planned_bytes;
        let phase_label = self.phase_label;
        let progress_base = self.progress_base;
        let progress_span = self.progress_span;

        let mut encoded_pairs: Vec<(u32, (Codec, u32, [u8; 32], [u8; 24], Vec<u8>))> = work_order
            .into_par_iter()
            .map(|idx| -> Result<_, MizarError> {
                let (cid, ref block) = wave[idx];
                let _permit = if tier == Tier::Extreme && !block.skip_compress {
                    let dict_est = (block.data.len() as u64).clamp(64 * 1024, 32 * 1024 * 1024);
                    let est = dict_est * 12;
                    Some(mem_budget.acquire(est))
                } else {
                    None
                };
                let on_bytes = |delta: u64| {
                    let done = done_bytes.fetch_add(delta, Ordering::Relaxed) + delta;
                    let chunks_done = done_chunks.load(Ordering::Relaxed);
                    let denom = total_planned_bytes.max(done).max(1);
                    let frac = progress_base + progress_span * (done as f32 / denom as f32).min(1.0);
                    emitter.emit(
                        false,
                        phase_label,
                        frac,
                        done,
                        denom,
                        format!("已流式落盘 {chunks_done} 块（{}）", tier.display_name()),
                    );
                };
                let (codec, comp) = compress_block_with_progress(
                    &block.data,
                    tier,
                    block.skip_compress,
                    block.use_bcj_x86,
                    if progress_active { Some(&on_bytes) } else { None },
                )?;
                drop(_permit);
                let chunks_done = done_chunks.fetch_add(1, Ordering::Relaxed) + 1;
                if progress_active {
                    let done = done_bytes.load(Ordering::Relaxed);
                    let denom = total_planned_bytes.max(done).max(1);
                    let frac = progress_base + progress_span * (done as f32 / denom as f32).min(1.0);
                    emitter.emit(
                        false,
                        phase_label,
                        frac,
                        done,
                        denom,
                        format!("已流式落盘 {chunks_done} 块（{}）", tier.display_name()),
                    );
                }
                let raw_len = block.data.len() as u32;
                let (nonce, payload) = if let Some(keys) = master_keys {
                    keys.encrypt_chunk(cid, codec, raw_len, &comp)?
                } else {
                    ([0u8; 24], comp)
                };
                Ok((cid, (codec, raw_len, block.blake3, nonce, payload)))
            })
            .collect::<Result<Vec<_>, _>>()?;

        // Immediately release raw wave memory BEFORE flushing compressed payloads to disk!
        drop(wave);

        // 3. Write compressed chunks sequentially in exact ascending `chunk_id` order & drop payloads!
        encoded_pairs.sort_by_key(|(cid, _)| *cid);
        for (_cid, (codec, raw_len, blake3, nonce, payload)) in encoded_pairs {
            let offset = *self.cursor;
            let comp_len = payload.len() as u32;
            self.writer.write_all(&payload)?;
            *self.cursor += payload.len() as u64;
            self.unique_raw_written += raw_len as u64;
            self.chunk_entries.push(ChunkEntry {
                offset,
                comp_len,
                raw_len,
                codec,
                flags: 0,
                blake3,
                nonce,
            });
        }
        Ok(())
    }
}

struct StreamedCompartment {
    manifest_entries: Vec<FileEntry>,
    chunk_entries: Vec<ChunkEntry>,
    built_buckets: Vec<(u32, IndexBucket)>,
    effective_num_buckets: u32,
    actually_write_index: bool,
    dedup_hits: usize,
    total_raw_bytes: u64,
}

#[allow(clippy::too_many_arguments)]
fn stream_encode_compartment_to_writer<W: Write>(
    mut items: Vec<InputFileItem>,
    opts: &PackOptions,
    master_keys: Option<&MasterKeys>,
    writer: &mut W,
    cursor: &mut u64,
    emitter: &ProgressThrottle<'_>,
    progress_active: bool,
    global_done_bytes: &AtomicU64,
    global_done_chunks: &AtomicU64,
    global_planned_bytes: u64,
) -> Result<StreamedCompartment, MizarError> {
    let total_files = items.len();
    // Sort by extension & path to cluster similar files for 7-Zip-class cross-file solid compression!
    // In Extreme tier, unify native executable extensions (`.exe`, `.dll`, `.so`, `.dylib`, `.sys`, `.ocx`)
    // into one shared `"~exec"` bucket sorted by directory + filename so sibling `.exe` and `.dll` files
    // from the same application/runtime share one 32 MiB LZMA2 dictionary!
    if opts.tier == Tier::Extreme {
        fn extreme_group(ext: &str) -> &str {
            match ext {
                "exe" | "dll" | "so" | "dylib" | "sys" | "ocx" | "pyd" | "node" => "~exec",
                other => other,
            }
        }
        items.sort_by(|a, b| {
            extreme_group(&a.ext_key)
                .cmp(extreme_group(&b.ext_key))
                .then_with(|| a.archive_path.cmp(&b.archive_path))
        });
    } else {
        items.sort_by(|a, b| {
            a.incompressible
                .cmp(&b.incompressible)
                .then_with(|| a.ext_key.cmp(&b.ext_key))
                .then_with(|| a.archive_path.cmp(&b.archive_path))
        });
    }

    // 2. Chunking + Three-Stream Solid Clustering (Text / Native Executable / General Binary) + BLAKE3 Dedup
    let target_text_chunk = opts.tier.target_chunk_size();
    let text_small_threshold = target_text_chunk / 2;
    let exec_solid_max = opts.tier.exec_solid_max();
    let exec_small_threshold = if opts.tier == Tier::Extreme {
        exec_solid_max
    } else {
        exec_solid_max / 2
    };
    let exec_flush_target = if opts.tier == Tier::Extreme {
        let est_exec_total: u64 = items
            .iter()
            .filter(|i| {
                matches!(
                    i.ext_key.as_str(),
                    "exe" | "dll" | "so" | "dylib" | "sys" | "ocx" | "pyd" | "node"
                ) && i.size < exec_small_threshold as u64
            })
            .map(|i| i.size)
            .sum();
        if est_exec_total > exec_solid_max as u64 {
            let max_u64 = exec_solid_max as u64;
            let num_blocks = est_exec_total.div_ceil(max_u64);
            let balanced = est_exec_total.div_ceil(num_blocks) as usize;
            balanced.saturating_add(4 * 1024 * 1024).min(exec_solid_max)
        } else {
            exec_solid_max
        }
    } else {
        exec_solid_max
    };
    let bin_solid_max = opts.tier.binary_solid_max();
    let bin_small_threshold = opts.tier.small_file_threshold();
    let large_bin_chunk = opts.tier.large_binary_chunk_size();

    let max_index_buckets = opts.num_index_buckets.max(1);
    let mut sink = ChunkStreamSink::new(
        writer,
        cursor,
        opts.tier,
        master_keys,
        0,
        if opts.build_index {
            Some(IndexBuilder::new(max_index_buckets))
        } else {
            None
        },
        emitter,
        progress_active,
        global_done_bytes,
        global_done_chunks,
        global_planned_bytes,
        "多核流式压缩",
        0.04,
        0.90,
    );

    let mut dedup_map: HashMap<[u8; 32], u32> = HashMap::new();
    let mut file_dedup_map: HashMap<[u8; 32], usize> = HashMap::new();
    let mut deferred_file_clones: Vec<(usize, usize)> = Vec::new();
    let mut dedup_hits: usize = 0;
    let mut pending_rich_docs: HashMap<usize, String> = HashMap::new();

    let mut manifest_entries: Vec<FileEntry> = Vec::with_capacity(total_files);
    let mut total_raw_bytes: u64 = 0;

    // Three separate solid packing streams:
    // (a) Text stream -> keeps <= 4 MiB chunks so zero-extract search skips 99%+ of chunks!
    // (b) Native PE/ELF executable stream -> applies x86 BCJ filter across grouped DLLs/EXEs!
    // (c) General binary stream -> up to 24-36 MiB solid blocks in Extreme (matches 7-Zip Ultra!).
    let mut small_text_buf: Vec<u8> = Vec::new();
    let mut small_text_refs: Vec<(usize, usize, u32, u32, u32)> = Vec::new();
    let mut small_exec_buf: Vec<u8> = Vec::new();
    let mut small_exec_refs: Vec<(usize, usize, u32, u32, u32)> = Vec::new();
    let mut small_bin_buf: Vec<u8> = Vec::new();
    let mut small_bin_refs: Vec<(usize, usize, u32, u32, u32)> = Vec::new();
    // Bounded 128 MiB window for Extreme sub-file FastCDC dedup + persistent lightweight shared map!
    let mut extreme_bin_candidates: Vec<(usize, Vec<u8>)> = Vec::new();
    let mut extreme_bin_bytes: usize = 0;
    let mut shared_ext_map: HashMap<[u8; 32], (u32, u32, u32)> = HashMap::new();

    #[allow(clippy::too_many_arguments)]
    fn flush_solid_to_sink<W: Write>(
        buf: &mut Vec<u8>,
        refs: &mut Vec<(usize, usize, u32, u32, u32)>,
        is_text: bool,
        use_bcj_x86: bool,
        sink: &mut ChunkStreamSink<'_, W>,
        dedup_map: &mut HashMap<[u8; 32], u32>,
        dedup_hits: &mut usize,
        manifest_entries: &mut [FileEntry],
        pending_rich_docs: &mut HashMap<usize, String>,
    ) -> Result<(), MizarError> {
        if buf.is_empty() {
            return Ok(());
        }
        let data = std::mem::take(buf);
        let data_len = data.len() as u64;
        let h = hash_blake3(&data);
        let chunk_id = if let Some(&existing) = dedup_map.get(&h) {
            *dedup_hits += 1;
            if is_text {
                sink.mark_existing_text(existing, &data);
            }
            sink.record_skipped_bytes(data_len);
            existing
        } else {
            let id = sink.push_block(RawBlock {
                data,
                blake3: h,
                is_text,
                use_bcj_x86,
                skip_compress: false,
            })?;
            dedup_map.insert(h, id);
            id
        };
        for (file_idx, slot, off, len, line_count) in refs.drain(..) {
            manifest_entries[file_idx].extents[slot] = FileExtent {
                chunk_id,
                offset_in_chunk: off,
                len,
                line_count,
            };
            if slot == 0 {
                if let Some(txt) = pending_rich_docs.remove(&file_idx) {
                    sink.index_extra_text(chunk_id, &txt);
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn flush_extreme_bin_window<W: Write>(
        extreme_bin_candidates: &mut Vec<(usize, Vec<u8>)>,
        extreme_bin_bytes: &mut usize,
        shared_ext_map: &mut HashMap<[u8; 32], (u32, u32, u32)>,
        bin_solid_max: usize,
        small_bin_buf: &mut Vec<u8>,
        small_bin_refs: &mut Vec<(usize, usize, u32, u32, u32)>,
        sink: &mut ChunkStreamSink<'_, W>,
        dedup_map: &mut HashMap<[u8; 32], u32>,
        dedup_hits: &mut usize,
        manifest_entries: &mut [FileEntry],
        pending_rich_docs: &mut HashMap<usize, String>,
    ) -> Result<(), MizarError> {
        if extreme_bin_candidates.is_empty() {
            return Ok(());
        }
        let candidates = std::mem::take(extreme_bin_candidates);
        let total_cand_bytes = *extreme_bin_bytes;
        *extreme_bin_bytes = 0;

        if (candidates.len() >= 2 || !shared_ext_map.is_empty()) && total_cand_bytes >= 128 * 1024 {
            let fingerprinted: Vec<Vec<(usize, usize, [u8; 32])>> = candidates
                .par_iter()
                .map(|(_, data)| {
                    fastcdc_split(data, 32 * 1024, false)
                        .into_iter()
                        .map(|(s, e)| (s, e, hash_blake3(&data[s..e])))
                        .collect()
                })
                .collect();

            let mut sub_counts: HashMap<[u8; 32], u32> = HashMap::new();
            for subs in &fingerprinted {
                for &(_, _, h) in subs {
                    *sub_counts.entry(h).or_insert(0) += 1;
                }
            }

            // Step A: Pack each newly discovered shared (repeated >= 2x) sub-block ONCE!
            let mut shared_buf: Vec<u8> = Vec::new();
            let mut shared_pending: Vec<([u8; 32], u32, u32)> = Vec::new();
            let flush_shared = |sbuf: &mut Vec<u8>,
                                spends: &mut Vec<([u8; 32], u32, u32)>,
                                smap: &mut HashMap<[u8; 32], (u32, u32, u32)>,
                                sink: &mut ChunkStreamSink<'_, W>,
                                dedup_map: &mut HashMap<[u8; 32], u32>|
             -> Result<(), MizarError> {
                if sbuf.is_empty() {
                    return Ok(());
                }
                let data = std::mem::take(sbuf);
                let data_len = data.len() as u64;
                let h = hash_blake3(&data);
                let cid = if let Some(&existing) = dedup_map.get(&h) {
                    sink.record_skipped_bytes(data_len);
                    existing
                } else {
                    let id = sink.push_block(RawBlock {
                        data,
                        blake3: h,
                        is_text: false,
                        use_bcj_x86: false,
                        skip_compress: false,
                    })?;
                    dedup_map.insert(h, id);
                    id
                };
                for (sh, off, len) in spends.drain(..) {
                    smap.insert(sh, (cid, off, len));
                }
                Ok(())
            };

            let mut shared_pending_set: HashSet<[u8; 32]> = HashSet::new();
            for ((_, data), subs) in candidates.iter().zip(fingerprinted.iter()) {
                for &(s, e, h) in subs {
                    if sub_counts.get(&h).copied().unwrap_or(0) >= 2
                        && !shared_ext_map.contains_key(&h)
                        && shared_pending_set.insert(h)
                    {
                        let sl = &data[s..e];
                        if !shared_buf.is_empty() && shared_buf.len() + sl.len() > bin_solid_max {
                            flush_shared(
                                &mut shared_buf,
                                &mut shared_pending,
                                shared_ext_map,
                                sink,
                                dedup_map,
                            )?;
                        }
                        let off = shared_buf.len() as u32;
                        shared_buf.extend_from_slice(sl);
                        shared_pending.push((h, off, sl.len() as u32));
                    }
                }
            }
            flush_shared(
                &mut shared_buf,
                &mut shared_pending,
                shared_ext_map,
                sink,
                dedup_map,
            )?;

            // Step B: Walk each file in exact byte order, coalescing unique runs into solid chunks
            // and referencing shared sub-blocks directly with zero duplicated bytes!
            for ((file_idx, data), subs) in candidates.into_iter().zip(fingerprinted.into_iter()) {
                let mut unique_run: Option<(usize, usize)> = None;
                let emit_unique = |run: (usize, usize),
                                   data: &[u8],
                                   file_idx: usize,
                                   small_bin_buf: &mut Vec<u8>,
                                   small_bin_refs: &mut Vec<(usize, usize, u32, u32, u32)>,
                                   sink: &mut ChunkStreamSink<'_, W>,
                                   dedup_map: &mut HashMap<[u8; 32], u32>,
                                   dedup_hits: &mut usize,
                                   manifest_entries: &mut [FileEntry],
                                   pending_rich_docs: &mut HashMap<usize, String>|
                 -> Result<(), MizarError> {
                    let sl = &data[run.0..run.1];
                    if sl.is_empty() {
                        return Ok(());
                    }
                    if !small_bin_buf.is_empty() && small_bin_buf.len() + sl.len() > bin_solid_max {
                        flush_solid_to_sink(
                            small_bin_buf,
                            small_bin_refs,
                            false,
                            false,
                            sink,
                            dedup_map,
                            dedup_hits,
                            manifest_entries,
                            pending_rich_docs,
                        )?;
                    }
                    let off = small_bin_buf.len() as u32;
                    small_bin_buf.extend_from_slice(sl);
                    let slot = manifest_entries[file_idx].extents.len();
                    manifest_entries[file_idx].extents.push(FileExtent {
                        chunk_id: 0,
                        offset_in_chunk: 0,
                        len: 0,
                        line_count: 0,
                    });
                    small_bin_refs.push((file_idx, slot, off, sl.len() as u32, 0));
                    Ok(())
                };

                for (s, e, h) in subs {
                    if let Some(&(cid, off, len)) = shared_ext_map.get(&h) {
                        if let Some(run) = unique_run.take() {
                            emit_unique(
                                run,
                                &data,
                                file_idx,
                                small_bin_buf,
                                small_bin_refs,
                                sink,
                                dedup_map,
                                dedup_hits,
                                manifest_entries,
                                pending_rich_docs,
                            )?;
                        }
                        *dedup_hits += 1;
                        sink.record_skipped_bytes(len as u64);
                        let is_first = manifest_entries[file_idx].extents.is_empty();
                        manifest_entries[file_idx].extents.push(FileExtent {
                            chunk_id: cid,
                            offset_in_chunk: off,
                            len,
                            line_count: 0,
                        });
                        if is_first {
                            if let Some(txt) = pending_rich_docs.remove(&file_idx) {
                                sink.index_extra_text(cid, &txt);
                            }
                        }
                    } else {
                        unique_run = match unique_run {
                            Some((rs, _)) => Some((rs, e)),
                            None => Some((s, e)),
                        };
                    }
                }
                if let Some(run) = unique_run.take() {
                    emit_unique(
                        run,
                        &data,
                        file_idx,
                        small_bin_buf,
                        small_bin_refs,
                        sink,
                        dedup_map,
                        dedup_hits,
                        manifest_entries,
                        pending_rich_docs,
                    )?;
                }
            }
        } else {
            for (file_idx, data) in candidates {
                if !small_bin_buf.is_empty() && small_bin_buf.len() + data.len() > bin_solid_max {
                    flush_solid_to_sink(
                        small_bin_buf,
                        small_bin_refs,
                        false,
                        false,
                        sink,
                        dedup_map,
                        dedup_hits,
                        manifest_entries,
                        pending_rich_docs,
                    )?;
                }
                let off = small_bin_buf.len() as u32;
                small_bin_buf.extend_from_slice(&data);
                let slot = manifest_entries[file_idx].extents.len();
                manifest_entries[file_idx].extents.push(FileExtent {
                    chunk_id: 0,
                    offset_in_chunk: 0,
                    len: 0,
                    line_count: 0,
                });
                small_bin_refs.push((file_idx, slot, off, data.len() as u32, 0));
            }
        }
        Ok(())
    }

    struct PreparedItem {
        archive_path: String,
        mtime: i64,
        data: Vec<u8>,
        file_hash: [u8; 32],
        is_text: bool,
        is_exec: bool,
        skip_file: bool,
        line_count: u32,
        rich_text: Option<String>,
        /// Precomputed `(start, end, blake3, line_count)` splits when the item bypasses small solid clustering.
        pre_splits: Option<Vec<(usize, usize, [u8; 32], u32)>>,
    }

    let mut item_iter = items.into_iter().peekable();

    while let Some(peeked) = item_iter.peek() {
        // Streaming path for giant single disk files (> 64 MiB): NEVER load the whole file into RAM!
        if matches!(peeked.source, InputDataSource::Disk(_))
            && peeked.size > STREAM_LARGE_FILE_THRESHOLD
        {
            let item = item_iter.next().unwrap();
            let InputDataSource::Disk(disk_path) = item.source else {
                unreachable!();
            };
            let (mut f, file_len, is_text, is_exec, skip_file) = probe_large_disk_file(
                &disk_path,
                &item.archive_path,
                item.incompressible,
                opts.tier,
            )?;
            let mut file_hasher = blake3::Hasher::new();
            let mut extents = Vec::new();
            let mut actual_size: u64 = 0;

            if !is_text && opts.tier == Tier::Extreme && file_len > large_bin_chunk as u64 {
                // Balanced 24–32 MiB solid blocks directly from disk -> zero extra full-file buffer!
                let max_c = 32 * 1024 * 1024u64;
                let n_blocks = file_len.div_ceil(max_c).max(1);
                let step = file_len.div_ceil(n_blocks).clamp(1, max_c) as usize;
                loop {
                    let mut buf = vec![0u8; step];
                    let n = read_exact_or_eof(&mut f, &mut buf)?;
                    if n == 0 {
                        break;
                    }
                    buf.truncate(n);
                    actual_size += n as u64;
                    file_hasher.update_rayon(&buf);
                    let h = hash_blake3(&buf);
                    let chunk_id = if let Some(&existing) = dedup_map.get(&h) {
                        dedup_hits += 1;
                        sink.record_skipped_bytes(n as u64);
                        existing
                    } else {
                        let id = sink.push_block(RawBlock {
                            data: buf,
                            blake3: h,
                            is_text: false,
                            use_bcj_x86: is_exec,
                            skip_compress: skip_file,
                        })?;
                        dedup_map.insert(h, id);
                        id
                    };
                    extents.push(FileExtent {
                        chunk_id,
                        offset_in_chunk: 0,
                        len: n as u32,
                        line_count: 0,
                    });
                }
            } else {
                // Rolling-buffer FastCDC streaming (keeps <= 64 MiB read buffer for any file size!)
                let split_target = if is_text {
                    target_text_chunk
                } else {
                    large_bin_chunk
                };
                let read_window = (split_target * 4).clamp(16 * 1024 * 1024, 64 * 1024 * 1024);
                let mut carry: Vec<u8> = Vec::with_capacity(read_window);
                let mut hit_eof = false;
                loop {
                    if !hit_eof && carry.len() < read_window {
                        let old_len = carry.len();
                        let want = read_window - old_len;
                        carry.resize(old_len + want, 0);
                        let n = read_exact_or_eof(&mut f, &mut carry[old_len..])?;
                        carry.truncate(old_len + n);
                        if n > 0 {
                            actual_size += n as u64;
                            file_hasher.update_rayon(&carry[old_len..old_len + n]);
                        }
                        if n < want {
                            hit_eof = true;
                        }
                    }
                    if carry.is_empty() {
                        break;
                    }
                    let splits = fastcdc_split(&carry, split_target, is_text);
                    let emit_count = if hit_eof || splits.len() <= 1 {
                        splits.len()
                    } else {
                        splits.len() - 1
                    };
                    let mut consumed = 0usize;
                    for &(s, e) in &splits[..emit_count] {
                        let slice = &carry[s..e];
                        let h = hash_blake3(slice);
                        let lc = if is_text {
                            slice.iter().filter(|&&b| b == b'\n').count() as u32
                        } else {
                            0
                        };
                        let chunk_id = if let Some(&existing) = dedup_map.get(&h) {
                            dedup_hits += 1;
                            if is_text {
                                sink.mark_existing_text(existing, slice);
                            }
                            sink.record_skipped_bytes(slice.len() as u64);
                            existing
                        } else {
                            let id = sink.push_block(RawBlock {
                                data: slice.to_vec(),
                                blake3: h,
                                is_text,
                                use_bcj_x86: is_exec,
                                skip_compress: skip_file,
                            })?;
                            dedup_map.insert(h, id);
                            id
                        };
                        extents.push(FileExtent {
                            chunk_id,
                            offset_in_chunk: 0,
                            len: (e - s) as u32,
                            line_count: lc,
                        });
                        consumed = e;
                    }
                    if consumed == carry.len() {
                        carry.clear();
                    } else if consumed > 0 {
                        carry.drain(..consumed);
                    }
                    if hit_eof && carry.is_empty() {
                        break;
                    }
                }
            }

            let file_hash = *file_hasher.finalize().as_bytes();
            total_raw_bytes += actual_size;
            let file_idx = manifest_entries.len();
            manifest_entries.push(FileEntry {
                path: item.archive_path,
                size: actual_size,
                mtime: item.mtime,
                mode: 0o644,
                is_text,
                file_blake3: file_hash,
                extents,
            });
            if actual_size > 0 {
                file_dedup_map.entry(file_hash).or_insert(file_idx);
            }
            continue;
        }

        // Bounded parallel ingestion batch for normal files (<= 64 MiB each, batch <= 128 MiB)
        let mut batch = Vec::new();
        let mut batch_bytes = 0u64;
        while let Some(next) = item_iter.peek() {
            if matches!(next.source, InputDataSource::Disk(_))
                && next.size > STREAM_LARGE_FILE_THRESHOLD
            {
                break;
            }
            if !batch.is_empty() && batch_bytes + next.size > INGEST_BATCH_BYTES {
                break;
            }
            batch_bytes += next.size;
            batch.push(item_iter.next().unwrap());
        }

        // Stage 1 (Parallel): Read files, BLAKE3 hash, classify text/PE/incompressible,
        // extract Office/PDF text for indexing, and FastCDC-split across all CPU cores!
        let prepared_batch: Vec<PreparedItem> = batch
            .into_par_iter()
            .map(|item| -> Result<PreparedItem, MizarError> {
                let data = match item.source {
                    InputDataSource::Disk(ref p) => fs::read(p)?,
                    InputDataSource::Memory(v) => v,
                };
                let file_hash = hash_blake3(&data);
                let is_text = !item.incompressible && is_likely_text(&data);
                let is_exec = !is_text
                    && !item.incompressible
                    && is_native_executable(&item.archive_path, &data);
                let skip_file = !is_text
                    && !is_exec
                    && is_file_effectively_incompressible(&item.archive_path, &data, opts.tier);

                let rich_text = if opts.build_index
                    && !is_text
                    && !data.is_empty()
                    && (data.len() as u64) <= MAX_RICH_DOC_BYTES
                    && is_rich_document(&item.archive_path)
                {
                    extract_document_text(&item.archive_path, &data)
                } else {
                    None
                };

                let goes_small_text = is_text && data.len() < text_small_threshold;
                let goes_small_exec =
                    !goes_small_text && is_exec && data.len() < exec_small_threshold;
                let goes_small_bin = !goes_small_text
                    && !goes_small_exec
                    && !is_text
                    && !is_exec
                    && !skip_file
                    && data.len() <= bin_small_threshold;

                let line_count = if goes_small_text {
                    data.iter().filter(|&&b| b == b'\n').count() as u32
                } else {
                    0
                };

                let pre_splits =
                    if !data.is_empty() && !goes_small_text && !goes_small_exec && !goes_small_bin {
                        let splits = if !is_text
                            && opts.tier == Tier::Extreme
                            && data.len() > large_bin_chunk
                        {
                            let max_c = 32 * 1024 * 1024usize;
                            let n_blocks = data.len().div_ceil(max_c);
                            let step = data.len().div_ceil(n_blocks);
                            let mut out = Vec::with_capacity(n_blocks);
                            let mut pos = 0usize;
                            while pos < data.len() {
                                let end = (pos + step).min(data.len());
                                out.push((pos, end));
                                pos = end;
                            }
                            out
                        } else {
                            let split_target = if is_text {
                                target_text_chunk
                            } else {
                                large_bin_chunk
                            };
                            fastcdc_split(&data, split_target, is_text)
                        };
                        let single_full =
                            splits.len() == 1 && splits[0].0 == 0 && splits[0].1 == data.len();
                        let out_splits: Vec<(usize, usize, [u8; 32], u32)> = if splits.len() >= 4 {
                            splits
                                .into_par_iter()
                                .map(|(s, e)| {
                                    let slice = &data[s..e];
                                    let h = hash_blake3(slice);
                                    let lc = if is_text {
                                        slice.iter().filter(|&&b| b == b'\n').count() as u32
                                    } else {
                                        0
                                    };
                                    (s, e, h, lc)
                                })
                                .collect()
                        } else {
                            splits
                                .into_iter()
                                .map(|(s, e)| {
                                    let slice = &data[s..e];
                                    let h = if single_full {
                                        file_hash
                                    } else {
                                        hash_blake3(slice)
                                    };
                                    let lc = if is_text {
                                        slice.iter().filter(|&&b| b == b'\n').count() as u32
                                    } else {
                                        0
                                    };
                                    (s, e, h, lc)
                                })
                                .collect()
                        };
                        Some(out_splits)
                    } else {
                        None
                    };

                Ok(PreparedItem {
                    archive_path: item.archive_path,
                    mtime: item.mtime,
                    data,
                    file_hash,
                    is_text,
                    is_exec,
                    skip_file,
                    line_count,
                    rich_text,
                    pre_splits,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;

        for prep in prepared_batch {
            let PreparedItem {
                archive_path,
                mtime,
                data,
                file_hash,
                is_text,
                is_exec,
                skip_file,
                line_count,
                rich_text,
                pre_splits,
            } = prep;

            let size = data.len() as u64;
            total_raw_bytes += size;

            let file_idx = manifest_entries.len();
            manifest_entries.push(FileEntry {
                path: archive_path,
                size,
                mtime,
                mode: 0o644,
                is_text,
                file_blake3: file_hash,
                extents: Vec::new(),
            });

            if data.is_empty() {
                continue;
            }

            // Exact whole-file deduplication (works even across files packed into solid blocks!)
            if let Some(&orig_idx) = file_dedup_map.get(&file_hash) {
                if manifest_entries[orig_idx].size == size {
                    dedup_hits += 1;
                    sink.record_skipped_bytes(size);
                    deferred_file_clones.push((file_idx, orig_idx));
                    continue;
                }
            }
            file_dedup_map.insert(file_hash, file_idx);

            if is_text && data.len() < text_small_threshold {
                if !small_text_buf.is_empty()
                    && small_text_buf.len() + data.len() > target_text_chunk
                {
                    flush_solid_to_sink(
                        &mut small_text_buf,
                        &mut small_text_refs,
                        true,
                        false,
                        &mut sink,
                        &mut dedup_map,
                        &mut dedup_hits,
                        &mut manifest_entries,
                        &mut pending_rich_docs,
                    )?;
                }
                let off = small_text_buf.len() as u32;
                small_text_buf.extend_from_slice(&data);
                let slot = manifest_entries[file_idx].extents.len();
                manifest_entries[file_idx].extents.push(FileExtent {
                    chunk_id: 0,
                    offset_in_chunk: 0,
                    len: 0,
                    line_count: 0,
                });
                small_text_refs.push((file_idx, slot, off, data.len() as u32, line_count));
            } else if is_exec && data.len() < exec_small_threshold {
                if !small_exec_buf.is_empty()
                    && (small_exec_buf.len() + data.len() > exec_solid_max
                        || small_exec_buf.len() >= exec_flush_target)
                {
                    flush_solid_to_sink(
                        &mut small_exec_buf,
                        &mut small_exec_refs,
                        false,
                        true,
                        &mut sink,
                        &mut dedup_map,
                        &mut dedup_hits,
                        &mut manifest_entries,
                        &mut pending_rich_docs,
                    )?;
                }
                let off = small_exec_buf.len() as u32;
                small_exec_buf.extend_from_slice(&data);
                let slot = manifest_entries[file_idx].extents.len();
                manifest_entries[file_idx].extents.push(FileExtent {
                    chunk_id: 0,
                    offset_in_chunk: 0,
                    len: 0,
                    line_count: 0,
                });
                small_exec_refs.push((file_idx, slot, off, data.len() as u32, 0));
            } else if !is_text && !is_exec && !skip_file && data.len() <= bin_small_threshold {
                if let Some(txt) = rich_text {
                    pending_rich_docs.insert(file_idx, txt);
                }
                if opts.tier == Tier::Extreme {
                    extreme_bin_bytes = extreme_bin_bytes.saturating_add(data.len());
                    extreme_bin_candidates.push((file_idx, data));
                    if extreme_bin_bytes >= EXTREME_DEDUP_WINDOW_BYTES {
                        flush_extreme_bin_window(
                            &mut extreme_bin_candidates,
                            &mut extreme_bin_bytes,
                            &mut shared_ext_map,
                            bin_solid_max,
                            &mut small_bin_buf,
                            &mut small_bin_refs,
                            &mut sink,
                            &mut dedup_map,
                            &mut dedup_hits,
                            &mut manifest_entries,
                            &mut pending_rich_docs,
                        )?;
                    }
                } else {
                    if !small_bin_buf.is_empty() && small_bin_buf.len() + data.len() > bin_solid_max
                    {
                        flush_solid_to_sink(
                            &mut small_bin_buf,
                            &mut small_bin_refs,
                            false,
                            false,
                            &mut sink,
                            &mut dedup_map,
                            &mut dedup_hits,
                            &mut manifest_entries,
                            &mut pending_rich_docs,
                        )?;
                    }
                    let off = small_bin_buf.len() as u32;
                    small_bin_buf.extend_from_slice(&data);
                    let slot = manifest_entries[file_idx].extents.len();
                    manifest_entries[file_idx].extents.push(FileExtent {
                        chunk_id: 0,
                        offset_in_chunk: 0,
                        len: 0,
                        line_count: 0,
                    });
                    small_bin_refs.push((file_idx, slot, off, data.len() as u32, 0));
                }
            } else if let Some(splits) = pre_splits {
                let single_full =
                    splits.len() == 1 && splits[0].0 == 0 && splits[0].1 == data.len();
                let first_cid = if single_full {
                    let (s, e, h, lc) = splits[0];
                    let chunk_id = if let Some(&existing) = dedup_map.get(&h) {
                        dedup_hits += 1;
                        if is_text {
                            sink.mark_existing_text(existing, &data);
                        }
                        sink.record_skipped_bytes(data.len() as u64);
                        existing
                    } else {
                        let id = sink.push_block(RawBlock {
                            data,
                            blake3: h,
                            is_text,
                            use_bcj_x86: is_exec,
                            skip_compress: skip_file,
                        })?;
                        dedup_map.insert(h, id);
                        id
                    };
                    manifest_entries[file_idx].extents.push(FileExtent {
                        chunk_id,
                        offset_in_chunk: 0,
                        len: (e - s) as u32,
                        line_count: lc,
                    });
                    Some(chunk_id)
                } else {
                    let mut first = None;
                    for (s, e, h, lc) in splits {
                        let slice = &data[s..e];
                        let chunk_id = if let Some(&existing) = dedup_map.get(&h) {
                            dedup_hits += 1;
                            if is_text {
                                sink.mark_existing_text(existing, slice);
                            }
                            sink.record_skipped_bytes(slice.len() as u64);
                            existing
                        } else {
                            let id = sink.push_block(RawBlock {
                                data: slice.to_vec(),
                                blake3: h,
                                is_text,
                                use_bcj_x86: is_exec,
                                skip_compress: skip_file,
                            })?;
                            dedup_map.insert(h, id);
                            id
                        };
                        if first.is_none() {
                            first = Some(chunk_id);
                        }
                        manifest_entries[file_idx].extents.push(FileExtent {
                            chunk_id,
                            offset_in_chunk: 0,
                            len: (e - s) as u32,
                            line_count: lc,
                        });
                    }
                    first
                };
                if let (Some(cid), Some(txt)) = (first_cid, rich_text) {
                    sink.index_extra_text(cid, &txt);
                }
            }
        }
    }

    // Flush remaining Extreme dedup window, remaining solid buffers, and final compression wave to disk!
    flush_extreme_bin_window(
        &mut extreme_bin_candidates,
        &mut extreme_bin_bytes,
        &mut shared_ext_map,
        bin_solid_max,
        &mut small_bin_buf,
        &mut small_bin_refs,
        &mut sink,
        &mut dedup_map,
        &mut dedup_hits,
        &mut manifest_entries,
        &mut pending_rich_docs,
    )?;
    flush_solid_to_sink(
        &mut small_text_buf,
        &mut small_text_refs,
        true,
        false,
        &mut sink,
        &mut dedup_map,
        &mut dedup_hits,
        &mut manifest_entries,
        &mut pending_rich_docs,
    )?;
    flush_solid_to_sink(
        &mut small_exec_buf,
        &mut small_exec_refs,
        false,
        true,
        &mut sink,
        &mut dedup_map,
        &mut dedup_hits,
        &mut manifest_entries,
        &mut pending_rich_docs,
    )?;
    flush_solid_to_sink(
        &mut small_bin_buf,
        &mut small_bin_refs,
        false,
        false,
        &mut sink,
        &mut dedup_map,
        &mut dedup_hits,
        &mut manifest_entries,
        &mut pending_rich_docs,
    )?;
    sink.flush_wave()?;

    // Resolve exact whole-file duplicates after all solid buffers have flushed
    for (dup_idx, orig_idx) in deferred_file_clones {
        let exts = manifest_entries[orig_idx].extents.clone();
        manifest_entries[dup_idx].extents = exts;
    }

    // Sort manifest entries canonically by path for clean `ls` output
    manifest_entries.sort_by(|a, b| a.path.cmp(&b.path));

    let indexed_chunk_count = sink.indexed_cids.len();
    let actually_write_index = opts.build_index && indexed_chunk_count >= 2;
    let effective_num_buckets = if actually_write_index {
        ((indexed_chunk_count / 16) as u32).clamp(1, max_index_buckets)
    } else {
        0
    };
    let built_buckets = match sink.index_builder.take() {
        Some(builder) if actually_write_index => {
            builder.finish_repartitioned(effective_num_buckets)
        }
        _ => Vec::new(),
    };

    Ok(StreamedCompartment {
        manifest_entries,
        chunk_entries: sink.chunk_entries,
        built_buckets,
        effective_num_buckets,
        actually_write_index,
        dedup_hits,
        total_raw_bytes,
    })
}

fn pack_items_with_progress(
    items: Vec<InputFileItem>,
    output: &Path,
    opts: &PackOptions,
    progress: Option<ProgressCallback<'_>>,
) -> Result<PackStats, MizarError> {
    if opts.encryption.is_multi_scope() {
        return pack_multi_scope_items_with_progress(items, output, opts, progress);
    }

    let start_time = Instant::now();
    let emitter = ProgressThrottle::new(progress);
    let planned_total_bytes: u64 = items.iter().map(|i| i.size).sum();

    let final_output = opts.tier.resolve_output_path(output);
    if let Some(parent) = final_output.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let salt = generate_salt();
    let (kdf_params, master_keys) = if opts.encryption.is_encrypted() {
        let pw = opts
            .password
            .as_ref()
            .ok_or(MizarError::PasswordRequired)?;
        if pw.is_empty() {
            return Err(MizarError::EmptyPassword);
        }
        emitter.emit(
            true,
            "派生加密密钥",
            0.02,
            0,
            0,
            "正在执行 Argon2id 抗暴力密钥派生...",
        );
        let kp = opts.kdf_preset.params();
        let keys = MasterKeys::derive(pw.as_bytes(), salt, kp)?;
        (kp, Some(keys))
    } else {
        (
            KdfParams {
                mem_kib: 0,
                iters: 0,
                parallel: 0,
            },
            None,
        )
    };

    emitter.emit(
        true,
        "多核流式压缩",
        0.04,
        0,
        planned_total_bytes.max(1),
        format!("共发现 {} 个文件，启动低内存流式管线...", items.len()),
    );

    let replacing_existing = final_output.exists();
    let tmp_path = make_temp_sibling(&final_output);
    let done_bytes = AtomicU64::new(0);
    let done_chunks = AtomicU64::new(0);

    let write_res = (|| -> Result<(u64, usize, usize, usize, u64, bool), MizarError> {
        let raw_file = File::create(&tmp_path)?;
        let mut file = BufWriter::with_capacity(4 * 1024 * 1024, raw_file);

        // Reserve fixed FileHeader slot at offset 0 (backfilled once index flags are finalized)
        file.write_all(&[0u8; HEADER_SIZE])?;
        let mut cursor: u64 = HEADER_SIZE as u64;

        let streamed = stream_encode_compartment_to_writer(
            items,
            opts,
            master_keys.as_ref(),
            &mut file,
            &mut cursor,
            &emitter,
            progress.is_some(),
            &done_bytes,
            &done_chunks,
            planned_total_bytes,
        )?;

        let file_count = streamed.manifest_entries.len();
        let unique_chunks = streamed.chunk_entries.len();
        let dedup_hits = streamed.dedup_hits;
        let total_raw_bytes = streamed.total_raw_bytes;
        let actually_write_index = streamed.actually_write_index;

        emitter.emit(
            true,
            "写入索引与校验尾",
            0.95,
            total_raw_bytes,
            total_raw_bytes.max(1),
            "正在写入块表、清单与加密校验尾...",
        );

        let meta_keys = if opts.encryption.encrypts_metadata() {
            master_keys.as_ref()
        } else {
            None
        };
        let index_keys = if opts.encryption.is_encrypted() {
            master_keys.as_ref()
        } else {
            None
        };

        // Write Chunk Table Section
        let ct_raw = encode_chunk_table(&streamed.chunk_entries);
        let (ct_offset, ct_bytes) =
            write_section(&mut file, &mut cursor, SectionType::ChunkTable, 0, &ct_raw, meta_keys)?;

        // Write Manifest Section
        let manifest = Manifest {
            entries: streamed.manifest_entries,
        };
        let mf_raw = manifest.encode();
        let (mf_offset, mf_bytes) =
            write_section(&mut file, &mut cursor, SectionType::Manifest, 0, &mf_raw, meta_keys)?;

        // Write Search Index Buckets + Index Directory Section (encode & compress buckets in parallel!)
        let (idx_dir_offset, idx_dir_bytes) = if actually_write_index {
            let encoded_buckets: Vec<(u32, Vec<u8>)> = streamed
                .built_buckets
                .into_par_iter()
                .map(|(bid, bucket)| -> Result<(u32, Vec<u8>), MizarError> {
                    let b_raw = bucket.encode()?;
                    let sec =
                        encode_section_bytes(SectionType::IndexBucket, bid, &b_raw, index_keys)?;
                    Ok((bid, sec))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let mut bucket_refs = Vec::with_capacity(encoded_buckets.len());
            for (bid, b_bytes) in encoded_buckets {
                let b_off = cursor;
                file.write_all(&b_bytes)?;
                cursor += b_bytes.len() as u64;
                bucket_refs.push(IndexBucketRef {
                    bucket_id: bid,
                    offset: b_off,
                    len: b_bytes.len() as u64,
                });
            }
            let idx_dir = IndexDirectory {
                num_buckets: streamed.effective_num_buckets,
                total_chunks: unique_chunks as u32,
                buckets: bucket_refs,
            };
            let dir_raw = idx_dir.encode();
            write_section(&mut file, &mut cursor, SectionType::IndexDir, 0, &dir_raw, index_keys)?
        } else {
            (0u64, Vec::new())
        };

        // Finalize & backfill FileHeader at offset 0 now that `FLAG_HAS_SEARCH_INDEX` is known
        let created_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let flags = if actually_write_index {
            FLAG_HAS_SEARCH_INDEX
        } else {
            0
        };
        let mut header = FileHeader {
            version_major: FORMAT_VERSION_MAJOR,
            version_minor: FORMAT_VERSION_MINOR,
            tier: opts.tier,
            encryption_mode: opts.encryption,
            flags,
            kdf_mem_kib: kdf_params.mem_kib,
            kdf_iters: kdf_params.iters,
            kdf_parallel: kdf_params.parallel,
            salt,
            created_at,
            key_verifier: [0u8; 32],
        };
        if let Some(ref keys) = master_keys {
            header.key_verifier = keys.key_verifier_for_header(&header.encode_prefix());
        }
        let header_bytes = header.encode();
        file.flush()?;
        file.seek(SeekFrom::Start(0))?;
        file.write_all(&header_bytes)?;
        file.flush()?;
        file.seek(SeekFrom::Start(cursor))?;

        // Compute snapshot root integrity hash (keyed BLAKE3 MAC when encrypted, unkeyed BLAKE3 otherwise)
        let root_hash = if let Some(ref keys) = master_keys {
            keys.compute_root_mac(&header_bytes, &ct_bytes, &mf_bytes, &idx_dir_bytes, 0)
        } else {
            compute_root_hash(&header_bytes, &ct_bytes, &mf_bytes, &idx_dir_bytes, 0)
        };

        let footer = SnapshotFooter {
            chunk_table_offset: ct_offset,
            chunk_table_len: ct_bytes.len() as u64,
            manifest_offset: mf_offset,
            manifest_len: mf_bytes.len() as u64,
            index_dir_offset: idx_dir_offset,
            index_dir_len: idx_dir_bytes.len() as u64,
            prev_footer_offset: 0,
            root_hash,
        };
        file.write_all(&footer.encode())?;
        cursor += FOOTER_SIZE as u64;
        let raw_file = file.into_inner().map_err(|e| e.into_error())?;
        if replacing_existing {
            raw_file.sync_all()?;
        }
        Ok((
            cursor,
            file_count,
            unique_chunks,
            dedup_hits,
            total_raw_bytes,
            actually_write_index,
        ))
    })();

    let (archive_bytes, file_count, unique_chunks, dedup_hits, total_raw_bytes, actually_write_index) =
        match write_res {
            Ok(v) => {
                if replacing_existing {
                    atomic_replace_file(&tmp_path, &final_output)?;
                } else {
                    atomic_rename_new_file(&tmp_path, &final_output)?;
                }
                emitter.emit(true, "压缩完成", 1.0, v.4, v.4, "完成");
                v
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(e);
            }
        };

    Ok(PackStats {
        output_path: final_output,
        tier: opts.tier,
        encryption: opts.encryption,
        file_count,
        unique_chunks,
        deduplicated_refs: dedup_hits,
        raw_bytes: total_raw_bytes,
        archive_bytes,
        has_index: actually_write_index,
        elapsed_ms: start_time.elapsed().as_millis(),
    })
}

pub(crate) fn normalize_scope_rule(rule: &str) -> String {
    let cleaned = rule.trim().replace('\\', "/");
    let trimmed = cleaned.trim_matches('/');
    if trimmed == "*" || trimmed.is_empty() {
        "*".to_string()
    } else {
        trimmed.to_string()
    }
}

pub(crate) fn scope_rule_matches(rule: &str, archive_path: &str) -> bool {
    if rule == "*" {
        return true;
    }
    if archive_path == rule {
        return true;
    }
    archive_path
        .strip_prefix(rule)
        .map(|rest| rest.starts_with('/'))
        .unwrap_or(false)
}

fn pack_multi_scope_items_with_progress(
    items: Vec<InputFileItem>,
    output: &Path,
    opts: &PackOptions,
    progress: Option<ProgressCallback<'_>>,
) -> Result<PackStats, MizarError> {
    let start_time = Instant::now();
    let emitter = ProgressThrottle::new(progress);
    let planned_total_bytes: u64 = items.iter().map(|i| i.size).sum();

    let master_pw = opts.password.as_ref().ok_or(MizarError::PasswordRequired)?;
    if master_pw.is_empty() {
        return Err(MizarError::EmptyPassword);
    }
    if opts.scope_keys.is_empty() {
        return Err(MizarError::InvalidInput(
            "多密码分权限模式至少需要添加 1 把分域钥匙".into(),
        ));
    }
    if opts.scope_keys.len() > 63 {
        return Err(MizarError::InvalidInput(
            "单份压缩包最多支持 63 把分域钥匙（含管理员主密码共 64 把）".into(),
        ));
    }

    let mut seen_passwords: BTreeSet<&str> = BTreeSet::new();
    seen_passwords.insert(master_pw.as_str());
    let mut normalized_specs: Vec<(String, &str, Vec<String>)> =
        Vec::with_capacity(opts.scope_keys.len());
    for (idx, sk) in opts.scope_keys.iter().enumerate() {
        if sk.password.is_empty() {
            return Err(MizarError::EmptyPassword);
        }
        if !seen_passwords.insert(sk.password.as_str()) {
            return Err(MizarError::InvalidInput(
                "主密码与各分域钥匙的密码不能重复，请为每个权限组设置独立密码".into(),
            ));
        }
        let label = if sk.label.trim().is_empty() {
            format!("分域钥匙 #{}", idx + 1)
        } else {
            sk.label.trim().to_string()
        };
        let scopes: Vec<String> = sk
            .scopes
            .iter()
            .map(|s| normalize_scope_rule(s))
            .filter(|s| !s.is_empty())
            .collect();
        normalized_specs.push((label, sk.password.as_str(), scopes));
    }

    let final_output = opts.tier.resolve_output_path(output);
    if let Some(parent) = final_output.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let salt = generate_salt();
    let kdf_params = opts.kdf_preset.params();

    // Partition files by exact bitmask of authorized keys so:
    // (1) Shared folders (e.g. `公共/`) are stored ONCE with zero duplication!
    // (2) Distinct permission domains NEVER share solid chunks, dedup tables, or search indexes!
    let mut groups: BTreeMap<u64, Vec<InputFileItem>> = BTreeMap::new();
    let total_files = items.len();
    for item in items {
        let mut mask: u64 = 1u64; // bit 0 = Master key always unlocks every file
        for (k, (_, _, scopes)) in normalized_specs.iter().enumerate() {
            if scopes
                .iter()
                .any(|rule| scope_rule_matches(rule, &item.archive_path))
            {
                mask |= 1u64 << (k + 1);
            }
        }
        groups.entry(mask).or_default().push(item);
    }

    let compartment_groups: Vec<(u64, Vec<InputFileItem>)> = groups.into_iter().collect();

    emitter.emit(
        true,
        "派生多权限密钥",
        0.04,
        0,
        0,
        format!(
            "正在为 {} 把钥匙执行 Argon2id 抗暴力密钥派生...",
            1 + normalized_specs.len()
        ),
    );
    let mut all_passwords: Vec<&str> = Vec::with_capacity(1 + normalized_specs.len());
    all_passwords.push(master_pw.as_str());
    for (_, pw, _) in &normalized_specs {
        all_passwords.push(*pw);
    }
    let slot_wrap_keys: Vec<SlotWrapKey> = all_passwords
        .par_iter()
        .map(|pw| SlotWrapKey::derive(pw.as_bytes(), salt, kdf_params))
        .collect::<Result<Vec<_>, _>>()?;

    struct PendingMultiGrant {
        domain_id: u32,
        mask: u64,
        domain_key: [u8; 32],
        dkeys: MasterKeys,
        ct_off: u64,
        ct_bytes: Vec<u8>,
        mf_off: u64,
        mf_bytes: Vec<u8>,
        idx_off: u64,
        idx_bytes: Vec<u8>,
    }

    let replacing_existing = final_output.exists();
    let tmp_path = make_temp_sibling(&final_output);
    let done_bytes = AtomicU64::new(0);
    let done_chunks = AtomicU64::new(0);

    let write_res = (|| -> Result<(u64, u64, usize, usize, bool), MizarError> {
        let raw_file = File::create(&tmp_path)?;
        let mut file = BufWriter::with_capacity(4 * 1024 * 1024, raw_file);
        // Reserve fixed FileHeader slot at offset 0 (backfilled once `any_index_written` is known)
        file.write_all(&[0u8; HEADER_SIZE])?;
        let mut cursor: u64 = HEADER_SIZE as u64;

        let mut pending_grants: Vec<PendingMultiGrant> =
            Vec::with_capacity(compartment_groups.len());
        let mut total_raw_bytes: u64 = 0;
        let mut total_unique_chunks: usize = 0;
        let mut total_dedup_hits: usize = 0;
        let mut any_index_written = false;

        // Stream EVERY compartment directly to disk one by one -> zero cross-compartment chunk RAM!
        for (idx, (mask, comp_items)) in compartment_groups.into_iter().enumerate() {
            let domain_id = idx as u32;
            let domain_key = generate_random_key();
            let dkeys = MasterKeys::from_raw_key(&domain_key, salt);

            let streamed = stream_encode_compartment_to_writer(
                comp_items,
                opts,
                Some(&dkeys),
                &mut file,
                &mut cursor,
                &emitter,
                progress.is_some(),
                &done_bytes,
                &done_chunks,
                planned_total_bytes,
            )?;

            total_raw_bytes += streamed.total_raw_bytes;
            total_unique_chunks += streamed.chunk_entries.len();
            total_dedup_hits += streamed.dedup_hits;
            if streamed.actually_write_index {
                any_index_written = true;
            }

            let ct_raw = encode_chunk_table(&streamed.chunk_entries);
            let (ct_off, ct_bytes) = write_section(
                &mut file,
                &mut cursor,
                SectionType::ChunkTable,
                domain_id,
                &ct_raw,
                Some(&dkeys),
            )?;

            let manifest = Manifest {
                entries: streamed.manifest_entries,
            };
            let mf_raw = manifest.encode();
            let (mf_off, mf_bytes) = write_section(
                &mut file,
                &mut cursor,
                SectionType::Manifest,
                domain_id,
                &mf_raw,
                Some(&dkeys),
            )?;

            let (idx_off, idx_bytes) = if streamed.actually_write_index {
                let encoded_buckets: Vec<(u32, Vec<u8>)> = streamed
                    .built_buckets
                    .into_par_iter()
                    .map(|(bid, bucket)| -> Result<(u32, Vec<u8>), MizarError> {
                        let b_raw = bucket.encode()?;
                        let sec = encode_section_bytes(
                            SectionType::IndexBucket,
                            bid,
                            &b_raw,
                            Some(&dkeys),
                        )?;
                        Ok((bid, sec))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let mut bucket_refs = Vec::with_capacity(encoded_buckets.len());
                for (bid, b_bytes) in encoded_buckets {
                    let b_off = cursor;
                    file.write_all(&b_bytes)?;
                    cursor += b_bytes.len() as u64;
                    bucket_refs.push(IndexBucketRef {
                        bucket_id: bid,
                        offset: b_off,
                        len: b_bytes.len() as u64,
                    });
                }
                let idx_dir = IndexDirectory {
                    num_buckets: streamed.effective_num_buckets,
                    total_chunks: streamed.chunk_entries.len() as u32,
                    buckets: bucket_refs,
                };
                let dir_raw = idx_dir.encode();
                write_section(
                    &mut file,
                    &mut cursor,
                    SectionType::IndexDir,
                    domain_id,
                    &dir_raw,
                    Some(&dkeys),
                )?
            } else {
                (0u64, Vec::new())
            };

            pending_grants.push(PendingMultiGrant {
                domain_id,
                mask,
                domain_key,
                dkeys,
                ct_off,
                ct_bytes,
                mf_off,
                mf_bytes,
                idx_off,
                idx_bytes,
            });
        }

        emitter.emit(
            true,
            "写入加密钥匙环",
            0.95,
            total_raw_bytes,
            total_raw_bytes.max(1),
            format!(
                "正在密封 {} 个隔离权限域与加密钥匙环...",
                pending_grants.len()
            ),
        );

        let created_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let flags = if any_index_written {
            FLAG_HAS_SEARCH_INDEX
        } else {
            0
        };
        let header = FileHeader {
            version_major: FORMAT_VERSION_MAJOR,
            version_minor: 1,
            tier: opts.tier,
            encryption_mode: EncryptionMode::MultiScope,
            flags,
            kdf_mem_kib: kdf_params.mem_kib,
            kdf_iters: kdf_params.iters,
            kdf_parallel: kdf_params.parallel,
            salt,
            created_at,
            key_verifier: [0u8; 32],
        };
        let header_prefix = header.encode_prefix();
        let header_bytes = header.encode();
        file.flush()?;
        file.seek(SeekFrom::Start(0))?;
        file.write_all(&header_bytes)?;
        file.flush()?;
        file.seek(SeekFrom::Start(cursor))?;

        let mut comp_grants: Vec<(u64, CompartmentGrant)> =
            Vec::with_capacity(pending_grants.len());
        for pg in pending_grants {
            let domain_root_mac = pg.dkeys.compute_compartment_mac(
                &header_prefix,
                pg.domain_id,
                &pg.ct_bytes,
                &pg.mf_bytes,
                &pg.idx_bytes,
            );
            comp_grants.push((
                pg.mask,
                CompartmentGrant {
                    domain_id: pg.domain_id,
                    domain_key: pg.domain_key,
                    chunk_table_offset: pg.ct_off,
                    chunk_table_len: pg.ct_bytes.len() as u64,
                    manifest_offset: pg.mf_off,
                    manifest_len: pg.mf_bytes.len() as u64,
                    index_dir_offset: pg.idx_off,
                    index_dir_len: pg.idx_bytes.len() as u64,
                    domain_root_mac,
                },
            ));
        }

        let mut slots = Vec::with_capacity(slot_wrap_keys.len());

        let mut slot_directory = Vec::with_capacity(normalized_specs.len() + 1);
        slot_directory.push(KeySlotSummary {
            slot_id: 0,
            label: "管理员（全部权限）".to_string(),
            is_master: true,
            scopes: vec!["*".to_string()],
        });
        for (k, (label, _, scopes)) in normalized_specs.iter().enumerate() {
            slot_directory.push(KeySlotSummary {
                slot_id: (k + 1) as u16,
                label: label.clone(),
                is_master: false,
                scopes: scopes.clone(),
            });
        }

        let mut master_grant = KeyGrant {
            label: "管理员（全部权限）".to_string(),
            is_master: true,
            scopes: vec!["*".to_string()],
            compartments: comp_grants.iter().map(|(_, cg)| cg.clone()).collect(),
            slot_directory,
        };
        let mut master_plain = Zeroizing::new(master_grant.encode());
        let (m_nonce, m_ct) = slot_wrap_keys[0].wrap_grant(&header_prefix, 0, &master_plain)?;
        master_plain.fill(0);
        master_grant.wipe_keys();
        slots.push(KeySlot {
            slot_id: 0,
            wrap_nonce: m_nonce,
            wrapped_grant: m_ct,
        });

        for (k, (label, _, scopes)) in normalized_specs.iter().enumerate() {
            let bit = 1u64 << (k + 1);
            let slot_id = (k + 1) as u16;
            let allowed: Vec<CompartmentGrant> = comp_grants
                .iter()
                .filter(|(mask, _)| (mask & bit) != 0)
                .map(|(_, cg)| cg.clone())
                .collect();
            let mut grant = KeyGrant {
                label: label.clone(),
                is_master: false,
                scopes: scopes.clone(),
                compartments: allowed,
                slot_directory: Vec::new(),
            };
            let mut grant_plain = Zeroizing::new(grant.encode());
            let (nonce, ct) =
                slot_wrap_keys[k + 1].wrap_grant(&header_prefix, slot_id, &grant_plain)?;
            grant_plain.fill(0);
            grant.wipe_keys();
            slots.push(KeySlot {
                slot_id,
                wrap_nonce: nonce,
                wrapped_grant: ct,
            });
        }

        for (_, cg) in &mut comp_grants {
            cg.domain_key.fill(0);
        }

        let keyring = KeyRing { slots };
        let kr_raw = keyring.encode();
        let (kr_off, kr_bytes) =
            write_section(&mut file, &mut cursor, SectionType::KeyRing, 0, &kr_raw, None)?;

        let root_hash = compute_root_hash(&header_bytes, &[], &kr_bytes, &[], 0);
        let footer = SnapshotFooter {
            chunk_table_offset: 0,
            chunk_table_len: 0,
            manifest_offset: kr_off,
            manifest_len: kr_bytes.len() as u64,
            index_dir_offset: 0,
            index_dir_len: 0,
            prev_footer_offset: 0,
            root_hash,
        };
        file.write_all(&footer.encode())?;
        cursor += FOOTER_SIZE as u64;
        let raw_file = file.into_inner().map_err(|e| e.into_error())?;
        if replacing_existing {
            raw_file.sync_all()?;
        }
        Ok((
            cursor,
            total_raw_bytes,
            total_unique_chunks,
            total_dedup_hits,
            any_index_written,
        ))
    })();

    let (archive_bytes, total_raw_bytes, total_unique_chunks, total_dedup_hits, any_index_written) =
        match write_res {
            Ok(v) => {
                if replacing_existing {
                    atomic_replace_file(&tmp_path, &final_output)?;
                } else {
                    atomic_rename_new_file(&tmp_path, &final_output)?;
                }
                emitter.emit(true, "多权限压缩完成", 1.0, v.1, v.1, "完成");
                v
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(e);
            }
        };

    Ok(PackStats {
        output_path: final_output,
        tier: opts.tier,
        encryption: EncryptionMode::MultiScope,
        file_count: total_files,
        unique_chunks: total_unique_chunks,
        deduplicated_refs: total_dedup_hits,
        raw_bytes: total_raw_bytes,
        archive_bytes,
        has_index: any_index_written,
        elapsed_ms: start_time.elapsed().as_millis(),
    })
}

pub(crate) fn atomic_rename_new_file(src: &Path, dst: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
        extern "system" {
            fn MoveFileExW(
                lp_existing_file_name: *const u16,
                lp_new_file_name: *const u16,
                dw_flags: u32,
            ) -> i32;
        }
        let src_w: Vec<u16> = src.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        let dst_w: Vec<u16> = dst.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        let ok = unsafe {
            MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), MOVEFILE_REPLACE_EXISTING)
        };
        if ok != 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
    #[cfg(not(windows))]
    {
        fs::rename(src, dst)
    }
}

pub(crate) fn atomic_replace_file(src: &Path, dst: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
        const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
        extern "system" {
            fn MoveFileExW(
                lp_existing_file_name: *const u16,
                lp_new_file_name: *const u16,
                dw_flags: u32,
            ) -> i32;
        }
        let src_w: Vec<u16> = src.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        let dst_w: Vec<u16> = dst.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        let ok = unsafe {
            MoveFileExW(
                src_w.as_ptr(),
                dst_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok != 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
    #[cfg(not(windows))]
    {
        fs::rename(src, dst)
    }
}

pub(crate) fn compute_root_hash(
    header: &[u8; HEADER_SIZE],
    ct_section: &[u8],
    mf_section: &[u8],
    idx_dir_section: &[u8],
    prev_footer_offset: u64,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"mizar-v1-root");
    hasher.update(header);
    hasher.update(blake3::hash(ct_section).as_bytes());
    hasher.update(blake3::hash(mf_section).as_bytes());
    hasher.update(blake3::hash(idx_dir_section).as_bytes());
    hasher.update(&prev_footer_offset.to_le_bytes());
    *hasher.finalize().as_bytes()
}

pub(crate) fn encode_section_bytes(
    section_type: SectionType,
    section_index: u32,
    raw: &[u8],
    meta_keys: Option<&MasterKeys>,
) -> Result<Vec<u8>, MizarError> {
    let (codec, comp) = compress_section_block(raw)?;
    let raw_len = u32::try_from(raw.len()).map_err(|_| {
        MizarError::Format(FormatError::Malformed("section raw length exceeds u32".into()))
    })?;
    let (encrypted, nonce, payload) = if let Some(keys) = meta_keys {
        let (n, ct) = keys.encrypt_section(section_type, section_index, codec, raw_len, &comp)?;
        (true, n, ct)
    } else {
        (false, [0u8; 24], comp)
    };

    let env = SectionEnvelope {
        section_type,
        codec,
        encrypted,
        section_index,
        raw_len,
        nonce,
    };
    let mut full_bytes = Vec::with_capacity(SECTION_ENVELOPE_SIZE + payload.len());
    full_bytes.extend_from_slice(&env.encode());
    full_bytes.extend_from_slice(&payload);
    Ok(full_bytes)
}

pub(crate) fn write_section<W: Write>(
    file: &mut W,
    cursor: &mut u64,
    section_type: SectionType,
    section_index: u32,
    raw: &[u8],
    meta_keys: Option<&MasterKeys>,
) -> Result<(u64, Vec<u8>), MizarError> {
    let full_bytes = encode_section_bytes(section_type, section_index, raw, meta_keys)?;
    let offset = *cursor;
    file.write_all(&full_bytes)?;
    *cursor += full_bytes.len() as u64;
    Ok((offset, full_bytes))
}

pub(crate) fn decode_section(
    bytes: &[u8],
    expected_type: SectionType,
    expected_index: u32,
    meta_keys: Option<&MasterKeys>,
) -> Result<Vec<u8>, MizarError> {
    if bytes.len() < SECTION_ENVELOPE_SIZE {
        return Err(MizarError::Format(FormatError::Malformed(
            "section shorter than envelope".into(),
        )));
    }
    let env_arr: &[u8; SECTION_ENVELOPE_SIZE] = bytes[..SECTION_ENVELOPE_SIZE].try_into().unwrap();
    let env = SectionEnvelope::decode(env_arr)?;
    if env.section_type != expected_type || env.section_index != expected_index {
        return Err(MizarError::IntegrityFailed(
            "section type or index mismatch".into(),
        ));
    }
    // SECURITY (P0-1): In FullStealth mode (`meta_keys.is_some()`), strictly forbid unencrypted metadata sections
    // so an attacker cannot inject a crafted plaintext manifest/chunk table with `env.encrypted = 0`!
    if meta_keys.is_some() && !env.encrypted {
        return Err(MizarError::IntegrityFailed(
            "unencrypted metadata section is forbidden in FullStealth mode".into(),
        ));
    }
    let payload = &bytes[SECTION_ENVELOPE_SIZE..];
    let comp = if env.encrypted {
        let keys = meta_keys.ok_or(MizarError::PasswordRequired)?;
        keys.decrypt_section(
            env.section_type,
            env.section_index,
            env.codec,
            env.raw_len,
            &env.nonce,
            payload,
        )?
    } else {
        payload.to_vec()
    };
    let raw = decompress_section_block(&comp, env.codec, env.raw_len)?;
    Ok(raw)
}

fn collect_multiple_inputs(inputs: &[PathBuf]) -> Result<Vec<InputFileItem>, MizarError> {
    if inputs.len() == 1 {
        return collect_input_files(&inputs[0], None);
    }
    let mut all = Vec::new();
    let mut seen_paths = BTreeSet::new();
    for inp in inputs {
        let prefix = if inp.is_dir() {
            inp.file_name()
                .and_then(|n| n.to_str())
                .map(|s| s.to_string())
        } else {
            None
        };
        for item in collect_input_files(inp, prefix.as_deref())? {
            if seen_paths.insert(item.archive_path.clone()) {
                all.push(item);
            }
        }
    }
    Ok(all)
}

fn collect_input_files(
    input: &Path,
    dir_prefix: Option<&str>,
) -> Result<Vec<InputFileItem>, MizarError> {
    let mut items = Vec::new();
    if input.is_file() {
        let meta = fs::metadata(input)?;
        let fname = input
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| MizarError::InvalidInput("non-UTF8 file name".into()))?;
        let archive_path = normalize_archive_path(fname).map_err(FormatError::from)?;
        let ext_key = input
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        items.push(InputFileItem {
            source: InputDataSource::Disk(input.to_path_buf()),
            archive_path: archive_path.clone(),
            size: meta.len(),
            mtime: file_mtime_unix(&meta),
            incompressible: is_incompressible_extension(&archive_path),
            ext_key,
        });
        return Ok(items);
    }

    for entry in WalkDir::new(input).follow_links(false) {
        let entry = entry.map_err(|e| MizarError::Io(io::Error::other(e)))?;
        if entry.file_type().is_symlink() || !entry.file_type().is_file() {
            continue;
        }
        let disk_path = entry.path().to_path_buf();
        let rel = disk_path
            .strip_prefix(input)
            .map_err(|_| MizarError::InvalidInput("failed to strip base prefix".into()))?;
        let rel_str = rel
            .to_str()
            .ok_or_else(|| MizarError::InvalidInput("non-UTF8 relative path".into()))?;
        let combined = match dir_prefix {
            Some(p) => format!("{p}/{rel_str}"),
            None => rel_str.to_string(),
        };
        let archive_path = normalize_archive_path(&combined).map_err(FormatError::from)?;
        let meta = entry.metadata().map_err(|e| MizarError::Io(io::Error::other(e)))?;
        let ext_key = disk_path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        items.push(InputFileItem {
            source: InputDataSource::Disk(disk_path),
            archive_path: archive_path.clone(),
            size: meta.len(),
            mtime: file_mtime_unix(&meta),
            incompressible: is_incompressible_extension(&archive_path),
            ext_key,
        });
    }
    Ok(items)
}

fn file_mtime_unix(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn make_temp_sibling(target: &Path) -> PathBuf {
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos();
    let mut s = target.as_os_str().to_os_string();
    s.push(format!(".mizar-{pid}-{nanos}.tmp"));
    PathBuf::from(s)
}

/// Handle to an opened Mizar archive (`.mzf` / `.mzb` / `.mzx`).
/// Sensitive keys are held in memory and automatically zeroized when dropped.
#[derive(Clone)]
pub struct MizarArchive {
    reader: Arc<dyn ArchiveReader>,
    archive_size: u64,
    footer_offset: u64,
    header_raw: [u8; HEADER_SIZE],
    header: FileHeader,
    footer: SnapshotFooter,
    chunks: Vec<ChunkEntry>,
    manifest: Manifest,
    index_dir: Option<IndexDirectory>,
    keys: Option<Arc<MasterKeys>>,
    chunk_domain_map: Option<Vec<(usize, u32)>>,
    domain_keys: Vec<Arc<MasterKeys>>,
    domain_indexes: Vec<(u32, u32, Option<IndexDirectory>)>,
    access_scope: Option<AccessScopeInfo>,
}

impl MizarArchive {
    pub fn open(path: &Path, password: Option<&str>) -> Result<Self, MizarError> {
        let reader: Arc<dyn ArchiveReader> = if volumes::is_split_volume_path(path) {
            Arc::new(volumes::SplitVolumeArchiveReader::open(path)?)
        } else {
            Arc::new(FileArchiveReader::open(path)?)
        };
        Self::open_reader(reader, password)
    }

    /// Opens a remote `.mzf / .mzb / .mzx` archive over HTTP/HTTPS/WebDAV using `Range` requests
    /// without downloading the full archive to disk.
    #[cfg(feature = "remote")]
    pub fn open_url(
        url: &str,
        password: Option<&str>,
        opts: &RemoteOptions,
    ) -> Result<Self, MizarError> {
        let reader: Arc<dyn ArchiveReader> = Arc::new(HttpArchiveReader::open(url, opts)?);
        Self::open_reader(reader, password)
    }

    pub fn open_reader(
        reader: Arc<dyn ArchiveReader>,
        password: Option<&str>,
    ) -> Result<Self, MizarError> {
        let archive_size = reader.len();
        if archive_size < (HEADER_SIZE + FOOTER_SIZE) as u64 {
            return Err(MizarError::Format(FormatError::Malformed(
                "file too small to be a valid Mizar archive".into(),
            )));
        }
        Self::open_reader_at_footer(reader, archive_size - FOOTER_SIZE as u64, password, None)
    }

    fn open_reader_at_footer(
        reader: Arc<dyn ArchiveReader>,
        footer_offset: u64,
        password: Option<&str>,
        pre_derived_keys: Option<Arc<MasterKeys>>,
    ) -> Result<Self, MizarError> {
        let archive_size = reader.len();
        if archive_size < (HEADER_SIZE + FOOTER_SIZE) as u64
            || footer_offset < HEADER_SIZE as u64
            || footer_offset + FOOTER_SIZE as u64 > archive_size
        {
            return Err(MizarError::Format(FormatError::Malformed(
                "invalid archive size or snapshot footer offset".into(),
            )));
        }

        let mut header_buf = [0u8; HEADER_SIZE];
        reader.read_exact_at(0, &mut header_buf)?;
        let header = FileHeader::decode(&header_buf)?;

        let mut footer_buf = [0u8; FOOTER_SIZE];
        reader.read_exact_at(footer_offset, &mut footer_buf)?;
        let footer = SnapshotFooter::decode(&footer_buf)?;

        if header.encryption_mode.is_multi_scope() {
            return Self::open_multi_scope(
                reader,
                archive_size,
                footer_offset,
                header_buf,
                header,
                footer,
                password,
            );
        }

        // Derive & verify password if needed (or reuse pre-derived keys when inspecting history!)
        let keys = if let Some(k) = pre_derived_keys {
            Some(k)
        } else if header.encryption_mode.is_encrypted() {
            if let Some(pw) = password {
                let kp = KdfParams {
                    mem_kib: header.kdf_mem_kib,
                    iters: header.kdf_iters,
                    parallel: header.kdf_parallel,
                };
                let derived = MasterKeys::derive(pw.as_bytes(), header.salt, kp)?;
                derived.verify_header(&header.encode_prefix(), &header.key_verifier)?;
                Some(Arc::new(derived))
            } else if header.encryption_mode.encrypts_metadata() {
                return Err(MizarError::PasswordRequired);
            } else {
                None
            }
        } else {
            None
        };

        // Read metadata sections & verify root integrity (keyed BLAKE3 MAC when unlocked!)
        let ct_bytes = read_slice_checked(
            reader.as_ref(),
            archive_size,
            footer.chunk_table_offset,
            footer.chunk_table_len,
        )?;
        let mf_bytes = read_slice_checked(
            reader.as_ref(),
            archive_size,
            footer.manifest_offset,
            footer.manifest_len,
        )?;
        let idx_dir_bytes = if footer.index_dir_len > 0 {
            read_slice_checked(
                reader.as_ref(),
                archive_size,
                footer.index_dir_offset,
                footer.index_dir_len,
            )?
        } else {
            Vec::new()
        };

        if header.encryption_mode.is_encrypted() {
            if let Some(ref k) = keys {
                let expected_mac = k.compute_root_mac(
                    &header_buf,
                    &ct_bytes,
                    &mf_bytes,
                    &idx_dir_bytes,
                    footer.prev_footer_offset,
                );
                if expected_mac != footer.root_hash {
                    return Err(MizarError::IntegrityFailed(
                        "keyed root MAC mismatch (metadata, header, or footer tampered)".into(),
                    ));
                }
            }
            // Note: In ContentOnly mode opened without a password (directory listing only),
            // header/footer CRC32 + structural bounds are verified now, and the keyed root MAC
            // is strictly enforced as soon as the password is provided.
        } else {
            let expected_root = compute_root_hash(
                &header_buf,
                &ct_bytes,
                &mf_bytes,
                &idx_dir_bytes,
                footer.prev_footer_offset,
            );
            if expected_root != footer.root_hash {
                return Err(MizarError::IntegrityFailed(
                    "root hash mismatch (metadata or footer tampered)".into(),
                ));
            }
        }

        let meta_keys = if header.encryption_mode.encrypts_metadata() {
            keys.as_deref()
        } else {
            None
        };

        let ct_raw = decode_section(&ct_bytes, SectionType::ChunkTable, 0, meta_keys)?;
        let chunks = decode_chunk_table(&ct_raw)?;

        let mf_raw = decode_section(&mf_bytes, SectionType::Manifest, 0, meta_keys)?;
        let manifest = Manifest::decode(&mf_raw)?;

        // SECURITY (P0-2c / P0-3a): Strictly validate every FileExtent against ChunkTable & declared entry.size
        // immediately on open so malformed/crafted archives can never cause out-of-bounds panics, OOM, or
        // Zip-Bomb size-spoofing bypasses anywhere downstream!
        validate_manifest_invariants(&chunks, &manifest)?;

        let index_keys = if header.encryption_mode.is_encrypted() {
            keys.as_deref()
        } else {
            None
        };
        let index_dir = if !idx_dir_bytes.is_empty() {
            if header.encryption_mode.is_encrypted() && keys.is_none() {
                // ContentOnly locked view: filenames are visible without password while the
                // search index remains encrypted until the user unlocks with the password.
                None
            } else {
                let dir_raw =
                    decode_section(&idx_dir_bytes, SectionType::IndexDir, 0, index_keys)?;
                Some(IndexDirectory::decode(&dir_raw)?)
            }
        } else {
            None
        };

        Ok(Self {
            reader,
            archive_size,
            footer_offset,
            header_raw: header_buf,
            header,
            footer,
            chunks,
            manifest,
            index_dir,
            keys,
            chunk_domain_map: None,
            domain_keys: Vec::new(),
            domain_indexes: Vec::new(),
            access_scope: None,
        })
    }

    fn open_multi_scope(
        reader: Arc<dyn ArchiveReader>,
        archive_size: u64,
        footer_offset: u64,
        header_buf: [u8; HEADER_SIZE],
        header: FileHeader,
        footer: SnapshotFooter,
        password: Option<&str>,
    ) -> Result<Self, MizarError> {
        let Some(pw) = password else {
            return Err(MizarError::PasswordRequired);
        };
        if pw.is_empty() {
            return Err(MizarError::Crypto(CryptoError::WrongPassword));
        }

        let kr_bytes = read_slice_checked(
            reader.as_ref(),
            archive_size,
            footer.manifest_offset,
            footer.manifest_len,
        )?;
        let expected_root =
            compute_root_hash(&header_buf, &[], &kr_bytes, &[], footer.prev_footer_offset);
        if expected_root != footer.root_hash {
            return Err(MizarError::IntegrityFailed(
                "multi-scope keyring footer checksum mismatch".into(),
            ));
        }

        let kr_raw = decode_section(&kr_bytes, SectionType::KeyRing, 0, None)?;
        let keyring = KeyRing::decode(&kr_raw)?;

        let kp = KdfParams {
            mem_kib: header.kdf_mem_kib,
            iters: header.kdf_iters,
            parallel: header.kdf_parallel,
        };
        let slot_wrap = SlotWrapKey::derive(pw.as_bytes(), header.salt, kp)?;
        let header_prefix = header.encode_prefix();

        let mut matched_grant: Option<KeyGrant> = None;
        for slot in &keyring.slots {
            if let Ok(plain) = slot_wrap.unwrap_grant(
                &header_prefix,
                slot.slot_id,
                &slot.wrap_nonce,
                &slot.wrapped_grant,
            ) {
                let mut plain_z = Zeroizing::new(plain);
                let grant = KeyGrant::decode(&plain_z)?;
                plain_z.fill(0);
                matched_grant = Some(grant);
                break;
            }
        }
        let grant = matched_grant.ok_or(MizarError::Crypto(CryptoError::WrongPassword))?;
        struct GrantWipeGuard(KeyGrant);
        impl Drop for GrantWipeGuard {
            fn drop(&mut self) {
                self.0.wipe_keys();
            }
        }
        let grant_guard = GrantWipeGuard(grant);
        let grant = &grant_guard.0;

        let mut merged_chunks: Vec<ChunkEntry> = Vec::new();
        let mut merged_entries: Vec<FileEntry> = Vec::new();
        let mut chunk_domain_map: Vec<(usize, u32)> = Vec::new();
        let mut domain_keys: Vec<Arc<MasterKeys>> = Vec::with_capacity(grant.compartments.len());
        let mut domain_indexes: Vec<(u32, u32, Option<IndexDirectory>)> =
            Vec::with_capacity(grant.compartments.len());

        for (domain_idx, cg) in grant.compartments.iter().enumerate() {
            let dkeys = Arc::new(MasterKeys::from_raw_key(&cg.domain_key, header.salt));
            let ct_bytes = read_slice_checked(
                reader.as_ref(),
                archive_size,
                cg.chunk_table_offset,
                cg.chunk_table_len,
            )?;
            let mf_bytes = read_slice_checked(
                reader.as_ref(),
                archive_size,
                cg.manifest_offset,
                cg.manifest_len,
            )?;
            let idx_dir_bytes = if cg.index_dir_len > 0 {
                read_slice_checked(
                    reader.as_ref(),
                    archive_size,
                    cg.index_dir_offset,
                    cg.index_dir_len,
                )?
            } else {
                Vec::new()
            };

            let actual_mac = dkeys.compute_compartment_mac(
                &header_prefix,
                cg.domain_id,
                &ct_bytes,
                &mf_bytes,
                &idx_dir_bytes,
            );
            let mut diff = 0u8;
            for (a, b) in actual_mac.iter().zip(cg.domain_root_mac.iter()) {
                diff |= a ^ b;
            }
            if diff != 0 {
                return Err(MizarError::IntegrityFailed(format!(
                    "compartment #{} keyed MAC mismatch (tampered metadata)",
                    cg.domain_id
                )));
            }

            let ct_raw = decode_section(
                &ct_bytes,
                SectionType::ChunkTable,
                cg.domain_id,
                Some(dkeys.as_ref()),
            )?;
            let local_chunks = decode_chunk_table(&ct_raw)?;

            let mf_raw = decode_section(
                &mf_bytes,
                SectionType::Manifest,
                cg.domain_id,
                Some(dkeys.as_ref()),
            )?;
            let local_manifest = Manifest::decode(&mf_raw)?;
            validate_manifest_invariants(&local_chunks, &local_manifest)?;

            let local_idx_dir = if !idx_dir_bytes.is_empty() {
                let dir_raw = decode_section(
                    &idx_dir_bytes,
                    SectionType::IndexDir,
                    cg.domain_id,
                    Some(dkeys.as_ref()),
                )?;
                Some(IndexDirectory::decode(&dir_raw)?)
            } else {
                None
            };

            let base_cid = merged_chunks.len() as u32;
            let count_cids = local_chunks.len() as u32;
            for (local_cid, c) in local_chunks.into_iter().enumerate() {
                merged_chunks.push(c);
                chunk_domain_map.push((domain_idx, local_cid as u32));
            }
            for mut entry in local_manifest.entries {
                for ext in &mut entry.extents {
                    ext.chunk_id = ext.chunk_id.checked_add(base_cid).ok_or_else(|| {
                        MizarError::IntegrityFailed("merged chunk id overflow".into())
                    })?;
                }
                merged_entries.push(entry);
            }
            domain_keys.push(dkeys);
            domain_indexes.push((base_cid, count_cids, local_idx_dir));
        }

        merged_entries.sort_by(|a, b| a.path.cmp(&b.path));
        let access_scope = AccessScopeInfo {
            label: grant.label.clone(),
            is_master: grant.is_master,
            scopes: grant.scopes.clone(),
            compartment_count: grant.compartments.len(),
        };
        drop(grant_guard);

        Ok(Self {
            reader,
            archive_size,
            footer_offset,
            header_raw: header_buf,
            header,
            footer,
            chunks: merged_chunks,
            manifest: Manifest {
                entries: merged_entries,
            },
            index_dir: None,
            keys: None,
            chunk_domain_map: Some(chunk_domain_map),
            domain_keys,
            domain_indexes,
            access_scope: Some(access_scope),
        })
    }

    /// Lists all historical snapshots from oldest (v1) to newest (vN) by walking `prev_footer_offset`.
    pub fn list_snapshots(&self) -> Result<Vec<SnapshotSummary>, MizarError> {
        let mut chain = Vec::new();
        let mut visited = BTreeSet::new();
        let mut cur_off = self.footer_offset;
        while cur_off > 0 && chain.len() < 10_000 {
            if !visited.insert(cur_off) {
                return Err(MizarError::IntegrityFailed(
                    "cyclic snapshot footer chain detected".into(),
                ));
            }
            let snap = if cur_off == self.footer_offset {
                let raw_bytes: u64 = self.manifest.entries.iter().map(|e| e.size).sum();
                let prev = self.footer.prev_footer_offset;
                chain.push((
                    cur_off,
                    self.manifest.entries.len(),
                    raw_bytes,
                    self.chunks.len(),
                    self.index_dir.is_some(),
                ));
                cur_off = prev;
                continue;
            } else {
                Self::open_reader_at_footer(self.reader.clone(), cur_off, None, self.keys.clone())?
            };
            let raw_bytes: u64 = snap.manifest.entries.iter().map(|e| e.size).sum();
            chain.push((
                cur_off,
                snap.manifest.entries.len(),
                raw_bytes,
                snap.chunks.len(),
                snap.index_dir.is_some(),
            ));
            cur_off = snap.footer.prev_footer_offset;
        }
        chain.reverse();
        Ok(chain
            .into_iter()
            .enumerate()
            .map(|(i, (footer_offset, file_count, raw_bytes, chunk_count, has_index))| {
                SnapshotSummary {
                    version: i + 1,
                    footer_offset,
                    file_count,
                    raw_bytes,
                    chunk_count,
                    has_index,
                }
            })
            .collect())
    }

    /// Opens a specific historical snapshot (`version = 1..=N`, where 1 is oldest and N is latest).
    pub fn open_snapshot(&self, version: usize) -> Result<Self, MizarError> {
        let snaps = self.list_snapshots()?;
        let target = snaps
            .into_iter()
            .find(|s| s.version == version)
            .ok_or_else(|| {
                MizarError::InvalidInput(format!("snapshot version v{version} not found"))
            })?;
        if target.footer_offset == self.footer_offset {
            return Ok(self.clone());
        }
        Self::open_reader_at_footer(
            self.reader.clone(),
            target.footer_offset,
            None,
            self.keys.clone(),
        )
    }

    /// Compares two historical snapshots (`from_version` -> `to_version`) and returns Added / Modified / Removed files.
    pub fn diff_snapshots(
        &self,
        from_version: usize,
        to_version: usize,
    ) -> Result<Vec<DiffEntry>, MizarError> {
        let a = self.open_snapshot(from_version)?;
        let b = self.open_snapshot(to_version)?;
        let map_a: HashMap<&str, &FileEntry> =
            a.files().iter().map(|f| (f.path.as_str(), f)).collect();
        let map_b: HashMap<&str, &FileEntry> =
            b.files().iter().map(|f| (f.path.as_str(), f)).collect();

        let mut diffs = Vec::new();
        for (path, fb) in &map_b {
            match map_a.get(path) {
                None => diffs.push(DiffEntry {
                    kind: DiffKind::Added,
                    path: (*path).to_string(),
                    old_size: None,
                    new_size: Some(fb.size),
                }),
                Some(fa) => {
                    if fa.file_blake3 != fb.file_blake3 || fa.size != fb.size {
                        diffs.push(DiffEntry {
                            kind: DiffKind::Modified,
                            path: (*path).to_string(),
                            old_size: Some(fa.size),
                            new_size: Some(fb.size),
                        });
                    }
                }
            }
        }
        for (path, fa) in &map_a {
            if !map_b.contains_key(path) {
                diffs.push(DiffEntry {
                    kind: DiffKind::Removed,
                    path: (*path).to_string(),
                    old_size: Some(fa.size),
                    new_size: None,
                });
            }
        }
        diffs.sort_by(|x, y| x.path.cmp(&y.path));
        Ok(diffs)
    }

    pub fn header(&self) -> &FileHeader {
        &self.header
    }

    pub fn footer(&self) -> &SnapshotFooter {
        &self.footer
    }

    pub fn files(&self) -> &[FileEntry] {
        &self.manifest.entries
    }

    pub fn chunk_count(&self) -> usize {
        self.chunks.len()
    }

    pub fn archive_size(&self) -> u64 {
        self.archive_size
    }

    /// Returns the active unlocked key-slot info if opened from a `MultiScope` archive.
    pub fn access_scope(&self) -> Option<&AccessScopeInfo> {
        self.access_scope.as_ref()
    }

    /// Returns live network transfer & cache stats if opened via HTTP/WebDAV `Range` direct-read.
    pub fn remote_stats(&self) -> Option<RemoteStats> {
        self.reader.remote_stats()
    }

    /// Returns number of volume files (`1` for a single archive, `>= 2` for split volumes `.001..N`).
    pub fn volume_count(&self) -> usize {
        self.reader.volume_count()
    }

    pub fn is_unlocked_public(&self) -> bool {
        self.is_unlocked()
    }

    /// Reads an exact byte range `[offset .. offset + len]` of file `#file_index`, decoding ONLY the
    /// overlapping chunks (ideal for zero-RAM-bloat streaming inside virtual drives & video players!).
    pub fn read_file_range_by_index(
        &self,
        file_index: usize,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, MizarError> {
        let entry = self
            .manifest
            .entries
            .get(file_index)
            .ok_or_else(|| MizarError::FileNotFound(format!("#{file_index}")))?;
        if !self.is_unlocked() {
            return Err(MizarError::PasswordRequired);
        }
        if len == 0 || offset >= entry.size {
            return Ok(Vec::new());
        }
        let target_len = (len as u64).min(entry.size - offset) as usize;
        let target_end = offset + target_len as u64;
        let mut out = Vec::with_capacity(target_len);
        let mut cache: HashMap<u32, Vec<u8>> = HashMap::new();
        let mut file_cursor = 0u64;

        for ext in &entry.extents {
            let ext_start = file_cursor;
            let ext_end = file_cursor
                .checked_add(ext.len as u64)
                .ok_or_else(|| MizarError::IntegrityFailed("extent offset overflow".into()))?;
            file_cursor = ext_end;

            if ext_end <= offset {
                continue;
            }
            if ext_start >= target_end {
                break;
            }
            let chunk_bytes = if let Some(cached) = cache.get(&ext.chunk_id) {
                cached
            } else {
                let decoded = self.read_and_decode_chunk(ext.chunk_id, None)?;
                cache.insert(ext.chunk_id, decoded);
                cache.get(&ext.chunk_id).unwrap()
            };
            let take_from_file = offset.max(ext_start);
            let take_to_file = target_end.min(ext_end);
            let rel_in_ext = (take_from_file - ext_start) as usize;
            let take_len = (take_to_file - take_from_file) as usize;
            let chunk_start = (ext.offset_in_chunk as usize)
                .checked_add(rel_in_ext)
                .ok_or_else(|| MizarError::IntegrityFailed("extent start overflow".into()))?;
            let chunk_end = chunk_start
                .checked_add(take_len)
                .ok_or_else(|| MizarError::IntegrityFailed("extent end overflow".into()))?;
            let slice = chunk_bytes.get(chunk_start..chunk_end).ok_or_else(|| {
                MizarError::IntegrityFailed(format!(
                    "extent out of bounds in chunk #{}",
                    ext.chunk_id
                ))
            })?;
            out.extend_from_slice(slice);
        }
        Ok(out)
    }

    fn is_unlocked(&self) -> bool {
        !self.header.encryption_mode.is_encrypted()
            || self.keys.is_some()
            || self.access_scope.is_some()
    }

    fn read_raw_chunk(&self, chunk_id: u32) -> Result<Vec<u8>, MizarError> {
        let entry = self
            .chunks
            .get(chunk_id as usize)
            .ok_or_else(|| MizarError::IntegrityFailed(format!("invalid chunk id {chunk_id}")))?;
        read_slice_checked(
            self.reader.as_ref(),
            self.archive_size,
            entry.offset,
            entry.comp_len as u64,
        )
    }

    fn decode_raw_chunk(
        &self,
        chunk_id: u32,
        raw_payload: Vec<u8>,
        on_progress: Option<&(dyn Fn(u64) + Sync)>,
    ) -> Result<Vec<u8>, MizarError> {
        let entry = self
            .chunks
            .get(chunk_id as usize)
            .ok_or_else(|| MizarError::IntegrityFailed(format!("invalid chunk id {chunk_id}")))?;
        let comp = if let Some(ref cdm) = self.chunk_domain_map {
            let &(domain_idx, local_cid) = cdm.get(chunk_id as usize).ok_or_else(|| {
                MizarError::IntegrityFailed(format!("missing domain mapping for chunk #{chunk_id}"))
            })?;
            let dkeys = self.domain_keys.get(domain_idx).ok_or(MizarError::PasswordRequired)?;
            dkeys.decrypt_chunk(
                local_cid,
                entry.codec,
                entry.raw_len,
                &entry.nonce,
                &raw_payload,
            )?
        } else if self.header.encryption_mode.is_encrypted() {
            let keys = self.keys.as_ref().ok_or(MizarError::PasswordRequired)?;
            keys.decrypt_chunk(
                chunk_id,
                entry.codec,
                entry.raw_len,
                &entry.nonce,
                &raw_payload,
            )?
        } else {
            raw_payload
        };
        let plain = decompress_block_with_progress(&comp, entry.codec, entry.raw_len, on_progress)?;
        let actual_hash = hash_blake3(&plain);
        if actual_hash != entry.blake3 {
            return Err(MizarError::IntegrityFailed(format!(
                "chunk #{chunk_id} BLAKE3 hash mismatch (corrupted or tampered)"
            )));
        }
        Ok(plain)
    }

    fn read_and_decode_chunk(
        &self,
        chunk_id: u32,
        on_progress: Option<&(dyn Fn(u64) + Sync)>,
    ) -> Result<Vec<u8>, MizarError> {
        let raw_payload = self.read_raw_chunk(chunk_id)?;
        self.decode_raw_chunk(chunk_id, raw_payload, on_progress)
    }

    /// Instant single-file extraction directly into memory (zero temp files on disk!).
    pub fn read_file(&self, archive_path: &str) -> Result<Vec<u8>, MizarError> {
        let norm = normalize_archive_path(archive_path).map_err(FormatError::from)?;
        let entry = self
            .manifest
            .entries
            .iter()
            .find(|e| e.path == norm)
            .ok_or_else(|| MizarError::FileNotFound(norm))?;

        if !self.is_unlocked() {
            return Err(MizarError::PasswordRequired);
        }

        if entry.extents.len() == 1 {
            let ext = &entry.extents[0];
            if ext.offset_in_chunk == 0 {
                let decoded = self.read_and_decode_chunk(ext.chunk_id, None)?;
                if ext.len as usize == decoded.len()
                    && self
                        .chunks
                        .get(ext.chunk_id as usize)
                        .is_some_and(|c| c.blake3 == entry.file_blake3)
                {
                    // Cryptographically equivalent: `read_and_decode_chunk` already verified
                    // `blake3(&decoded) == chunk_entry.blake3 == entry.file_blake3`!
                    return Ok(decoded);
                }
            }
        }

        let mut out = Vec::with_capacity(entry.size.min(64 * 1024 * 1024) as usize);
        let mut cache: HashMap<u32, Vec<u8>> = HashMap::new();

        for ext in &entry.extents {
            let chunk_bytes = if let Some(cached) = cache.get(&ext.chunk_id) {
                cached
            } else {
                let decoded = self.read_and_decode_chunk(ext.chunk_id, None)?;
                cache.insert(ext.chunk_id, decoded);
                cache.get(&ext.chunk_id).unwrap()
            };
            let start = ext.offset_in_chunk as usize;
            let end = start
                .checked_add(ext.len as usize)
                .ok_or_else(|| MizarError::IntegrityFailed("extent offset overflow".into()))?;
            if end > chunk_bytes.len() {
                return Err(MizarError::IntegrityFailed(format!(
                    "extent out of bounds in chunk #{}",
                    ext.chunk_id
                )));
            }
            out.extend_from_slice(&chunk_bytes[start..end]);
        }

        if hash_blake3(&out) != entry.file_blake3 {
            return Err(MizarError::IntegrityFailed(format!(
                "file '{}' BLAKE3 checksum mismatch",
                entry.path
            )));
        }
        Ok(out)
    }

    /// Reads at most `max_bytes` from the start of a file directly in memory (returns `(prefix_bytes, total_file_size)`).
    /// Only decodes the leading chunk(s) needed for preview — avoids loading multi-hundred-MB logs into RAM!
    pub fn read_file_prefix(
        &self,
        archive_path: &str,
        max_bytes: usize,
    ) -> Result<(Vec<u8>, u64), MizarError> {
        let norm = normalize_archive_path(archive_path).map_err(FormatError::from)?;
        let entry = self
            .manifest
            .entries
            .iter()
            .find(|e| e.path == norm)
            .ok_or_else(|| MizarError::FileNotFound(norm))?;

        if !self.is_unlocked() {
            return Err(MizarError::PasswordRequired);
        }

        let target_len = (entry.size as usize).min(max_bytes);
        let mut out = Vec::with_capacity(target_len.min(1024 * 1024));
        let mut cache: HashMap<u32, Vec<u8>> = HashMap::new();

        for ext in &entry.extents {
            if out.len() >= target_len {
                break;
            }
            let chunk_bytes = if let Some(cached) = cache.get(&ext.chunk_id) {
                cached
            } else {
                let decoded = self.read_and_decode_chunk(ext.chunk_id, None)?;
                cache.insert(ext.chunk_id, decoded);
                cache.get(&ext.chunk_id).unwrap()
            };
            let start = ext.offset_in_chunk as usize;
            let end = start
                .checked_add(ext.len as usize)
                .ok_or_else(|| MizarError::IntegrityFailed("extent offset overflow".into()))?;
            if end > chunk_bytes.len() {
                return Err(MizarError::IntegrityFailed(format!(
                    "extent out of bounds in chunk #{}",
                    ext.chunk_id
                )));
            }
            let remaining = target_len - out.len();
            let take_end = start + (end - start).min(remaining);
            out.extend_from_slice(&chunk_bytes[start..take_end]);
        }

        // If we read the complete file, also verify its whole-file BLAKE3 checksum!
        if out.len() as u64 == entry.size && hash_blake3(&out) != entry.file_blake3 {
            return Err(MizarError::IntegrityFailed(format!(
                "file '{}' BLAKE3 checksum mismatch",
                entry.path
            )));
        }
        Ok((out, entry.size))
    }

    /// Multi-core extraction of specific selected archive paths (or folder prefixes) with full security guards.
    pub fn extract_selected(
        &self,
        selected_paths: &[String],
        dest_dir: &Path,
        opts: &ExtractOptions,
    ) -> Result<ExtractStats, MizarError> {
        self.extract_selected_with_progress(selected_paths, dest_dir, opts, None)
    }

    /// Multi-core selected extraction with real-time progress callbacks.
    pub fn extract_selected_with_progress(
        &self,
        selected_paths: &[String],
        dest_dir: &Path,
        opts: &ExtractOptions,
        progress: Option<ProgressCallback<'_>>,
    ) -> Result<ExtractStats, MizarError> {
        let matched_entries: Vec<&FileEntry> = self
            .manifest
            .entries
            .iter()
            .filter(|e| {
                selected_paths.iter().any(|sel| {
                    let s = sel.trim_end_matches('/');
                    e.path == s || e.path.starts_with(&format!("{s}/"))
                })
            })
            .collect();

        if matched_entries.is_empty() {
            return Err(MizarError::InvalidInput(
                "no matching files selected for extraction".into(),
            ));
        }

        self.extract_entries_windowed(&matched_entries, dest_dir, opts, progress)
    }

    /// Multi-core extraction with Zip-Slip, Zip-Bomb, and per-chunk/per-file integrity guards.
    pub fn extract_all(
        &self,
        dest_dir: &Path,
        opts: &ExtractOptions,
    ) -> Result<ExtractStats, MizarError> {
        self.extract_all_with_progress(dest_dir, opts, None)
    }

    /// Multi-core full extraction with real-time progress callbacks.
    pub fn extract_all_with_progress(
        &self,
        dest_dir: &Path,
        opts: &ExtractOptions,
        progress: Option<ProgressCallback<'_>>,
    ) -> Result<ExtractStats, MizarError> {
        let all_entries: Vec<&FileEntry> = self.manifest.entries.iter().collect();
        self.extract_entries_windowed(&all_entries, dest_dir, opts, progress)
    }

    /// Windowed multi-core extractor capping live decoded chunk RAM at ~256 MiB even on 100 GiB archives,
    /// while strictly enforcing Zip-Bomb size/ratio guards, Zip-Slip + symlink-escape checks,
    /// referenced-only chunk decoding, and automatic cleanup of any file failing BLAKE3 verification.
    fn extract_entries_windowed(
        &self,
        entries: &[&FileEntry],
        dest_dir: &Path,
        opts: &ExtractOptions,
        progress: Option<ProgressCallback<'_>>,
    ) -> Result<ExtractStats, MizarError> {
        const EXTRACT_WINDOW_BYTES: u64 = 256 * 1024 * 1024; // 256 MiB decoded chunk RAM window

        let start = Instant::now();
        let emitter = ProgressThrottle::new(progress);
        if !self.is_unlocked() {
            return Err(MizarError::PasswordRequired);
        }

        // Pre-flight Zip-Bomb total size & expansion ratio verification BEFORE writing a single byte!
        let mut declared_total: u64 = 0;
        for entry in entries {
            declared_total = declared_total
                .checked_add(entry.size)
                .ok_or_else(|| MizarError::ZipBombDetected("total extracted size overflow".into()))?;
            if declared_total > opts.max_total_bytes {
                return Err(MizarError::ZipBombDetected(format!(
                    "total extracted size {} exceeds limit {} bytes",
                    declared_total, opts.max_total_bytes
                )));
            }
        }
        if !opts.allow_high_ratio && declared_total > 256 * 1024 * 1024 {
            let ratio = declared_total as f64 / (self.archive_size.max(1) as f64);
            if ratio > opts.max_expansion_ratio {
                return Err(MizarError::ZipBombDetected(format!(
                    "suspicious expansion ratio {:.1}x exceeds safety threshold {:.1}x (pass --allow-high-ratio if legitimate)",
                    ratio, opts.max_expansion_ratio
                )));
            }
        }

        let rollback = ExtractRollbackGuard::new();
        rollback.create_dir_all(dest_dir)?;

        // Pre-validate every output path against Zip Slip, symlink/junction escapes,
        // in-archive duplicate / case-colliding targets (parallel write race guard), & overwrite policy
        let mut target_paths = Vec::with_capacity(entries.len());
        let mut seen_targets: HashSet<String> = HashSet::with_capacity(entries.len());
        for entry in entries {
            let dest_path =
                safe_join_extract_path(dest_dir, &entry.path).map_err(FormatError::from)?;
            verify_no_symlink_escape(dest_dir, &dest_path).map_err(FormatError::from)?;
            let norm_key = if cfg!(any(windows, target_os = "macos")) {
                dest_path.to_string_lossy().to_lowercase()
            } else {
                dest_path.to_string_lossy().into_owned()
            };
            if !seen_targets.insert(norm_key) {
                return Err(MizarError::IntegrityFailed(format!(
                    "archive contains duplicate or case-colliding output path: '{}'",
                    entry.path
                )));
            }
            if !opts.overwrite && dest_path.exists() {
                return Err(MizarError::FileAlreadyExists(
                    dest_path.display().to_string(),
                ));
            }
            target_paths.push(dest_path);
        }

        emitter.emit(
            true,
            "多核解压与校验",
            0.02,
            0,
            declared_total.max(1),
            format!("准备解压 {} 个文件...", entries.len()),
        );

        let mut bytes_written: u64 = 0;
        let mut idx = 0usize;

        while idx < entries.len() {
            let entry = entries[idx];
            let entry_chunk_bytes: u64 = {
                let unique: BTreeSet<u32> = entry.extents.iter().map(|e| e.chunk_id).collect();
                unique
                    .iter()
                    .filter_map(|&cid| self.chunks.get(cid as usize))
                    .map(|c| c.raw_len as u64)
                    .sum()
            };

            if entry_chunk_bytes > EXTRACT_WINDOW_BYTES {
                // Single very large file (> 256 MiB): stream its extents in ~256 MiB parallel chunk windows!
                let dest_path = &target_paths[idx];
                verify_no_symlink_escape(dest_dir, dest_path).map_err(FormatError::from)?;
                if let Some(parent) = dest_path.parent() {
                    rollback.create_dir_all(parent)?;
                }
                rollback.track_file_if_new(dest_path);
                let write_res = (|| -> Result<u64, MizarError> {
                    let mut out_file = BufWriter::with_capacity(4 * 1024 * 1024, File::create(dest_path)?);
                    let mut hasher = blake3::Hasher::new();
                    let mut local_written = 0u64;
                    let mut eidx = 0usize;
                    while eidx < entry.extents.len() {
                        let mut win_chunks: BTreeSet<u32> = BTreeSet::new();
                        let mut win_bytes = 0u64;
                        let start_eidx = eidx;
                        while eidx < entry.extents.len() {
                            let cid = entry.extents[eidx].chunk_id;
                            let csz = self
                                .chunks
                                .get(cid as usize)
                                .map(|c| c.raw_len as u64)
                                .unwrap_or(0);
                            if !win_chunks.is_empty()
                                && !win_chunks.contains(&cid)
                                && win_bytes + csz > EXTRACT_WINDOW_BYTES
                            {
                                break;
                            }
                            if win_chunks.insert(cid) {
                                win_bytes += csz;
                            }
                            eidx += 1;
                        }
                        let decoded_map = self.decode_chunk_batch(&win_chunks)?;
                        for ext in &entry.extents[start_eidx..eidx] {
                            let chunk = decoded_map.get(&ext.chunk_id).ok_or_else(|| {
                                MizarError::IntegrityFailed(format!(
                                    "missing decoded chunk #{}",
                                    ext.chunk_id
                                ))
                            })?;
                            let s = ext.offset_in_chunk as usize;
                            let e = s.checked_add(ext.len as usize).ok_or_else(|| {
                                MizarError::IntegrityFailed("extent end overflow".into())
                            })?;
                            let slice = chunk.get(s..e).ok_or_else(|| {
                                MizarError::IntegrityFailed(format!(
                                    "extent out of bounds in chunk #{}",
                                    ext.chunk_id
                                ))
                            })?;
                            out_file.write_all(slice)?;
                            if slice.len() >= 1024 * 1024 {
                                hasher.update_rayon(slice);
                            } else {
                                hasher.update(slice);
                            }
                            local_written += slice.len() as u64;
                            let total_now = bytes_written + local_written;
                            let frac = if declared_total > 0 {
                                0.02 + 0.96 * (total_now as f32 / declared_total as f32).min(1.0)
                            } else {
                                0.98
                            };
                            emitter.emit(
                                false,
                                "多核流式解压",
                                frac,
                                total_now,
                                declared_total,
                                &entry.path,
                            );
                        }
                    }
                    out_file.flush()?;
                    if *hasher.finalize().as_bytes() != entry.file_blake3 {
                        return Err(MizarError::IntegrityFailed(format!(
                            "extracted file '{}' BLAKE3 checksum mismatch",
                            entry.path
                        )));
                    }
                    Ok(local_written)
                })();
                match write_res {
                    Ok(n) => bytes_written += n,
                    Err(e) => {
                        let _ = fs::remove_file(dest_path);
                        return Err(e);
                    }
                }
                idx += 1;
                continue;
            }

            // Pack consecutive files into a batch whose unique referenced chunks fit inside EXTRACT_WINDOW_BYTES
            let batch_start = idx;
            let mut batch_chunks: BTreeSet<u32> = BTreeSet::new();
            let mut batch_chunk_bytes = 0u64;
            while idx < entries.len() {
                let mut added_bytes = 0u64;
                let mut new_cids: BTreeSet<u32> = BTreeSet::new();
                for ext in &entries[idx].extents {
                    if !batch_chunks.contains(&ext.chunk_id) && new_cids.insert(ext.chunk_id) {
                        added_bytes += self
                            .chunks
                            .get(ext.chunk_id as usize)
                            .map(|c| c.raw_len as u64)
                            .unwrap_or(0);
                    }
                }
                if idx > batch_start && batch_chunk_bytes + added_bytes > EXTRACT_WINDOW_BYTES {
                    break;
                }
                batch_chunks.extend(new_cids);
                batch_chunk_bytes += added_bytes;
                idx += 1;
            }

            // Decode this batch's chunks in parallel across all CPU cores!
            let decoded_map = if batch_chunks.is_empty() {
                HashMap::new()
            } else {
                let batch_raw_total: u64 = batch_chunk_bytes.max(1);
                let batch_decoded = AtomicU64::new(0);
                let base_written = bytes_written;
                let batch_file_bytes: u64 =
                    entries[batch_start..idx].iter().map(|e| e.size).sum();
                let cids: Vec<u32> = batch_chunks.into_iter().collect();
                cids.into_par_iter()
                    .map(|cid| -> Result<(u32, Vec<u8>), MizarError> {
                        let on_bytes = |delta: u64| {
                            let bd = batch_decoded.fetch_add(delta, Ordering::Relaxed) + delta;
                            let est_done = base_written
                                + ((batch_file_bytes as f64)
                                    * (bd as f64 / batch_raw_total as f64).min(1.0)
                                    * 0.7) as u64;
                            let frac = if declared_total > 0 {
                                0.02 + 0.96 * (est_done as f32 / declared_total as f32).min(1.0)
                            } else {
                                0.70
                            };
                            emitter.emit(
                                false,
                                "多核解压与校验",
                                frac,
                                est_done,
                                declared_total,
                                format!("正在多核解压校验（{} / {} 文件）", batch_start, entries.len()),
                            );
                        };
                        let data = self.read_and_decode_chunk(
                            cid,
                            if progress.is_some() { Some(&on_bytes) } else { None },
                        )?;
                        Ok((cid, data))
                    })
                    .collect::<Result<HashMap<_, _>, _>>()?
            };

            // Pre-check symlink escapes and create unique parent directories ONCE per batch
            let mut created_parents: HashSet<&Path> = HashSet::new();
            for f_i in batch_start..idx {
                let dest_path = &target_paths[f_i];
                verify_no_symlink_escape(dest_dir, dest_path).map_err(FormatError::from)?;
                if let Some(parent) = dest_path.parent() {
                    if created_parents.insert(parent) {
                        rollback.create_dir_all(parent)?;
                    }
                }
                rollback.track_file_if_new(dest_path);
            }

            // Write and BLAKE3-verify all files in this batch IN PARALLEL across CPU cores, then drop `decoded_map`!
            let batch_written_atomic = AtomicU64::new(bytes_written);
            let batch_count = idx - batch_start;
            let write_one = |f_i: usize| -> Result<u64, MizarError> {
                let entry = entries[f_i];
                let dest_path = &target_paths[f_i];
                let res = (|| -> Result<u64, MizarError> {
                    let whole_chunk_verified = entry.extents.len() == 1
                        && entry.extents[0].offset_in_chunk == 0
                        && self
                            .chunks
                            .get(entry.extents[0].chunk_id as usize)
                            .is_some_and(|c| {
                                c.raw_len == entry.extents[0].len && c.blake3 == entry.file_blake3
                            });

                    if entry.extents.len() == 1 {
                        let ext = &entry.extents[0];
                        let chunk = decoded_map.get(&ext.chunk_id).ok_or_else(|| {
                            MizarError::IntegrityFailed(format!(
                                "missing decoded chunk #{}",
                                ext.chunk_id
                            ))
                        })?;
                        let s = ext.offset_in_chunk as usize;
                        let e = s.checked_add(ext.len as usize).ok_or_else(|| {
                            MizarError::IntegrityFailed("extent end overflow".into())
                        })?;
                        let slice = chunk.get(s..e).ok_or_else(|| {
                            MizarError::IntegrityFailed(format!(
                                "extent out of bounds in chunk #{}",
                                ext.chunk_id
                            ))
                        })?;
                        if !whole_chunk_verified {
                            let h = if batch_count == 1 && slice.len() >= 1024 * 1024 {
                                hash_blake3(slice)
                            } else {
                                *blake3::hash(slice).as_bytes()
                            };
                            if h != entry.file_blake3 {
                                return Err(MizarError::IntegrityFailed(format!(
                                    "extracted file '{}' BLAKE3 checksum mismatch",
                                    entry.path
                                )));
                            }
                        }
                        fs::write(dest_path, slice)?;
                        Ok(slice.len() as u64)
                    } else if entry.extents.is_empty() {
                        if *blake3::hash(&[]).as_bytes() != entry.file_blake3 {
                            return Err(MizarError::IntegrityFailed(format!(
                                "extracted file '{}' BLAKE3 checksum mismatch",
                                entry.path
                            )));
                        }
                        File::create(dest_path)?;
                        Ok(0)
                    } else {
                        let avg_ext = entry.size / (entry.extents.len().max(1) as u64);
                        let use_buf = entry.extents.len() > 8 && avg_ext < 256 * 1024;
                        let mut raw_out = File::create(dest_path)?;
                        let mut buf_out = if use_buf {
                            Some(BufWriter::with_capacity(1024 * 1024, raw_out.try_clone()?))
                        } else {
                            None
                        };
                        let mut hasher = blake3::Hasher::new();
                        let mut written = 0u64;
                        for ext in &entry.extents {
                            let chunk = decoded_map.get(&ext.chunk_id).ok_or_else(|| {
                                MizarError::IntegrityFailed(format!(
                                    "missing decoded chunk #{}",
                                    ext.chunk_id
                                ))
                            })?;
                            let s = ext.offset_in_chunk as usize;
                            let e = s.checked_add(ext.len as usize).ok_or_else(|| {
                                MizarError::IntegrityFailed("extent end overflow".into())
                            })?;
                            let slice = chunk.get(s..e).ok_or_else(|| {
                                MizarError::IntegrityFailed(format!(
                                    "extent out of bounds in chunk #{}",
                                    ext.chunk_id
                                ))
                            })?;
                            if let Some(ref mut bw) = buf_out {
                                bw.write_all(slice)?;
                            } else {
                                raw_out.write_all(slice)?;
                            }
                            if batch_count == 1 && slice.len() >= 4 * 1024 * 1024 {
                                hasher.update_rayon(slice);
                            } else {
                                hasher.update(slice);
                            }
                            written += slice.len() as u64;
                        }
                        if let Some(ref mut bw) = buf_out {
                            bw.flush()?;
                        }
                        if *hasher.finalize().as_bytes() != entry.file_blake3 {
                            return Err(MizarError::IntegrityFailed(format!(
                                "extracted file '{}' BLAKE3 checksum mismatch",
                                entry.path
                            )));
                        }
                        Ok(written)
                    }
                })();
                match res {
                    Ok(n) => {
                        let done = batch_written_atomic.fetch_add(n, Ordering::Relaxed) + n;
                        if progress.is_some() {
                            let frac = if declared_total > 0 {
                                0.02 + 0.96 * (done as f32 / declared_total as f32).min(1.0)
                            } else {
                                1.0
                            };
                            emitter.emit(
                                false,
                                "写入目标文件",
                                frac,
                                done,
                                declared_total,
                                &entry.path,
                            );
                        }
                        Ok(n)
                    }
                    Err(e) => {
                        let _ = fs::remove_file(dest_path);
                        Err(e)
                    }
                }
            };

            let batch_sum: u64 = if batch_count > 1 {
                (batch_start..idx)
                    .into_par_iter()
                    .map(write_one)
                    .try_reduce(|| 0u64, |a, b| Ok(a + b))?
            } else {
                write_one(batch_start)?
            };
            bytes_written += batch_sum;
        }

        rollback.commit();
        emitter.emit(true, "解压完成", 1.0, bytes_written, declared_total, "完成");
        Ok(ExtractStats {
            files_extracted: entries.len(),
            bytes_extracted: bytes_written,
            elapsed_ms: start.elapsed().as_millis(),
        })
    }

    fn decode_chunk_batch(&self, cids: &BTreeSet<u32>) -> Result<HashMap<u32, Vec<u8>>, MizarError> {
        let vec_cids: Vec<u32> = cids.iter().copied().collect();
        vec_cids
            .into_par_iter()
            .map(|cid| Ok((cid, self.read_and_decode_chunk(cid, None)?)))
            .collect()
    }

    /// Zero-extract millisecond full-text & regex search (works completely in RAM for encrypted archives!).
    pub fn search(&self, query: &str, opts: &SearchOptions) -> Result<SearchReport, MizarError> {
        let start = Instant::now();
        if !self.is_unlocked() {
            return Err(MizarError::PasswordRequired);
        }
        if query.is_empty() {
            return Ok(SearchReport {
                hits: Vec::new(),
                candidate_chunks: 0,
                total_chunks: self.chunks.len(),
                used_index: false,
                elapsed_us: start.elapsed().as_micros(),
            });
        }

        let matcher = if opts.regex {
            RegexBuilder::new(query)
                .case_insensitive(opts.case_insensitive)
                .build()?
        } else {
            RegexBuilder::new(&regex::escape(query))
                .case_insensitive(opts.case_insensitive)
                .build()?
        };

        // Stage 1: Index pruning (loads ONLY needed buckets; for MultiScope strictly prunes ONLY unlocked compartments!)
        let (candidate_set, used_index): (Option<BTreeSet<u32>>, bool) =
            if self.header.encryption_mode.is_multi_scope() {
                let any_idx = self.domain_indexes.iter().any(|(_, _, d)| d.is_some());
                if !any_idx {
                    (None, false)
                } else {
                    let plan = if opts.regex {
                        QueryPlan::from_regex(query)?
                    } else {
                        QueryPlan::from_literal(query)
                    };
                    if matches!(plan, QueryPlan::ScanAll) {
                        (None, false)
                    } else {
                        let mut union_set = BTreeSet::new();
                        let mut pruned_any = false;
                        for (domain_idx, (base_cid, count_cids, idx_opt)) in
                            self.domain_indexes.iter().enumerate()
                        {
                            if let Some(ref idx_dir) = idx_opt {
                                let needed_ids = plan.required_buckets(idx_dir.num_buckets);
                                let dkeys = self.domain_keys.get(domain_idx).map(|k| k.as_ref());
                                let mut loaded_buckets: HashMap<u32, IndexBucket> = HashMap::new();
                                for bref in &idx_dir.buckets {
                                    if needed_ids.contains(&bref.bucket_id) {
                                        let sec_bytes = read_slice_checked(
                                            self.reader.as_ref(),
                                            self.archive_size,
                                            bref.offset,
                                            bref.len,
                                        )?;
                                        let raw = decode_section(
                                            &sec_bytes,
                                            SectionType::IndexBucket,
                                            bref.bucket_id,
                                            dkeys,
                                        )?;
                                        let bucket = IndexBucket::decode(&raw)?;
                                        loaded_buckets.insert(bref.bucket_id, bucket);
                                    }
                                }
                                match plan.evaluate(&loaded_buckets, idx_dir.num_buckets) {
                                    None => {
                                        for local in 0..*count_cids {
                                            union_set.insert(*base_cid + local);
                                        }
                                    }
                                    Some(bm) => {
                                        pruned_any = true;
                                        for local in bm.iter() {
                                            union_set.insert(*base_cid + local);
                                        }
                                    }
                                }
                            } else {
                                for local in 0..*count_cids {
                                    union_set.insert(*base_cid + local);
                                }
                            }
                        }
                        if pruned_any {
                            (Some(union_set), true)
                        } else {
                            (None, false)
                        }
                    }
                }
            } else if let Some(ref idx_dir) = self.index_dir {
                let plan = if opts.regex {
                    QueryPlan::from_regex(query)?
                } else {
                    QueryPlan::from_literal(query)
                };
                if matches!(plan, QueryPlan::ScanAll) {
                    (None, false)
                } else {
                    let needed_ids = plan.required_buckets(idx_dir.num_buckets);
                    let index_keys = if self.header.encryption_mode.is_encrypted() {
                        self.keys.as_deref()
                    } else {
                        None
                    };
                    let mut loaded_buckets: HashMap<u32, IndexBucket> = HashMap::new();
                    for bref in &idx_dir.buckets {
                        if needed_ids.contains(&bref.bucket_id) {
                            let sec_bytes = read_slice_checked(
                                self.reader.as_ref(),
                                self.archive_size,
                                bref.offset,
                                bref.len,
                            )?;
                            let raw = decode_section(
                                &sec_bytes,
                                SectionType::IndexBucket,
                                bref.bucket_id,
                                index_keys,
                            )?;
                            let bucket = IndexBucket::decode(&raw)?;
                            loaded_buckets.insert(bref.bucket_id, bucket);
                        }
                    }
                    match plan.evaluate(&loaded_buckets, idx_dir.num_buckets) {
                        None => (None, false),
                        Some(bm) => (Some(bm.iter().collect()), true),
                    }
                }
            } else {
                (None, false)
            };

        // Determine ONLY the exact candidate chunks (never decompressing skipped chunks of giant files!)
        let mut candidate_extents: Vec<(&FileEntry, Vec<(usize, &FileExtent)>)> = Vec::new();
        let mut candidate_rich_docs: Vec<&FileEntry> = Vec::new();
        let mut chunks_to_load: BTreeSet<u32> = BTreeSet::new();

        for entry in &self.manifest.entries {
            if entry.is_text {
                let mut matched_exts = Vec::new();
                let mut base_line: usize = 0;
                for ext in &entry.extents {
                    let include = match &candidate_set {
                        None => true,
                        Some(set) => set.contains(&ext.chunk_id),
                    };
                    if include {
                        matched_exts.push((base_line, ext));
                        chunks_to_load.insert(ext.chunk_id);
                    }
                    base_line += ext.line_count as usize;
                }
                if !matched_exts.is_empty() {
                    candidate_extents.push((entry, matched_exts));
                }
            } else if is_rich_document(&entry.path)
                && entry.size > 0
                && entry.size <= MAX_RICH_DOC_BYTES
                && !entry.extents.is_empty()
            {
                let include = match &candidate_set {
                    None => true,
                    Some(set) => entry.extents.iter().any(|ext| set.contains(&ext.chunk_id)),
                };
                if include {
                    for ext in &entry.extents {
                        chunks_to_load.insert(ext.chunk_id);
                    }
                    candidate_rich_docs.push(entry);
                }
            }
        }

        let candidate_chunks_count = chunks_to_load.len();
        let chunk_ids: Vec<u32> = chunks_to_load.into_iter().collect();

        // Stage 2: Read raw candidate payloads sequentially on calling thread (STA COM IStream safe!),
        // then decrypt, decompress, and BLAKE3-verify in parallel across all CPU cores!
        let raw_candidates: Vec<(u32, Vec<u8>)> = chunk_ids
            .into_iter()
            .map(|cid| Ok((cid, self.read_raw_chunk(cid)?)))
            .collect::<Result<Vec<_>, MizarError>>()?;

        let decoded_map: HashMap<u32, Vec<u8>> = raw_candidates
            .into_par_iter()
            .map(|(cid, raw_payload)| -> Result<(u32, Vec<u8>), MizarError> {
                let data = self.decode_raw_chunk(cid, raw_payload, None)?;
                Ok((cid, data))
            })
            .collect::<Result<HashMap<_, _>, _>>()?;

        // Exact line-by-line verification using precomputed extent line offsets!
        let mut hits = Vec::new();
        'outer: for (entry, matched_exts) in candidate_extents {
            for (base_line, ext) in matched_exts {
                if let Some(chunk) = decoded_map.get(&ext.chunk_id) {
                    let s = ext.offset_in_chunk as usize;
                    let Some(e) = s.checked_add(ext.len as usize) else {
                        continue;
                    };
                    if s > chunk.len() || e > chunk.len() {
                        continue;
                    }
                    let text = String::from_utf8_lossy(&chunk[s..e]);
                    for (local_idx, line) in text.lines().enumerate() {
                        if matcher.is_match(line) {
                            hits.push(SearchHit {
                                path: entry.path.clone(),
                                line_number: base_line + local_idx + 1,
                                line_text: line.to_string(),
                            });
                            if let Some(limit) = opts.max_matches {
                                if hits.len() >= limit {
                                    break 'outer;
                                }
                            }
                        }
                    }
                }
            }
        }

        // Exact verification inside candidate Office (.docx/.xlsx/.pptx) and PDF documents in RAM!
        if !candidate_rich_docs.is_empty()
            && opts.max_matches.map(|m| hits.len() < m).unwrap_or(true)
        {
            let rich_hits: Vec<Vec<SearchHit>> = candidate_rich_docs
                .par_iter()
                .map(|entry| {
                    let mut buf = Vec::with_capacity(entry.size as usize);
                    for ext in &entry.extents {
                        let Some(chunk) = decoded_map.get(&ext.chunk_id) else {
                            return Vec::new();
                        };
                        let s = ext.offset_in_chunk as usize;
                        let Some(e) = s.checked_add(ext.len as usize) else {
                            return Vec::new();
                        };
                        if s > chunk.len() || e > chunk.len() {
                            return Vec::new();
                        }
                        buf.extend_from_slice(&chunk[s..e]);
                    }
                    let Some(doc_text) = extract_document_text(&entry.path, &buf) else {
                        return Vec::new();
                    };
                    let mut local = Vec::new();
                    for (idx, line) in doc_text.lines().enumerate() {
                        if matcher.is_match(line) {
                            local.push(SearchHit {
                                path: entry.path.clone(),
                                line_number: idx + 1,
                                line_text: line.to_string(),
                            });
                            if let Some(limit) = opts.max_matches {
                                if local.len() >= limit {
                                    break;
                                }
                            }
                        }
                    }
                    local
                })
                .collect();

            'rich_outer: for batch in rich_hits {
                for h in batch {
                    hits.push(h);
                    if let Some(limit) = opts.max_matches {
                        if hits.len() >= limit {
                            break 'rich_outer;
                        }
                    }
                }
            }
        }

        Ok(SearchReport {
            hits,
            candidate_chunks: candidate_chunks_count,
            total_chunks: self.chunks.len(),
            used_index,
            elapsed_us: start.elapsed().as_micros(),
        })
    }

    /// Reads an Office (`.docx`/`.xlsx`/`.pptx`) or `.pdf` file strictly in RAM and returns its
    /// extracted UTF-8 text without touching disk (zero temp files).
    pub fn read_document_text(&self, archive_path: &str) -> Result<String, MizarError> {
        let norm = normalize_archive_path(archive_path)
            .map_err(|e| MizarError::InvalidInput(e.to_string()))?;
        let entry = self
            .manifest
            .entries
            .iter()
            .find(|e| e.path == norm)
            .ok_or_else(|| MizarError::FileNotFound(norm.clone()))?;
        if entry.size > MAX_RICH_DOC_BYTES {
            return Err(MizarError::InvalidInput(format!(
                "document '{}' exceeds {} MiB in-RAM preview limit",
                norm,
                MAX_RICH_DOC_BYTES / (1024 * 1024)
            )));
        }
        let bytes = self.read_file(&norm)?;
        match extract_document_text(&norm, &bytes) {
            Some(text) => Ok(text),
            None => Ok("（未提取到可检索文本：可能是纯图片扫描版 PDF、受密码保护的内部文档或空文档；可点击「本机打开」查看原件）".to_string()),
        }
    }

    /// Full cryptographic and integrity verification of every chunk and every file using bounded ~256 MiB RAM.
    pub fn verify(&self) -> Result<VerifyReport, MizarError> {
        const VERIFY_WINDOW_BYTES: u64 = 256 * 1024 * 1024;
        let start = Instant::now();
        if !self.is_unlocked() {
            return Err(MizarError::PasswordRequired);
        }

        let mut verified_chunks = vec![false; self.chunks.len()];
        let mut total_raw = 0u64;
        let mut idx = 0usize;

        while idx < self.manifest.entries.len() {
            let entry = &self.manifest.entries[idx];
            let entry_chunk_bytes: u64 = {
                let unique: BTreeSet<u32> = entry.extents.iter().map(|e| e.chunk_id).collect();
                unique
                    .iter()
                    .filter_map(|&cid| self.chunks.get(cid as usize))
                    .map(|c| c.raw_len as u64)
                    .sum()
            };

            if entry_chunk_bytes > VERIFY_WINDOW_BYTES {
                let mut hasher = blake3::Hasher::new();
                let mut eidx = 0usize;
                while eidx < entry.extents.len() {
                    let mut win_chunks: BTreeSet<u32> = BTreeSet::new();
                    let mut win_bytes = 0u64;
                    let start_eidx = eidx;
                    while eidx < entry.extents.len() {
                        let cid = entry.extents[eidx].chunk_id;
                        let csz = self.chunks[cid as usize].raw_len as u64;
                        if !win_chunks.is_empty()
                            && !win_chunks.contains(&cid)
                            && win_bytes + csz > VERIFY_WINDOW_BYTES
                        {
                            break;
                        }
                        if win_chunks.insert(cid) {
                            win_bytes += csz;
                        }
                        eidx += 1;
                    }
                    let decoded_map = self.decode_chunk_batch(&win_chunks)?;
                    for &cid in &win_chunks {
                        verified_chunks[cid as usize] = true;
                    }
                    for ext in &entry.extents[start_eidx..eidx] {
                        let chunk = &decoded_map[&ext.chunk_id];
                        let s = ext.offset_in_chunk as usize;
                        let e = s + ext.len as usize;
                        hasher.update(&chunk[s..e]);
                        total_raw += ext.len as u64;
                    }
                }
                if *hasher.finalize().as_bytes() != entry.file_blake3 {
                    return Err(MizarError::IntegrityFailed(format!(
                        "file '{}' BLAKE3 checksum mismatch",
                        entry.path
                    )));
                }
                idx += 1;
                continue;
            }

            let batch_start = idx;
            let mut batch_chunks: BTreeSet<u32> = BTreeSet::new();
            let mut batch_chunk_bytes = 0u64;
            while idx < self.manifest.entries.len() {
                let mut added = 0u64;
                let mut new_cids: BTreeSet<u32> = BTreeSet::new();
                for ext in &self.manifest.entries[idx].extents {
                    if !batch_chunks.contains(&ext.chunk_id) && new_cids.insert(ext.chunk_id) {
                        added += self.chunks[ext.chunk_id as usize].raw_len as u64;
                    }
                }
                if idx > batch_start && batch_chunk_bytes + added > VERIFY_WINDOW_BYTES {
                    break;
                }
                batch_chunks.extend(new_cids);
                batch_chunk_bytes += added;
                idx += 1;
            }

            let decoded_map = if batch_chunks.is_empty() {
                HashMap::new()
            } else {
                let m = self.decode_chunk_batch(&batch_chunks)?;
                for &cid in &batch_chunks {
                    verified_chunks[cid as usize] = true;
                }
                m
            };

            for entry in &self.manifest.entries[batch_start..idx] {
                let mut hasher = blake3::Hasher::new();
                for ext in &entry.extents {
                    let chunk = &decoded_map[&ext.chunk_id];
                    let s = ext.offset_in_chunk as usize;
                    let e = s + ext.len as usize;
                    hasher.update(&chunk[s..e]);
                    total_raw += ext.len as u64;
                }
                if *hasher.finalize().as_bytes() != entry.file_blake3 {
                    return Err(MizarError::IntegrityFailed(format!(
                        "file '{}' BLAKE3 checksum mismatch",
                        entry.path
                    )));
                }
            }
        }

        // Verify any remaining unreferenced/historical chunks in bounded 256 MiB batches
        let mut unverified_cids: Vec<u32> = verified_chunks
            .iter()
            .enumerate()
            .filter_map(|(cid, &done)| if !done { Some(cid as u32) } else { None })
            .collect();
        while !unverified_cids.is_empty() {
            let mut win = BTreeSet::new();
            let mut win_bytes = 0u64;
            while let Some(cid) = unverified_cids.pop() {
                let csz = self.chunks[cid as usize].raw_len as u64;
                if !win.is_empty() && win_bytes + csz > VERIFY_WINDOW_BYTES {
                    unverified_cids.push(cid);
                    break;
                }
                win.insert(cid);
                win_bytes += csz;
            }
            let _ = self.decode_chunk_batch(&win)?;
        }

        Ok(VerifyReport {
            tier: self.header.tier,
            encryption: self.header.encryption_mode,
            files_checked: self.manifest.entries.len(),
            chunks_checked: self.chunks.len(),
            raw_bytes: total_raw,
            archive_bytes: self.archive_size,
            elapsed_ms: start.elapsed().as_millis(),
        })
    }
}

fn validate_manifest_invariants(chunks: &[ChunkEntry], manifest: &Manifest) -> Result<(), MizarError> {
    for entry in &manifest.entries {
        let mut ext_sum = 0u64;
        for ext in &entry.extents {
            let chunk = chunks.get(ext.chunk_id as usize).ok_or_else(|| {
                MizarError::IntegrityFailed(format!(
                    "file '{}' references out-of-range chunk #{} (total chunks: {})",
                    entry.path,
                    ext.chunk_id,
                    chunks.len()
                ))
            })?;
            let end = ext.offset_in_chunk.checked_add(ext.len).ok_or_else(|| {
                MizarError::IntegrityFailed(format!(
                    "file '{}' extent offset+len overflow in chunk #{}",
                    entry.path, ext.chunk_id
                ))
            })?;
            if end > chunk.raw_len {
                return Err(MizarError::IntegrityFailed(format!(
                    "file '{}' extent {}..{} exceeds chunk #{} raw_len {}",
                    entry.path, ext.offset_in_chunk, end, ext.chunk_id, chunk.raw_len
                )));
            }
            ext_sum = ext_sum.checked_add(ext.len as u64).ok_or_else(|| {
                MizarError::ZipBombDetected(format!(
                    "file '{}' extent total length overflow",
                    entry.path
                ))
            })?;
        }
        if ext_sum != entry.size {
            return Err(MizarError::IntegrityFailed(format!(
                "file '{}' declared size {} does not match extent sum {}",
                entry.path, entry.size, ext_sum
            )));
        }
    }
    Ok(())
}

pub(crate) fn read_slice_checked(
    reader: &dyn ArchiveReader,
    archive_size: u64,
    offset: u64,
    len: u64,
) -> Result<Vec<u8>, MizarError> {
    let end = offset
        .checked_add(len)
        .ok_or_else(|| MizarError::Format(FormatError::Malformed("offset+len overflow".into())))?;
    if end > archive_size {
        return Err(MizarError::Format(FormatError::Malformed(format!(
            "section range {offset}..{end} exceeds file size {archive_size}"
        ))));
    }
    if len > 256 * 1024 * 1024 {
        return Err(MizarError::Format(FormatError::SectionTooLarge(
            len as u32,
            256 * 1024 * 1024,
        )));
    }
    let mut buf = vec![0u8; len as usize];
    reader.read_exact_at(offset, &mut buf)?;
    Ok(buf)
}

/// Appends new or modified files/directories as a new crash-safe snapshot to an existing Mizar archive
/// without re-compressing unchanged files or modifying existing bytes (`prev_footer_offset` links history).
pub fn append_paths(
    archive_path: &Path,
    inputs: &[PathBuf],
    password: Option<&str>,
) -> Result<AppendStats, MizarError> {
    append_paths_with_progress(archive_path, inputs, password, None)
}

/// Append-only incremental snapshot commit with real-time progress callbacks.
pub fn append_paths_with_progress(
    archive_path: &Path,
    inputs: &[PathBuf],
    password: Option<&str>,
    progress: Option<ProgressCallback<'_>>,
) -> Result<AppendStats, MizarError> {
    let start_time = Instant::now();
    let emitter = ProgressThrottle::new(progress);
    emitter.emit(true, "校验现有压缩包", 0.02, 0, 0, "正在打开并校验现有压缩包与历史链...");

    if inputs.is_empty() {
        return Err(MizarError::InvalidInput(
            "no input files or directories provided for append".into(),
        ));
    }
    for inp in inputs {
        if !inp.exists() {
            return Err(MizarError::InvalidInput(format!(
                "input path does not exist: {}",
                inp.display()
            )));
        }
    }

    let existing = MizarArchive::open(archive_path, password)?;
    if existing.header.encryption_mode.is_multi_scope() {
        return Err(MizarError::InvalidInput(
            "多密码分权限压缩包暂不支持尾部增量修改或瘦身，请修改源目录后重新打包".into(),
        ));
    }
    if existing.header.encryption_mode.is_encrypted() && existing.keys.is_none() {
        return Err(MizarError::PasswordRequired);
    }
    let old_snaps = existing.list_snapshots()?;
    let new_version = old_snaps.len() + 1;
    let old_archive_size = existing.archive_size;
    let prev_footer_offset = existing.footer_offset;
    let tier = existing.header.tier;

    // Index existing files & chunks for instant zero-recompression dedup across snapshots!
    let mut merged_files: HashMap<String, FileEntry> = existing
        .manifest
        .entries
        .iter()
        .cloned()
        .map(|e| (e.path.clone(), e))
        .collect();
    let mut existing_by_hash: HashMap<[u8; 32], FileEntry> = existing
        .manifest
        .entries
        .iter()
        .cloned()
        .map(|e| (e.file_blake3, e))
        .collect();
    let mut dedup_map: HashMap<[u8; 32], u32> = existing
        .chunks
        .iter()
        .enumerate()
        .map(|(cid, c)| (c.blake3, cid as u32))
        .collect();

    let base_chunk_count = existing.chunks.len() as u32;
    let mut new_items = collect_multiple_inputs(inputs)?;
    new_items.sort_by(|a, b| {
        a.ext_key
            .cmp(&b.ext_key)
            .then_with(|| a.archive_path.cmp(&b.archive_path))
    });
    let planned_total: u64 = new_items.iter().map(|i| i.size).sum();
    emitter.emit(
        true,
        "准备流式增量追加",
        0.08,
        0,
        planned_total.max(1),
        format!("共扫描 {} 个待追加文件...", new_items.len()),
    );

    let existing_keys_arc = existing.keys.clone();
    let meta_keys_arc = if existing.header.encryption_mode.encrypts_metadata() {
        existing.keys.clone()
    } else {
        None
    };
    let meta_keys = meta_keys_arc.as_deref();
    let index_keys = if existing.header.encryption_mode.is_encrypted() {
        existing_keys_arc.as_deref()
    } else {
        None
    };

    // Prepare incremental search index builder BEFORE closing `existing` so new chunks can stream
    // directly to EOF without holding raw text blocks in RAM!
    let mut fixed_index_buckets: Option<u32> = None;
    let mut baseline_indexed_cids: BTreeSet<u32> = BTreeSet::new();
    let initial_index_builder: Option<IndexBuilder> =
        if let Some(ref old_idx_dir) = existing.index_dir {
            let mut loaded = Vec::with_capacity(old_idx_dir.buckets.len());
            for bref in &old_idx_dir.buckets {
                let sec_bytes = read_slice_checked(
                    existing.reader.as_ref(),
                    existing.archive_size,
                    bref.offset,
                    bref.len,
                )?;
                let raw = decode_section(
                    &sec_bytes,
                    SectionType::IndexBucket,
                    bref.bucket_id,
                    index_keys,
                )?;
                loaded.push((bref.bucket_id, IndexBucket::decode(&raw)?));
            }
            fixed_index_buckets = Some(old_idx_dir.num_buckets);
            Some(IndexBuilder::from_existing(old_idx_dir.num_buckets, loaded))
        } else {
            let existing_text_cids: BTreeSet<u32> = existing
                .manifest
                .entries
                .iter()
                .filter(|e| e.is_text)
                .flat_map(|e| e.extents.iter().map(|ex| ex.chunk_id))
                .collect();
            let existing_rich_entries: Vec<&FileEntry> = existing
                .manifest
                .entries
                .iter()
                .filter(|e| {
                    !e.is_text
                        && !e.extents.is_empty()
                        && e.size > 0
                        && e.size <= MAX_RICH_DOC_BYTES
                        && is_rich_document(&e.path)
                })
                .collect();
            if existing_text_cids.len() + existing_rich_entries.len() <= 1 {
                let mut builder = IndexBuilder::new(DEFAULT_NUM_BUCKETS);
                for cid in existing_text_cids {
                    let plain = existing.read_and_decode_chunk(cid, None)?;
                    builder.index_batch_parallel(&[(cid, plain.as_slice())]);
                    baseline_indexed_cids.insert(cid);
                }
                for e in existing_rich_entries {
                    if let Ok(bytes) = existing.read_file(&e.path) {
                        if let Some(txt) = extract_document_text(&e.path, &bytes) {
                            builder.index_batch_parallel(&[(e.extents[0].chunk_id, txt.as_bytes())]);
                            baseline_indexed_cids.insert(e.extents[0].chunk_id);
                        }
                    }
                }
                Some(builder)
            } else {
                None
            }
        };

    let mut all_chunks = existing.chunks.clone();
    let header_raw = existing.header_raw;
    drop(existing);

    // Open archive for crash-safe EOF streaming append (bytes 0..old_archive_size are NEVER modified!)
    let mut raw_file = OpenOptions::new().read(true).write(true).open(archive_path)?;
    if raw_file.metadata()?.len() != old_archive_size {
        return Err(MizarError::IntegrityFailed(
            "archive file was modified concurrently during append".into(),
        ));
    }
    let rollback_handle = raw_file.try_clone()?;
    raw_file.seek(SeekFrom::Start(old_archive_size))?;

    let done_bytes = AtomicU64::new(0);
    let done_chunks = AtomicU64::new(0);
    let target_text_chunk = tier.target_chunk_size();
    let large_bin_chunk = tier.large_binary_chunk_size();

    let append_res = (|| -> Result<(u64, usize, usize, usize, usize, u64), MizarError> {
        let mut writer = BufWriter::with_capacity(4 * 1024 * 1024, raw_file);
        let mut cursor = old_archive_size;

        let mut sink = ChunkStreamSink::new(
            &mut writer,
            &mut cursor,
            tier,
            existing_keys_arc.as_deref(),
            base_chunk_count,
            initial_index_builder,
            &emitter,
            progress.is_some(),
            &done_bytes,
            &done_chunks,
            planned_total,
            "流式增量追加",
            0.10,
            0.80,
        );
        sink.indexed_cids.extend(baseline_indexed_cids);

        let mut files_added = 0usize;
        let mut files_modified = 0usize;
        let mut files_unchanged = 0usize;

        for item in new_items {
            if matches!(item.source, InputDataSource::Disk(_))
                && item.size > STREAM_LARGE_FILE_THRESHOLD
            {
                let InputDataSource::Disk(disk_path) = item.source else {
                    unreachable!();
                };
                // Fast streaming BLAKE3 pre-check if an entry with matching size already exists
                let maybe_same_size = merged_files
                    .get(&item.archive_path)
                    .is_some_and(|old| old.size == item.size);
                if maybe_same_size {
                    let mut hf = File::open(&disk_path)?;
                    let mut hbuf = vec![0u8; 4 * 1024 * 1024];
                    let mut fh = blake3::Hasher::new();
                    let mut actual = 0u64;
                    loop {
                        let n = read_exact_or_eof(&mut hf, &mut hbuf)?;
                        if n == 0 {
                            break;
                        }
                        actual += n as u64;
                        fh.update_rayon(&hbuf[..n]);
                    }
                    let digest = *fh.finalize().as_bytes();
                    if let Some(old_entry) = merged_files.get(&item.archive_path) {
                        if old_entry.file_blake3 == digest && old_entry.size == actual {
                            files_unchanged += 1;
                            sink.record_skipped_bytes(actual);
                            continue;
                        }
                    }
                }

                if merged_files.contains_key(&item.archive_path) {
                    files_modified += 1;
                } else {
                    files_added += 1;
                }

                let (mut f, file_len, is_text, is_exec, skip_file) = probe_large_disk_file(
                    &disk_path,
                    &item.archive_path,
                    item.incompressible,
                    tier,
                )?;
                let mut file_hasher = blake3::Hasher::new();
                let mut extents = Vec::new();
                let mut actual_size = 0u64;

                if !is_text && tier == Tier::Extreme && file_len > large_bin_chunk as u64 {
                    let max_c = 32 * 1024 * 1024u64;
                    let n_blocks = file_len.div_ceil(max_c).max(1);
                    let step = file_len.div_ceil(n_blocks).clamp(1, max_c) as usize;
                    loop {
                        let mut buf = vec![0u8; step];
                        let n = read_exact_or_eof(&mut f, &mut buf)?;
                        if n == 0 {
                            break;
                        }
                        buf.truncate(n);
                        actual_size += n as u64;
                        file_hasher.update_rayon(&buf);
                        let h = hash_blake3(&buf);
                        let chunk_id = if let Some(&existing_cid) = dedup_map.get(&h) {
                            sink.record_skipped_bytes(n as u64);
                            existing_cid
                        } else {
                            let cid = sink.push_block(RawBlock {
                                data: buf,
                                blake3: h,
                                is_text: false,
                                use_bcj_x86: is_exec,
                                skip_compress: skip_file,
                            })?;
                            dedup_map.insert(h, cid);
                            cid
                        };
                        extents.push(FileExtent {
                            chunk_id,
                            offset_in_chunk: 0,
                            len: n as u32,
                            line_count: 0,
                        });
                    }
                } else {
                    let split_target = if is_text {
                        target_text_chunk
                    } else {
                        large_bin_chunk
                    };
                    let read_window = (split_target * 4).clamp(16 * 1024 * 1024, 64 * 1024 * 1024);
                    let mut carry = Vec::with_capacity(read_window);
                    let mut hit_eof = false;
                    loop {
                        if !hit_eof && carry.len() < read_window {
                            let old_len = carry.len();
                            let want = read_window - old_len;
                            carry.resize(old_len + want, 0);
                            let n = read_exact_or_eof(&mut f, &mut carry[old_len..])?;
                            carry.truncate(old_len + n);
                            if n > 0 {
                                actual_size += n as u64;
                                file_hasher.update_rayon(&carry[old_len..old_len + n]);
                            }
                            if n < want {
                                hit_eof = true;
                            }
                        }
                        if carry.is_empty() {
                            break;
                        }
                        let splits = fastcdc_split(&carry, split_target, is_text);
                        let emit_count = if hit_eof || splits.len() <= 1 {
                            splits.len()
                        } else {
                            splits.len() - 1
                        };
                        let mut consumed = 0usize;
                        for &(s, e) in &splits[..emit_count] {
                            let slice = &carry[s..e];
                            let h = hash_blake3(slice);
                            let lc = if is_text {
                                slice.iter().filter(|&&b| b == b'\n').count() as u32
                            } else {
                                0
                            };
                            let chunk_id = if let Some(&existing_cid) = dedup_map.get(&h) {
                                if is_text {
                                    sink.mark_existing_text(existing_cid, slice);
                                }
                                sink.record_skipped_bytes(slice.len() as u64);
                                existing_cid
                            } else {
                                let cid = sink.push_block(RawBlock {
                                    data: slice.to_vec(),
                                    blake3: h,
                                    is_text,
                                    use_bcj_x86: is_exec,
                                    skip_compress: skip_file,
                                })?;
                                dedup_map.insert(h, cid);
                                cid
                            };
                            extents.push(FileExtent {
                                chunk_id,
                                offset_in_chunk: 0,
                                len: (e - s) as u32,
                                line_count: lc,
                            });
                            consumed = e;
                        }
                        if consumed == carry.len() {
                            carry.clear();
                        } else if consumed > 0 {
                            carry.drain(..consumed);
                        }
                        if hit_eof && carry.is_empty() {
                            break;
                        }
                    }
                }

                let file_hash = *file_hasher.finalize().as_bytes();
                let new_entry = FileEntry {
                    path: item.archive_path.clone(),
                    size: actual_size,
                    mtime: item.mtime,
                    mode: 0o644,
                    is_text,
                    file_blake3: file_hash,
                    extents,
                };
                existing_by_hash.insert(file_hash, new_entry.clone());
                merged_files.insert(item.archive_path, new_entry);
                continue;
            }

            let data = match item.source {
                InputDataSource::Disk(ref p) => fs::read(p)?,
                InputDataSource::Memory(v) => v,
            };
            let size = data.len() as u64;
            let file_hash = hash_blake3(&data);

            if let Some(old_entry) = merged_files.get(&item.archive_path) {
                if old_entry.file_blake3 == file_hash && old_entry.size == size {
                    files_unchanged += 1;
                    sink.record_skipped_bytes(size);
                    continue;
                }
                files_modified += 1;
            } else {
                files_added += 1;
            }

            let is_text = !item.incompressible && is_likely_text(&data);
            let is_exec =
                !is_text && !item.incompressible && is_native_executable(&item.archive_path, &data);
            let skip_file = !is_text
                && !is_exec
                && is_file_effectively_incompressible(&item.archive_path, &data, tier);

            // Whole-file dedup against previous snapshots (e.g., copied/renamed files need 0 new bytes!)
            if let Some(prev_same) = existing_by_hash.get(&file_hash) {
                if prev_same.size == size {
                    sink.record_skipped_bytes(size);
                    merged_files.insert(
                        item.archive_path.clone(),
                        FileEntry {
                            path: item.archive_path,
                            size,
                            mtime: item.mtime,
                            mode: 0o644,
                            is_text,
                            file_blake3: file_hash,
                            extents: prev_same.extents.clone(),
                        },
                    );
                    continue;
                }
            }

            let mut extents = Vec::new();
            if !data.is_empty() {
                let split_target = if is_text {
                    target_text_chunk
                } else {
                    large_bin_chunk
                };
                let splits = fastcdc_split(&data, split_target, is_text);
                for (s, e) in splits {
                    let slice = &data[s..e];
                    let h = hash_blake3(slice);
                    let lc = if is_text {
                        slice.iter().filter(|&&b| b == b'\n').count() as u32
                    } else {
                        0
                    };
                    let chunk_id = if let Some(&existing_cid) = dedup_map.get(&h) {
                        if is_text {
                            sink.mark_existing_text(existing_cid, slice);
                        }
                        sink.record_skipped_bytes(slice.len() as u64);
                        existing_cid
                    } else {
                        let cid = sink.push_block(RawBlock {
                            data: slice.to_vec(),
                            blake3: h,
                            is_text,
                            use_bcj_x86: is_exec,
                            skip_compress: skip_file,
                        })?;
                        dedup_map.insert(h, cid);
                        cid
                    };
                    extents.push(FileExtent {
                        chunk_id,
                        offset_in_chunk: 0,
                        len: (e - s) as u32,
                        line_count: lc,
                    });
                }
            }

            let new_entry = FileEntry {
                path: item.archive_path.clone(),
                size,
                mtime: item.mtime,
                mode: 0o644,
                is_text,
                file_blake3: file_hash,
                extents,
            };
            if !is_text
                && !new_entry.extents.is_empty()
                && size > 0
                && size <= MAX_RICH_DOC_BYTES
                && is_rich_document(&item.archive_path)
            {
                if let Some(txt) = extract_document_text(&item.archive_path, &data) {
                    sink.index_extra_text(new_entry.extents[0].chunk_id, &txt);
                }
            }
            existing_by_hash.insert(file_hash, new_entry.clone());
            merged_files.insert(item.archive_path, new_entry);
        }

        // Flush final wave of appended chunks to disk!
        sink.flush_wave()?;

        let new_chunks_written = sink.chunk_entries.len();
        let delta_raw_total = sink.unique_raw_written;
        all_chunks.extend(sink.chunk_entries);

        let updated_index: Option<(u32, Vec<(u32, IndexBucket)>)> =
            if let Some(nb) = fixed_index_buckets {
                sink.index_builder
                    .take()
                    .map(|b| (nb, b.finish()))
            } else if sink.indexed_cids.len() >= 2 {
                let nb = ((sink.indexed_cids.len() / 16) as u32).clamp(1, DEFAULT_NUM_BUCKETS);
                sink.index_builder
                    .take()
                    .map(|b| (nb, b.finish_repartitioned(nb)))
            } else {
                None
            };

        emitter.emit(
            true,
            "尾部原子提交快照",
            0.92,
            delta_raw_total,
            delta_raw_total.max(1),
            format!("正在提交历史快照 v{new_version}..."),
        );

        let mut manifest_entries: Vec<FileEntry> = merged_files.into_values().collect();
        manifest_entries.sort_by(|a, b| a.path.cmp(&b.path));

        let ct_raw = encode_chunk_table(&all_chunks);
        let (ct_offset, ct_bytes) = write_section(
            &mut writer,
            &mut cursor,
            SectionType::ChunkTable,
            0,
            &ct_raw,
            meta_keys,
        )?;

        let manifest = Manifest {
            entries: manifest_entries,
        };
        let mf_raw = manifest.encode();
        let (mf_offset, mf_bytes) = write_section(
            &mut writer,
            &mut cursor,
            SectionType::Manifest,
            0,
            &mf_raw,
            meta_keys,
        )?;

        let (idx_dir_offset, idx_dir_bytes) = if let Some((num_buckets, buckets)) = updated_index {
            let encoded_buckets: Vec<(u32, Vec<u8>)> = buckets
                .into_par_iter()
                .map(|(bid, bucket)| -> Result<(u32, Vec<u8>), MizarError> {
                    let b_raw = bucket.encode()?;
                    let sec =
                        encode_section_bytes(SectionType::IndexBucket, bid, &b_raw, index_keys)?;
                    Ok((bid, sec))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let mut bucket_refs = Vec::with_capacity(encoded_buckets.len());
            for (bid, b_bytes) in encoded_buckets {
                let b_off = cursor;
                writer.write_all(&b_bytes)?;
                cursor += b_bytes.len() as u64;
                bucket_refs.push(IndexBucketRef {
                    bucket_id: bid,
                    offset: b_off,
                    len: b_bytes.len() as u64,
                });
            }
            let idx_dir = IndexDirectory {
                num_buckets,
                total_chunks: all_chunks.len() as u32,
                buckets: bucket_refs,
            };
            let dir_raw = idx_dir.encode();
            write_section(
                &mut writer,
                &mut cursor,
                SectionType::IndexDir,
                0,
                &dir_raw,
                index_keys,
            )?
        } else {
            (0u64, Vec::new())
        };

        let root_hash = if let Some(ref keys) = existing_keys_arc {
            keys.compute_root_mac(
                &header_raw,
                &ct_bytes,
                &mf_bytes,
                &idx_dir_bytes,
                prev_footer_offset,
            )
        } else {
            compute_root_hash(
                &header_raw,
                &ct_bytes,
                &mf_bytes,
                &idx_dir_bytes,
                prev_footer_offset,
            )
        };
        let footer = SnapshotFooter {
            chunk_table_offset: ct_offset,
            chunk_table_len: ct_bytes.len() as u64,
            manifest_offset: mf_offset,
            manifest_len: mf_bytes.len() as u64,
            index_dir_offset: idx_dir_offset,
            index_dir_len: idx_dir_bytes.len() as u64,
            prev_footer_offset,
            root_hash,
        };
        writer.write_all(&footer.encode())?;
        cursor += FOOTER_SIZE as u64;
        let inner_file = writer.into_inner().map_err(|e| e.into_error())?;
        inner_file.sync_all()?;
        Ok((
            cursor,
            files_added,
            files_modified,
            files_unchanged,
            new_chunks_written,
            delta_raw_total,
        ))
    })();

    let (
        new_total_size,
        files_added,
        files_modified,
        files_unchanged,
        new_chunks_written,
        delta_raw_total,
    ) = match append_res {
        Ok(v) => v,
        Err(e) => {
            // Roll back cleanly to exact pre-append EOF so v1 remains 100% intact!
            let _ = rollback_handle.set_len(old_archive_size);
            return Err(e);
        }
    };

    emitter.emit(
        true,
        "增量追加完成",
        1.0,
        delta_raw_total,
        delta_raw_total,
        "完成",
    );
    Ok(AppendStats {
        archive_path: archive_path.to_path_buf(),
        new_version,
        files_added,
        files_modified,
        files_unchanged,
        new_chunks_written,
        bytes_appended: new_total_size.saturating_sub(old_archive_size),
        total_archive_bytes: new_total_size,
        elapsed_ms: start_time.elapsed().as_millis(),
    })
}

/// Incrementally removes one or more archive files or folder prefixes by committing a new
/// crash-safe snapshot (`v(N+1)`) at EOF without re-compressing remaining data.
/// Previous snapshots remain intact for undo / version diff; call `compact_archive` to physically reclaim disk space.
pub fn remove_paths(
    archive_path: &Path,
    targets: &[String],
    password: Option<&str>,
) -> Result<RemoveStats, MizarError> {
    remove_paths_with_progress(archive_path, targets, password, None)
}

/// Incremental snapshot removal with real-time progress callbacks.
pub fn remove_paths_with_progress(
    archive_path: &Path,
    targets: &[String],
    password: Option<&str>,
    progress: Option<ProgressCallback<'_>>,
) -> Result<RemoveStats, MizarError> {
    let start_time = Instant::now();
    let emitter = ProgressThrottle::new(progress);
    emitter.emit(true, "校验现有压缩包", 0.10, 0, 0, "正在打开压缩包并匹配待移除条目...");

    if targets.is_empty() {
        return Err(MizarError::InvalidInput(
            "no archive paths or folders provided for removal".into(),
        ));
    }

    let normalized_targets: Vec<String> = targets
        .iter()
        .map(|t| t.replace('\\', "/").trim_matches('/').to_string())
        .filter(|t| !t.is_empty())
        .collect();
    if normalized_targets.is_empty() {
        return Err(MizarError::InvalidInput(
            "invalid empty removal target".into(),
        ));
    }

    let existing = MizarArchive::open(archive_path, password)?;
    if existing.header.encryption_mode.is_multi_scope() {
        return Err(MizarError::InvalidInput(
            "多密码分权限压缩包暂不支持尾部增量修改或瘦身，请修改源目录后重新打包".into(),
        ));
    }
    if existing.header.encryption_mode.is_encrypted() && existing.keys.is_none() {
        return Err(MizarError::PasswordRequired);
    }

    let old_snaps = existing.list_snapshots()?;
    let new_version = old_snaps.len() + 1;
    let old_archive_size = existing.archive_size;
    let prev_footer_offset = existing.footer_offset;
    let header_raw = existing.header_raw;
    let existing_footer = existing.footer.clone();
    let existing_keys_arc = existing.keys.clone();
    let meta_keys_arc = if existing.header.encryption_mode.encrypts_metadata() {
        existing.keys.clone()
    } else {
        None
    };
    let meta_keys = meta_keys_arc.as_deref();

    let mut remaining_entries = Vec::with_capacity(existing.manifest.entries.len());
    let mut files_removed = 0usize;
    for entry in &existing.manifest.entries {
        let matched = normalized_targets.iter().any(|t| {
            entry.path == *t
                || (entry.path.len() > t.len()
                    && entry.path.starts_with(t.as_str())
                    && entry.path.as_bytes()[t.len()] == b'/')
        });
        if matched {
            files_removed += 1;
        } else {
            remaining_entries.push(entry.clone());
        }
    }

    if files_removed == 0 {
        return Err(MizarError::FileNotFound(normalized_targets.join(", ")));
    }

    // Read existing ChunkTable & IndexDir raw section bytes so we reuse their on-disk offsets with 0 duplication
    // while computing the new authenticated root MAC/hash cleanly.
    let ct_bytes = read_slice_checked(
        existing.reader.as_ref(),
        existing.archive_size,
        existing_footer.chunk_table_offset,
        existing_footer.chunk_table_len,
    )?;
    let idx_dir_bytes = if existing_footer.index_dir_len > 0 {
        read_slice_checked(
            existing.reader.as_ref(),
            existing.archive_size,
            existing_footer.index_dir_offset,
            existing_footer.index_dir_len,
        )?
    } else {
        Vec::new()
    };
    let files_remaining = remaining_entries.len();
    drop(existing);

    emitter.emit(
        true,
        "提交增量移除快照",
        0.65,
        0,
        0,
        format!("正在提交快照 v{new_version}（移除 {files_removed} 个文件，无需重新压缩）..."),
    );

    let mut file = OpenOptions::new().read(true).write(true).open(archive_path)?;
    if file.metadata()?.len() != old_archive_size {
        return Err(MizarError::IntegrityFailed(
            "archive file was modified concurrently during remove".into(),
        ));
    }
    file.seek(SeekFrom::Start(old_archive_size))?;
    let mut cursor = old_archive_size;

    let append_res = (|| -> Result<u64, MizarError> {
        let manifest = Manifest {
            entries: remaining_entries,
        };
        let mf_raw = manifest.encode();
        let (mf_offset, mf_bytes) =
            write_section(&mut file, &mut cursor, SectionType::Manifest, 0, &mf_raw, meta_keys)?;

        let root_hash = if let Some(ref keys) = existing_keys_arc {
            keys.compute_root_mac(
                &header_raw,
                &ct_bytes,
                &mf_bytes,
                &idx_dir_bytes,
                prev_footer_offset,
            )
        } else {
            compute_root_hash(
                &header_raw,
                &ct_bytes,
                &mf_bytes,
                &idx_dir_bytes,
                prev_footer_offset,
            )
        };
        let footer = SnapshotFooter {
            chunk_table_offset: existing_footer.chunk_table_offset,
            chunk_table_len: existing_footer.chunk_table_len,
            manifest_offset: mf_offset,
            manifest_len: mf_bytes.len() as u64,
            index_dir_offset: existing_footer.index_dir_offset,
            index_dir_len: existing_footer.index_dir_len,
            prev_footer_offset,
            root_hash,
        };
        file.write_all(&footer.encode())?;
        cursor += FOOTER_SIZE as u64;
        file.sync_all()?;
        Ok(cursor)
    })();

    let new_total_size = match append_res {
        Ok(sz) => sz,
        Err(e) => {
            let _ = file.set_len(old_archive_size);
            return Err(e);
        }
    };

    emitter.emit(true, "增量移除完成", 1.0, 0, 0, "完成");
    Ok(RemoveStats {
        archive_path: archive_path.to_path_buf(),
        new_version,
        files_removed,
        files_remaining,
        bytes_appended: new_total_size.saturating_sub(old_archive_size),
        total_archive_bytes: new_total_size,
        elapsed_ms: start_time.elapsed().as_millis(),
    })
}

/// Rewrites an archive atomically to physically reclaim disk space from removed files and
/// superseded snapshots: 100% live chunks are copied/re-wrapped WITHOUT re-compression,
/// partially dead solid chunks are repacked tightly, and dead chunks are dropped.
pub fn compact_archive(
    archive_path: &Path,
    password: Option<&str>,
) -> Result<CompactStats, MizarError> {
    compact_archive_with_progress(archive_path, password, None)
}

/// Space-reclaiming atomic archive compaction with real-time progress callbacks.
pub fn compact_archive_with_progress(
    archive_path: &Path,
    password: Option<&str>,
    progress: Option<ProgressCallback<'_>>,
) -> Result<CompactStats, MizarError> {
    let start_time = Instant::now();
    let emitter = ProgressThrottle::new(progress);
    emitter.emit(true, "分析活跃数据块", 0.04, 0, 0, "正在扫描当前快照引用的有效块...");

    let existing = MizarArchive::open(archive_path, password)?;
    if existing.header.encryption_mode.is_multi_scope() {
        return Err(MizarError::InvalidInput(
            "多密码分权限压缩包暂不支持尾部增量修改或瘦身，请修改源目录后重新打包".into(),
        ));
    }
    if existing.header.encryption_mode.is_encrypted() && existing.keys.is_none() {
        return Err(MizarError::PasswordRequired);
    }

    let old_archive_bytes = existing.archive_size;
    let tier = existing.header.tier;
    let want_index = existing.header.has_search_index() || existing.index_dir.is_some();

    // 1. Collect referenced byte intervals per chunk_id to distinguish full-live vs partial-live vs dead chunks.
    let mut chunk_intervals: HashMap<u32, Vec<(u32, u32)>> = HashMap::new();
    let mut chunk_has_text: HashMap<u32, bool> = HashMap::new();
    for entry in &existing.manifest.entries {
        for ext in &entry.extents {
            chunk_intervals
                .entry(ext.chunk_id)
                .or_default()
                .push((ext.offset_in_chunk, ext.len));
            if entry.is_text {
                chunk_has_text.insert(ext.chunk_id, true);
            }
        }
    }

    let mut full_live_cids: Vec<u32> = Vec::new();
    let mut partial_live_cids: Vec<u32> = Vec::new();
    let mut chunks_dropped = 0usize;

    for (cid_usize, chunk) in existing.chunks.iter().enumerate() {
        let cid = cid_usize as u32;
        let Some(intervals) = chunk_intervals.get(&cid) else {
            chunks_dropped += 1;
            continue;
        };
        let covered = union_interval_bytes(intervals);
        if covered >= chunk.raw_len as u64 {
            full_live_cids.push(cid);
        } else if covered > 0 {
            partial_live_cids.push(cid);
        } else {
            chunks_dropped += 1;
        }
    }

    let chunks_kept_raw = full_live_cids.len();
    let chunks_repacked = partial_live_cids.len();
    let total_live_chunks = chunks_kept_raw + chunks_repacked;

    // Assign deterministic new chunk IDs: full-live chunks first, then repacked partial chunks.
    let mut old_to_new_full: HashMap<u32, u32> = HashMap::with_capacity(chunks_kept_raw);
    for (idx, &old_cid) in full_live_cids.iter().enumerate() {
        old_to_new_full.insert(old_cid, idx as u32);
    }

    // 2. Process partially-dead solid chunks: decode once, keep ONLY live slices, re-compress tightly!
    let mut partial_slice_remap: HashMap<(u32, u32, u32), (u32, u32)> = HashMap::new();
    let mut repacked_chunks: Vec<(u32, Codec, u32, [u8; 32], [u8; 24], Vec<u8>, Option<Vec<u8>>)> =
        Vec::with_capacity(chunks_repacked);

    let total_repack_bytes: u64 = partial_live_cids
        .iter()
        .map(|&cid| existing.chunks[cid as usize].raw_len as u64)
        .sum();
    let mut done_repack = 0u64;

    for (p_idx, &old_cid) in partial_live_cids.iter().enumerate() {
        let new_cid = (chunks_kept_raw + p_idx) as u32;
        emitter.emit(
            false,
            "重排固实块释放空间",
            0.10 + 0.35 * ((p_idx as f32) / (chunks_repacked.max(1) as f32)),
            done_repack,
            total_repack_bytes.max(1),
            format!("正在整理固实块 {}/{}", p_idx + 1, chunks_repacked),
        );
        let plain = existing.read_and_decode_chunk(old_cid, None)?;
        done_repack += plain.len() as u64;

        let mut unique_slices: Vec<(u32, u32)> = chunk_intervals[&old_cid].clone();
        unique_slices.sort_unstable();
        unique_slices.dedup();

        let mut packed_buf = Vec::new();
        for (off, len) in unique_slices {
            let new_off = packed_buf.len() as u32;
            let s = off as usize;
            let e = s + len as usize;
            packed_buf.extend_from_slice(&plain[s..e]);
            partial_slice_remap.insert((old_cid, off, len), (new_cid, new_off));
        }

        let is_text = chunk_has_text.get(&old_cid).copied().unwrap_or(false);
        let use_bcj = !is_text && is_native_executable("", &packed_buf);
        let new_blake3 = hash_blake3(&packed_buf);
        let raw_len = packed_buf.len() as u32;
        let (codec, comp) = compress_block_with_progress(&packed_buf, tier, false, use_bcj, None)?;
        let (nonce, payload) = if let Some(ref keys) = existing.keys {
            keys.encrypt_chunk(new_cid, codec, raw_len, &comp)?
        } else {
            ([0u8; 24], comp)
        };
        let keep_text = if want_index && is_text {
            Some(packed_buf)
        } else {
            None
        };
        repacked_chunks.push((new_cid, codec, raw_len, new_blake3, nonce, payload, keep_text));
    }

    // 3. Remap live Manifest extents cleanly to new chunk IDs & offsets.
    let mut new_manifest_entries: Vec<FileEntry> = Vec::with_capacity(existing.manifest.entries.len());
    let mut live_text_new_cids: BTreeSet<u32> = BTreeSet::new();
    for entry in &existing.manifest.entries {
        let mut new_extents = Vec::with_capacity(entry.extents.len());
        for ext in &entry.extents {
            if let Some(&new_cid) = old_to_new_full.get(&ext.chunk_id) {
                if entry.is_text {
                    live_text_new_cids.insert(new_cid);
                }
                new_extents.push(FileExtent {
                    chunk_id: new_cid,
                    offset_in_chunk: ext.offset_in_chunk,
                    len: ext.len,
                    line_count: ext.line_count,
                });
            } else if let Some(&(new_cid, new_off)) =
                partial_slice_remap.get(&(ext.chunk_id, ext.offset_in_chunk, ext.len))
            {
                if entry.is_text {
                    live_text_new_cids.insert(new_cid);
                }
                new_extents.push(FileExtent {
                    chunk_id: new_cid,
                    offset_in_chunk: new_off,
                    len: ext.len,
                    line_count: ext.line_count,
                });
            } else {
                return Err(MizarError::IntegrityFailed(format!(
                    "internal compact error: missing remap for chunk #{}",
                    ext.chunk_id
                )));
            }
        }
        new_manifest_entries.push(FileEntry {
            path: entry.path.clone(),
            size: entry.size,
            mtime: entry.mtime,
            mode: entry.mode,
            is_text: entry.is_text,
            file_blake3: entry.file_blake3,
            extents: new_extents,
        });
    }

    // 4. Rebuild spotless search index over live text chunks & rich documents (zero stale deleted-file postings).
    let live_rich_docs: Vec<(&FileEntry, u32)> = existing
        .manifest
        .entries
        .iter()
        .zip(new_manifest_entries.iter())
        .filter(|(old_e, new_e)| {
            !old_e.is_text
                && !new_e.extents.is_empty()
                && old_e.size > 0
                && old_e.size <= MAX_RICH_DOC_BYTES
                && is_rich_document(&old_e.path)
        })
        .map(|(old_e, new_e)| (old_e, new_e.extents[0].chunk_id))
        .collect();
    let mut live_indexed_cids = live_text_new_cids.clone();
    for &(_, new_cid) in &live_rich_docs {
        live_indexed_cids.insert(new_cid);
    }
    let actually_write_index = want_index && live_indexed_cids.len() >= 2;
    let effective_num_buckets = if actually_write_index {
        ((live_indexed_cids.len() / 16) as u32).clamp(1, DEFAULT_NUM_BUCKETS)
    } else {
        0
    };
    let built_buckets: Vec<(u32, IndexBucket)> = if actually_write_index {
        emitter.emit(true, "重建干净全文索引", 0.50, 0, 0, "正在为剩余活跃文本与文档块重建索引...");
        let mut idx_builder = IndexBuilder::new(effective_num_buckets);
        for &old_cid in &full_live_cids {
            let new_cid = old_to_new_full[&old_cid];
            if live_text_new_cids.contains(&new_cid) {
                let plain = existing.read_and_decode_chunk(old_cid, None)?;
                let text = String::from_utf8_lossy(&plain);
                idx_builder.index_chunk(new_cid, &text);
            }
        }
        for (new_cid, _, _, _, _, _, maybe_text) in &repacked_chunks {
            if let Some(ref plain) = maybe_text {
                let text = String::from_utf8_lossy(plain);
                idx_builder.index_chunk(*new_cid, &text);
            }
        }
        for (old_e, new_cid) in &live_rich_docs {
            if let Ok(bytes) = existing.read_file(&old_e.path) {
                if let Some(txt) = extract_document_text(&old_e.path, &bytes) {
                    idx_builder.index_chunk(*new_cid, &txt);
                }
            }
        }
        idx_builder.finish()
    } else {
        Vec::new()
    };

    // 5. Write compacted archive atomically via temp sibling + fsync + MoveFileExW!
    emitter.emit(
        true,
        "写出活跃数据块",
        0.60,
        0,
        total_live_chunks as u64,
        format!("直拷 {chunks_kept_raw} 块 · 重排 {chunks_repacked} 块 · 回收 {chunks_dropped} 个死块"),
    );

    let tmp_path = make_temp_sibling(archive_path);
    let existing_keys_arc = existing.keys.clone();
    let meta_keys_arc = if existing.header.encryption_mode.encrypts_metadata() {
        existing.keys.clone()
    } else {
        None
    };
    let meta_keys = meta_keys_arc.as_deref();
    let index_keys = if existing.header.encryption_mode.is_encrypted() {
        existing_keys_arc.as_deref()
    } else {
        None
    };

    let mut new_header = existing.header.clone();
    new_header.flags = if actually_write_index {
        FLAG_HAS_SEARCH_INDEX
    } else {
        0
    };
    if let Some(ref keys) = existing_keys_arc {
        new_header.key_verifier = keys.key_verifier_for_header(&new_header.encode_prefix());
    } else {
        new_header.key_verifier = [0u8; 32];
    }
    let header_bytes = new_header.encode();

    let write_res = (|| -> Result<u64, MizarError> {
        let mut out = File::create(&tmp_path)?;
        out.write_all(&header_bytes)?;
        let mut cursor = HEADER_SIZE as u64;
        let mut new_chunk_entries = Vec::with_capacity(total_live_chunks);

        // Stream full-live chunks directly (zero decompression & zero re-compression!)
        for (idx, &old_cid) in full_live_cids.iter().enumerate() {
            let new_cid = idx as u32;
            let old_entry = &existing.chunks[old_cid as usize];
            let raw_payload = existing.read_raw_chunk(old_cid)?;
            let (nonce, payload) = if let Some(ref keys) = existing_keys_arc {
                if new_cid == old_cid {
                    (old_entry.nonce, raw_payload)
                } else {
                    // Re-bind AEAD AAD to new_cid without decompressing or re-compressing!
                    let comp = keys.decrypt_chunk(
                        old_cid,
                        old_entry.codec,
                        old_entry.raw_len,
                        &old_entry.nonce,
                        &raw_payload,
                    )?;
                    keys.encrypt_chunk(new_cid, old_entry.codec, old_entry.raw_len, &comp)?
                }
            } else {
                ([0u8; 24], raw_payload)
            };
            let offset = cursor;
            let comp_len = payload.len() as u32;
            out.write_all(&payload)?;
            cursor += payload.len() as u64;
            new_chunk_entries.push(ChunkEntry {
                offset,
                comp_len,
                raw_len: old_entry.raw_len,
                codec: old_entry.codec,
                flags: old_entry.flags,
                blake3: old_entry.blake3,
                nonce,
            });
            emitter.emit(
                false,
                "写出活跃数据块",
                0.60 + 0.30 * ((idx + 1) as f32 / total_live_chunks.max(1) as f32),
                (idx + 1) as u64,
                total_live_chunks as u64,
                format!("已写入 {} / {} 活跃块", idx + 1, total_live_chunks),
            );
        }

        // Write repacked partial solid chunks
        for (_, codec, raw_len, blake3, nonce, payload, _) in repacked_chunks {
            let offset = cursor;
            let comp_len = payload.len() as u32;
            out.write_all(&payload)?;
            cursor += payload.len() as u64;
            new_chunk_entries.push(ChunkEntry {
                offset,
                comp_len,
                raw_len,
                codec,
                flags: 0,
                blake3,
                nonce,
            });
        }

        let ct_raw = encode_chunk_table(&new_chunk_entries);
        let (ct_offset, ct_bytes) =
            write_section(&mut out, &mut cursor, SectionType::ChunkTable, 0, &ct_raw, meta_keys)?;

        let manifest = Manifest {
            entries: new_manifest_entries,
        };
        let mf_raw = manifest.encode();
        let (mf_offset, mf_bytes) =
            write_section(&mut out, &mut cursor, SectionType::Manifest, 0, &mf_raw, meta_keys)?;

        let (idx_dir_offset, idx_dir_bytes) = if actually_write_index {
            let mut bucket_refs = Vec::with_capacity(built_buckets.len());
            for (bid, bucket) in built_buckets {
                let b_raw = bucket.encode()?;
                let (b_off, b_bytes) = write_section(
                    &mut out,
                    &mut cursor,
                    SectionType::IndexBucket,
                    bid,
                    &b_raw,
                    index_keys,
                )?;
                bucket_refs.push(IndexBucketRef {
                    bucket_id: bid,
                    offset: b_off,
                    len: b_bytes.len() as u64,
                });
            }
            let idx_dir = IndexDirectory {
                num_buckets: effective_num_buckets,
                total_chunks: new_chunk_entries.len() as u32,
                buckets: bucket_refs,
            };
            let dir_raw = idx_dir.encode();
            write_section(&mut out, &mut cursor, SectionType::IndexDir, 0, &dir_raw, index_keys)?
        } else {
            (0u64, Vec::new())
        };

        let root_hash = if let Some(ref keys) = existing_keys_arc {
            keys.compute_root_mac(&header_bytes, &ct_bytes, &mf_bytes, &idx_dir_bytes, 0)
        } else {
            compute_root_hash(&header_bytes, &ct_bytes, &mf_bytes, &idx_dir_bytes, 0)
        };
        let footer = SnapshotFooter {
            chunk_table_offset: ct_offset,
            chunk_table_len: ct_bytes.len() as u64,
            manifest_offset: mf_offset,
            manifest_len: mf_bytes.len() as u64,
            index_dir_offset: idx_dir_offset,
            index_dir_len: idx_dir_bytes.len() as u64,
            prev_footer_offset: 0,
            root_hash,
        };
        out.write_all(&footer.encode())?;
        cursor += FOOTER_SIZE as u64;
        out.sync_all()?;
        Ok(cursor)
    })();

    let live_files = existing.manifest.entries.len();
    drop(existing);

    let new_archive_bytes = match write_res {
        Ok(sz) => {
            atomic_replace_file(&tmp_path, archive_path)?;
            sz
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
    };

    emitter.emit(true, "整理瘦身完成", 1.0, total_live_chunks as u64, total_live_chunks as u64, "完成");
    Ok(CompactStats {
        archive_path: archive_path.to_path_buf(),
        live_files,
        chunks_kept_raw,
        chunks_repacked,
        chunks_dropped,
        old_archive_bytes,
        new_archive_bytes,
        bytes_reclaimed: old_archive_bytes.saturating_sub(new_archive_bytes),
        elapsed_ms: start_time.elapsed().as_millis(),
    })
}

fn union_interval_bytes(intervals: &[(u32, u32)]) -> u64 {
    if intervals.is_empty() {
        return 0;
    }
    let mut sorted: Vec<(u64, u64)> = intervals
        .iter()
        .map(|&(s, len)| (s as u64, s as u64 + len as u64))
        .collect();
    sorted.sort_unstable();
    let mut total = 0u64;
    let mut cur_s = sorted[0].0;
    let mut cur_e = sorted[0].1;
    for (s, e) in sorted.into_iter().skip(1) {
        if s <= cur_e {
            cur_e = cur_e.max(e);
        } else {
            total += cur_e - cur_s;
            cur_s = s;
            cur_e = e;
        }
    }
    total + (cur_e - cur_s)
}
