pub mod doc_extract;
pub mod legacy;
pub mod mount;
pub mod multi_search;
pub mod rekey;
#[cfg(feature = "remote")]
pub mod remote;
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

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mizar_chunk::{
    compress_block_with_progress, compress_section_block, decompress_block_with_progress,
    decompress_section_block, fastcdc_split, hash_blake3, is_file_effectively_incompressible,
    is_incompressible_extension, is_likely_text, is_native_executable, ChunkError,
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

struct EncodedCompartment {
    manifest_entries: Vec<FileEntry>,
    encoded_chunks: Vec<(Codec, u32, [u8; 32], [u8; 24], Vec<u8>)>,
    built_buckets: Vec<(u32, IndexBucket)>,
    effective_num_buckets: u32,
    actually_write_index: bool,
    dedup_hits: usize,
    total_raw_bytes: u64,
}

fn encode_compartment_items(
    mut items: Vec<InputFileItem>,
    opts: &PackOptions,
    master_keys: Option<&MasterKeys>,
    emitter: &ProgressThrottle<'_>,
    progress_active: bool,
) -> Result<EncodedCompartment, MizarError> {
    let planned_total_bytes: u64 = items.iter().map(|i| i.size).sum();
    let total_files = items.len();
    emitter.emit(
        true,
        "读取与去重分块",
        0.04,
        0,
        planned_total_bytes,
        format!("共发现 {total_files} 个文件"),
    );
    // Sort by extension & path to cluster similar files for 7-Zip-class cross-file solid compression!
    // In Extreme tier, keep all extensions clustered together (e.g. Cover.jpg + *.mp3 share cover art!).
    if opts.tier == Tier::Extreme {
        items.sort_by(|a, b| {
            a.ext_key
                .cmp(&b.ext_key)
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
    let exec_small_threshold = exec_solid_max / 2;
    let bin_solid_max = opts.tier.binary_solid_max();
    let bin_small_threshold = opts.tier.small_file_threshold();
    let large_bin_chunk = opts.tier.large_binary_chunk_size();

    let mut raw_blocks: Vec<RawBlock> = Vec::new();
    let mut dedup_map: HashMap<[u8; 32], u32> = HashMap::new();
    let mut file_dedup_map: HashMap<[u8; 32], usize> = HashMap::new();
    let mut deferred_file_clones: Vec<(usize, usize)> = Vec::new();
    let mut dedup_hits: usize = 0;

    let mut manifest_entries: Vec<FileEntry> = Vec::with_capacity(items.len());
    let mut total_raw_bytes: u64 = 0;

    // Three separate solid packing streams:
    // (a) Text stream -> keeps <= 4 MiB chunks so zero-extract search skips 99%+ of chunks!
    // (b) Native PE/ELF executable stream -> applies x86 BCJ filter across grouped DLLs/EXEs!
    // (c) General binary stream -> up to 64 MiB solid blocks in Extreme (matches 7-Zip Ultra!).
    let mut small_text_buf: Vec<u8> = Vec::new();
    let mut small_text_refs: Vec<(usize, usize, u32, u32, u32)> = Vec::new();
    let mut small_exec_buf: Vec<u8> = Vec::new();
    let mut small_exec_refs: Vec<(usize, usize, u32, u32, u32)> = Vec::new();
    let mut small_bin_buf: Vec<u8> = Vec::new();
    let mut small_bin_refs: Vec<(usize, usize, u32, u32, u32)> = Vec::new();
    // In Extreme tier, collect general binary files for fast sub-file FastCDC dedup BEFORE parallel solid packing!
    let mut extreme_bin_candidates: Vec<(usize, Vec<u8>)> = Vec::new();

    let flush_solid = |buf: &mut Vec<u8>,
                       refs: &mut Vec<(usize, usize, u32, u32, u32)>,
                       is_text: bool,
                       use_bcj_x86: bool,
                       raw_blocks: &mut Vec<RawBlock>,
                       dedup_map: &mut HashMap<[u8; 32], u32>,
                       dedup_hits: &mut usize,
                       manifest_entries: &mut [FileEntry]| {
        if buf.is_empty() {
            return;
        }
        let data = std::mem::take(buf);
        let h = hash_blake3(&data);
        let chunk_id = if let Some(&existing) = dedup_map.get(&h) {
            *dedup_hits += 1;
            if is_text {
                raw_blocks[existing as usize].is_text = true;
            }
            existing
        } else {
            let id = raw_blocks.len() as u32;
            dedup_map.insert(h, id);
            raw_blocks.push(RawBlock {
                data,
                blake3: h,
                is_text,
                use_bcj_x86,
                skip_compress: false,
            });
            id
        };
        for (file_idx, slot, off, len, line_count) in refs.drain(..) {
            manifest_entries[file_idx].extents[slot] = FileExtent {
                chunk_id,
                offset_in_chunk: off,
                len,
                line_count,
            };
        }
    };

    for item in items {
        let data = match item.source {
            InputDataSource::Disk(ref p) => fs::read(p)?,
            InputDataSource::Memory(v) => v,
        };
        let size = data.len() as u64;
        total_raw_bytes += size;
        let read_frac = if planned_total_bytes > 0 {
            0.04 + 0.14 * (total_raw_bytes as f32 / planned_total_bytes as f32).min(1.0)
        } else {
            0.18
        };
        emitter.emit(
            false,
            "读取与去重分块",
            read_frac,
            total_raw_bytes,
            planned_total_bytes.max(total_raw_bytes),
            &item.archive_path,
        );
        let file_hash = hash_blake3(&data);
        let is_text = !item.incompressible && is_likely_text(&data);
        let is_exec = !is_text && !item.incompressible && is_native_executable(&item.archive_path, &data);
        let skip_file = !is_text
            && !is_exec
            && is_file_effectively_incompressible(&item.archive_path, &data, opts.tier);

        let file_idx = manifest_entries.len();
        manifest_entries.push(FileEntry {
            path: item.archive_path,
            size,
            mtime: item.mtime,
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
                deferred_file_clones.push((file_idx, orig_idx));
                continue;
            }
        }
        file_dedup_map.insert(file_hash, file_idx);

        if is_text && data.len() < text_small_threshold {
            if !small_text_buf.is_empty() && small_text_buf.len() + data.len() > target_text_chunk {
                flush_solid(
                    &mut small_text_buf,
                    &mut small_text_refs,
                    true,
                    false,
                    &mut raw_blocks,
                    &mut dedup_map,
                    &mut dedup_hits,
                    &mut manifest_entries,
                );
            }
            let off = small_text_buf.len() as u32;
            let lc = data.iter().filter(|&&b| b == b'\n').count() as u32;
            small_text_buf.extend_from_slice(&data);
            let slot = manifest_entries[file_idx].extents.len();
            manifest_entries[file_idx].extents.push(FileExtent {
                chunk_id: 0,
                offset_in_chunk: 0,
                len: 0,
                line_count: 0,
            });
            small_text_refs.push((file_idx, slot, off, data.len() as u32, lc));
        } else if is_exec && data.len() < exec_small_threshold {
            if !small_exec_buf.is_empty() && small_exec_buf.len() + data.len() > exec_solid_max {
                flush_solid(
                    &mut small_exec_buf,
                    &mut small_exec_refs,
                    false,
                    true,
                    &mut raw_blocks,
                    &mut dedup_map,
                    &mut dedup_hits,
                    &mut manifest_entries,
                );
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
            if opts.tier == Tier::Extreme {
                extreme_bin_candidates.push((file_idx, data));
            } else {
                if !small_bin_buf.is_empty() && small_bin_buf.len() + data.len() > bin_solid_max {
                    flush_solid(
                        &mut small_bin_buf,
                        &mut small_bin_refs,
                        false,
                        false,
                        &mut raw_blocks,
                        &mut dedup_map,
                        &mut dedup_hits,
                        &mut manifest_entries,
                    );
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
        } else {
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
                let chunk_id = if let Some(&existing) = dedup_map.get(&h) {
                    dedup_hits += 1;
                    if is_text {
                        raw_blocks[existing as usize].is_text = true;
                    }
                    existing
                } else {
                    let id = raw_blocks.len() as u32;
                    dedup_map.insert(h, id);
                    raw_blocks.push(RawBlock {
                        data: slice.to_vec(),
                        blake3: h,
                        is_text,
                        use_bcj_x86: is_exec,
                        skip_compress: skip_file,
                    });
                    id
                };
                manifest_entries[file_idx].extents.push(FileExtent {
                    chunk_id,
                    offset_in_chunk: 0,
                    len: (e - s) as u32,
                    line_count: lc,
                });
            }
        }
    }

    // Extreme tier sub-file FastCDC deduplication across general binary files:
    // Eliminates duplicated embedded blobs (e.g. album covers in MP3s, fonts in PDFs, shared assets)
    // BEFORE packing remaining unique bytes into parallel 16 MiB solid chunks across all CPU cores!
    if !extreme_bin_candidates.is_empty() {
        let total_cand_bytes: usize = extreme_bin_candidates.iter().map(|(_, d)| d.len()).sum();
        if extreme_bin_candidates.len() >= 2 && total_cand_bytes >= 128 * 1024 {
            // Parallel 32 KiB FastCDC + BLAKE3 fingerprinting across all CPU cores (< 15 ms for 50 MiB!)
            let fingerprinted: Vec<Vec<(usize, usize, [u8; 32])>> = extreme_bin_candidates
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

            // Step A: Pack each shared (repeated >= 2x) sub-block ONCE into dedicated shared solid chunks!
            let mut shared_ext_map: HashMap<[u8; 32], (u32, u32, u32)> = HashMap::new();
            let mut shared_buf: Vec<u8> = Vec::new();
            let mut shared_pending: Vec<([u8; 32], u32, u32)> = Vec::new();
            let flush_shared = |sbuf: &mut Vec<u8>,
                                spends: &mut Vec<([u8; 32], u32, u32)>,
                                smap: &mut HashMap<[u8; 32], (u32, u32, u32)>,
                                raw_blocks: &mut Vec<RawBlock>,
                                dedup_map: &mut HashMap<[u8; 32], u32>| {
                if sbuf.is_empty() {
                    return;
                }
                let data = std::mem::take(sbuf);
                let h = hash_blake3(&data);
                let cid = if let Some(&existing) = dedup_map.get(&h) {
                    existing
                } else {
                    let id = raw_blocks.len() as u32;
                    dedup_map.insert(h, id);
                    raw_blocks.push(RawBlock {
                        data,
                        blake3: h,
                        is_text: false,
                        use_bcj_x86: false,
                        skip_compress: false,
                    });
                    id
                };
                for (sh, off, len) in spends.drain(..) {
                    smap.insert(sh, (cid, off, len));
                }
            };

            for ((_, data), subs) in extreme_bin_candidates.iter().zip(fingerprinted.iter()) {
                for &(s, e, h) in subs {
                    if sub_counts.get(&h).copied().unwrap_or(0) >= 2
                        && !shared_ext_map.contains_key(&h)
                        && !shared_pending.iter().any(|(ph, _, _)| *ph == h)
                    {
                        let sl = &data[s..e];
                        if !shared_buf.is_empty() && shared_buf.len() + sl.len() > bin_solid_max {
                            flush_shared(
                                &mut shared_buf,
                                &mut shared_pending,
                                &mut shared_ext_map,
                                &mut raw_blocks,
                                &mut dedup_map,
                            );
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
                &mut shared_ext_map,
                &mut raw_blocks,
                &mut dedup_map,
            );

            // Step B: Walk each file in exact byte order, coalescing unique runs into parallel 16 MiB solid chunks
            // and referencing shared sub-blocks directly with zero duplicated bytes!
            for ((file_idx, data), subs) in
                extreme_bin_candidates.into_iter().zip(fingerprinted.into_iter())
            {
                let mut unique_run: Option<(usize, usize)> = None;
                let emit_unique = |run: (usize, usize),
                                   data: &[u8],
                                   file_idx: usize,
                                   small_bin_buf: &mut Vec<u8>,
                                   small_bin_refs: &mut Vec<(usize, usize, u32, u32, u32)>,
                                   raw_blocks: &mut Vec<RawBlock>,
                                   dedup_map: &mut HashMap<[u8; 32], u32>,
                                   dedup_hits: &mut usize,
                                   manifest_entries: &mut [FileEntry]| {
                    let sl = &data[run.0..run.1];
                    if sl.is_empty() {
                        return;
                    }
                    if !small_bin_buf.is_empty() && small_bin_buf.len() + sl.len() > bin_solid_max {
                        flush_solid(
                            small_bin_buf,
                            small_bin_refs,
                            false,
                            false,
                            raw_blocks,
                            dedup_map,
                            dedup_hits,
                            manifest_entries,
                        );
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
                };

                for (s, e, h) in subs {
                    if let Some(&(cid, off, len)) = shared_ext_map.get(&h) {
                        if let Some(run) = unique_run.take() {
                            emit_unique(
                                run,
                                &data,
                                file_idx,
                                &mut small_bin_buf,
                                &mut small_bin_refs,
                                &mut raw_blocks,
                                &mut dedup_map,
                                &mut dedup_hits,
                                &mut manifest_entries,
                            );
                        }
                        dedup_hits += 1;
                        manifest_entries[file_idx].extents.push(FileExtent {
                            chunk_id: cid,
                            offset_in_chunk: off,
                            len,
                            line_count: 0,
                        });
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
                        &mut small_bin_buf,
                        &mut small_bin_refs,
                        &mut raw_blocks,
                        &mut dedup_map,
                        &mut dedup_hits,
                        &mut manifest_entries,
                    );
                }
            }
        } else {
            for (file_idx, data) in extreme_bin_candidates {
                if !small_bin_buf.is_empty() && small_bin_buf.len() + data.len() > bin_solid_max {
                    flush_solid(
                        &mut small_bin_buf,
                        &mut small_bin_refs,
                        false,
                        false,
                        &mut raw_blocks,
                        &mut dedup_map,
                        &mut dedup_hits,
                        &mut manifest_entries,
                    );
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
    }

    flush_solid(
        &mut small_text_buf,
        &mut small_text_refs,
        true,
        false,
        &mut raw_blocks,
        &mut dedup_map,
        &mut dedup_hits,
        &mut manifest_entries,
    );
    flush_solid(
        &mut small_exec_buf,
        &mut small_exec_refs,
        false,
        true,
        &mut raw_blocks,
        &mut dedup_map,
        &mut dedup_hits,
        &mut manifest_entries,
    );
    flush_solid(
        &mut small_bin_buf,
        &mut small_bin_refs,
        false,
        false,
        &mut raw_blocks,
        &mut dedup_map,
        &mut dedup_hits,
        &mut manifest_entries,
    );

    // Resolve exact whole-file duplicates after all solid buffers have flushed
    for (dup_idx, orig_idx) in deferred_file_clones {
        let exts = manifest_entries[orig_idx].extents.clone();
        manifest_entries[dup_idx].extents = exts;
    }

    // Sort manifest entries canonically by path for clean `ls` output
    manifest_entries.sort_by(|a, b| a.path.cmp(&b.path));
    let file_count = manifest_entries.len();

    // 3. Build adaptive search index over unique text blocks AND rich documents (.docx/.xlsx/.pptx/.pdf).
    // If there is <= 1 indexed chunk total, an index cannot prune anything (scanning 1 chunk takes < 0.2ms!),
    // so skipping it saves 100% of index overhead on small archives with zero speed penalty.
    let rich_doc_texts: Vec<(u32, String)> = if opts.build_index {
        let rich_entries: Vec<&FileEntry> = manifest_entries
            .iter()
            .filter(|e| {
                !e.is_text
                    && !e.extents.is_empty()
                    && e.size > 0
                    && e.size <= MAX_RICH_DOC_BYTES
                    && is_rich_document(&e.path)
            })
            .collect();
        if !rich_entries.is_empty() {
            emitter.emit(
                true,
                "解析办公与 PDF 文档",
                0.18,
                0,
                total_raw_bytes,
                format!("正在内存中提取 {} 份 Office/PDF 文档正文...", rich_entries.len()),
            );
        }
        rich_entries
            .par_iter()
            .filter_map(|entry| {
                let mut buf = Vec::with_capacity(entry.size as usize);
                for ext in &entry.extents {
                    let blk = raw_blocks.get(ext.chunk_id as usize)?;
                    let s = ext.offset_in_chunk as usize;
                    let e = s.checked_add(ext.len as usize)?;
                    if e > blk.data.len() {
                        return None;
                    }
                    buf.extend_from_slice(&blk.data[s..e]);
                }
                let text = extract_document_text(&entry.path, &buf)?;
                Some((entry.extents[0].chunk_id, text))
            })
            .collect()
    } else {
        Vec::new()
    };

    let mut indexed_cids: BTreeSet<u32> = raw_blocks
        .iter()
        .enumerate()
        .filter(|(_, b)| b.is_text)
        .map(|(cid, _)| cid as u32)
        .collect();
    for &(cid, _) in &rich_doc_texts {
        indexed_cids.insert(cid);
    }
    let indexed_chunk_count = indexed_cids.len();
    let actually_write_index = opts.build_index && indexed_chunk_count >= 2;
    let effective_num_buckets = if actually_write_index {
        ((indexed_chunk_count / 16) as u32).clamp(1, opts.num_index_buckets.max(1))
    } else {
        0
    };
    let built_buckets: Vec<(u32, IndexBucket)> = if actually_write_index {
        emitter.emit(
            true,
            "构建全文搜索索引",
            0.20,
            0,
            total_raw_bytes,
            format!("正在索引 {indexed_chunk_count} 个文本/文档块..."),
        );
        let mut idx_builder = IndexBuilder::new(effective_num_buckets);
        for (cid, block) in raw_blocks.iter().enumerate() {
            if block.is_text {
                let text = String::from_utf8_lossy(&block.data);
                idx_builder.index_chunk(cid as u32, &text);
            }
        }
        for (cid, text) in &rich_doc_texts {
            idx_builder.index_chunk(*cid, text);
        }
        idx_builder.finish()
    } else {
        Vec::new()
    };

    // 4. Parallel multi-core compression & AEAD encryption across all CPU cores (with RAM budget guard for Extreme)!
    let unique_raw_total: u64 = raw_blocks.iter().map(|b| b.data.len() as u64).sum();
    let total_chunks_num = raw_blocks.len();
    let compressed_done_bytes = AtomicU64::new(0);
    let compressed_done_chunks = AtomicU64::new(0);
    emitter.emit(
        true,
        "多核并行压缩",
        0.22,
        0,
        unique_raw_total.max(1),
        format!("0 / {total_chunks_num} 块（{}）", opts.tier.display_name()),
    );

    // Schedule largest chunks FIRST (LPT scheduling) so critical-path 64 MiB solid blocks start at t=0ms!
    let mut work_order: Vec<usize> = (0..raw_blocks.len()).collect();
    work_order.sort_by(|&a, &b| raw_blocks[b].data.len().cmp(&raw_blocks[a].data.len()));

    let mem_budget = MemBudget::new(2 * 1024 * 1024 * 1024); // 2 GiB concurrent LZMA2 encoder cap
    let mut encoded_pairs: Vec<(usize, (Codec, u32, [u8; 32], [u8; 24], Vec<u8>))> = work_order
        .into_par_iter()
        .map(|cid| -> Result<_, MizarError> {
            let block = &raw_blocks[cid];
            let _permit = if opts.tier == Tier::Extreme && !block.skip_compress {
                let est = (block.data.len() as u64).clamp(64 * 1024, 64 * 1024 * 1024) * 12;
                Some(mem_budget.acquire(est))
            } else {
                None
            };
            let on_bytes = |delta: u64| {
                let done = compressed_done_bytes.fetch_add(delta, Ordering::Relaxed) + delta;
                let chunks_done = compressed_done_chunks.load(Ordering::Relaxed);
                let frac = if unique_raw_total > 0 {
                    0.22 + 0.68 * (done as f32 / unique_raw_total as f32).min(1.0)
                } else {
                    0.90
                };
                emitter.emit(
                    false,
                    "多核并行压缩",
                    frac,
                    done,
                    unique_raw_total,
                    format!("已完成 {chunks_done} / {total_chunks_num} 块"),
                );
            };
            let (codec, comp) = compress_block_with_progress(
                &block.data,
                opts.tier,
                block.skip_compress,
                block.use_bcj_x86,
                if progress_active { Some(&on_bytes) } else { None },
            )?;
            drop(_permit);
            let done_c = compressed_done_chunks.fetch_add(1, Ordering::Relaxed) + 1;
            let done_b = compressed_done_bytes.load(Ordering::Relaxed);
            let frac = if unique_raw_total > 0 {
                0.22 + 0.68 * (done_b as f32 / unique_raw_total as f32).min(1.0)
            } else {
                0.90
            };
            emitter.emit(
                false,
                "多核并行压缩",
                frac,
                done_b,
                unique_raw_total,
                format!("已完成 {done_c} / {total_chunks_num} 块"),
            );
            let raw_len = block.data.len() as u32;
            let (nonce, payload) = if let Some(keys) = master_keys {
                keys.encrypt_chunk(cid as u32, codec, raw_len, &comp)?
            } else {
                ([0u8; 24], comp)
            };
            Ok((cid, (codec, raw_len, block.blake3, nonce, payload)))
        })
        .collect::<Result<Vec<_>, _>>()?;
    encoded_pairs.sort_by_key(|(cid, _)| *cid);
    let encoded_chunks: Vec<(Codec, u32, [u8; 32], [u8; 24], Vec<u8>)> =
        encoded_pairs.into_iter().map(|(_, v)| v).collect();

    let _ = file_count;
    Ok(EncodedCompartment {
        manifest_entries,
        encoded_chunks,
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
        emitter.emit(true, "派生加密密钥", 0.02, 0, 0, "正在执行 Argon2id 抗暴力密钥派生...");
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

    let encoded = encode_compartment_items(
        items,
        opts,
        master_keys.as_ref(),
        &emitter,
        progress.is_some(),
    )?;
    let manifest_entries = encoded.manifest_entries;
    let file_count = manifest_entries.len();
    let encoded_chunks = encoded.encoded_chunks;
    let built_buckets = encoded.built_buckets;
    let effective_num_buckets = encoded.effective_num_buckets;
    let actually_write_index = encoded.actually_write_index;
    let dedup_hits = encoded.dedup_hits;
    let total_raw_bytes = encoded.total_raw_bytes;

    let unique_chunks = encoded_chunks.len();
    let total_payload_bytes: u64 = encoded_chunks.iter().map(|c| c.4.len() as u64).sum();
    emitter.emit(
        true,
        "原子写入磁盘",
        0.91,
        0,
        total_payload_bytes.max(1),
        "正在写入归档数据与校验尾...",
    );

    // 5. Atomic crash-safe write via temporary sibling file + fsync + rename
    let tmp_path = make_temp_sibling(&final_output);
    let write_res = (|| -> Result<u64, MizarError> {
        let mut file = File::create(&tmp_path)?;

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
        file.write_all(&header_bytes)?;
        let mut cursor: u64 = HEADER_SIZE as u64;

        // Write Data Chunk Region
        let mut chunk_entries = Vec::with_capacity(encoded_chunks.len());
        let mut written_payload: u64 = 0;
        for (codec, raw_len, blake3, nonce, payload) in encoded_chunks {
            let offset = cursor;
            let comp_len = payload.len() as u32;
            file.write_all(&payload)?;
            cursor += payload.len() as u64;
            written_payload += payload.len() as u64;
            let wfrac = if total_payload_bytes > 0 {
                0.91 + 0.07 * (written_payload as f32 / total_payload_bytes as f32).min(1.0)
            } else {
                0.98
            };
            emitter.emit(
                false,
                "原子写入磁盘",
                wfrac,
                written_payload,
                total_payload_bytes,
                "正在顺序落盘数据块...",
            );
            chunk_entries.push(ChunkEntry {
                offset,
                comp_len,
                raw_len,
                codec,
                flags: 0,
                blake3,
                nonce,
            });
        }

        let meta_keys = if opts.encryption.encrypts_metadata() {
            master_keys.as_ref()
        } else {
            None
        };
        // SECURITY: Search index buckets contain literal ASCII trigrams & CJK bigrams extracted from
        // file contents, so IndexDir & IndexBucket MUST ALWAYS be AEAD-encrypted whenever any
        // encryption mode (`ContentOnly` or `FullStealth`) is enabled!
        let index_keys = if opts.encryption.is_encrypted() {
            master_keys.as_ref()
        } else {
            None
        };

        // Write Chunk Table Section
        let ct_raw = encode_chunk_table(&chunk_entries);
        let (ct_offset, ct_bytes) =
            write_section(&mut file, &mut cursor, SectionType::ChunkTable, 0, &ct_raw, meta_keys)?;

        // Write Manifest Section
        let manifest = Manifest {
            entries: manifest_entries,
        };
        let mf_raw = manifest.encode();
        let (mf_offset, mf_bytes) =
            write_section(&mut file, &mut cursor, SectionType::Manifest, 0, &mf_raw, meta_keys)?;

        // Write Search Index Buckets + Index Directory Section
        let (idx_dir_offset, idx_dir_bytes) = if actually_write_index {
            let mut bucket_refs = Vec::with_capacity(built_buckets.len());
            for (bid, bucket) in built_buckets {
                let b_raw = bucket.encode()?;
                let (b_off, b_bytes) = write_section(
                    &mut file,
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
                total_chunks: unique_chunks as u32,
                buckets: bucket_refs,
            };
            let dir_raw = idx_dir.encode();
            write_section(&mut file, &mut cursor, SectionType::IndexDir, 0, &dir_raw, index_keys)?
        } else {
            (0u64, Vec::new())
        };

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
        file.sync_all()?;
        Ok(cursor)
    })();

    let archive_bytes = match write_res {
        Ok(size) => {
            atomic_replace_file(&tmp_path, &final_output)?;
            emitter.emit(true, "压缩完成", 1.0, total_raw_bytes, total_raw_bytes, "完成");
            size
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
            "单份归档最多支持 63 把分域钥匙（含管理员主密码共 64 把）".into(),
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
        format!("正在为 {} 把钥匙执行 Argon2id 抗暴力密钥派生...", 1 + normalized_specs.len()),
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

    let mut encoded_compartments: Vec<(u32, u64, [u8; 32], MasterKeys, EncodedCompartment)> =
        Vec::with_capacity(compartment_groups.len());
    let mut total_raw_bytes: u64 = 0;
    let mut total_unique_chunks: usize = 0;
    let mut total_dedup_hits: usize = 0;
    let mut any_index_written = false;

    for (idx, (mask, comp_items)) in compartment_groups.into_iter().enumerate() {
        let domain_id = idx as u32;
        let domain_key = generate_random_key();
        let dkeys = MasterKeys::from_raw_key(&domain_key, salt);
        let enc = encode_compartment_items(
            comp_items,
            opts,
            Some(&dkeys),
            &emitter,
            progress.is_some(),
        )?;
        total_raw_bytes += enc.total_raw_bytes;
        total_unique_chunks += enc.encoded_chunks.len();
        total_dedup_hits += enc.dedup_hits;
        if enc.actually_write_index {
            any_index_written = true;
        }
        encoded_compartments.push((domain_id, mask, domain_key, dkeys, enc));
    }

    emitter.emit(
        true,
        "写入分域加密归档",
        0.92,
        0,
        total_raw_bytes.max(1),
        format!("正在写入 {} 个隔离权限域与加密钥匙环...", encoded_compartments.len()),
    );

    let tmp_path = make_temp_sibling(&final_output);
    let write_res = (|| -> Result<u64, MizarError> {
        let mut file = File::create(&tmp_path)?;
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
        file.write_all(&header_bytes)?;
        let mut cursor: u64 = HEADER_SIZE as u64;

        let mut comp_grants: Vec<(u64, CompartmentGrant)> =
            Vec::with_capacity(encoded_compartments.len());

        for (domain_id, mask, domain_key, dkeys, enc) in encoded_compartments {
            let mut chunk_entries = Vec::with_capacity(enc.encoded_chunks.len());
            for (codec, raw_len, blake3, nonce, payload) in enc.encoded_chunks {
                let offset = cursor;
                let comp_len = payload.len() as u32;
                file.write_all(&payload)?;
                cursor += payload.len() as u64;
                chunk_entries.push(ChunkEntry {
                    offset,
                    comp_len,
                    raw_len,
                    codec,
                    flags: 0,
                    blake3,
                    nonce,
                });
            }

            let ct_raw = encode_chunk_table(&chunk_entries);
            let (ct_off, ct_bytes) = write_section(
                &mut file,
                &mut cursor,
                SectionType::ChunkTable,
                domain_id,
                &ct_raw,
                Some(&dkeys),
            )?;

            let manifest = Manifest {
                entries: enc.manifest_entries,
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

            let (idx_off, idx_bytes) = if enc.actually_write_index {
                let mut bucket_refs = Vec::with_capacity(enc.built_buckets.len());
                for (bid, bucket) in enc.built_buckets {
                    let b_raw = bucket.encode()?;
                    let (b_off, b_bytes) = write_section(
                        &mut file,
                        &mut cursor,
                        SectionType::IndexBucket,
                        bid,
                        &b_raw,
                        Some(&dkeys),
                    )?;
                    bucket_refs.push(IndexBucketRef {
                        bucket_id: bid,
                        offset: b_off,
                        len: b_bytes.len() as u64,
                    });
                }
                let idx_dir = IndexDirectory {
                    num_buckets: enc.effective_num_buckets,
                    total_chunks: chunk_entries.len() as u32,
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

            let domain_root_mac = dkeys.compute_compartment_mac(
                &header_prefix,
                domain_id,
                &ct_bytes,
                &mf_bytes,
                &idx_bytes,
            );
            comp_grants.push((
                mask,
                CompartmentGrant {
                    domain_id,
                    domain_key,
                    chunk_table_offset: ct_off,
                    chunk_table_len: ct_bytes.len() as u64,
                    manifest_offset: mf_off,
                    manifest_len: mf_bytes.len() as u64,
                    index_dir_offset: idx_off,
                    index_dir_len: idx_bytes.len() as u64,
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
        file.sync_all()?;
        Ok(cursor)
    })();

    let archive_bytes = match write_res {
        Ok(size) => {
            atomic_replace_file(&tmp_path, &final_output)?;
            emitter.emit(true, "多权限压缩完成", 1.0, total_raw_bytes, total_raw_bytes, "完成");
            size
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

pub(crate) fn write_section<W: Write>(
    file: &mut W,
    cursor: &mut u64,
    section_type: SectionType,
    section_index: u32,
    raw: &[u8],
    meta_keys: Option<&MasterKeys>,
) -> Result<(u64, Vec<u8>), MizarError> {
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
            let ext_end = file_cursor + ext.len as u64;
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
            let chunk_start = ext.offset_in_chunk as usize + rel_in_ext;
            let chunk_end = chunk_start + take_len;
            if chunk_end > chunk_bytes.len() {
                return Err(MizarError::IntegrityFailed(format!(
                    "extent out of bounds in chunk #{}",
                    ext.chunk_id
                )));
            }
            out.extend_from_slice(&chunk_bytes[chunk_start..chunk_end]);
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

        fs::create_dir_all(dest_dir)?;

        // Pre-validate every output path against Zip Slip, symlink/junction escapes & overwrite policy
        let mut target_paths = Vec::with_capacity(entries.len());
        for entry in entries {
            let dest_path =
                safe_join_extract_path(dest_dir, &entry.path).map_err(FormatError::from)?;
            verify_no_symlink_escape(dest_dir, &dest_path).map_err(FormatError::from)?;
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
                    fs::create_dir_all(parent)?;
                }
                let write_res = (|| -> Result<u64, MizarError> {
                    let mut out_file = File::create(dest_path)?;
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
                            let chunk = &decoded_map[&ext.chunk_id];
                            let s = ext.offset_in_chunk as usize;
                            let e = s + ext.len as usize;
                            let slice = &chunk[s..e];
                            out_file.write_all(slice)?;
                            hasher.update(slice);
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

            // Write and BLAKE3-verify every file in this batch, then immediately drop `decoded_map`!
            for f_i in batch_start..idx {
                let entry = entries[f_i];
                let dest_path = &target_paths[f_i];
                verify_no_symlink_escape(dest_dir, dest_path).map_err(FormatError::from)?;
                if let Some(parent) = dest_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                let write_res = (|| -> Result<u64, MizarError> {
                    let mut out_file = File::create(dest_path)?;
                    let mut hasher = blake3::Hasher::new();
                    let mut written = 0u64;
                    for ext in &entry.extents {
                        let chunk = &decoded_map[&ext.chunk_id];
                        let s = ext.offset_in_chunk as usize;
                        let e = s + ext.len as usize;
                        let slice = &chunk[s..e];
                        out_file.write_all(slice)?;
                        hasher.update(slice);
                        written += slice.len() as u64;
                    }
                    if *hasher.finalize().as_bytes() != entry.file_blake3 {
                        return Err(MizarError::IntegrityFailed(format!(
                            "extracted file '{}' BLAKE3 checksum mismatch",
                            entry.path
                        )));
                    }
                    Ok(written)
                })();
                match write_res {
                    Ok(n) => bytes_written += n,
                    Err(e) => {
                        let _ = fs::remove_file(dest_path);
                        return Err(e);
                    }
                }
                let frac = if declared_total > 0 {
                    0.02 + 0.96 * (bytes_written as f32 / declared_total as f32).min(1.0)
                } else {
                    1.0
                };
                emitter.emit(
                    false,
                    "写入目标文件",
                    frac,
                    bytes_written,
                    declared_total,
                    &entry.path,
                );
            }
        }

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
    emitter.emit(true, "校验现有归档", 0.02, 0, 0, "正在打开并校验现有归档与历史链...");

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
            "多密码分权限归档暂不支持尾部增量修改或瘦身，请修改源目录后重新打包".into(),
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
        "比对增量文件",
        0.10,
        0,
        planned_total,
        format!("共扫描 {} 个待追加文件...", new_items.len()),
    );

    let mut files_added = 0usize;
    let mut files_modified = 0usize;
    let mut files_unchanged = 0usize;
    let mut new_raw_blocks: Vec<RawBlock> = Vec::new();
    let mut new_rich_doc_texts: Vec<(u32, String)> = Vec::new();
    let mut scanned_bytes = 0u64;

    let target_text_chunk = tier.target_chunk_size();
    let large_bin_chunk = tier.large_binary_chunk_size();

    for item in new_items {
        let data = match item.source {
            InputDataSource::Disk(ref p) => fs::read(p)?,
            InputDataSource::Memory(v) => v,
        };
        let size = data.len() as u64;
        scanned_bytes += size;
        let file_hash = hash_blake3(&data);
        let frac = if planned_total > 0 {
            0.10 + 0.25 * (scanned_bytes as f32 / planned_total as f32).min(1.0)
        } else {
            0.35
        };
        emitter.emit(false, "比对增量文件", frac, scanned_bytes, planned_total, &item.archive_path);

        if let Some(old_entry) = merged_files.get(&item.archive_path) {
            if old_entry.file_blake3 == file_hash && old_entry.size == size {
                files_unchanged += 1;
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
                    existing_cid
                } else {
                    let cid = base_chunk_count + new_raw_blocks.len() as u32;
                    dedup_map.insert(h, cid);
                    new_raw_blocks.push(RawBlock {
                        data: slice.to_vec(),
                        blake3: h,
                        is_text,
                        use_bcj_x86: is_exec,
                        skip_compress: skip_file,
                    });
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
                new_rich_doc_texts.push((new_entry.extents[0].chunk_id, txt));
            }
        }
        existing_by_hash.insert(file_hash, new_entry.clone());
        merged_files.insert(item.archive_path, new_entry);
    }

    // Incrementally update existing search index buckets WITHOUT decompressing unchanged v1 chunks!
    // If v1 had <= 1 indexed chunk (so index_dir was skipped) and appending pushes total >= 2,
    // automatically construct the full-text index across v1 + v2 text & rich doc chunks!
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
    let updated_index: Option<(u32, Vec<(u32, IndexBucket)>)> =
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
            let mut builder = IndexBuilder::from_existing(old_idx_dir.num_buckets, loaded);
            for (local_idx, block) in new_raw_blocks.iter().enumerate() {
                if block.is_text {
                    let cid = base_chunk_count + local_idx as u32;
                    let text = String::from_utf8_lossy(&block.data);
                    builder.index_chunk(cid, &text);
                }
            }
            for (cid, text) in &new_rich_doc_texts {
                builder.index_chunk(*cid, text);
            }
            Some((old_idx_dir.num_buckets, builder.finish()))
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
            let mut total_indexed_cids = existing_text_cids.clone();
            for e in &existing_rich_entries {
                total_indexed_cids.insert(e.extents[0].chunk_id);
            }
            for (local_idx, block) in new_raw_blocks.iter().enumerate() {
                if block.is_text {
                    total_indexed_cids.insert(base_chunk_count + local_idx as u32);
                }
            }
            for &(cid, _) in &new_rich_doc_texts {
                total_indexed_cids.insert(cid);
            }
            let total_indexed_count = total_indexed_cids.len();
            if total_indexed_count >= 2 && (existing_text_cids.len() + existing_rich_entries.len()) <= 1 {
                let num_buckets = ((total_indexed_count / 16) as u32).clamp(1, DEFAULT_NUM_BUCKETS);
                let mut builder = IndexBuilder::new(num_buckets);
                for cid in existing_text_cids {
                    let plain = existing.read_and_decode_chunk(cid, None)?;
                    let text = String::from_utf8_lossy(&plain);
                    builder.index_chunk(cid, &text);
                }
                for e in existing_rich_entries {
                    if let Ok(bytes) = existing.read_file(&e.path) {
                        if let Some(txt) = extract_document_text(&e.path, &bytes) {
                            builder.index_chunk(e.extents[0].chunk_id, &txt);
                        }
                    }
                }
                for (local_idx, block) in new_raw_blocks.iter().enumerate() {
                    if block.is_text {
                        let cid = base_chunk_count + local_idx as u32;
                        let text = String::from_utf8_lossy(&block.data);
                        builder.index_chunk(cid, &text);
                    }
                }
                for (cid, text) in &new_rich_doc_texts {
                    builder.index_chunk(*cid, text);
                }
                Some((num_buckets, builder.finish()))
            } else {
                None
            }
        };

    // Compress & encrypt ONLY the new delta chunks in parallel (with 2 GiB RAM budget guard for Extreme)!
    let delta_raw_total: u64 = new_raw_blocks.iter().map(|b| b.data.len() as u64).sum();
    let delta_done = AtomicU64::new(0);
    emitter.emit(
        true,
        "压缩增量数据块",
        0.40,
        0,
        delta_raw_total.max(1),
        format!("仅需压缩 {} 个新增/变更块", new_raw_blocks.len()),
    );

    let mem_budget = MemBudget::new(2 * 1024 * 1024 * 1024);
    let encoded_new: Vec<(Codec, u32, [u8; 32], [u8; 24], Vec<u8>)> = new_raw_blocks
        .par_iter()
        .enumerate()
        .map(|(local_idx, block)| -> Result<_, MizarError> {
            let cid = base_chunk_count + local_idx as u32;
            let _permit = if tier == Tier::Extreme && !block.skip_compress {
                let est = (block.data.len() as u64).clamp(64 * 1024, 64 * 1024 * 1024) * 12;
                Some(mem_budget.acquire(est))
            } else {
                None
            };
            let on_bytes = |d: u64| {
                let done = delta_done.fetch_add(d, Ordering::Relaxed) + d;
                let frac = if delta_raw_total > 0 {
                    0.40 + 0.48 * (done as f32 / delta_raw_total as f32).min(1.0)
                } else {
                    0.88
                };
                emitter.emit(false, "压缩增量数据块", frac, done, delta_raw_total, "并行处理增量块...");
            };
            let (codec, comp) = compress_block_with_progress(
                &block.data,
                tier,
                block.skip_compress,
                block.use_bcj_x86,
                if progress.is_some() { Some(&on_bytes) } else { None },
            )?;
            drop(_permit);
            let raw_len = block.data.len() as u32;
            let (nonce, payload) = if let Some(ref keys) = existing_keys_arc {
                keys.encrypt_chunk(cid, codec, raw_len, &comp)?
            } else {
                ([0u8; 24], comp)
            };
            Ok((codec, raw_len, block.blake3, nonce, payload))
        })
        .collect::<Result<Vec<_>, _>>()?;

    let new_chunks_written = encoded_new.len();

    // Crash-safe append at exact EOF (old bytes 0..old_archive_size are NEVER modified!)
    emitter.emit(true, "尾部原子提交快照", 0.90, 0, 0, format!("正在提交历史快照 v{new_version}..."));
    let mut all_chunks = existing.chunks.clone();
    let mut manifest_entries: Vec<FileEntry> = merged_files.into_values().collect();
    manifest_entries.sort_by(|a, b| a.path.cmp(&b.path));

    let header_raw = existing.header_raw;
    drop(existing);

    let mut file = OpenOptions::new().read(true).write(true).open(archive_path)?;
    // TOCTOU guard: verify archive size did not change between read & write open
    if file.metadata()?.len() != old_archive_size {
        return Err(MizarError::IntegrityFailed(
            "archive file was modified concurrently during append".into(),
        ));
    }
    file.seek(SeekFrom::Start(old_archive_size))?;
    let mut cursor = old_archive_size;

    let append_res = (|| -> Result<u64, MizarError> {
        for (codec, raw_len, blake3, nonce, payload) in encoded_new {
            let offset = cursor;
            let comp_len = payload.len() as u32;
            file.write_all(&payload)?;
            cursor += payload.len() as u64;
            all_chunks.push(ChunkEntry {
                offset,
                comp_len,
                raw_len,
                codec,
                flags: 0,
                blake3,
                nonce,
            });
        }

        let ct_raw = encode_chunk_table(&all_chunks);
        let (ct_offset, ct_bytes) =
            write_section(&mut file, &mut cursor, SectionType::ChunkTable, 0, &ct_raw, meta_keys)?;

        let manifest = Manifest {
            entries: manifest_entries,
        };
        let mf_raw = manifest.encode();
        let (mf_offset, mf_bytes) =
            write_section(&mut file, &mut cursor, SectionType::Manifest, 0, &mf_raw, meta_keys)?;

        let (idx_dir_offset, idx_dir_bytes) = if let Some((num_buckets, buckets)) = updated_index {
            let mut bucket_refs = Vec::with_capacity(buckets.len());
            for (bid, bucket) in buckets {
                let b_raw = bucket.encode()?;
                let (b_off, b_bytes) = write_section(
                    &mut file,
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
                num_buckets,
                total_chunks: all_chunks.len() as u32,
                buckets: bucket_refs,
            };
            let dir_raw = idx_dir.encode();
            write_section(&mut file, &mut cursor, SectionType::IndexDir, 0, &dir_raw, index_keys)?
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
        file.write_all(&footer.encode())?;
        cursor += FOOTER_SIZE as u64;
        file.sync_all()?;
        Ok(cursor)
    })();

    let new_total_size = match append_res {
        Ok(sz) => sz,
        Err(e) => {
            // Roll back cleanly to exact pre-append EOF so v1 remains 100% intact!
            let _ = file.set_len(old_archive_size);
            return Err(e);
        }
    };

    emitter.emit(true, "增量追加完成", 1.0, delta_raw_total, delta_raw_total, "完成");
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
    emitter.emit(true, "校验现有归档", 0.10, 0, 0, "正在打开归档并匹配待移除条目...");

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
            "多密码分权限归档暂不支持尾部增量修改或瘦身，请修改源目录后重新打包".into(),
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
        format!("正在提交快照 v{new_version}（移除 {files_removed} 个文件，零重压）..."),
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
            "多密码分权限归档暂不支持尾部增量修改或瘦身，请修改源目录后重新打包".into(),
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
        "零重压写出活跃块",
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
                "零重压写出活跃块",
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
