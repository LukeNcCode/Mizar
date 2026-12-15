use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use mizar_chunk::{
    compress_block_with_progress, fastcdc_split, hash_blake3, is_file_effectively_incompressible,
    is_incompressible_extension, is_likely_text, is_native_executable,
    is_native_executable_with_len, is_sample_incompressible,
};
use mizar_crypto::{generate_random_key, generate_salt, KdfParams, MasterKeys, SlotWrapKey};
use mizar_format::path_safety::normalize_archive_path;
use mizar_format::{
    encode_chunk_table, ChunkEntry, Codec, CompartmentGrant, EncryptionMode, FileEntry,
    FileExtent, FileHeader, FormatError, IndexBucketRef, IndexDirectory, KeyGrant, KeyRing,
    KeySlot, KeySlotSummary, Manifest, SectionType, SnapshotFooter, Tier, FLAG_HAS_SEARCH_INDEX,
    FOOTER_SIZE, FORMAT_VERSION_MAJOR, FORMAT_VERSION_MINOR, HEADER_SIZE,
};
use mizar_index::{IndexBucket, IndexBuilder};
use rayon::prelude::*;
use zeroize::Zeroizing;

use crate::doc_extract::{extract_document_text, is_rich_document, MAX_RICH_DOC_BYTES};
use crate::io_utils::{
    atomic_rename_new_file, atomic_replace_file, collect_multiple_inputs, compute_root_hash,
    encode_section_bytes, make_temp_sibling, write_section, InputDataSource, InputFileItem,
};
use crate::types::{
    MizarError, PackOptions, PackStats, ProgressCallback, ProgressThrottle, VirtualInputFile,
};

pub(crate) struct RawBlock {
    pub(crate) data: Vec<u8>,
    pub(crate) blake3: [u8; 32],
    pub(crate) is_text: bool,
    pub(crate) use_bcj_x86: bool,
    pub(crate) skip_compress: bool,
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

pub(crate) const STREAM_LARGE_FILE_THRESHOLD: u64 = 64 * 1024 * 1024;
const INGEST_BATCH_BYTES: u64 = 128 * 1024 * 1024;
const EXTREME_DEDUP_WINDOW_BYTES: usize = 128 * 1024 * 1024;
const STREAM_WAVE_BYTES: usize = 256 * 1024 * 1024;

pub(crate) fn read_exact_or_eof(file: &mut File, buf: &mut [u8]) -> io::Result<usize> {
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

pub(crate) fn probe_large_disk_file(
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
pub(crate) struct ChunkStreamSink<'a, W: Write> {
    writer: &'a mut W,
    cursor: &'a mut u64,
    tier: Tier,
    master_keys: Option<&'a MasterKeys>,
    next_chunk_id: u32,
    flush_base_cid: u32,
    pending: Vec<(u32, RawBlock)>,
    pending_bytes: usize,
    wave_limit: usize,
    pub(crate) chunk_entries: Vec<ChunkEntry>,
    pub(crate) index_builder: Option<IndexBuilder>,
    pub(crate) indexed_cids: BTreeSet<u32>,
    mem_budget: MemBudget,
    emitter: &'a ProgressThrottle<'a>,
    progress_active: bool,
    done_bytes: &'a AtomicU64,
    done_chunks: &'a AtomicU64,
    total_planned_bytes: u64,
    phase_label: &'a str,
    progress_base: f32,
    progress_span: f32,
    pub(crate) unique_raw_written: u64,
}

impl<'a, W: Write> ChunkStreamSink<'a, W> {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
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

    pub(crate) fn emit_progress(&self, done: u64) {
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

    pub(crate) fn record_skipped_bytes(&self, len: u64) {
        if len == 0 {
            return;
        }
        let done = self.done_bytes.fetch_add(len, Ordering::Relaxed) + len;
        self.emit_progress(done);
    }

    pub(crate) fn index_extra_text(&mut self, chunk_id: u32, text: &str) {
        if let Some(ref mut builder) = self.index_builder {
            builder.index_batch_parallel(&[(chunk_id, text.as_bytes())]);
            self.indexed_cids.insert(chunk_id);
        }
    }

    pub(crate) fn mark_existing_text(&mut self, existing_cid: u32, raw_bytes: &[u8]) {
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

    pub(crate) fn push_block(&mut self, block: RawBlock) -> Result<u32, MizarError> {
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

    pub(crate) fn flush_wave(&mut self) -> Result<(), MizarError> {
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

pub(crate) struct StreamedCompartment {
    manifest_entries: Vec<FileEntry>,
    chunk_entries: Vec<ChunkEntry>,
    built_buckets: Vec<(u32, IndexBucket)>,
    effective_num_buckets: u32,
    actually_write_index: bool,
    dedup_hits: usize,
    total_raw_bytes: u64,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn stream_encode_compartment_to_writer<W: Write>(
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

