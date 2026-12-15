use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::time::Instant;

use mizar_chunk::{
    compress_block_with_progress, fastcdc_split, hash_blake3, is_file_effectively_incompressible,
    is_likely_text, is_native_executable,
};
use mizar_format::{
    encode_chunk_table, ChunkEntry, Codec, FileEntry, FileExtent, IndexBucketRef, IndexDirectory,
    Manifest, SectionType, SnapshotFooter, Tier, FLAG_HAS_SEARCH_INDEX, FOOTER_SIZE, HEADER_SIZE,
};
use mizar_index::{IndexBucket, IndexBuilder, DEFAULT_NUM_BUCKETS};
use rayon::prelude::*;

use crate::archive::MizarArchive;
use crate::doc_extract::{extract_document_text, is_rich_document, MAX_RICH_DOC_BYTES};
use crate::io_utils::{
    atomic_replace_file, collect_multiple_inputs, compute_root_hash, decode_section,
    encode_section_bytes, make_temp_sibling, read_slice_checked, write_section, InputDataSource,
};
use crate::pack::{
    probe_large_disk_file, read_exact_or_eof, ChunkStreamSink, RawBlock,
    STREAM_LARGE_FILE_THRESHOLD,
};
use crate::types::{
    AppendStats, CompactStats, MizarError, ProgressCallback, ProgressThrottle, RemoveStats,
};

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
