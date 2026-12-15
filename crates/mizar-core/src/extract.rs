use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use mizar_chunk::hash_blake3;
use mizar_format::path_safety::{safe_join_extract_path, verify_no_symlink_escape};
use mizar_format::{FileEntry, FormatError};
use rayon::prelude::*;

use crate::archive::MizarArchive;
use crate::io_utils::ExtractRollbackGuard;
use crate::types::{ExtractOptions, ExtractStats, MizarError, ProgressCallback, ProgressThrottle};

impl MizarArchive {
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

}
