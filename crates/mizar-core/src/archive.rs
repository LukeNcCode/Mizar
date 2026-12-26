use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use mizar_chunk::{decompress_block_with_progress, hash_blake3};
use mizar_crypto::{CryptoError, KdfParams, MasterKeys, SlotWrapKey};
use mizar_format::path_safety::normalize_archive_path;
use mizar_format::{
    decode_chunk_table, ChunkEntry, FileEntry, FileExtent, FileHeader, FormatError, IndexDirectory,
    KeyGrant, KeyRing, Manifest, SectionType, SnapshotFooter, FOOTER_SIZE, HEADER_SIZE,
};
use mizar_index::{IndexBucket, QueryPlan};
use rayon::prelude::*;
use regex::RegexBuilder;
use zeroize::Zeroizing;

use crate::doc_extract::{extract_document_text, is_rich_document, MAX_RICH_DOC_BYTES};
use crate::io_utils::{
    compute_root_hash, decode_section, read_slice_checked, ArchiveReader, FileArchiveReader,
};
#[cfg(feature = "remote")]
use crate::remote::{HttpArchiveReader, RemoteOptions};
use crate::types::{
    AccessScopeInfo, DiffEntry, DiffKind, MizarError, RemoteStats, SearchHit, SearchOptions,
    SearchReport, SnapshotSummary, VerifyReport,
};
use crate::volumes;

/// Handle to an opened Mizar archive (`.mzf` / `.mzb` / `.mzx`).
/// Sensitive keys are held in memory and automatically zeroized when dropped.
#[derive(Clone)]
pub struct MizarArchive {
    pub(crate) reader: Arc<dyn ArchiveReader>,
    pub(crate) archive_size: u64,
    pub(crate) footer_offset: u64,
    pub(crate) header_raw: [u8; HEADER_SIZE],
    pub(crate) header: FileHeader,
    pub(crate) footer: SnapshotFooter,
    pub(crate) chunks: Vec<ChunkEntry>,
    pub(crate) manifest: Manifest,
    pub(crate) index_dir: Option<IndexDirectory>,
    pub(crate) keys: Option<Arc<MasterKeys>>,
    pub(crate) chunk_domain_map: Option<Vec<(usize, u32)>>,
    pub(crate) domain_keys: Vec<Arc<MasterKeys>>,
    pub(crate) domain_indexes: Vec<(u32, u32, Option<IndexDirectory>)>,
    pub(crate) access_scope: Option<AccessScopeInfo>,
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
            || footer_offset
                .checked_add(FOOTER_SIZE as u64)
                .map(|end| end > archive_size)
                .unwrap_or(true)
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
                let raw_bytes: u64 = self
                    .manifest
                    .entries
                    .iter()
                    .map(|e| e.size)
                    .fold(0u64, u64::saturating_add);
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
            let raw_bytes: u64 = snap
                .manifest
                .entries
                .iter()
                .map(|e| e.size)
                .fold(0u64, u64::saturating_add);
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

    pub fn chunks(&self) -> &[ChunkEntry] {
        &self.chunks
    }

    /// Computes `(compressed_bytes, is_solid_shared)` for `entry`.
    /// When a file owns its chunks exclusively, the byte count is exact; when extents share a
    /// solid block with sibling files, returns the proportional compressed byte share and `true`.
    pub fn file_compressed_size(&self, entry: &FileEntry) -> (u64, bool) {
        if entry.size == 0 || entry.extents.is_empty() {
            return (0, false);
        }
        let mut total = 0u64;
        let mut is_solid = false;
        for ext in &entry.extents {
            let Some(chunk) = self.chunks.get(ext.chunk_id as usize) else {
                continue;
            };
            if chunk.raw_len == 0 {
                continue;
            }
            if ext.len >= chunk.raw_len {
                total = total.saturating_add(chunk.comp_len as u64);
            } else {
                is_solid = true;
                let share = ((chunk.comp_len as u128) * (ext.len as u128)
                    + (chunk.raw_len as u128) / 2)
                    / (chunk.raw_len as u128);
                total = total.saturating_add(share as u64);
            }
        }
        (total, is_solid)
    }

    /// Returns the distinct compression codecs used across `entry`'s extents in encounter order.
    pub fn file_codecs(&self, entry: &FileEntry) -> Vec<mizar_format::Codec> {
        let mut out = Vec::new();
        for ext in &entry.extents {
            if let Some(chunk) = self.chunks.get(ext.chunk_id as usize) {
                if !out.contains(&chunk.codec) {
                    out.push(chunk.codec);
                }
            }
        }
        out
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

    pub(crate) fn is_unlocked(&self) -> bool {
        !self.header.encryption_mode.is_encrypted()
            || self.keys.is_some()
            || self.access_scope.is_some()
    }

    pub(crate) fn read_raw_chunk(&self, chunk_id: u32) -> Result<Vec<u8>, MizarError> {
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

    pub(crate) fn decode_raw_chunk(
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

    pub(crate) fn read_and_decode_chunk(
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
            if ext.offset_in_chunk == 0
                && self
                    .chunks
                    .get(ext.chunk_id as usize)
                    .is_some_and(|c| c.raw_len == ext.len && c.blake3 == entry.file_blake3)
            {
                // Cryptographically equivalent: `read_and_decode_chunk` verifies
                // `blake3(&decoded) == chunk_entry.blake3 == entry.file_blake3`, and checking
                // chunk metadata first avoids double-decoding solid chunks!
                return self.read_and_decode_chunk(ext.chunk_id, None);
            }
        }

        let mut out = Vec::with_capacity(entry.size.min(64 * 1024 * 1024) as usize);
        // Bounded 2-slot chunk cache prevents unbounded RAM growth when an adversarial file
        // references dozens of distinct 64 MiB chunks!
        let mut last_chunks: Vec<(u32, Vec<u8>)> = Vec::with_capacity(2);

        for ext in &entry.extents {
            let pos = if let Some(idx) = last_chunks.iter().position(|(id, _)| *id == ext.chunk_id) {
                idx
            } else {
                let decoded = self.read_and_decode_chunk(ext.chunk_id, None)?;
                if last_chunks.len() >= 2 {
                    last_chunks.remove(0);
                }
                last_chunks.push((ext.chunk_id, decoded));
                last_chunks.len() - 1
            };
            let chunk_bytes = &last_chunks[pos].1;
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

        let target_len = entry.size.min(max_bytes as u64) as usize;
        let mut out = Vec::with_capacity(target_len.min(1024 * 1024));
        // Bounded 2-slot chunk cache prevents zero-click OOM when an untrusted preview file spans many chunks.
        let mut last_chunks: Vec<(u32, Vec<u8>)> = Vec::with_capacity(2);

        for ext in &entry.extents {
            if out.len() >= target_len {
                break;
            }
            let pos = if let Some(idx) = last_chunks.iter().position(|(id, _)| *id == ext.chunk_id) {
                idx
            } else {
                let decoded = self.read_and_decode_chunk(ext.chunk_id, None)?;
                if last_chunks.len() >= 2 {
                    last_chunks.remove(0);
                }
                last_chunks.push((ext.chunk_id, decoded));
                last_chunks.len() - 1
            };
            let chunk_bytes = &last_chunks[pos].1;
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

    pub(crate) fn decode_chunk_batch(&self, cids: &BTreeSet<u32>) -> Result<HashMap<u32, Vec<u8>>, MizarError> {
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
                                            if let Some(cid) = base_cid.checked_add(local) {
                                                union_set.insert(cid);
                                            }
                                        }
                                    }
                                    Some(bm) => {
                                        pruned_any = true;
                                        for local in bm.iter() {
                                            if local < *count_cids {
                                                if let Some(cid) = base_cid.checked_add(local) {
                                                    union_set.insert(cid);
                                                }
                                            }
                                        }
                                    }
                                }
                            } else {
                                for local in 0..*count_cids {
                                    if let Some(cid) = base_cid.checked_add(local) {
                                        union_set.insert(cid);
                                    }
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
                    base_line = base_line.saturating_add(ext.line_count as usize);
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
        const SEARCH_WINDOW_BYTES: u64 = 128 * 1024 * 1024;

        // Exact line-by-line verification in bounded 128 MiB decoded-chunk windows so searching
        // adversarial or huge archives never OOMs (and exits early once `max_matches` is reached!).
        let mut hits = Vec::new();
        let mut hit_limit_reached = false;
        let mut idx = 0usize;
        while idx < candidate_extents.len() && !hit_limit_reached {
            let batch_start = idx;
            let mut batch_cids: BTreeSet<u32> = BTreeSet::new();
            let mut batch_bytes = 0u64;
            while idx < candidate_extents.len() {
                let mut added = 0u64;
                let mut new_cids = BTreeSet::new();
                for (_, ext) in &candidate_extents[idx].1 {
                    if !batch_cids.contains(&ext.chunk_id) && new_cids.insert(ext.chunk_id) {
                        added = added.saturating_add(
                            self.chunks
                                .get(ext.chunk_id as usize)
                                .map(|c| c.raw_len as u64)
                                .unwrap_or(0),
                        );
                    }
                }
                if idx > batch_start && batch_bytes.saturating_add(added) > SEARCH_WINDOW_BYTES {
                    break;
                }
                batch_cids.extend(new_cids);
                batch_bytes = batch_bytes.saturating_add(added);
                idx += 1;
            }

            // Read raw payloads sequentially on calling thread (STA COM IStream safe!), then decode in parallel!
            let raw_batch: Vec<(u32, Vec<u8>)> = batch_cids
                .into_iter()
                .map(|cid| Ok((cid, self.read_raw_chunk(cid)?)))
                .collect::<Result<Vec<_>, MizarError>>()?;

            let decoded_map: HashMap<u32, Vec<u8>> = raw_batch
                .into_par_iter()
                .map(|(cid, raw_payload)| -> Result<(u32, Vec<u8>), MizarError> {
                    let data = self.decode_raw_chunk(cid, raw_payload, None)?;
                    Ok((cid, data))
                })
                .collect::<Result<HashMap<_, _>, _>>()?;

            'wave: for (entry, matched_exts) in &candidate_extents[batch_start..idx] {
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
                                    line_number: base_line
                                        .saturating_add(local_idx)
                                        .saturating_add(1),
                                    line_text: line.to_string(),
                                });
                                if let Some(limit) = opts.max_matches {
                                    if hits.len() >= limit {
                                        hit_limit_reached = true;
                                        break 'wave;
                                    }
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
            for entry in candidate_rich_docs {
                if let Some(limit) = opts.max_matches {
                    if hits.len() >= limit {
                        break;
                    }
                }
                let Ok(buf) = self.read_file(&entry.path) else {
                    continue;
                };
                let Some(doc_text) = extract_document_text(&entry.path, &buf) else {
                    continue;
                };
                for (line_idx, line) in doc_text.lines().enumerate() {
                    if matcher.is_match(line) {
                        hits.push(SearchHit {
                            path: entry.path.clone(),
                            line_number: line_idx + 1,
                            line_text: line.to_string(),
                        });
                        if let Some(limit) = opts.max_matches {
                            if hits.len() >= limit {
                                break;
                            }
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
                        total_raw = total_raw.saturating_add(ext.len as u64);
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

pub(crate) fn validate_manifest_invariants(chunks: &[ChunkEntry], manifest: &Manifest) -> Result<(), MizarError> {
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

