use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;
use std::time::Instant;

use mizar_crypto::{generate_salt, CryptoError, KdfParams, MasterKeys, SlotWrapKey};
use mizar_format::{
    decode_chunk_table, encode_chunk_table, ChunkEntry, CompartmentGrant, EncryptionMode,
    FileHeader, IndexBucketRef, IndexDirectory, KeyGrant, KeyRing, KeySlot, KeySlotSummary,
    Manifest, SectionType, SnapshotFooter, FOOTER_SIZE, HEADER_SIZE,
};
use zeroize::Zeroizing;

use crate::{
    atomic_replace_file, compute_root_hash, decode_section, normalize_scope_rule,
    read_slice_checked, scope_rule_matches, write_section, ArchiveReader, FileArchiveReader,
    MizarError, ProgressCallback, ProgressEvent, ScopeKeySpec,
};

#[derive(Debug, Clone)]
pub struct RekeyStats {
    pub encryption: EncryptionMode,
    pub zero_data_rewrite: bool,
    pub slot_count: usize,
    pub elapsed_ms: u128,
}

#[derive(Debug, Clone)]
pub struct CompartmentOverview {
    pub domain_id: u32,
    pub file_count: usize,
    pub top_prefixes: Vec<String>,
    /// Minimal unambiguous folder/file paths identifying this selectable scope unit
    /// (drills down automatically when two units share a parent folder).
    pub display_scopes: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct KeyRingOverview {
    pub slots: Vec<KeySlotSummary>,
    pub compartments: Vec<CompartmentOverview>,
}

struct GrantGuard(KeyGrant);
impl Drop for GrantGuard {
    fn drop(&mut self) {
        self.0.wipe_keys();
    }
}

fn load_multi_scope_tail(
    archive_path: &Path,
) -> Result<(u64, [u8; HEADER_SIZE], FileHeader, SnapshotFooter, KeyRing), MizarError> {
    let reader = FileArchiveReader::open(archive_path)?;
    let archive_size = reader.len();
    if archive_size < (HEADER_SIZE + FOOTER_SIZE) as u64 {
        return Err(MizarError::InvalidInput("压缩包文件过小或已损坏".into()));
    }
    let mut header_buf = [0u8; HEADER_SIZE];
    reader.read_exact_at(0, &mut header_buf)?;
    let header = FileHeader::decode(&header_buf)?;
    if !header.encryption_mode.is_multi_scope() {
        return Err(MizarError::InvalidInput(
            "此操作仅适用于多密码分权限压缩包 (MultiScope)".into(),
        ));
    }
    let footer_offset = archive_size - FOOTER_SIZE as u64;
    let mut footer_buf = [0u8; FOOTER_SIZE];
    reader.read_exact_at(footer_offset, &mut footer_buf)?;
    let footer = SnapshotFooter::decode(&footer_buf)?;

    if footer.manifest_offset + footer.manifest_len != footer_offset {
        return Err(MizarError::IntegrityFailed(
            "KeyRing 不位于压缩包尾部，无法执行 O(1) 尾部热更新".into(),
        ));
    }

    let kr_bytes = read_slice_checked(
        &reader,
        archive_size,
        footer.manifest_offset,
        footer.manifest_len,
    )?;
    let expected_root = compute_root_hash(&header_buf, &[], &kr_bytes, &[], 0);
    if expected_root != footer.root_hash {
        return Err(MizarError::IntegrityFailed(
            "KeyRing 根校验不匹配（压缩包已被篡改）".into(),
        ));
    }
    let kr_raw = decode_section(&kr_bytes, SectionType::KeyRing, 0, None)?;
    let keyring = KeyRing::decode(&kr_raw)?;
    Ok((archive_size, header_buf, header, footer, keyring))
}

fn unlock_matching_slot(
    header: &FileHeader,
    keyring: &KeyRing,
    password: &str,
) -> Result<(usize, SlotWrapKey, GrantGuard), MizarError> {
    if password.is_empty() {
        return Err(MizarError::Crypto(CryptoError::WrongPassword));
    }
    let kp = KdfParams {
        mem_kib: header.kdf_mem_kib,
        iters: header.kdf_iters,
        parallel: header.kdf_parallel,
    };
    let wrap_key = SlotWrapKey::derive(password.as_bytes(), header.salt, kp)?;
    let header_prefix = header.encode_prefix();
    for (idx, slot) in keyring.slots.iter().enumerate() {
        if let Ok(plain) =
            wrap_key.unwrap_grant(&header_prefix, slot.slot_id, &slot.wrap_nonce, &slot.wrapped_grant)
        {
            let grant = KeyGrant::decode(&plain)?;
            return Ok((idx, wrap_key, GrantGuard(grant)));
        }
    }
    Err(MizarError::Crypto(CryptoError::WrongPassword))
}

fn rewrite_multi_scope_tail(
    archive_path: &Path,
    header_buf: &[u8; HEADER_SIZE],
    old_keyring_offset: u64,
    old_archive_size: u64,
    new_keyring: &KeyRing,
) -> Result<(), MizarError> {
    // Encode and self-verify in RAM BEFORE touching a single byte on disk!
    let kr_raw = new_keyring.encode();
    let _ = KeyRing::decode(&kr_raw)?;

    let mut kr_buf = Vec::new();
    let mut dummy_cursor = old_keyring_offset;
    let (kr_off, kr_bytes) = write_section(
        &mut kr_buf,
        &mut dummy_cursor,
        SectionType::KeyRing,
        0,
        &kr_raw,
        None,
    )?;
    let root_hash = compute_root_hash(header_buf, &[], &kr_bytes, &[], 0);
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
    let footer_bytes = footer.encode();
    let mut tail_buf = Vec::with_capacity(kr_buf.len() + footer_bytes.len());
    tail_buf.extend_from_slice(&kr_buf);
    tail_buf.extend_from_slice(&footer_bytes);
    let new_total_size = old_keyring_offset + tail_buf.len() as u64;

    let mut file = OpenOptions::new().read(true).write(true).open(archive_path)?;
    file.seek(SeekFrom::Start(old_keyring_offset))?;
    // Write KeyRing + Footer in a single contiguous buffer + sync_data to minimize the crash window
    file.write_all(&tail_buf)?;
    file.sync_data()?;

    // Physically zero-wipe any leftover tail bytes if the new KeyRing is shorter (e.g. after key revocation!)
    if new_total_size < old_archive_size {
        let slack = (old_archive_size - new_total_size) as usize;
        let zeros = vec![0u8; slack.min(64 * 1024)];
        let mut rem = slack;
        while rem > 0 {
            let w = rem.min(zeros.len());
            file.write_all(&zeros[..w])?;
            rem -= w;
        }
        file.flush()?;
    }
    file.set_len(new_total_size)?;
    file.sync_all()?;
    Ok(())
}

fn load_compartment_manifests(
    archive_path: &Path,
    header: &FileHeader,
    compartments: &[CompartmentGrant],
) -> Result<Vec<(u32, Vec<String>)>, MizarError> {
    let reader = FileArchiveReader::open(archive_path)?;
    let archive_size = reader.len();
    let mut out = Vec::with_capacity(compartments.len());
    for cg in compartments {
        let dkeys = MasterKeys::from_raw_key(&cg.domain_key, header.salt);
        let mf_bytes = read_slice_checked(&reader, archive_size, cg.manifest_offset, cg.manifest_len)?;
        let mf_raw = decode_section(&mf_bytes, SectionType::Manifest, cg.domain_id, Some(&dkeys))?;
        let manifest = Manifest::decode(&mf_raw)?;
        let paths: Vec<String> = manifest.entries.into_iter().map(|e| e.path).collect();
        out.push((cg.domain_id, paths));
    }
    Ok(out)
}

fn ensure_master_directory_synced(keyring: &KeyRing, master_grant: &mut KeyGrant) {
    if master_grant.slot_directory.is_empty() {
        for slot in &keyring.slots {
            if slot.slot_id == 0 {
                master_grant.slot_directory.push(KeySlotSummary {
                    slot_id: 0,
                    label: master_grant.label.clone(),
                    is_master: true,
                    scopes: vec!["*".to_string()],
                });
            } else {
                master_grant.slot_directory.push(KeySlotSummary {
                    slot_id: slot.slot_id,
                    label: format!("分域钥匙 #{}", slot.slot_id),
                    is_master: false,
                    scopes: Vec::new(),
                });
            }
        }
    }
    // Prune any directory entries that no longer exist in keyring
    let live_ids: BTreeSet<u16> = keyring.slots.iter().map(|s| s.slot_id).collect();
    master_grant
        .slot_directory
        .retain(|s| live_ids.contains(&s.slot_id));
}

/// Computes minimal unambiguous folder/file paths for each compartment so users can
/// point-and-click exact directories/files even when two compartments live under the same parent folder.
fn compute_display_scopes(manifests: &[(u32, Vec<String>)]) -> Vec<Vec<String>> {
    use std::collections::HashMap;
    // Map every directory prefix (and exact file path) -> set of compartment indices that contain it
    let mut prefix_owners: HashMap<String, BTreeSet<usize>> = HashMap::new();
    for (idx, (_did, paths)) in manifests.iter().enumerate() {
        for p in paths {
            let segs: Vec<&str> = p.split('/').collect();
            for depth in 1..=segs.len() {
                let pref = segs[..depth].join("/");
                prefix_owners.entry(pref).or_default().insert(idx);
            }
        }
    }

    let mut result = Vec::with_capacity(manifests.len());
    for (idx, (_did, paths)) in manifests.iter().enumerate() {
        let mut chosen = BTreeSet::new();
        for p in paths {
            let segs: Vec<&str> = p.split('/').collect();
            let mut picked = p.clone();
            for depth in 1..=segs.len() {
                let pref = segs[..depth].join("/");
                if let Some(owners) = prefix_owners.get(&pref) {
                    if owners.len() == 1 && owners.contains(&idx) {
                        picked = if depth < segs.len() {
                            format!("{pref}/")
                        } else {
                            pref
                        };
                        break;
                    }
                }
            }
            chosen.insert(picked);
        }
        result.push(chosen.into_iter().collect());
    }
    result
}

/// Lists all active key slots and selectable directory/file groups inside a `MultiScope` archive (requires Master password).
pub fn list_multi_scope_keys(
    archive_path: &Path,
    master_password: &str,
) -> Result<KeyRingOverview, MizarError> {
    let (_, _, header, _, keyring) = load_multi_scope_tail(archive_path)?;
    let (_, _, mut master_guard) = unlock_matching_slot(&header, &keyring, master_password)?;
    if !master_guard.0.is_master {
        return Err(MizarError::InvalidInput(
            "需要管理员主密码才能管理压缩包钥匙环".into(),
        ));
    }
    ensure_master_directory_synced(&keyring, &mut master_guard.0);
    let manifests = load_compartment_manifests(archive_path, &header, &master_guard.0.compartments)?;
    let display_list = compute_display_scopes(&manifests);
    let compartments = manifests
        .into_iter()
        .zip(display_list)
        .map(|((domain_id, paths), display_scopes)| {
            let mut top_set = BTreeSet::new();
            for p in &paths {
                let top = p.split('/').next().unwrap_or(p);
                top_set.insert(top.to_string());
            }
            CompartmentOverview {
                domain_id,
                file_count: paths.len(),
                top_prefixes: top_set.into_iter().collect(),
                display_scopes,
            }
        })
        .collect();

    Ok(KeyRingOverview {
        slots: master_guard.0.slot_directory.clone(),
        compartments,
    })
}

/// Adds a new scoped key by directly selecting one or more `domain_id`s from `list_multi_scope_keys`
/// in ~0.1s with zero data recompression and guaranteed exact alignment.
pub fn add_multi_scope_key_by_domains(
    archive_path: &Path,
    master_password: &str,
    label: String,
    password: Zeroizing<String>,
    domain_ids: &[u32],
) -> Result<RekeyStats, MizarError> {
    let start = Instant::now();
    if password.is_empty() {
        return Err(MizarError::EmptyPassword);
    }
    let want_ids: BTreeSet<u32> = domain_ids.iter().copied().collect();
    if want_ids.is_empty() {
        return Err(MizarError::InvalidInput("请至少点选一个授权目录或文件".into()));
    }

    let (old_size, header_buf, header, footer, mut keyring) = load_multi_scope_tail(archive_path)?;
    if keyring.slots.len() >= 64 {
        return Err(MizarError::InvalidInput("钥匙数量已达 64 把上限".into()));
    }

    let (master_idx, master_wrap, mut master_guard) =
        unlock_matching_slot(&header, &keyring, master_password)?;
    if !master_guard.0.is_master {
        return Err(MizarError::InvalidInput(
            "只有管理员主密码可以新增分域钥匙".into(),
        ));
    }

    let kp = KdfParams {
        mem_kib: header.kdf_mem_kib,
        iters: header.kdf_iters,
        parallel: header.kdf_parallel,
    };
    let new_wrap = SlotWrapKey::derive(password.as_bytes(), header.salt, kp)?;
    let header_prefix = header.encode_prefix();
    for slot in &keyring.slots {
        if new_wrap
            .unwrap_grant(&header_prefix, slot.slot_id, &slot.wrap_nonce, &slot.wrapped_grant)
            .is_ok()
        {
            return Err(MizarError::InvalidInput(
                "新钥匙的密码与现有钥匙重复，请设置独立密码".into(),
            ));
        }
    }

    let manifests = load_compartment_manifests(archive_path, &header, &master_guard.0.compartments)?;
    let display_list = compute_display_scopes(&manifests);

    let mut granted_compartments: Vec<CompartmentGrant> = Vec::new();
    let mut granted_scopes: BTreeSet<String> = BTreeSet::new();
    for (cg, scopes) in master_guard.0.compartments.iter().zip(display_list.iter()) {
        if want_ids.contains(&cg.domain_id) {
            granted_compartments.push(cg.clone());
            for s in scopes {
                granted_scopes.insert(s.trim_end_matches('/').to_string());
            }
        }
    }
    if granted_compartments.is_empty() {
        return Err(MizarError::InvalidInput("所选授权目录无效，请刷新重试".into()));
    }

    let next_slot_id = keyring
        .slots
        .iter()
        .map(|s| s.slot_id)
        .max()
        .unwrap_or(0)
        .checked_add(1)
        .ok_or_else(|| MizarError::InvalidInput("slot_id overflow".into()))?;
    let clean_label = if label.trim().is_empty() {
        format!("分域钥匙 #{next_slot_id}")
    } else {
        label.trim().to_string()
    };
    let scope_vec: Vec<String> = granted_scopes.into_iter().collect();

    let mut new_grant = KeyGrant {
        label: clean_label.clone(),
        is_master: false,
        scopes: scope_vec.clone(),
        compartments: granted_compartments,
        slot_directory: Vec::new(),
    };
    let mut plain = Zeroizing::new(new_grant.encode());
    let (nonce, ct) = new_wrap.wrap_grant(&header_prefix, next_slot_id, &plain)?;
    plain.fill(0);
    new_grant.wipe_keys();

    keyring.slots.push(KeySlot {
        slot_id: next_slot_id,
        wrap_nonce: nonce,
        wrapped_grant: ct,
    });

    ensure_master_directory_synced(&keyring, &mut master_guard.0);
    master_guard.0.slot_directory.push(KeySlotSummary {
        slot_id: next_slot_id,
        label: clean_label,
        is_master: false,
        scopes: scope_vec,
    });
    let mut m_plain = Zeroizing::new(master_guard.0.encode());
    let (m_nonce, m_ct) =
        master_wrap.wrap_grant(&header_prefix, keyring.slots[master_idx].slot_id, &m_plain)?;
    m_plain.fill(0);
    keyring.slots[master_idx].wrap_nonce = m_nonce;
    keyring.slots[master_idx].wrapped_grant = m_ct;

    rewrite_multi_scope_tail(
        archive_path,
        &header_buf,
        footer.manifest_offset,
        old_size,
        &keyring,
    )?;

    Ok(RekeyStats {
        encryption: EncryptionMode::MultiScope,
        zero_data_rewrite: true,
        slot_count: keyring.slots.len(),
        elapsed_ms: start.elapsed().as_millis(),
    })
}

/// Adds a new scoped key to a `MultiScope` archive in ~0.1s with zero data recompression!
/// Strictly verifies compartment alignment so unauthorized files can NEVER leak into the new key.
pub fn add_multi_scope_key(
    archive_path: &Path,
    master_password: &str,
    spec: ScopeKeySpec,
) -> Result<RekeyStats, MizarError> {
    let start = Instant::now();
    if spec.password.is_empty() {
        return Err(MizarError::EmptyPassword);
    }
    let normalized_scopes: Vec<String> = spec
        .scopes
        .iter()
        .map(|s| normalize_scope_rule(s))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if normalized_scopes.is_empty() {
        return Err(MizarError::InvalidInput("请至少指定一个授权目录或文件".into()));
    }

    let (old_size, header_buf, header, footer, mut keyring) = load_multi_scope_tail(archive_path)?;
    if keyring.slots.len() >= 64 {
        return Err(MizarError::InvalidInput("钥匙数量已达 64 把上限".into()));
    }

    let (master_idx, master_wrap, mut master_guard) =
        unlock_matching_slot(&header, &keyring, master_password)?;
    if !master_guard.0.is_master {
        return Err(MizarError::InvalidInput(
            "只有管理员主密码可以新增分域钥匙".into(),
        ));
    }

    // Reject duplicate password against ANY existing slot
    let kp = KdfParams {
        mem_kib: header.kdf_mem_kib,
        iters: header.kdf_iters,
        parallel: header.kdf_parallel,
    };
    let new_wrap = SlotWrapKey::derive(spec.password.as_bytes(), header.salt, kp)?;
    let header_prefix = header.encode_prefix();
    for slot in &keyring.slots {
        if new_wrap
            .unwrap_grant(&header_prefix, slot.slot_id, &slot.wrap_nonce, &slot.wrapped_grant)
            .is_ok()
        {
            return Err(MizarError::InvalidInput(
                "新钥匙的密码与现有钥匙重复，请设置独立密码".into(),
            ));
        }
    }

    // Check compartment alignment against the requested scopes
    let manifests = load_compartment_manifests(archive_path, &header, &master_guard.0.compartments)?;
    let mut granted_compartments: Vec<CompartmentGrant> = Vec::new();
    for (cg, (_did, paths)) in master_guard.0.compartments.iter().zip(manifests.iter()) {
        let matched = paths
            .iter()
            .filter(|p| normalized_scopes.iter().any(|r| scope_rule_matches(r, p)))
            .count();
        if matched == 0 {
            continue;
        }
        if matched == paths.len() {
            granted_compartments.push(cg.clone());
        } else {
            let mut mixed_tops = BTreeSet::new();
            for p in paths {
                mixed_tops.insert(p.split('/').next().unwrap_or(p).to_string());
            }
            let list: Vec<String> = mixed_tops.into_iter().take(6).collect();
            return Err(MizarError::InvalidInput(format!(
                "所选路径切分了既有加密分舱（含：{}）。为保证绝对零泄漏隔离，0.1 秒秒加钥匙需按完整分舱目录勾选（或重新打包以拆出新分舱）",
                list.join("、")
            )));
        }
    }
    if granted_compartments.is_empty() {
        return Err(MizarError::InvalidInput(
            "所选授权目录未匹配压缩包中的任何文件，请检查路径是否正确".into(),
        ));
    }

    let next_slot_id = keyring
        .slots
        .iter()
        .map(|s| s.slot_id)
        .max()
        .unwrap_or(0)
        .checked_add(1)
        .ok_or_else(|| MizarError::InvalidInput("slot_id overflow".into()))?;
    let label = if spec.label.trim().is_empty() {
        format!("分域钥匙 #{next_slot_id}")
    } else {
        spec.label.trim().to_string()
    };

    let mut new_grant = KeyGrant {
        label: label.clone(),
        is_master: false,
        scopes: normalized_scopes.clone(),
        compartments: granted_compartments,
        slot_directory: Vec::new(),
    };
    let mut plain = Zeroizing::new(new_grant.encode());
    let (nonce, ct) = new_wrap.wrap_grant(&header_prefix, next_slot_id, &plain)?;
    plain.fill(0);
    new_grant.wipe_keys();

    keyring.slots.push(KeySlot {
        slot_id: next_slot_id,
        wrap_nonce: nonce,
        wrapped_grant: ct,
    });

    // Update Master's encrypted slot_directory and re-wrap Master slot
    ensure_master_directory_synced(&keyring, &mut master_guard.0);
    master_guard.0.slot_directory.push(KeySlotSummary {
        slot_id: next_slot_id,
        label,
        is_master: false,
        scopes: normalized_scopes,
    });
    let mut m_plain = Zeroizing::new(master_guard.0.encode());
    let (m_nonce, m_ct) =
        master_wrap.wrap_grant(&header_prefix, keyring.slots[master_idx].slot_id, &m_plain)?;
    m_plain.fill(0);
    keyring.slots[master_idx].wrap_nonce = m_nonce;
    keyring.slots[master_idx].wrapped_grant = m_ct;

    rewrite_multi_scope_tail(
        archive_path,
        &header_buf,
        footer.manifest_offset,
        old_size,
        &keyring,
    )?;

    Ok(RekeyStats {
        encryption: EncryptionMode::MultiScope,
        zero_data_rewrite: true,
        slot_count: keyring.slots.len(),
        elapsed_ms: start.elapsed().as_millis(),
    })
}

/// Revokes (deletes) a scoped key slot from a `MultiScope` archive in ~0.1s and physically wipes its tail bytes.
pub fn revoke_multi_scope_key(
    archive_path: &Path,
    master_password: &str,
    target_slot_id: u16,
) -> Result<RekeyStats, MizarError> {
    let start = Instant::now();
    if target_slot_id == 0 {
        return Err(MizarError::InvalidInput("管理员主钥匙不能被撤销删除".into()));
    }
    let (old_size, header_buf, header, footer, mut keyring) = load_multi_scope_tail(archive_path)?;
    let (_, master_wrap, mut master_guard) =
        unlock_matching_slot(&header, &keyring, master_password)?;
    if !master_guard.0.is_master {
        return Err(MizarError::InvalidInput(
            "只有管理员主密码可以撤销分域钥匙".into(),
        ));
    }

    let before = keyring.slots.len();
    keyring.slots.retain(|s| s.slot_id != target_slot_id);
    if keyring.slots.len() == before {
        return Err(MizarError::InvalidInput(format!(
            "未找到编号为 #{target_slot_id} 的分域钥匙"
        )));
    }
    ensure_master_directory_synced(&keyring, &mut master_guard.0);
    master_guard
        .0
        .slot_directory
        .retain(|s| s.slot_id != target_slot_id);

    let header_prefix = header.encode_prefix();
    let master_pos = keyring
        .slots
        .iter()
        .position(|s| s.slot_id == 0)
        .ok_or_else(|| MizarError::IntegrityFailed("master slot #0 missing".into()))?;
    let mut m_plain = Zeroizing::new(master_guard.0.encode());
    let (m_nonce, m_ct) = master_wrap.wrap_grant(&header_prefix, 0, &m_plain)?;
    m_plain.fill(0);
    keyring.slots[master_pos].wrap_nonce = m_nonce;
    keyring.slots[master_pos].wrapped_grant = m_ct;

    rewrite_multi_scope_tail(
        archive_path,
        &header_buf,
        footer.manifest_offset,
        old_size,
        &keyring,
    )?;

    Ok(RekeyStats {
        encryption: EncryptionMode::MultiScope,
        zero_data_rewrite: true,
        slot_count: keyring.slots.len(),
        elapsed_ms: start.elapsed().as_millis(),
    })
}

/// Master admin resets a scoped key's password in ~0.1s (works even if the colleague forgot their old password!).
pub fn reset_multi_scope_key_password(
    archive_path: &Path,
    master_password: &str,
    target_slot_id: u16,
    new_password: &str,
) -> Result<RekeyStats, MizarError> {
    let start = Instant::now();
    if new_password.is_empty() {
        return Err(MizarError::EmptyPassword);
    }
    if target_slot_id == 0 {
        return change_archive_password_with_progress(
            archive_path,
            master_password,
            new_password,
            None,
        );
    }

    let (old_size, header_buf, header, footer, mut keyring) = load_multi_scope_tail(archive_path)?;
    let (_, _, mut master_guard) = unlock_matching_slot(&header, &keyring, master_password)?;
    if !master_guard.0.is_master {
        return Err(MizarError::InvalidInput(
            "只有管理员主密码可以重置其他分域钥匙密码".into(),
        ));
    }
    ensure_master_directory_synced(&keyring, &mut master_guard.0);
    let summary = master_guard
        .0
        .slot_directory
        .iter()
        .find(|s| s.slot_id == target_slot_id)
        .cloned()
        .ok_or_else(|| MizarError::InvalidInput(format!("未找到分域钥匙 #{target_slot_id}")))?;
    if summary.scopes.is_empty() {
        return Err(MizarError::InvalidInput(
            "该旧版压缩包未记录此钥匙的授权范围，请使用该钥匙原密码执行自助改密".into(),
        ));
    }

    let kp = KdfParams {
        mem_kib: header.kdf_mem_kib,
        iters: header.kdf_iters,
        parallel: header.kdf_parallel,
    };
    let new_wrap = SlotWrapKey::derive(new_password.as_bytes(), header.salt, kp)?;
    let header_prefix = header.encode_prefix();
    for slot in &keyring.slots {
        if slot.slot_id != target_slot_id
            && new_wrap
                .unwrap_grant(&header_prefix, slot.slot_id, &slot.wrap_nonce, &slot.wrapped_grant)
                .is_ok()
        {
            return Err(MizarError::InvalidInput(
                "新密码与其他钥匙密码重复，请换一个独立密码".into(),
            ));
        }
    }

    let manifests = load_compartment_manifests(archive_path, &header, &master_guard.0.compartments)?;
    let mut allowed = Vec::new();
    for (cg, (_did, paths)) in master_guard.0.compartments.iter().zip(manifests.iter()) {
        if !paths.is_empty()
            && paths
                .iter()
                .all(|p| summary.scopes.iter().any(|r| scope_rule_matches(r, p)))
        {
            allowed.push(cg.clone());
        }
    }

    let mut grant = KeyGrant {
        label: summary.label,
        is_master: false,
        scopes: summary.scopes,
        compartments: allowed,
        slot_directory: Vec::new(),
    };
    let mut plain = Zeroizing::new(grant.encode());
    let (nonce, ct) = new_wrap.wrap_grant(&header_prefix, target_slot_id, &plain)?;
    plain.fill(0);
    grant.wipe_keys();

    let pos = keyring
        .slots
        .iter()
        .position(|s| s.slot_id == target_slot_id)
        .ok_or_else(|| MizarError::InvalidInput(format!("未找到分域钥匙 #{target_slot_id}")))?;
    keyring.slots[pos].wrap_nonce = nonce;
    keyring.slots[pos].wrapped_grant = ct;

    rewrite_multi_scope_tail(
        archive_path,
        &header_buf,
        footer.manifest_offset,
        old_size,
        &keyring,
    )?;

    Ok(RekeyStats {
        encryption: EncryptionMode::MultiScope,
        zero_data_rewrite: true,
        slot_count: keyring.slots.len(),
        elapsed_ms: start.elapsed().as_millis(),
    })
}

/// Rotates an archive's password without decompressing/recompressing a single data block!
/// - `MultiScope` archives: ~0.1s O(1) tail KeyRing re-wrap (works for Master OR any department key!).
/// - Single-key (`ContentOnly` / `FullStealth`) archives: zero-recompression AEAD stream re-encryption!
pub fn change_archive_password_with_progress(
    archive_path: &Path,
    old_password: &str,
    new_password: &str,
    progress: Option<ProgressCallback<'_>>,
) -> Result<RekeyStats, MizarError> {
    let start = Instant::now();
    if old_password.is_empty() || new_password.is_empty() {
        return Err(MizarError::EmptyPassword);
    }
    if old_password == new_password {
        return Err(MizarError::InvalidInput("新密码不能与原密码相同".into()));
    }

    let reader = FileArchiveReader::open(archive_path)?;
    let archive_size = reader.len();
    if archive_size < (HEADER_SIZE + FOOTER_SIZE) as u64 {
        return Err(MizarError::InvalidInput("压缩包文件过小或已损坏".into()));
    }
    let mut header_buf = [0u8; HEADER_SIZE];
    reader.read_exact_at(0, &mut header_buf)?;
    let header = FileHeader::decode(&header_buf)?;
    if !header.encryption_mode.is_encrypted() {
        return Err(MizarError::InvalidInput(
            "此压缩包未加密，请重新打包并勾选加密保护".into(),
        ));
    }

    // Fast path: MultiScope 0.1s O(1) slot re-wrap!
    if header.encryption_mode.is_multi_scope() {
        drop(reader);
        let (old_size, header_buf, header, footer, mut keyring) =
            load_multi_scope_tail(archive_path)?;
        let (slot_idx, _, grant_guard) = unlock_matching_slot(&header, &keyring, old_password)?;
        let slot_id = keyring.slots[slot_idx].slot_id;
        let kp = KdfParams {
            mem_kib: header.kdf_mem_kib,
            iters: header.kdf_iters,
            parallel: header.kdf_parallel,
        };
        let new_wrap = SlotWrapKey::derive(new_password.as_bytes(), header.salt, kp)?;
        let header_prefix = header.encode_prefix();
        // Ensure new password doesn't collide with another slot
        for (i, s) in keyring.slots.iter().enumerate() {
            if i != slot_idx
                && new_wrap
                    .unwrap_grant(&header_prefix, s.slot_id, &s.wrap_nonce, &s.wrapped_grant)
                    .is_ok()
            {
                return Err(MizarError::InvalidInput(
                    "新密码与其他钥匙密码重复，请设置独立密码".into(),
                ));
            }
        }
        let mut plain = Zeroizing::new(grant_guard.0.encode());
        let (nonce, ct) = new_wrap.wrap_grant(&header_prefix, slot_id, &plain)?;
        plain.fill(0);
        keyring.slots[slot_idx].wrap_nonce = nonce;
        keyring.slots[slot_idx].wrapped_grant = ct;

        rewrite_multi_scope_tail(
            archive_path,
            &header_buf,
            footer.manifest_offset,
            old_size,
            &keyring,
        )?;
        if let Some(cb) = progress {
            cb(ProgressEvent {
                phase: "0.1 秒极速换密".to_string(),
                fraction: 1.0,
                done_bytes: 1,
                total_bytes: 1,
                detail: "已完成钥匙环热更新（零数据块重写）".to_string(),
            });
        }
        return Ok(RekeyStats {
            encryption: EncryptionMode::MultiScope,
            zero_data_rewrite: true,
            slot_count: keyring.slots.len(),
            elapsed_ms: start.elapsed().as_millis(),
        });
    }

    // Single-key path (ContentOnly / FullStealth): Zero-decompression AEAD stream re-encryption!
    let footer_offset = archive_size - FOOTER_SIZE as u64;
    let mut footer_buf = [0u8; FOOTER_SIZE];
    reader.read_exact_at(footer_offset, &mut footer_buf)?;
    let footer = SnapshotFooter::decode(&footer_buf)?;

    let kp = KdfParams {
        mem_kib: header.kdf_mem_kib,
        iters: header.kdf_iters,
        parallel: header.kdf_parallel,
    };
    let old_keys = MasterKeys::derive(old_password.as_bytes(), header.salt, kp)?;
    old_keys.verify_header(&header.encode_prefix(), &header.key_verifier)?;

    let ct_bytes = read_slice_checked(
        &reader,
        archive_size,
        footer.chunk_table_offset,
        footer.chunk_table_len,
    )?;
    let mf_bytes = read_slice_checked(
        &reader,
        archive_size,
        footer.manifest_offset,
        footer.manifest_len,
    )?;
    let idx_dir_bytes = if footer.index_dir_len > 0 {
        read_slice_checked(
            &reader,
            archive_size,
            footer.index_dir_offset,
            footer.index_dir_len,
        )?
    } else {
        Vec::new()
    };

    let expected_mac = old_keys.compute_root_mac(
        &header_buf,
        &ct_bytes,
        &mf_bytes,
        &idx_dir_bytes,
        footer.prev_footer_offset,
    );
    if expected_mac != footer.root_hash {
        return Err(MizarError::IntegrityFailed(
            "压缩包根校验未通过，无法执行改密".into(),
        ));
    }

    let old_meta_keys = if header.encryption_mode.encrypts_metadata() {
        Some(&old_keys)
    } else {
        None
    };
    let ct_raw = decode_section(&ct_bytes, SectionType::ChunkTable, 0, old_meta_keys)?;
    let chunks = decode_chunk_table(&ct_raw)?;
    let mf_raw = decode_section(&mf_bytes, SectionType::Manifest, 0, old_meta_keys)?;

    // Derive fresh salt + new MasterKeys
    let new_salt = generate_salt();
    let new_keys = MasterKeys::derive(new_password.as_bytes(), new_salt, kp)?;
    let mut new_header = header.clone();
    new_header.salt = new_salt;
    new_header.key_verifier = new_keys.key_verifier_for_header(&new_header.encode_prefix());
    let new_header_bytes = new_header.encode();

    let tmp_path = {
        let mut os = archive_path.as_os_str().to_os_string();
        os.push(format!(".mizar_rekey_tmp_{}", std::process::id()));
        std::path::PathBuf::from(os)
    };

    let total_chunk_bytes: u64 = chunks.iter().map(|c| c.comp_len as u64).sum();
    let mut done_bytes = 0u64;

    let write_res: Result<(), MizarError> = (|| {
        let mut out = File::create(&tmp_path)?;
        out.write_all(&new_header_bytes)?;
        let mut cursor = HEADER_SIZE as u64;

        let mut new_chunks = Vec::with_capacity(chunks.len());
        let mut raw_buf = Vec::new();
        for (cid, entry) in chunks.iter().enumerate() {
            raw_buf.resize(entry.comp_len as usize, 0);
            reader.read_exact_at(entry.offset, &mut raw_buf)?;
            // Decrypt compressed ciphertext ONLY — zero decompression / zero recompression!
            let compressed_plain = old_keys.decrypt_chunk(
                cid as u32,
                entry.codec,
                entry.raw_len,
                &entry.nonce,
                &raw_buf,
            )?;
            let (new_nonce, new_ct) =
                new_keys.encrypt_chunk(cid as u32, entry.codec, entry.raw_len, &compressed_plain)?;
            let new_off = cursor;
            out.write_all(&new_ct)?;
            cursor += new_ct.len() as u64;
            new_chunks.push(ChunkEntry {
                offset: new_off,
                comp_len: new_ct.len() as u32,
                raw_len: entry.raw_len,
                codec: entry.codec,
                flags: entry.flags,
                blake3: entry.blake3,
                nonce: new_nonce,
            });
            done_bytes += entry.comp_len as u64;
            if let Some(cb) = progress {
                cb(ProgressEvent {
                    phase: "零重压极速换密".to_string(),
                    fraction: if total_chunk_bytes > 0 {
                        (done_bytes as f32 / total_chunk_bytes as f32).min(0.95)
                    } else {
                        0.95
                    },
                    done_bytes,
                    total_bytes: total_chunk_bytes,
                    detail: format!("已完成 {} / {} 数据块换锁", cid + 1, chunks.len()),
                });
            }
        }

        let new_meta_keys = if new_header.encryption_mode.encrypts_metadata() {
            Some(&new_keys)
        } else {
            None
        };
        let new_ct_raw = encode_chunk_table(&new_chunks);
        let (new_ct_off, new_ct_bytes) = write_section(
            &mut out,
            &mut cursor,
            SectionType::ChunkTable,
            0,
            &new_ct_raw,
            new_meta_keys,
        )?;
        let (new_mf_off, new_mf_bytes) = write_section(
            &mut out,
            &mut cursor,
            SectionType::Manifest,
            0,
            &mf_raw,
            new_meta_keys,
        )?;

        let (new_idx_off, new_idx_bytes) = if !idx_dir_bytes.is_empty() {
            let dir_raw = decode_section(&idx_dir_bytes, SectionType::IndexDir, 0, Some(&old_keys))?;
            let old_dir = IndexDirectory::decode(&dir_raw)?;
            let mut new_refs = Vec::with_capacity(old_dir.buckets.len());
            for bref in &old_dir.buckets {
                let b_enc = read_slice_checked(&reader, archive_size, bref.offset, bref.len)?;
                let b_raw = decode_section(
                    &b_enc,
                    SectionType::IndexBucket,
                    bref.bucket_id,
                    Some(&old_keys),
                )?;
                let (boff, bbytes) = write_section(
                    &mut out,
                    &mut cursor,
                    SectionType::IndexBucket,
                    bref.bucket_id,
                    &b_raw,
                    Some(&new_keys),
                )?;
                new_refs.push(IndexBucketRef {
                    bucket_id: bref.bucket_id,
                    offset: boff,
                    len: bbytes.len() as u64,
                });
            }
            let new_dir = IndexDirectory {
                num_buckets: old_dir.num_buckets,
                total_chunks: old_dir.total_chunks,
                buckets: new_refs,
            };
            let new_dir_raw = new_dir.encode();
            write_section(
                &mut out,
                &mut cursor,
                SectionType::IndexDir,
                0,
                &new_dir_raw,
                Some(&new_keys),
            )?
        } else {
            (0u64, Vec::new())
        };

        let new_root = new_keys.compute_root_mac(
            &new_header_bytes,
            &new_ct_bytes,
            &new_mf_bytes,
            &new_idx_bytes,
            0,
        );
        let new_footer = SnapshotFooter {
            chunk_table_offset: new_ct_off,
            chunk_table_len: new_ct_bytes.len() as u64,
            manifest_offset: new_mf_off,
            manifest_len: new_mf_bytes.len() as u64,
            index_dir_offset: new_idx_off,
            index_dir_len: new_idx_bytes.len() as u64,
            prev_footer_offset: 0,
            root_hash: new_root,
        };
        out.write_all(&new_footer.encode())?;
        out.sync_all()?;
        Ok(())
    })();

    drop(reader);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    atomic_replace_file(&tmp_path, archive_path)?;
    if let Some(cb) = progress {
        cb(ProgressEvent {
            phase: "零重压极速换密".to_string(),
            fraction: 1.0,
            done_bytes: total_chunk_bytes,
            total_bytes: total_chunk_bytes,
            detail: "密码更换完成".to_string(),
        });
    }

    Ok(RekeyStats {
        encryption: header.encryption_mode,
        zero_data_rewrite: false,
        slot_count: 1,
        elapsed_ms: start.elapsed().as_millis(),
    })
}
