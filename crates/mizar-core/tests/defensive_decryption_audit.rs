use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::Instant;

use mizar_core::{
    pack_path, MizarArchive, MizarError, PackOptions, SearchOptions,
};
use mizar_crypto::{KdfParams, KdfPreset, MasterKeys};
use mizar_format::{
    ChunkEntry, Codec, EncryptionMode, FileHeader, Manifest, SectionEnvelope, SectionType,
    SnapshotFooter, Tier, FOOTER_SIZE, HEADER_SIZE, SECTION_ENVELOPE_SIZE,
};
use tempfile::tempdir;
use zeroize::Zeroizing;

/// Computes Shannon entropy (bits/byte), mean byte value, Chi-square uniformity statistic (df=255),
/// and lag-1 serial autocorrelation over a byte slice.
struct CiphertextStats {
    bytes_scanned: usize,
    shannon_entropy: f64,
    mean_byte: f64,
    chi_square: f64,
    lag1_autocorr: f64,
}

fn analyze_ciphertext_stream<R: Read>(mut reader: R, total_len: usize) -> CiphertextStats {
    let mut counts = [0u64; 256];
    let mut sum_x = 0f64;
    let mut sum_x2 = 0f64;
    let mut sum_xy = 0f64;
    let mut prev: Option<f64> = None;
    let mut pairs = 0u64;
    let mut scanned = 0usize;

    let mut buf = vec![0u8; 256 * 1024];
    let mut rem = total_len;
    while rem > 0 {
        let to_read = rem.min(buf.len());
        let n = reader.read(&mut buf[..to_read]).unwrap();
        if n == 0 {
            break;
        }
        for &b in &buf[..n] {
            counts[b as usize] += 1;
            let v = b as f64;
            sum_x += v;
            sum_x2 += v * v;
            if let Some(p) = prev {
                sum_xy += p * v;
                pairs += 1;
            }
            prev = Some(v);
        }
        scanned += n;
        rem -= n;
    }

    let n_f = scanned.max(1) as f64;
    let expected = n_f / 256.0;
    let mut entropy = 0.0;
    let mut chi_sq = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / n_f;
            entropy -= p * p.log2();
        }
        let diff = c as f64 - expected;
        chi_sq += (diff * diff) / expected;
    }
    let mean = sum_x / n_f;
    let lag1 = if pairs > 1 {
        let p_f = pairs as f64;
        let num = p_f * sum_xy - sum_x * sum_x;
        let den = p_f * sum_x2 - sum_x * sum_x;
        if den.abs() > 1e-9 {
            num / den
        } else {
            0.0
        }
    } else {
        0.0
    };

    CiphertextStats {
        bytes_scanned: scanned,
        shannon_entropy: entropy,
        mean_byte: mean,
        chi_square: chi_sq,
        lag1_autocorr: lag1,
    }
}

fn scan_file_for_signatures(path: &Path, needles: &[(&str, &[u8])]) -> Vec<(String, usize)> {
    let mut f = File::open(path).unwrap();
    let max_needle = needles.iter().map(|(_, b)| b.len()).max().unwrap_or(1);
    let chunk_sz = 2 * 1024 * 1024;
    let mut buf = Vec::with_capacity(chunk_sz + max_needle);
    let mut tail = Vec::new();
    let mut hits = vec![0usize; needles.len()];
    let mut raw = vec![0u8; chunk_sz];

    loop {
        let n = f.read(&mut raw).unwrap();
        if n == 0 {
            break;
        }
        buf.clear();
        buf.extend_from_slice(&tail);
        let prefix_len = tail.len();
        buf.extend_from_slice(&raw[..n]);

        for (idx, (_, pat)) in needles.iter().enumerate() {
            if pat.is_empty() || buf.len() < pat.len() {
                continue;
            }
            let mut pos = 0usize;
            while pos + pat.len() <= buf.len() {
                if let Some(found) = buf[pos..].windows(pat.len()).position(|w| w == *pat) {
                    let abs = pos + found;
                    // Count only matches that end at or after the new chunk boundary (avoid double-counting in overlap)
                    if abs + pat.len() > prefix_len {
                        hits[idx] += 1;
                    }
                    pos = abs + 1;
                } else {
                    break;
                }
            }
        }

        tail.clear();
        let keep = (max_needle.saturating_sub(1)).min(buf.len());
        tail.extend_from_slice(&buf[buf.len() - keep..]);
    }

    needles
        .iter()
        .enumerate()
        .map(|(i, (name, _))| ((*name).to_string(), hits[i]))
        .collect()
}

fn encode_downgraded_header(orig: &FileHeader, new_mode: EncryptionMode) -> [u8; HEADER_SIZE] {
    let mut h = orig.clone();
    h.encryption_mode = new_mode;
    h.encode()
}

/// Self-contained defensive cryptanalysis & decryption-bypass test suite (runs on every `cargo test`).
#[test]
fn defensive_downgrade_forgery_and_cross_chunk_swap_suite() {
    let src_dir = tempdir().unwrap();
    let out_dir = tempdir().unwrap();
    let pw = "SuperStrongMizarAudit!#2026";

    // Create 2 distinct text files + a 64 KiB binary file so ciphertext payload is >= 64 KiB
    // (eliminates small-sample Miller-Madow entropy bias and guarantees >= 2 encrypted chunks)
    let text_a = format!("SECRET_ALPHA_TOKEN_9981\n{}", "alpha payload line 0123456789\n".repeat(12_000));
    let text_b = format!("SECRET_BETA_TOKEN_7742\n{}", "beta payload line abcdefghij\n".repeat(12_000));
    let mut bin_blob = Vec::with_capacity(64 * 1024);
    let mut rng: u64 = 0xD00D_F00D_1337_4242;
    for _ in 0..(64 * 1024) {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        bin_blob.push((rng & 0xFF) as u8);
    }
    fs::write(src_dir.path().join("alpha_secret.txt"), &text_a).unwrap();
    fs::write(src_dir.path().join("beta_secret.txt"), &text_b).unwrap();
    fs::write(src_dir.path().join("bin_secret.dat"), &bin_blob).unwrap();

    let stats = pack_path(
        src_dir.path(),
        &out_dir.path().join("stealth_audit"),
        &PackOptions {
            tier: Tier::Fast,
            encryption: EncryptionMode::FullStealth,
            password: Some(Zeroizing::new(pw.to_string())),
            kdf_preset: KdfPreset::TestFast,
            build_index: true,
            ..Default::default()
        },
    )
    .unwrap();
    let arc_path = stats.output_path;
    let raw = fs::read(&arc_path).unwrap();

    // 1. Ciphertext statistical quality & zero plaintext leak check
    let hdr_arr: [u8; HEADER_SIZE] = raw[..HEADER_SIZE].try_into().unwrap();
    let hdr = FileHeader::decode(&hdr_arr).unwrap();
    let ftr_arr: [u8; FOOTER_SIZE] = raw[raw.len() - FOOTER_SIZE..].try_into().unwrap();
    let ftr = SnapshotFooter::decode(&ftr_arr).unwrap();
    assert_eq!(hdr.encryption_mode, EncryptionMode::FullStealth);

    let data_region_len = (ftr.chunk_table_offset as usize).saturating_sub(HEADER_SIZE);
    let cstats = analyze_ciphertext_stream(&raw[HEADER_SIZE..HEADER_SIZE + data_region_len], data_region_len);
    assert!(
        cstats.shannon_entropy > 7.98,
        "encrypted payload entropy too low: {:.5} bits/byte",
        cstats.shannon_entropy
    );
    let lossy = String::from_utf8_lossy(&raw);
    assert!(!lossy.contains("alpha_secret.txt"));
    assert!(!lossy.contains("SECRET_ALPHA_TOKEN"));
    assert!(!lossy.contains("SECRET_BETA_TOKEN"));

    // 2. Attack A: Header EncryptionMode downgrade (FullStealth -> None) WITH attacker-recomputed CRC32!
    {
        let mut forged = raw.clone();
        forged[..HEADER_SIZE].copy_from_slice(&encode_downgraded_header(&hdr, EncryptionMode::None));
        let p = out_dir.path().join("attack_downgrade_none.mzf");
        fs::write(&p, &forged).unwrap();
        assert!(
            MizarArchive::open(&p, None).is_err(),
            "downgrading EncryptionMode FullStealth->None must fail!"
        );
        assert!(
            MizarArchive::open(&p, Some(pw)).is_err(),
            "downgraded header must also fail even with real password!"
        );
    }

    // 3. Attack B: Header EncryptionMode downgrade (FullStealth -> ContentOnly) WITH attacker-recomputed CRC32!
    {
        let mut forged = raw.clone();
        forged[..HEADER_SIZE]
            .copy_from_slice(&encode_downgraded_header(&hdr, EncryptionMode::ContentOnly));
        let p = out_dir.path().join("attack_downgrade_content.mzf");
        fs::write(&p, &forged).unwrap();
        assert!(
            MizarArchive::open(&p, None).is_err(),
            "downgrading FullStealth->ContentOnly must NOT allow listing or opening!"
        );
        assert!(
            MizarArchive::open(&p, Some(pw)).is_err(),
            "key_verifier must bind header[0..48] and reject FullStealth->ContentOnly even with right password!"
        );
    }

    // 4. Attack C: Cross-chunk ciphertext replay / swap (testing AEAD AAD binds chunk_id + codec + raw_len)
    {
        // Unlock validly just to locate chunk 0 & chunk 1 byte ranges, then swap them on disk
        let valid = MizarArchive::open(&arc_path, Some(pw)).unwrap();
        let keys = MasterKeys::derive(
            pw.as_bytes(),
            hdr.salt,
            KdfParams {
                mem_kib: hdr.kdf_mem_kib,
                iters: hdr.kdf_iters,
                parallel: hdr.kdf_parallel,
            },
        )
        .unwrap();
        let ct_slice = &raw[ftr.chunk_table_offset as usize..(ftr.chunk_table_offset + ftr.chunk_table_len) as usize];
        let env = SectionEnvelope::decode(ct_slice[..SECTION_ENVELOPE_SIZE].try_into().unwrap()).unwrap();
        let comp = keys
            .decrypt_section(SectionType::ChunkTable, 0, env.codec, env.raw_len, &env.nonce, &ct_slice[SECTION_ENVELOPE_SIZE..])
            .unwrap();
        let ct_raw = mizar_chunk::decompress_section_block(&comp, env.codec, env.raw_len).unwrap();
        let chunks: Vec<ChunkEntry> = mizar_format::decode_chunk_table(&ct_raw).unwrap();
        drop(valid);

        if chunks.len() >= 2 {
            // Copy chunk 1's ciphertext into chunk 0's slot (or flip/swap) -> AEAD AAD chunk_id mismatch MUST reject!
            let mut swapped = raw.clone();
            let c0 = &chunks[0];
            let c1 = &chunks[1];
            let min_len = (c0.comp_len as usize).min(c1.comp_len as usize);
            let s0 = c0.offset as usize;
            let s1 = c1.offset as usize;
            let tmp = swapped[s0..s0 + min_len].to_vec();
            let tmp1 = swapped[s1..s1 + min_len].to_vec();
            swapped[s0..s0 + min_len].copy_from_slice(&tmp1);
            swapped[s1..s1 + min_len].copy_from_slice(&tmp);

            let p = out_dir.path().join("attack_chunk_swap.mzf");
            fs::write(&p, &swapped).unwrap();
            let opened = MizarArchive::open(&p, Some(pw)).unwrap();
            assert!(
                opened.verify().is_err(),
                "cross-chunk ciphertext swap MUST fail AEAD / integrity verification!"
            );
            assert!(
                opened.read_file("alpha_secret.txt").is_err(),
                "reading swapped ciphertext MUST fail AEAD auth!"
            );
        }
    }

    // 5. Attack D: Rogue tail snapshot append without master key
    {
        let mut forged = raw.clone();
        let fake_mf = Manifest::default().encode();
        let fake_env = SectionEnvelope {
            section_type: SectionType::Manifest,
            codec: Codec::Store,
            encrypted: false,
            section_index: 0,
            raw_len: fake_mf.len() as u32,
            nonce: [0u8; 24],
        };
        let mf_off = forged.len() as u64;
        forged.extend_from_slice(&fake_env.encode());
        forged.extend_from_slice(&fake_mf);
        let prev_ftr_off = (raw.len() - FOOTER_SIZE) as u64;
        let fake_ftr = SnapshotFooter {
            chunk_table_offset: ftr.chunk_table_offset,
            chunk_table_len: ftr.chunk_table_len,
            manifest_offset: mf_off,
            manifest_len: (SECTION_ENVELOPE_SIZE + fake_mf.len()) as u64,
            index_dir_offset: ftr.index_dir_offset,
            index_dir_len: ftr.index_dir_len,
            prev_footer_offset: prev_ftr_off,
            root_hash: [0xAB; 32],
        };
        forged.extend_from_slice(&fake_ftr.encode());
        let p = out_dir.path().join("attack_rogue_append.mzf");
        fs::write(&p, &forged).unwrap();
        assert!(MizarArchive::open(&p, None).is_err());
        assert!(
            matches!(MizarArchive::open(&p, Some(pw)), Err(MizarError::IntegrityFailed(_))),
            "rogue tail append without key must fail keyed root MAC!"
        );
    }

    // 6. Attack E: Truncation boundary fuzzing (0 B, 95 B, 96 B, 192 B, len - 1 B) — zero panics!
    for cut in [0usize, 1, 95, 96, 192, raw.len() - 1] {
        let p = out_dir.path().join(format!("trunc_{cut}.mzf"));
        fs::write(&p, &raw[..cut.min(raw.len())]).unwrap();
        assert!(MizarArchive::open(&p, None).is_err());
        assert!(MizarArchive::open(&p, Some(pw)).is_err());
    }
}

/// Regression security test: EncryptionMode::ContentOnly MUST encrypt IndexDir & IndexBucket so an attacker
/// without the password CANNOT dump ASCII trigrams / CJK bigrams of encrypted text files!
#[test]
fn content_only_encryption_must_not_leak_search_index_grams() {
    let src_dir = tempdir().unwrap();
    let out_dir = tempdir().unwrap();
    let pw = "ContentOnlyGuard!2026";

    // Create 2 distinct text files (~360 KiB each -> >= 2 text chunks so search index IS written)
    fs::write(
        src_dir.path().join("doc_one.txt"),
        format!(
            "TOP_SECRET_LAUNCH_CODE_X99\n机密代号：天狼星计划\n{}",
            "padding alpha 1234567890\n".repeat(16_000)
        ),
    )
    .unwrap();
    fs::write(
        src_dir.path().join("doc_two.txt"),
        format!(
            "ANOTHER_SECRET_TOKEN_Q77\n机密内容：绝对不能泄露索引\n{}",
            "padding beta 0987654321\n".repeat(16_000)
        ),
    )
    .unwrap();

    let stats = pack_path(
        src_dir.path(),
        &out_dir.path().join("co_index_audit"),
        &PackOptions {
            tier: Tier::Fast,
            encryption: EncryptionMode::ContentOnly,
            password: Some(Zeroizing::new(pw.to_string())),
            kdf_preset: KdfPreset::TestFast,
            build_index: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(stats.has_index, "test setup requires search index to be written");

    let raw = fs::read(&stats.output_path).unwrap();
    let ftr_arr: [u8; FOOTER_SIZE] = raw[raw.len() - FOOTER_SIZE..].try_into().unwrap();
    let ftr = SnapshotFooter::decode(&ftr_arr).unwrap();
    assert!(ftr.index_dir_len > 0);

    // 1. Inspect IndexDir SectionEnvelope directly on disk: MUST have encrypted == true!
    let idx_dir_slice = &raw[ftr.index_dir_offset as usize..(ftr.index_dir_offset + ftr.index_dir_len) as usize];
    let idx_dir_env = SectionEnvelope::decode(idx_dir_slice[..SECTION_ENVELOPE_SIZE].try_into().unwrap()).unwrap();
    assert!(
        idx_dir_env.encrypted,
        "VULNERABILITY: IndexDir is NOT encrypted in ContentOnly mode!"
    );

    // 2. Without password: can still list filenames, CANNOT search or read content!
    let locked = MizarArchive::open(&stats.output_path, None).unwrap();
    assert_eq!(locked.files().len(), 2);
    assert!(matches!(
        locked.search("天狼星", &SearchOptions::default()),
        Err(MizarError::PasswordRequired)
    ));
    assert!(matches!(
        locked.read_file("doc_one.txt"),
        Err(MizarError::PasswordRequired)
    ));

    // 3. With password: full indexed search & verification work seamlessly!
    let unlocked = MizarArchive::open(&stats.output_path, Some(pw)).unwrap();
    let report = unlocked.search("天狼星计划", &SearchOptions::default()).unwrap();
    assert!(report.used_index, "unlocked ContentOnly archive must use encrypted search index");
    assert_eq!(report.hits.len(), 1);
    assert_eq!(report.hits[0].path, "doc_one.txt");
    assert!(unlocked.verify().is_ok());

    // 4. Verify IndexDir remains encrypted after incremental append AND compact!
    drop(unlocked);
    drop(locked);
    let extra = src_dir.path().join("doc_three.txt");
    fs::write(&extra, "APPENDED_SECRET_999\n新增机密：北斗七星\n").unwrap();
    mizar_core::append_paths(&stats.output_path, &[extra], Some(pw)).unwrap();
    mizar_core::compact_archive(&stats.output_path, Some(pw)).unwrap();

    let raw2 = fs::read(&stats.output_path).unwrap();
    let ftr2_arr: [u8; FOOTER_SIZE] = raw2[raw2.len() - FOOTER_SIZE..].try_into().unwrap();
    let ftr2 = SnapshotFooter::decode(&ftr2_arr).unwrap();
    let idx_dir_slice2 = &raw2[ftr2.index_dir_offset as usize..(ftr2.index_dir_offset + ftr2.index_dir_len) as usize];
    let idx_dir_env2 = SectionEnvelope::decode(idx_dir_slice2[..SECTION_ENVELOPE_SIZE].try_into().unwrap()).unwrap();
    assert!(idx_dir_env2.encrypted, "IndexDir must stay encrypted after append + compact");

    let unlocked2 = MizarArchive::open(&stats.output_path, Some(pw)).unwrap();
    let hit2 = unlocked2.search("北斗七星", &SearchOptions::default()).unwrap();
    assert!(hit2.used_index);
    assert_eq!(hit2.hits.len(), 1);
    assert!(unlocked2.verify().is_ok());
}

/// Interactive / external-file defensive penetration test battery.
/// Strictly READ-ONLY on `MIZAR_AUDIT_TARGET`; all tampering/downgrade attacks run on an auto-deleted temp copy.
/// Run with:
///   $env:MIZAR_AUDIT_TARGET="path\to\archive.mzx"; cargo test --release -p mizar-core --test defensive_decryption_audit -- --ignored --nocapture
#[test]
#[ignore]
fn defensive_attack_battery_against_external_archive() {
    let target_str = match std::env::var("MIZAR_AUDIT_TARGET") {
        Ok(s) if !s.trim().is_empty() => s,
        _ => {
            println!("Skipping external audit: set MIZAR_AUDIT_TARGET to run.");
            return;
        }
    };
    let target = Path::new(&target_str);
    assert!(target.exists(), "target file does not exist: {}", target.display());
    let file_len = fs::metadata(target).unwrap().len();
    println!("==================================================================");
    println!("MIZAR DEFENSIVE DECRYPTION & CRYPTANALYSIS AUDIT");
    println!("Target: {} ({} bytes / {:.2} MiB)", target.display(), file_len, file_len as f64 / 1_048_576.0);
    println!("==================================================================");

    // [1] Header & Footer Forensic Inspection (Read-Only)
    let mut f = File::open(target).unwrap();
    let mut hdr_buf = [0u8; HEADER_SIZE];
    f.read_exact(&mut hdr_buf).unwrap();
    let hdr = FileHeader::decode(&hdr_buf).expect("valid Mizar FileHeader");

    let mut ftr_buf = [0u8; FOOTER_SIZE];
    f.seek(SeekFrom::End(-(FOOTER_SIZE as i64))).unwrap();
    f.read_exact(&mut ftr_buf).unwrap();
    let ftr = SnapshotFooter::decode(&ftr_buf).expect("valid Mizar SnapshotFooter");

    println!("\n[1] HEADER & FOOTER FORENSICS (READ-ONLY)");
    println!("  Format       : MZAR v{}.{} | Tier: {:?}", hdr.version_major, hdr.version_minor, hdr.tier);
    println!("  Encryption   : {:?} | Flags: 0x{:04x} (index={})", hdr.encryption_mode, hdr.flags, hdr.has_search_index());
    println!("  Argon2id KDF : {} MiB RAM / {} iters / {} lanes", hdr.kdf_mem_kib / 1024, hdr.kdf_iters, hdr.kdf_parallel);
    println!("  Salt (128b)  : {:02x?}", hdr.salt);
    println!("  ChunkTable   : offset={} len={} B", ftr.chunk_table_offset, ftr.chunk_table_len);
    println!("  Manifest     : offset={} len={} B", ftr.manifest_offset, ftr.manifest_len);
    println!("  IndexDir     : offset={} len={} B", ftr.index_dir_offset, ftr.index_dir_len);
    println!("  PrevFooter   : {} (snapshots={})", ftr.prev_footer_offset, if ftr.prev_footer_offset == 0 { "1" } else { ">=2" });

    // Inspect SectionEnvelopes (ChunkTable, Manifest, IndexDir)
    let mut nonces = HashSet::new();
    for (name, off, len) in [
        ("ChunkTable", ftr.chunk_table_offset, ftr.chunk_table_len),
        ("Manifest", ftr.manifest_offset, ftr.manifest_len),
        ("IndexDir", ftr.index_dir_offset, ftr.index_dir_len),
    ] {
        if len >= SECTION_ENVELOPE_SIZE as u64 {
            let mut env_buf = [0u8; SECTION_ENVELOPE_SIZE];
            f.seek(SeekFrom::Start(off)).unwrap();
            f.read_exact(&mut env_buf).unwrap();
            let env = SectionEnvelope::decode(&env_buf).unwrap();
            let nonce_nonzero = env.nonce.iter().any(|&b| b != 0);
            let unique = nonces.insert(env.nonce);
            println!(
                "  Section {:10}: type={:?} codec={:?} encrypted={} raw_len={} B nonce_nonzero={} unique={}",
                name, env.section_type, env.codec, env.encrypted, env.raw_len, nonce_nonzero, unique
            );
            if hdr.encryption_mode.encrypts_metadata() {
                assert!(env.encrypted, "FullStealth section {name} MUST be encrypted!");
                assert!(nonce_nonzero, "Encrypted section {name} MUST have non-zero nonce!");
                assert!(unique, "Nonce reuse detected in section {name}!");
            }
        }
    }

    // [2] Full-Archive Plaintext Leakage & Statistical Ciphertext Randomness Analysis
    println!("\n[2] FULL-ARCHIVE BINARY LEAKAGE & CIPHERTEXT ENTROPY SCAN ({:.2} MiB)", file_len as f64 / 1_048_576.0);
    let data_len = (ftr.chunk_table_offset as usize).saturating_sub(HEADER_SIZE);
    f.seek(SeekFrom::Start(HEADER_SIZE as u64)).unwrap();
    let t_ent = Instant::now();
    let stats = analyze_ciphertext_stream(&mut f, data_len);
    println!(
        "  Ciphertext Payload ({} bytes) scanned in {} ms:",
        stats.bytes_scanned,
        t_ent.elapsed().as_millis()
    );
    println!("    Shannon Entropy : {:.6} / 8.000000 bits/byte", stats.shannon_entropy);
    println!("    Mean Byte Value : {:.4} (ideal uniform: 127.5000)", stats.mean_byte);
    println!("    Chi-Square (255): {:.2} (ideal ~255 +/- 50 for pure random)", stats.chi_square);
    println!("    Lag-1 Autocorr  : {:.6} (ideal ~0.000000)", stats.lag1_autocorr);
    assert!(stats.shannon_entropy > 7.999, "Expected near-8.0 entropy on encrypted payload!");

    let signatures: Vec<(&str, &[u8])> = vec![
        ("String 'Balatro'", b"Balatro"),
        ("String 'balatro'", b"balatro"),
        ("String 'love.dll'", b"love.dll"),
        ("String 'steam_api'", b"steam_api"),
        ("String 'OpenAL'", b"OpenAL"),
        ("String 'license.txt'", b"license.txt"),
        ("String 'readme.txt'", b"readme.txt"),
        ("UTF-8 '游戏'", "游戏".as_bytes()),
        ("UTF-8 '说明'", "说明".as_bytes()),
        ("PE Magic 'MZ\\x90\\x00'", b"MZ\x90\x00"),
        ("XZ Magic '\\xFD7zXZ\\x00'", b"\xFD7zXZ\x00"),
        ("Zstd Magic '\\x28\\xB5\\x2F\\xFD'", b"\x28\xB5\x2F\xFD"),
        ("ZIP Magic 'PK\\x03\\x04'", b"PK\x03\x04"),
        ("JPEG Magic 'JFIF'", b"JFIF"),
        ("PNG Magic '\\x89PNG\\r\\n\\x1a\\n'", b"\x89PNG\r\n\x1a\n"),
    ];
    let sig_hits = scan_file_for_signatures(target, &signatures);
    let mut any_text_leak = false;
    for (name, count) in &sig_hits {
        println!("    Signature {:30}: {} hit(s)", name, count);
        if name.starts_with("String") || name.starts_with("UTF-8") {
            if *count > 0 {
                any_text_leak = true;
            }
        }
    }
    assert!(!any_text_leak, "Plaintext string leaked into encrypted archive!");

    // [3] Zero-Password & API Access Control Tests
    println!("\n[3] ZERO-PASSWORD API ACCESS CONTROL TESTS");
    let open_none = MizarArchive::open(target, None);
    println!("  open(None)        -> {:?}", open_none.as_ref().err());
    if hdr.encryption_mode == EncryptionMode::FullStealth {
        assert!(matches!(open_none, Err(MizarError::PasswordRequired)));
    }

    // [4] Offline Dictionary Probe & Real Argon2id Brute-Force Cost Benchmark
    println!("\n[4] OFFLINE DICTIONARY PROBE & ARGON2ID BRUTE-FORCE BENCHMARK (NATIVE RELEASE)");
    let hdr_prefix = hdr.encode_prefix();
    let candidates = [
        "", "123456", "12345678", "password", "000000", "balatro", "Balatro", "mizar", "admin", "qwerty",
    ];
    let mut cracked = false;
    let t_kdf = Instant::now();
    let mut tried = 0usize;
    let kdf_params = KdfParams {
        mem_kib: hdr.kdf_mem_kib,
        iters: hdr.kdf_iters,
        parallel: hdr.kdf_parallel,
    };
    for &guess in &candidates {
        tried += 1;
        let keys = MasterKeys::derive(guess.as_bytes(), hdr.salt, kdf_params).unwrap();
        if keys.verify_header(&hdr_prefix, &hdr.key_verifier).is_ok() {
            println!("  [ALERT] WEAK PASSWORD CRACKED on guess #{tried} (len={})!", guess.len());
            cracked = true;
            break;
        }
    }
    let elapsed_s = t_kdf.elapsed().as_secs_f64();
    let ms_per_guess = (elapsed_s * 1000.0) / (tried as f64);
    let rate = (tried as f64) / elapsed_s.max(1e-6);
    println!("  Tried {tried} common weak guesses in {:.2} s -> {:.1} ms/guess ({:.2} guesses/sec single-job)", elapsed_s, ms_per_guess, rate);
    if !cracked {
        println!("  Result: RESISTED all {tried} weak/filename dictionary guesses!");
    }
    let pin6_days = (1_000_000.0 / rate) / 86_400.0;
    let alpha8_years = (208_827_064_576.0 / rate) / (86_400.0 * 365.25);
    println!("  Estimated 1-machine offline brute-force time at current Argon2id ({} MiB):", hdr.kdf_mem_kib / 1024);
    println!("    - 6-digit PIN (10^6)         : ~{:.1} days", pin6_days);
    println!("    - 8-char lowercase (26^8)    : ~{:.2e} years", alpha8_years);

    // [5] Downgrade, Forgery, Bit-Flip & Truncation Penetration Suite (on temporary copy ONLY!)
    println!("\n[5] DOWNGRADE / FORGERY / BIT-FLIP / TRUNCATION SUITE (TEMP COPY ONLY)");
    let tmp = tempdir().unwrap();
    let work = tmp.path().join("audit_copy.mzx");
    fs::copy(target, &work).unwrap();

    // 5a. Downgrade EncryptionMode -> None (with attacker-recomputed CRC32!)
    {
        let h = encode_downgraded_header(&hdr, EncryptionMode::None);
        let mut wf = OpenOptions::new().read(true).write(true).open(&work).unwrap();
        wf.seek(SeekFrom::Start(0)).unwrap();
        wf.write_all(&h).unwrap();
        drop(wf);

        let r = MizarArchive::open(&work, None);
        println!("  5a. Downgrade EncMode->None (+recomputed CRC)        -> BLOCKED: {:?}", r.as_ref().err());
        assert!(r.is_err());
    }

    // 5b. Downgrade EncryptionMode -> ContentOnly (with attacker-recomputed CRC32!)
    {
        let h = encode_downgraded_header(&hdr, EncryptionMode::ContentOnly);
        let mut wf = OpenOptions::new().read(true).write(true).open(&work).unwrap();
        wf.seek(SeekFrom::Start(0)).unwrap();
        wf.write_all(&h).unwrap();
        drop(wf);

        let r = MizarArchive::open(&work, None);
        println!("  5b. Downgrade EncMode->ContentOnly (+recomputed CRC) -> BLOCKED: {:?}", r.as_ref().err());
        assert!(r.is_err());

        // Restore original header
        let mut wf = OpenOptions::new().read(true).write(true).open(&work).unwrap();
        wf.seek(SeekFrom::Start(0)).unwrap();
        wf.write_all(&hdr_buf).unwrap();
    }

    // 5c. Bit-flip in Header, Manifest envelope, and Footer root_hash
    for (label, off) in [
        ("Header flags byte", 10u64),
        ("Header key_verifier byte", 50u64),
        ("Manifest SectionEnvelope byte", ftr.manifest_offset + 2),
        ("Footer root_hash byte", file_len - FOOTER_SIZE as u64 + 60),
    ] {
        let mut orig = [0u8; 1];
        let mut wf = OpenOptions::new().read(true).write(true).open(&work).unwrap();
        wf.seek(SeekFrom::Start(off)).unwrap();
        wf.read_exact(&mut orig).unwrap();
        wf.seek(SeekFrom::Start(off)).unwrap();
        wf.write_all(&[orig[0] ^ 0x01]).unwrap();
        drop(wf);

        let r_none = MizarArchive::open(&work, None);
        let r_guess = MizarArchive::open(&work, Some("wrong_pass_check"));
        println!(
            "  5c. 1-bit flip @ {:30} -> open(None)={:?} | open(pw)={:?}",
            label,
            r_none.as_ref().err(),
            r_guess.as_ref().err()
        );
        assert!(r_none.is_err());
        assert!(r_guess.is_err());

        // Restore exact byte
        let mut wf = OpenOptions::new().read(true).write(true).open(&work).unwrap();
        wf.seek(SeekFrom::Start(off)).unwrap();
        wf.write_all(&orig).unwrap();
    }

    // 5d. Rogue tail snapshot append without master key
    {
        let mut wf = OpenOptions::new().append(true).open(&work).unwrap();
        let fake_mf = Manifest::default().encode();
        let fake_env = SectionEnvelope {
            section_type: SectionType::Manifest,
            codec: Codec::Store,
            encrypted: false,
            section_index: 0,
            raw_len: fake_mf.len() as u32,
            nonce: [0u8; 24],
        };
        let mf_off = file_len;
        wf.write_all(&fake_env.encode()).unwrap();
        wf.write_all(&fake_mf).unwrap();
        let fake_ftr = SnapshotFooter {
            chunk_table_offset: ftr.chunk_table_offset,
            chunk_table_len: ftr.chunk_table_len,
            manifest_offset: mf_off,
            manifest_len: (SECTION_ENVELOPE_SIZE + fake_mf.len()) as u64,
            index_dir_offset: ftr.index_dir_offset,
            index_dir_len: ftr.index_dir_len,
            prev_footer_offset: file_len - FOOTER_SIZE as u64,
            root_hash: [0x5A; 32],
        };
        wf.write_all(&fake_ftr.encode()).unwrap();
        drop(wf);

        let r = MizarArchive::open(&work, None);
        println!("  5d. Rogue unencrypted tail snapshot append           -> BLOCKED: {:?}", r.as_ref().err());
        assert!(r.is_err());

        // Restore original file length
        let wf = OpenOptions::new().write(true).open(&work).unwrap();
        wf.set_len(file_len).unwrap();
    }

    // 5e. Truncation fuzzing (0 B, 95 B, 96 B, 192 B, len - 1 B)
    for cut in [0u64, 95, 96, 192, file_len - 1] {
        let tp = tmp.path().join(format!("trunc_{cut}.mzx"));
        if cut <= 192 {
            let mut buf = vec![0u8; cut as usize];
            let mut rf = File::open(target).unwrap();
            rf.read_exact(&mut buf).unwrap();
            fs::write(&tp, &buf).unwrap();
        } else {
            let wf = OpenOptions::new().write(true).open(&work).unwrap();
            wf.set_len(cut).unwrap();
            drop(wf);
            let r = MizarArchive::open(&work, None);
            println!("  5e. Truncated to {} B (len - 1) -> BLOCKED: {:?}", cut, r.as_ref().err());
            assert!(r.is_err());
            continue;
        }
        let r = MizarArchive::open(&tp, None);
        println!("  5e. Truncated to {:3} B                         -> BLOCKED: {:?}", cut, r.as_ref().err());
        assert!(r.is_err());
    }

    println!("\n==================================================================");
    println!("DEFENSIVE AUDIT COMPLETE — ZERO LEAKS, ZERO BYPASSES, ZERO PANICS");
    println!("==================================================================");
}
