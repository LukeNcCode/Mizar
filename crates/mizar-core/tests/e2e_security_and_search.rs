use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};

use mizar_core::{
    pack_path, ExtractOptions, MizarArchive, MizarError, PackOptions, SearchOptions,
};
use mizar_crypto::KdfPreset;
use mizar_format::{EncryptionMode, Tier, HEADER_SIZE};
use tempfile::tempdir;
use zeroize::Zeroizing;

fn build_sample_workspace() -> tempfile::TempDir {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("docs/notes")).unwrap();
    fs::create_dir_all(root.join("logs")).unwrap();
    fs::create_dir_all(root.join("media")).unwrap();

    fs::write(
        root.join("docs/readme.txt"),
        "Mizar is an ultra-fast, encrypted, searchable archive engine.\nLine two has Rust magic.\n",
    )
    .unwrap();
    fs::write(
        root.join("docs/notes/中文计划.md"),
        "# 开阳星架构设计\n免解压毫秒级全文检索支持中英文混合查询。\n机密暗号：星辰大海2026\n",
    )
    .unwrap();

    // Large repetitive log files to exercise FastCDC + deduplication + index pruning
    let mut big_log = String::new();
    for i in 0..4000 {
        big_log.push_str(&format!(
            "2026-12-12 21:00:{:02} INFO worker={} status=ok payload=normal_event_stream\n",
            i % 60,
            i % 8
        ));
    }
    big_log.push_str("2026-12-12 21:42:00 ERROR code=ERR_9042 message=critical_needle_found\n");
    fs::write(root.join("logs/server.log"), &big_log).unwrap();
    // Exact duplicate copy to test cross-file deduplication
    fs::write(root.join("logs/server_copy.log"), &big_log).unwrap();

    // Incompressible media file (pseudo-random bytes with .jpg extension)
    let mut fake_jpg = Vec::with_capacity(16 * 1024);
    let mut x: u64 = 0x1234_5678_9ABC_DEF0;
    for _ in 0..(16 * 1024) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        fake_jpg.push((x & 0xFF) as u8);
    }
    fs::write(root.join("media/photo.jpg"), &fake_jpg).unwrap();
    dir
}

#[test]
fn three_tiers_pack_extract_verify_and_dedup() {
    let src = build_sample_workspace();
    let out_dir = tempdir().unwrap();

    let mut sizes = Vec::new();
    for (tier, expected_ext) in [
        (Tier::Fast, "mzf"),
        (Tier::Balanced, "mzb"),
        (Tier::Extreme, "mzx"),
    ] {
        let base_out = out_dir.path().join(format!("sample_{expected_ext}"));
        let opts = PackOptions {
            tier,
            ..Default::default()
        };
        let stats = pack_path(src.path(), &base_out, &opts).unwrap();
        assert_eq!(
            stats.output_path.extension().unwrap().to_str().unwrap(),
            expected_ext
        );
        assert_eq!(stats.file_count, 5);
        assert!(stats.deduplicated_refs >= 1, "expected chunk deduplication");
        assert!(stats.archive_bytes < stats.raw_bytes);
        sizes.push((tier, stats.archive_bytes));

        let archive = MizarArchive::open(&stats.output_path, None).unwrap();
        let verify = archive.verify().unwrap();
        assert_eq!(verify.files_checked, 5);

        // Extract and compare content byte-for-byte
        let ext_dir = out_dir.path().join(format!("extracted_{expected_ext}"));
        let ext_stats = archive
            .extract_all(&ext_dir, &ExtractOptions::default())
            .unwrap();
        assert_eq!(ext_stats.files_extracted, 5);
        assert_eq!(
            fs::read(src.path().join("media/photo.jpg")).unwrap(),
            fs::read(ext_dir.join("media/photo.jpg")).unwrap()
        );
        assert_eq!(
            fs::read_to_string(src.path().join("docs/notes/中文计划.md")).unwrap(),
            fs::read_to_string(ext_dir.join("docs/notes/中文计划.md")).unwrap()
        );
    }

    // Extreme (.mzx) should be smaller than or equal to Fast (.mzf)
    assert!(sizes[2].1 <= sizes[0].1);
}

#[test]
fn stealth_encryption_hides_filenames_and_searches_in_ram() {
    let src = build_sample_workspace();
    let out_dir = tempdir().unwrap();
    let archive_base = out_dir.path().join("secret_vault");

    let opts = PackOptions {
        tier: Tier::Balanced,
        encryption: EncryptionMode::FullStealth,
        password: Some(Zeroizing::new("MizarStrongPass!2026".to_string())),
        kdf_preset: KdfPreset::TestFast,
        build_index: true,
        ..Default::default()
    };
    let stats = pack_path(src.path(), &archive_base, &opts).unwrap();
    let archive_path = stats.output_path;

    // 1. Raw archive file must NOT leak secret filenames or plaintext content!
    let raw_bytes = fs::read(&archive_path).unwrap();
    let raw_lossy = String::from_utf8_lossy(&raw_bytes);
    assert!(!raw_lossy.contains("中文计划.md"));
    assert!(!raw_lossy.contains("星辰大海2026"));
    assert!(!raw_lossy.contains("critical_needle_found"));

    // 2. Opening without password fails with PasswordRequired
    assert!(matches!(
        MizarArchive::open(&archive_path, None),
        Err(MizarError::PasswordRequired)
    ));

    // 3. Opening with wrong password fails immediately
    assert!(matches!(
        MizarArchive::open(&archive_path, Some("wrong-password")),
        Err(MizarError::Crypto(_))
    ));

    // 4. Opening with right password unlocks full in-memory zero-extract search!
    let archive = MizarArchive::open(&archive_path, Some("MizarStrongPass!2026")).unwrap();
    assert_eq!(archive.files().len(), 5);

    // Chinese keyword search
    let r_cn = archive
        .search("星辰大海", &SearchOptions::default())
        .unwrap();
    assert!(r_cn.used_index);
    assert_eq!(r_cn.hits.len(), 1);
    assert_eq!(r_cn.hits[0].path, "docs/notes/中文计划.md");
    assert_eq!(r_cn.hits[0].line_number, 3);

    // Regex search with index pruning
    let r_re = archive
        .search(
            "ERR_[0-9]{4}",
            &SearchOptions {
                regex: true,
                ..Default::default()
            },
        )
        .unwrap();
    assert!(r_re.used_index);
    assert_eq!(r_re.hits.len(), 2); // server.log and server_copy.log
    assert!(r_re.hits.iter().all(|h| h.line_number == 4001));
    assert!(r_re.candidate_chunks < r_re.total_chunks);

    // Single-file zero-extract read into memory
    let note = archive.read_file("docs/notes/中文计划.md").unwrap();
    assert!(String::from_utf8(note).unwrap().contains("开阳星架构设计"));
}

#[test]
fn content_only_encryption_allows_listing_but_blocks_content() {
    let src = build_sample_workspace();
    let out_dir = tempdir().unwrap();
    let opts = PackOptions {
        tier: Tier::Fast,
        encryption: EncryptionMode::ContentOnly,
        password: Some(Zeroizing::new("pass1234".to_string())),
        kdf_preset: KdfPreset::TestFast,
        build_index: true,
        ..Default::default()
    };
    let stats = pack_path(src.path(), &out_dir.path().join("content_enc"), &opts).unwrap();

    // Without password: can list files, CANNOT read or search!
    let locked = MizarArchive::open(&stats.output_path, None).unwrap();
    assert_eq!(locked.files().len(), 5);
    assert!(matches!(
        locked.read_file("docs/readme.txt"),
        Err(MizarError::PasswordRequired)
    ));
    assert!(matches!(
        locked.search("Mizar", &SearchOptions::default()),
        Err(MizarError::PasswordRequired)
    ));

    // With password: reads fine
    let unlocked = MizarArchive::open(&stats.output_path, Some("pass1234")).unwrap();
    assert!(unlocked.read_file("docs/readme.txt").is_ok());
}

#[test]
fn detects_single_bit_tampering_and_zip_bomb_limit() {
    let src = build_sample_workspace();
    let out_dir = tempdir().unwrap();
    let stats = pack_path(
        src.path(),
        &out_dir.path().join("tamper_test"),
        &PackOptions::default(),
    )
    .unwrap();

    // Zip-Bomb total byte ceiling check
    let archive = MizarArchive::open(&stats.output_path, None).unwrap();
    let bomb_err = archive.extract_all(
        &out_dir.path().join("bomb_out"),
        &ExtractOptions {
            max_total_bytes: 1024, // smaller than archive contents
            ..Default::default()
        },
    );
    assert!(matches!(bomb_err, Err(MizarError::ZipBombDetected(_))));

    // Flip 1 single bit inside the first compressed data chunk (right after 96-byte Header)
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&stats.output_path)
        .unwrap();
    f.seek(SeekFrom::Start(HEADER_SIZE as u64 + 5)).unwrap();
    let mut b = [0u8; 1];
    f.read_exact(&mut b).unwrap();
    b[0] ^= 0x01;
    f.seek(SeekFrom::Start(HEADER_SIZE as u64 + 5)).unwrap();
    f.write_all(&b).unwrap();
    drop(f);

    let tampered = MizarArchive::open(&stats.output_path, None).unwrap();
    assert!(tampered.verify().is_err());
}

#[test]
fn no_index_mode_still_supports_search_fallback() {
    let src = build_sample_workspace();
    let out_dir = tempdir().unwrap();
    let stats = pack_path(
        src.path(),
        &out_dir.path().join("noindex"),
        &PackOptions {
            build_index: false,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!stats.has_index);

    let archive = MizarArchive::open(&stats.output_path, None).unwrap();
    let report = archive
        .search("critical_needle_found", &SearchOptions::default())
        .unwrap();
    assert!(!report.used_index);
    assert_eq!(report.hits.len(), 2);
}

#[test]
fn append_only_snapshots_and_version_diff_with_stealth_encryption() {
    let src = build_sample_workspace();
    let out_dir = tempdir().unwrap();
    let pw = "SnapshotPass#2026";
    let opts = PackOptions {
        tier: Tier::Balanced,
        encryption: EncryptionMode::FullStealth,
        password: Some(Zeroizing::new(pw.to_string())),
        kdf_preset: KdfPreset::TestFast,
        build_index: true,
        ..Default::default()
    };
    let v1_stats = pack_path(src.path(), &out_dir.path().join("vault"), &opts).unwrap();
    let arc_path = v1_stats.output_path;

    // Modify 1 file + add 1 brand-new Chinese file while leaving other 4 files untouched
    fs::write(
        src.path().join("docs/readme.txt"),
        "Mizar v2 updated content with append-only snapshots!\n",
    )
    .unwrap();
    fs::write(
        src.path().join("docs/v2_changelog.md"),
        "版本2新增：支持尾部增量追加与版本Diff对比，暗号：北极星999\n",
    )
    .unwrap();

    let app = mizar_core::append_paths(&arc_path, &[src.path().to_path_buf()], Some(pw)).unwrap();
    assert_eq!(app.new_version, 2);
    assert_eq!(app.files_added, 1);
    assert_eq!(app.files_modified, 1);
    assert_eq!(app.files_unchanged, 4);

    let arc = MizarArchive::open(&arc_path, Some(pw)).unwrap();
    let snaps = arc.list_snapshots().unwrap();
    assert_eq!(snaps.len(), 2);
    assert_eq!(snaps[0].file_count, 5);
    assert_eq!(snaps[1].file_count, 6);

    let diffs = arc.diff_snapshots(1, 2).unwrap();
    assert_eq!(diffs.len(), 2);
    assert!(diffs
        .iter()
        .any(|d| d.kind == mizar_core::DiffKind::Added && d.path == "docs/v2_changelog.md"));
    assert!(diffs
        .iter()
        .any(|d| d.kind == mizar_core::DiffKind::Modified && d.path == "docs/readme.txt"));

    // Historical v1 still has original readme, latest v2 has updated readme + searchable new file!
    let v1_arc = arc.open_snapshot(1).unwrap();
    let v1_readme = String::from_utf8(v1_arc.read_file("docs/readme.txt").unwrap()).unwrap();
    assert!(v1_readme.contains("Rust magic"));
    let v2_readme = String::from_utf8(arc.read_file("docs/readme.txt").unwrap()).unwrap();
    assert!(v2_readme.contains("append-only snapshots"));

    let hit = arc.search("北极星999", &SearchOptions::default()).unwrap();
    assert!(hit.used_index);
    assert_eq!(hit.hits.len(), 1);
    assert_eq!(hit.hits[0].path, "docs/v2_changelog.md");
    assert!(arc.verify().is_ok());
}

#[test]
fn blocks_stealth_plaintext_downgrade_and_content_only_manifest_tampering() {
    use mizar_format::{
        Manifest, SectionEnvelope, SectionType, SnapshotFooter, FOOTER_SIZE, SECTION_ENVELOPE_SIZE,
    };

    let src = build_sample_workspace();
    let out_dir = tempdir().unwrap();

    // 1. P0-1: Attempt to inject a fake unencrypted Manifest (env.encrypted = 0) into a FullStealth archive!
    let pw = "StealthGuard!2026";
    let stealth_stats = pack_path(
        src.path(),
        &out_dir.path().join("stealth_target"),
        &PackOptions {
            tier: Tier::Fast,
            encryption: EncryptionMode::FullStealth,
            password: Some(Zeroizing::new(pw.to_string())),
            kdf_preset: KdfPreset::TestFast,
            build_index: false,
            ..Default::default()
        },
    )
    .unwrap();
    let mut raw = fs::read(&stealth_stats.output_path).unwrap();
    let len = raw.len();
    let footer_arr: [u8; FOOTER_SIZE] = raw[len - FOOTER_SIZE..].try_into().unwrap();
    let mut footer = SnapshotFooter::decode(&footer_arr).unwrap();

    // Replace Manifest section with a plaintext empty Manifest and update footer offsets
    let fake_mf = Manifest::default().encode();
    let fake_env = SectionEnvelope {
        section_type: SectionType::Manifest,
        codec: mizar_format::Codec::Store,
        encrypted: false,
        section_index: 0,
        raw_len: fake_mf.len() as u32,
        nonce: [0u8; 24],
    };
    let fake_mf_off = (len - FOOTER_SIZE) as u64;
    raw.truncate(len - FOOTER_SIZE);
    raw.extend_from_slice(&fake_env.encode());
    raw.extend_from_slice(&fake_mf);
    footer.manifest_offset = fake_mf_off;
    footer.manifest_len = (SECTION_ENVELOPE_SIZE + fake_mf.len()) as u64;
    raw.extend_from_slice(&footer.encode());
    let tampered_stealth = out_dir.path().join("tampered_stealth.mzf");
    fs::write(&tampered_stealth, &raw).unwrap();
    assert!(
        matches!(
            MizarArchive::open(&tampered_stealth, Some(pw)),
            Err(MizarError::IntegrityFailed(_))
        ),
        "FullStealth must reject tampered/downgraded plaintext metadata"
    );

    // 2. Keyed Root MAC: Tampering with unencrypted Manifest in ContentOnly mode MUST be caught on unlock!
    let co_stats = pack_path(
        src.path(),
        &out_dir.path().join("co_target"),
        &PackOptions {
            tier: Tier::Fast,
            encryption: EncryptionMode::ContentOnly,
            password: Some(Zeroizing::new(pw.to_string())),
            kdf_preset: KdfPreset::TestFast,
            build_index: false,
            ..Default::default()
        },
    )
    .unwrap();
    let mut co_raw = fs::read(&co_stats.output_path).unwrap();
    let co_len = co_raw.len();
    let co_footer_arr: [u8; FOOTER_SIZE] = co_raw[co_len - FOOTER_SIZE..].try_into().unwrap();
    let mut co_footer = SnapshotFooter::decode(&co_footer_arr).unwrap();
    // Flip a byte in header flags? No, swap manifest with empty manifest + recompute unkeyed hash (attacker lacks key)
    let fake_off = (co_len - FOOTER_SIZE) as u64;
    co_raw.truncate(co_len - FOOTER_SIZE);
    co_raw.extend_from_slice(&fake_env.encode());
    co_raw.extend_from_slice(&fake_mf);
    co_footer.manifest_offset = fake_off;
    co_footer.manifest_len = (SECTION_ENVELOPE_SIZE + fake_mf.len()) as u64;
    co_raw.extend_from_slice(&co_footer.encode());
    let tampered_co = out_dir.path().join("tampered_co.mzf");
    fs::write(&tampered_co, &co_raw).unwrap();
    assert!(
        matches!(
            MizarArchive::open(&tampered_co, Some(pw)),
            Err(MizarError::IntegrityFailed(_))
        ),
        "ContentOnly unlock must reject manifest tampering via keyed root MAC"
    );
}

#[test]
fn rejects_spoofed_manifest_size_out_of_bounds_chunk_and_legacy_gzip_bomb() {
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use mizar_core::legacy::extract_legacy_with_progress;
    use mizar_format::{
        ChunkEntry, Codec, FileEntry, FileExtent, FileHeader, Manifest, SectionEnvelope,
        SectionType, SnapshotFooter, FORMAT_VERSION_MAJOR, FORMAT_VERSION_MINOR,
        SECTION_ENVELOPE_SIZE,
    };

    let out_dir = tempdir().unwrap();

    // 1. P0-2c & P0-3a: Craft an unencrypted archive whose Manifest lies about entry.size (1 byte vs 16-byte extent)
    //    AND points to an out-of-range chunk_id -> open() must reject cleanly without panic or Zip-Bomb bypass!
    let header = FileHeader {
        version_major: FORMAT_VERSION_MAJOR,
        version_minor: FORMAT_VERSION_MINOR,
        tier: Tier::Fast,
        encryption_mode: EncryptionMode::None,
        flags: 0,
        kdf_mem_kib: 0,
        kdf_iters: 0,
        kdf_parallel: 0,
        salt: [0u8; 16],
        created_at: 0,
        key_verifier: [0u8; 32],
    };
    let hdr_bytes = header.encode();
    let chunk_data = vec![0u8; 64];
    let ct_raw = mizar_format::encode_chunk_table(&[ChunkEntry {
        offset: hdr_bytes.len() as u64,
        comp_len: chunk_data.len() as u32,
        raw_len: chunk_data.len() as u32,
        codec: Codec::Store,
        flags: 0,
        blake3: *blake3::hash(&chunk_data).as_bytes(),
        nonce: [0u8; 24],
    }]);
    let bad_mf_raw = Manifest {
        entries: vec![FileEntry {
            path: "bomb.bin".into(),
            size: 1, // LIES! Extents sum to 64 bytes!
            mtime: 0,
            mode: 0o644,
            is_text: false,
            file_blake3: [0u8; 32],
            extents: vec![FileExtent {
                chunk_id: 0,
                offset_in_chunk: 0,
                len: 64,
                line_count: 0,
            }],
        }],
    }
    .encode();

    let mut crafted = Vec::new();
    crafted.extend_from_slice(&hdr_bytes);
    crafted.extend_from_slice(&chunk_data);
    let ct_off = crafted.len() as u64;
    let ct_env = SectionEnvelope {
        section_type: SectionType::ChunkTable,
        codec: Codec::Store,
        encrypted: false,
        section_index: 0,
        raw_len: ct_raw.len() as u32,
        nonce: [0u8; 24],
    };
    let mut ct_sec = Vec::with_capacity(SECTION_ENVELOPE_SIZE + ct_raw.len());
    ct_sec.extend_from_slice(&ct_env.encode());
    ct_sec.extend_from_slice(&ct_raw);
    crafted.extend_from_slice(&ct_sec);

    let mf_off = crafted.len() as u64;
    let mf_env = SectionEnvelope {
        section_type: SectionType::Manifest,
        codec: Codec::Store,
        encrypted: false,
        section_index: 0,
        raw_len: bad_mf_raw.len() as u32,
        nonce: [0u8; 24],
    };
    let mut mf_sec = Vec::with_capacity(SECTION_ENVELOPE_SIZE + bad_mf_raw.len());
    mf_sec.extend_from_slice(&mf_env.encode());
    mf_sec.extend_from_slice(&bad_mf_raw);
    crafted.extend_from_slice(&mf_sec);

    let mut h = blake3::Hasher::new();
    h.update(b"mizar-v1-root");
    h.update(&hdr_bytes);
    h.update(blake3::hash(&ct_sec).as_bytes());
    h.update(blake3::hash(&mf_sec).as_bytes());
    h.update(blake3::hash(&[]).as_bytes());
    h.update(&0u64.to_le_bytes());
    let footer = SnapshotFooter {
        chunk_table_offset: ct_off,
        chunk_table_len: ct_sec.len() as u64,
        manifest_offset: mf_off,
        manifest_len: mf_sec.len() as u64,
        index_dir_offset: 0,
        index_dir_len: 0,
        prev_footer_offset: 0,
        root_hash: *h.finalize().as_bytes(),
    };
    crafted.extend_from_slice(&footer.encode());
    let bomb_mzf = out_dir.path().join("spoofed_size.mzf");
    fs::write(&bomb_mzf, &crafted).unwrap();
    assert!(
        matches!(
            MizarArchive::open(&bomb_mzf, None),
            Err(MizarError::IntegrityFailed(_))
        ),
        "open() must reject manifest where entry.size != sum(ext.len)"
    );

    // 2. P0-3c: Legacy .tar.gz streaming Zip-Bomb guard stops mid-stream and deletes partial file!
    let tgz_path = out_dir.path().join("mini_bomb.tar.gz");
    {
        let f = fs::File::create(&tgz_path).unwrap();
        let gz = GzEncoder::new(f, Compression::fast());
        let mut tar = tar::Builder::new(gz);
        let payload = vec![b'A'; 128 * 1024]; // 128 KiB compressed down to ~300 bytes
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(payload.len() as u64);
        hdr.set_cksum();
        tar.append_data(&mut hdr, "bomb.txt", payload.as_slice()).unwrap();
        tar.into_inner().unwrap().finish().unwrap();
    }
    let ext_dest = out_dir.path().join("tgz_out");
    let res = extract_legacy_with_progress(
        &tgz_path,
        &ext_dest,
        &ExtractOptions {
            max_total_bytes: 8 * 1024, // 8 KiB cap
            ..Default::default()
        },
        None,
        None,
    );
    assert!(matches!(res, Err(MizarError::ZipBombDetected(_))));
    assert!(
        !ext_dest.join("bomb.txt").exists(),
        "partial bomb file must be cleaned up after ZipBombDetected"
    );
}

#[test]
fn read_file_prefix_and_incremental_index_bootstrap_work() {
    let dir = tempdir().unwrap();
    let f1 = dir.path().join("one.txt");
    let big_text = "Mizar prefix line 0123456789\n".repeat(10_000); // ~290 KiB
    fs::write(&f1, &big_text).unwrap();

    // v1 has only 1 text chunk -> adaptive packing skips writing index_dir
    let arc_path = pack_path(&f1, &dir.path().join("inc"), &PackOptions::default())
        .unwrap()
        .output_path;
    let v1 = MizarArchive::open(&arc_path, None).unwrap();
    let (prefix, total_sz) = v1.read_file_prefix("one.txt", 1024).unwrap();
    assert_eq!(prefix.len(), 1024);
    assert_eq!(total_sz, big_text.len() as u64);
    assert!(prefix.starts_with(b"Mizar prefix line"));
    drop(v1);

    // Append a second text file -> total text chunks >= 2 -> must automatically bootstrap search index!
    let f2 = dir.path().join("two.txt");
    fs::write(&f2, "第二版新增文本块：自动唤醒免解压索引！\n").unwrap();
    mizar_core::append_paths(&arc_path, &[f2], None).unwrap();

    let v2 = MizarArchive::open(&arc_path, None).unwrap();
    let hit = v2.search("自动唤醒", &SearchOptions::default()).unwrap();
    assert!(hit.used_index, "v2 append must bootstrap search index");
    assert_eq!(hit.hits.len(), 1);
    assert_eq!(hit.hits[0].path, "two.txt");
    // Ensure v1 text is also indexed in v2!
    let hit1 = v2.search("Mizar prefix", &SearchOptions::default()).unwrap();
    assert!(hit1.used_index);
    assert!(!hit1.hits.is_empty());
}

#[test]
fn incremental_remove_undo_diff_and_compact_with_stealth_encryption() {
    let src = build_sample_workspace();
    // Add a 512 KiB pseudo-random blob so compaction space savings are unmistakable
    let mut big_blob = Vec::with_capacity(512 * 1024);
    let mut x: u64 = 0xCAFE_BABE_DEAD_BEEF;
    for _ in 0..(512 * 1024) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        big_blob.push((x & 0xFF) as u8);
    }
    fs::write(src.path().join("media/big_blob.bin"), &big_blob).unwrap();

    let out_dir = tempdir().unwrap();
    let pw = "RemoveCompactPass!2026";
    let opts = PackOptions {
        tier: Tier::Balanced,
        encryption: EncryptionMode::FullStealth,
        password: Some(Zeroizing::new(pw.to_string())),
        kdf_preset: KdfPreset::TestFast,
        build_index: true,
        ..Default::default()
    };
    let v1_stats = pack_path(src.path(), &out_dir.path().join("vault_rm"), &opts).unwrap();
    assert_eq!(v1_stats.file_count, 6);
    let arc_path = v1_stats.output_path;

    // 1. Incrementally remove folder "logs" (2 files) + single file "media/big_blob.bin" (1 file)
    let rm_stats = mizar_core::remove_paths(
        &arc_path,
        &["logs".to_string(), "media/big_blob.bin".to_string()],
        Some(pw),
    )
    .unwrap();
    assert_eq!(rm_stats.new_version, 2);
    assert_eq!(rm_stats.files_removed, 3);
    assert_eq!(rm_stats.files_remaining, 3);
    assert!(
        rm_stats.bytes_appended < 4096,
        "incremental remove should only append tiny Manifest + Footer, appended {} bytes",
        rm_stats.bytes_appended
    );

    // 2. Verify v2 active view, diff, search exclusion, AND v1 undo recovery!
    let arc_v2 = MizarArchive::open(&arc_path, Some(pw)).unwrap();
    assert_eq!(arc_v2.files().len(), 3);
    assert_eq!(arc_v2.list_snapshots().unwrap().len(), 2);

    let diffs = arc_v2.diff_snapshots(1, 2).unwrap();
    assert_eq!(diffs.len(), 3);
    assert!(diffs
        .iter()
        .all(|d| d.kind == mizar_core::DiffKind::Removed));
    assert!(diffs.iter().any(|d| d.path == "logs/server.log"));
    assert!(diffs.iter().any(|d| d.path == "logs/server_copy.log"));
    assert!(diffs.iter().any(|d| d.path == "media/big_blob.bin"));

    // Deleted logs must NOT show up in v2 search; remaining Chinese doc MUST still hit!
    let gone_hit = arc_v2
        .search("critical_needle_found", &SearchOptions::default())
        .unwrap();
    assert!(gone_hit.hits.is_empty());
    let live_hit = arc_v2
        .search("星辰大海", &SearchOptions::default())
        .unwrap();
    assert_eq!(live_hit.hits.len(), 1);
    assert_eq!(live_hit.hits[0].path, "docs/notes/中文计划.md");

    // Time-travel undo via v1 snapshot still recovers deleted blob byte-for-byte!
    let arc_v1 = arc_v2.open_snapshot(1).unwrap();
    assert_eq!(arc_v1.files().len(), 6);
    assert_eq!(arc_v1.read_file("media/big_blob.bin").unwrap(), big_blob);
    assert!(arc_v2.verify().is_ok());
    drop(arc_v1);
    drop(arc_v2);

    // 3. Space-reclaiming atomic compact drops dead chunks & obsolete history!
    let cstats = mizar_core::compact_archive(&arc_path, Some(pw)).unwrap();
    assert_eq!(cstats.live_files, 3);
    assert!(cstats.chunks_dropped >= 1);
    assert!(
        cstats.bytes_reclaimed > 400 * 1024,
        "expected > 400 KiB reclaimed, got {} bytes",
        cstats.bytes_reclaimed
    );
    assert!(cstats.new_archive_bytes < cstats.old_archive_bytes);

    let compacted = MizarArchive::open(&arc_path, Some(pw)).unwrap();
    assert_eq!(compacted.list_snapshots().unwrap().len(), 1);
    assert_eq!(compacted.files().len(), 3);
    assert!(compacted.verify().is_ok());
    assert_eq!(
        compacted.read_file("media/photo.jpg").unwrap(),
        fs::read(src.path().join("media/photo.jpg")).unwrap()
    );
    let post_hit = compacted
        .search("星辰大海", &SearchOptions::default())
        .unwrap();
    assert_eq!(post_hit.hits.len(), 1);
    assert!(compacted
        .search("critical_needle_found", &SearchOptions::default())
        .unwrap()
        .hits
        .is_empty());
}

#[test]
fn compact_repacks_partially_dead_extreme_solid_block_and_reclaims_space() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("solid_src");
    fs::create_dir_all(&root).unwrap();

    // Generate 3 incompressible-ish ~180 KiB files that Extreme tier packs together inside 1 solid block
    let make_blob = |seed: u64, len: usize| -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let mut x = seed;
        for _ in 0..len {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            out.push((x & 0xFF) as u8);
        }
        out
    };
    let blob_keep = make_blob(0x1111_2222_3333_4444, 180 * 1024);
    let blob_del1 = make_blob(0x5555_6666_7777_8888, 180 * 1024);
    let blob_del2 = make_blob(0x9999_AAAA_BBBB_CCCC, 180 * 1024);
    fs::write(root.join("keep.dat"), &blob_keep).unwrap();
    fs::write(root.join("del1.dat"), &blob_del1).unwrap();
    fs::write(root.join("del2.dat"), &blob_del2).unwrap();

    let opts = PackOptions {
        tier: Tier::Extreme,
        build_index: false,
        ..Default::default()
    };
    let arc_path = pack_path(&root, &dir.path().join("solid_test"), &opts)
        .unwrap()
        .output_path;

    let rm = mizar_core::remove_paths(
        &arc_path,
        &["del1.dat".to_string(), "del2.dat".to_string()],
        None,
    )
    .unwrap();
    assert_eq!(rm.files_removed, 2);
    assert_eq!(rm.files_remaining, 1);

    let cstats = mizar_core::compact_archive(&arc_path, None).unwrap();
    assert_eq!(cstats.live_files, 1);
    assert!(
        cstats.chunks_repacked >= 1 || cstats.chunks_dropped >= 1,
        "expected solid chunk repacking or dropping"
    );
    assert!(
        cstats.bytes_reclaimed > 300 * 1024,
        "expected > 300 KiB reclaimed from solid block, got {} bytes",
        cstats.bytes_reclaimed
    );

    let compacted = MizarArchive::open(&arc_path, None).unwrap();
    assert_eq!(compacted.files().len(), 1);
    assert!(compacted.verify().is_ok());
    assert_eq!(compacted.read_file("keep.dat").unwrap(), blob_keep);
}

#[test]
fn indexed_zero_extract_search_inside_encrypted_office_and_pdf_documents() {
    use std::io::Cursor;
    use zip::write::SimpleFileOptions;

    let make_zip = |files: &[(&str, &str)]| -> Vec<u8> {
        let mut cur = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cur);
            let opts = SimpleFileOptions::default();
            for (name, body) in files {
                zw.start_file(*name, opts).unwrap();
                zw.write_all(body.as_bytes()).unwrap();
            }
            zw.finish().unwrap();
        }
        cur.into_inner()
    };

    let src = tempdir().unwrap();
    let out = tempdir().unwrap();

    // Create real .docx, .xlsx, .pptx, and .pdf files inside source directory
    let docx_bytes = make_zip(&[(
        "word/document.xml",
        r#"<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>
            <w:p><w:r><w:t>年度保密合同：甲方开阳科技</w:t></w:r></w:p>
            <w:p><w:r><w:t>合同编号：MIZAR_WORD_7788</w:t></w:r></w:p>
        </w:body></w:document>"#,
    )]);
    let xlsx_bytes = make_zip(&[
        (
            "xl/workbook.xml",
            r#"<workbook><sheets><sheet name="2026预算" sheetId="1"/></sheets></workbook>"#,
        ),
        (
            "xl/sharedStrings.xml",
            r#"<sst><si><t>研发经费</t></si><si><t>北斗集群</t></si></sst>"#,
        ),
        (
            "xl/worksheets/sheet1.xml",
            r#"<worksheet><sheetData>
                <row r="1"><c t="s"><v>0</v></c><c t="s"><v>1</v></c><c><v>128000</v></c></row>
            </sheetData></worksheet>"#,
        ),
    ]);
    let pptx_bytes = make_zip(&[(
        "ppt/slides/slide1.xml",
        r#"<p:sld><p:cSld><p:spTree><p:sp><p:txBody>
            <a:p><a:r><a:t>架构演进路线：多密码分权限解密</a:t></a:r></a:p>
        </p:txBody></p:sp></p:spTree></p:cSld></p:sld>"#,
    )]);
    // Minimal PDF via lopdf
    let pdf_bytes = {
        use lopdf::dictionary;
        let mut doc = lopdf::Document::with_version("1.5");
        let pages_id = doc.new_object_id();
        let font_id = doc.add_object(dictionary! {
            "Type" => "Font", "Subtype" => "Type1", "BaseFont" => "Helvetica",
        });
        let res_id = doc.add_object(dictionary! { "Font" => dictionary! { "F1" => font_id } });
        let content = lopdf::content::Content {
            operations: vec![
                lopdf::content::Operation::new("BT", vec![]),
                lopdf::content::Operation::new("Tf", vec!["F1".into(), lopdf::Object::Integer(12)]),
                lopdf::content::Operation::new(
                    "Tj",
                    vec![lopdf::Object::string_literal("Confidential PDF_KEY_9090 Report")],
                ),
                lopdf::content::Operation::new("ET", vec![]),
            ],
        };
        let cid = doc.add_object(lopdf::Stream::new(dictionary! {}, content.encode().unwrap()));
        let pid = doc.add_object(dictionary! {
            "Type" => "Page", "Parent" => pages_id, "Contents" => cid, "Resources" => res_id,
            "MediaBox" => vec![0.into(), 0.into(), 595.into(), 842.into()],
        });
        doc.objects.insert(
            pages_id,
            lopdf::Object::Dictionary(dictionary! {
                "Type" => "Pages", "Kids" => vec![pid.into()], "Count" => 1,
            }),
        );
        let cat = doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages_id });
        doc.trailer.set("Root", cat);
        let mut buf = Vec::new();
        doc.save_to(&mut buf).unwrap();
        buf
    };

    // Add padding so each rich doc lands in its own chunk or spans >= 2 chunks (Fast tier splits > 512 KiB)
    let pad_bin = vec![0x5Au8; 600 * 1024];
    fs::write(src.path().join("contract.docx"), &docx_bytes).unwrap();
    fs::write(src.path().join("budget.xlsx"), &xlsx_bytes).unwrap();
    fs::write(src.path().join("roadmap.pptx"), &pptx_bytes).unwrap();
    fs::write(src.path().join("audit.pdf"), &pdf_bytes).unwrap();
    fs::write(src.path().join("notes.txt"), "普通文本说明：天枢天璇\n").unwrap();
    fs::write(src.path().join("blob.bin"), &pad_bin).unwrap();

    let pw = "OfficeVaultPass!2026";
    let stats = pack_path(
        src.path(),
        &out.path().join("office_vault"),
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

    let arc = MizarArchive::open(&arc_path, Some(pw)).unwrap();
    // 1. Word search
    let r_docx = arc.search("MIZAR_WORD_7788", &SearchOptions::default()).unwrap();
    assert_eq!(r_docx.hits.len(), 1);
    assert_eq!(r_docx.hits[0].path, "contract.docx");
    // 2. Excel search (sharedStrings + number)
    let r_xlsx = arc.search("北斗集群", &SearchOptions::default()).unwrap();
    assert_eq!(r_xlsx.hits.len(), 1);
    assert_eq!(r_xlsx.hits[0].path, "budget.xlsx");
    assert!(r_xlsx.hits[0].line_text.contains("128000"));
    // 3. PPT search
    let r_pptx = arc.search("多密码分权限解密", &SearchOptions::default()).unwrap();
    assert_eq!(r_pptx.hits.len(), 1);
    assert_eq!(r_pptx.hits[0].path, "roadmap.pptx");
    // 4. PDF search
    let r_pdf = arc.search("PDF_KEY_9090", &SearchOptions::default()).unwrap();
    assert_eq!(r_pdf.hits.len(), 1);
    assert_eq!(r_pdf.hits[0].path, "audit.pdf");
    // 5. Raw file roundtrip lossless check
    assert_eq!(arc.read_file("contract.docx").unwrap(), docx_bytes);
    assert_eq!(arc.read_file("audit.pdf").unwrap(), pdf_bytes);
    assert!(arc.verify().is_ok());

    // 6. Remove Word doc + compact -> verify Word hit disappears while PDF & Excel remain searchable!
    drop(arc);
    mizar_core::remove_paths(&arc_path, &["contract.docx".to_string()], Some(pw)).unwrap();
    mizar_core::compact_archive(&arc_path, Some(pw)).unwrap();
    let after = MizarArchive::open(&arc_path, Some(pw)).unwrap();
    assert!(after
        .search("MIZAR_WORD_7788", &SearchOptions::default())
        .unwrap()
        .hits
        .is_empty());
    assert_eq!(
        after.search("PDF_KEY_9090", &SearchOptions::default()).unwrap().hits.len(),
        1
    );
    assert!(after.verify().is_ok());
}

#[test]
fn multi_scope_cryptographic_isolation_and_zero_leakage() {
    use mizar_core::ScopeKeySpec;
    use std::io::Cursor;
    use zip::write::SimpleFileOptions;

    let src = tempdir().unwrap();
    let out = tempdir().unwrap();

    fs::create_dir_all(src.path().join("finance")).unwrap();
    fs::create_dir_all(src.path().join("rd")).unwrap();
    fs::create_dir_all(src.path().join("public")).unwrap();
    fs::create_dir_all(src.path().join("admin_only")).unwrap();

    // Real Word document inside Finance scope to verify scoped Office full-text search too!
    let mut cur = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut cur);
        zw.start_file("word/document.xml", SimpleFileOptions::default()).unwrap();
        zw.write_all(
            br#"<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>
                <w:p><w:r><w:t>Finance Confidential BUDGET_DOCX_SECRET_42</w:t></w:r></w:p>
            </w:body></w:document>"#,
        )
        .unwrap();
        zw.finish().unwrap();
    }
    let docx_bytes = cur.into_inner();

    // Make multiple text files so compartments generate real encrypted search indexes!
    let fin_pad = "FINANCE_LEDGER_ROW\n".repeat(12000);
    let rd_pad = "RD_COMPILER_TRACE\n".repeat(12000);
    fs::write(
        src.path().join("finance/payroll.txt"),
        format!("{fin_pad}SALARY_SECRET_999\n"),
    )
    .unwrap();
    fs::write(src.path().join("finance/q4_extra.txt"), "FINANCE_AUDIT_TRAIL_123\n").unwrap();
    fs::write(src.path().join("finance/budget.docx"), &docx_bytes).unwrap();
    fs::write(
        src.path().join("rd/architecture.txt"),
        format!("{rd_pad}RD_KERNEL_SECRET_777\n"),
    )
    .unwrap();
    fs::write(src.path().join("public/handbook.txt"), "HANDBOOK_PUBLIC_OK_2026\n").unwrap();
    fs::write(src.path().join("admin_only/master.txt"), "ADMIN_TOP_SECRET_000\n").unwrap();

    // 1. Duplicate password must be rejected!
    let dup_res = pack_path(
        src.path(),
        &out.path().join("dup_bad"),
        &PackOptions {
            tier: Tier::Balanced,
            encryption: EncryptionMode::MultiScope,
            password: Some(Zeroizing::new("same-pw".to_string())),
            scope_keys: vec![ScopeKeySpec {
                label: "财务部".to_string(),
                password: Zeroizing::new("same-pw".to_string()),
                scopes: vec!["finance/".to_string()],
            }],
            kdf_preset: KdfPreset::TestFast,
            build_index: true,
            ..Default::default()
        },
    );
    assert!(dup_res.is_err(), "duplicate passwords across slots must fail");

    // 2. Pack real MultiScope archive with Master + 3 distinct Scoped Keys
    let stats = pack_path(
        src.path(),
        &out.path().join("corp_vault"),
        &PackOptions {
            tier: Tier::Fast,
            encryption: EncryptionMode::MultiScope,
            password: Some(Zeroizing::new("admin-master-2026".to_string())),
            scope_keys: vec![
                ScopeKeySpec {
                    label: "财务部".to_string(),
                    password: Zeroizing::new("fin-pass-111".to_string()),
                    scopes: vec!["finance/".to_string(), "public/".to_string()],
                },
                ScopeKeySpec {
                    label: "研发部".to_string(),
                    password: Zeroizing::new("rd-pass-222".to_string()),
                    scopes: vec!["rd/".to_string(), "public/".to_string()],
                },
                ScopeKeySpec {
                    label: "外部访客".to_string(),
                    password: Zeroizing::new("guest-pass-333".to_string()),
                    scopes: vec!["public/".to_string()],
                },
            ],
            kdf_preset: KdfPreset::TestFast,
            build_index: true,
            ..Default::default()
        },
    )
    .unwrap();
    let arc_path = stats.output_path;
    assert_eq!(stats.encryption, EncryptionMode::MultiScope);

    // 3. Zero plaintext leakage check across raw archive bytes (role labels, filenames, secrets!)
    let raw_bytes = fs::read(&arc_path).unwrap();
    for secret in [
        "财务部".as_bytes(),
        "研发部".as_bytes(),
        "外部访客".as_bytes(),
        b"payroll.txt",
        b"architecture.txt",
        b"master.txt",
        b"SALARY_SECRET_999",
        b"RD_KERNEL_SECRET_777",
        b"ADMIN_TOP_SECRET_000",
        b"BUDGET_DOCX_SECRET_42",
    ] {
        assert!(
            !raw_bytes.windows(secret.len()).any(|w| w == secret),
            "plaintext leaked in MultiScope archive: {:?}",
            String::from_utf8_lossy(secret)
        );
    }

    // 4. No password & wrong password rejected
    assert!(matches!(
        MizarArchive::open(&arc_path, None),
        Err(MizarError::PasswordRequired)
    ));
    assert!(matches!(
        MizarArchive::open(&arc_path, Some("wrong-pw")),
        Err(MizarError::Crypto(_))
    ));

    // 5. Finance Key view: ONLY finance/* + public/* visible and searchable!
    let fin = MizarArchive::open(&arc_path, Some("fin-pass-111")).unwrap();
    let fin_scope = fin.access_scope().unwrap();
    assert_eq!(fin_scope.label, "财务部");
    assert!(!fin_scope.is_master);
    let fin_paths: Vec<&str> = fin.files().iter().map(|f| f.path.as_str()).collect();
    assert_eq!(
        fin_paths,
        vec![
            "finance/budget.docx",
            "finance/payroll.txt",
            "finance/q4_extra.txt",
            "public/handbook.txt",
        ]
    );
    assert!(fin.read_file("rd/architecture.txt").is_err());
    assert!(fin.read_file("admin_only/master.txt").is_err());
    assert_eq!(fin.read_file("finance/budget.docx").unwrap(), docx_bytes);
    assert_eq!(
        fin.search("SALARY_SECRET_999", &SearchOptions::default()).unwrap().hits.len(),
        1
    );
    assert_eq!(
        fin.search("BUDGET_DOCX_SECRET_42", &SearchOptions::default()).unwrap().hits.len(),
        1
    );
    assert!(
        fin.search("RD_KERNEL_SECRET_777", &SearchOptions::default()).unwrap().hits.is_empty(),
        "finance key must never find RD secrets!"
    );
    assert!(
        fin.search("ADMIN_TOP_SECRET_000", &SearchOptions::default()).unwrap().hits.is_empty(),
        "finance key must never find Admin secrets!"
    );
    assert!(fin.verify().is_ok());

    let fin_ext = tempdir().unwrap();
    fin.extract_all(fin_ext.path(), &ExtractOptions::default()).unwrap();
    assert!(fin_ext.path().join("finance/payroll.txt").exists());
    assert!(fin_ext.path().join("public/handbook.txt").exists());
    assert!(!fin_ext.path().join("rd").exists());
    assert!(!fin_ext.path().join("admin_only").exists());

    // 6. R&D Key view: ONLY rd/* + public/* visible and searchable!
    let rd = MizarArchive::open(&arc_path, Some("rd-pass-222")).unwrap();
    assert_eq!(rd.access_scope().unwrap().label, "研发部");
    let rd_paths: Vec<&str> = rd.files().iter().map(|f| f.path.as_str()).collect();
    assert_eq!(rd_paths, vec!["public/handbook.txt", "rd/architecture.txt"]);
    assert_eq!(
        rd.search("RD_KERNEL_SECRET_777", &SearchOptions::default()).unwrap().hits.len(),
        1
    );
    assert_eq!(
        rd.search("HANDBOOK_PUBLIC_OK_2026", &SearchOptions::default()).unwrap().hits.len(),
        1
    );
    assert!(rd.search("SALARY_SECRET_999", &SearchOptions::default()).unwrap().hits.is_empty());
    assert!(rd.verify().is_ok());

    // 7. Guest Key view: ONLY public/handbook.txt!
    let guest = MizarArchive::open(&arc_path, Some("guest-pass-333")).unwrap();
    assert_eq!(guest.access_scope().unwrap().label, "外部访客");
    let guest_paths: Vec<&str> = guest.files().iter().map(|f| f.path.as_str()).collect();
    assert_eq!(guest_paths, vec!["public/handbook.txt"]);
    assert!(guest.search("SALARY_SECRET_999", &SearchOptions::default()).unwrap().hits.is_empty());
    assert!(guest.verify().is_ok());

    // 8. Master Key view: sees ALL 6 files across all 4 compartments!
    let master = MizarArchive::open(&arc_path, Some("admin-master-2026")).unwrap();
    assert!(master.access_scope().unwrap().is_master);
    assert_eq!(master.files().len(), 6);
    assert_eq!(
        master.search("ADMIN_TOP_SECRET_000", &SearchOptions::default()).unwrap().hits.len(),
        1
    );
    assert_eq!(
        master.search("BUDGET_DOCX_SECRET_42", &SearchOptions::default()).unwrap().hits.len(),
        1
    );
    assert_eq!(
        master.search("RD_KERNEL_SECRET_777", &SearchOptions::default()).unwrap().hits.len(),
        1
    );
    assert!(master.verify().is_ok());

    // 9. Anti-downgrade tampering defense: forging header encryption_mode with valid CRC fails AAD!
    let mut tampered = raw_bytes.clone();
    let mut forged_hdr = mizar_format::FileHeader::decode(tampered[0..96].try_into().unwrap()).unwrap();
    forged_hdr.encryption_mode = EncryptionMode::FullStealth;
    tampered[0..96].copy_from_slice(&forged_hdr.encode());
    let tampered_path = out.path().join("tampered.mzf");
    fs::write(&tampered_path, &tampered).unwrap();
    assert!(MizarArchive::open(&tampered_path, Some("admin-master-2026")).is_err());
    assert!(MizarArchive::open(&tampered_path, Some("fin-pass-111")).is_err());
}

#[test]
fn rejects_case_colliding_paths_and_legacy_conversion_zip_bomb() {
    use mizar_core::legacy::convert_legacy_to_mizar_with_progress;
    use mizar_core::VirtualInputFile;

    let tmp = tempdir().unwrap();

    // 1. H-2 regression: archive containing case-colliding entries (`README.md` vs `readme.md`)
    // MUST be rejected on Windows/macOS before parallel extraction writes a single byte!
    let collide_arc = tmp.path().join("collide.mzf");
    let vfiles = vec![
        VirtualInputFile {
            archive_path: "docs/README.md".to_string(),
            data: b"version A".to_vec(),
            mtime: 0,
        },
        VirtualInputFile {
            archive_path: "docs/readme.md".to_string(),
            data: b"version B".to_vec(),
            mtime: 0,
        },
    ];
    mizar_core::pack_virtual_entries_with_progress(
        vfiles,
        &collide_arc,
        &PackOptions {
            tier: Tier::Fast,
            build_index: false,
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let arc = MizarArchive::open(&collide_arc, None).unwrap();
    let ext_dir = tmp.path().join("ext_collide");
    let res = arc.extract_all(&ext_dir, &ExtractOptions::default());
    #[cfg(any(windows, target_os = "macos"))]
    {
        assert!(
            matches!(res, Err(MizarError::IntegrityFailed(_))),
            "expected IntegrityFailed on case-colliding paths, got {res:?}"
        );
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        assert!(res.is_ok());
    }

    // 2. M-3 regression: 300 MiB all-zero `.7z` bomb (~45 KiB compressed -> ~6500x ratio > 1000x)
    // MUST be rejected immediately by `convert_legacy_to_mizar_with_progress` via `check_legacy_ratio`!
    let bomb_src = tmp.path().join("bomb_src");
    fs::create_dir_all(&bomb_src).unwrap();
    {
        let mut f = fs::File::create(bomb_src.join("zeros.bin")).unwrap();
        let block = vec![0u8; 1024 * 1024];
        for _ in 0..300 {
            f.write_all(&block).unwrap();
        }
    }
    let bomb_7z = tmp.path().join("bomb.7z");
    mizar_core::legacy::pack_legacy_with_progress(
        &[bomb_src],
        &bomb_7z,
        mizar_core::legacy::LegacyFormat::SevenZ,
        None,
    )
    .unwrap();
    let bomb_out = tmp.path().join("bomb_out.mzf");
    let conv_res = convert_legacy_to_mizar_with_progress(
        &bomb_7z,
        &bomb_out,
        None,
        &PackOptions {
            tier: Tier::Fast,
            build_index: false,
            ..Default::default()
        },
        None,
    );
    assert!(
        matches!(conv_res, Err(MizarError::ZipBombDetected(_))),
        "expected ZipBombDetected on high-ratio legacy conversion, got {conv_res:?}"
    );
}
