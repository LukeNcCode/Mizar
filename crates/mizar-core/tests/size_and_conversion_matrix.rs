use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use mizar_core::legacy::{
    convert_legacy_to_mizar_with_progress, extract_legacy_with_progress, list_legacy,
    pack_legacy_with_progress, read_legacy_file, LegacyFormat,
};
use mizar_core::{
    append_paths_with_progress, compact_archive_with_progress,
    merge_archive_volumes_with_progress, pack_paths_with_progress, remove_paths_with_progress,
    split_archive_volumes_with_progress, ExtractOptions, MizarArchive, PackOptions, ScopeKeySpec,
    SearchOptions,
};
use mizar_crypto::KdfPreset;
use mizar_format::{EncryptionMode, Tier};
use walkdir::WalkDir;
use zeroize::Zeroizing;

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "mizar-matrix-{}-{}-{}",
            tag,
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Deterministic xorshift64* PRNG for fast, reproducible high-entropy data without extra deps.
fn fill_prng(buf: &mut [u8], mut seed: u64) {
    let mut i = 0;
    while i < buf.len() {
        seed ^= seed >> 12;
        seed ^= seed << 25;
        seed ^= seed >> 27;
        let v = seed.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes();
        let take = (buf.len() - i).min(8);
        buf[i..i + take].copy_from_slice(&v[..take]);
        i += take;
    }
}

/// Computes `(relative_slash_path -> (byte_len, blake3_hash))` for every file in a directory.
fn snapshot_dir_hashes(root: &Path) -> BTreeMap<String, (u64, blake3::Hash)> {
    let mut map = BTreeMap::new();
    for ent in WalkDir::new(root).follow_links(false) {
        let ent = ent.expect("walkdir entry");
        if !ent.file_type().is_file() {
            continue;
        }
        let rel = ent
            .path()
            .strip_prefix(root)
            .expect("strip prefix")
            .to_string_lossy()
            .replace('\\', "/");
        let mut f = File::open(ent.path()).expect("open file for hash");
        let mut hasher = blake3::Hasher::new();
        let copied = std::io::copy(&mut f, &mut hasher).expect("stream hash");
        map.insert(rel, (copied, hasher.finalize()));
    }
    map
}

fn assert_dirs_identical(label: &str, expected: &BTreeMap<String, (u64, blake3::Hash)>, actual_dir: &Path) {
    let actual = snapshot_dir_hashes(actual_dir);
    assert_eq!(
        expected.len(),
        actual.len(),
        "[{label}] file count mismatch: expected {} vs actual {}\nexpected keys: {:?}\nactual keys: {:?}",
        expected.len(),
        actual.len(),
        expected.keys().collect::<Vec<_>>(),
        actual.keys().collect::<Vec<_>>()
    );
    for (k, (exp_sz, exp_hash)) in expected {
        let (act_sz, act_hash) = actual
            .get(k)
            .unwrap_or_else(|| panic!("[{label}] missing extracted file: {k}"));
        assert_eq!(exp_sz, act_sz, "[{label}] size mismatch for '{k}'");
        assert_eq!(exp_hash, act_hash, "[{label}] BLAKE3 mismatch for '{k}'");
    }
}

fn build_small_edge_dataset(root: &Path) -> BTreeMap<String, (u64, blake3::Hash)> {
    fs::create_dir_all(root.join("中文目录/深层/嵌套")).unwrap();
    fs::create_dir_all(root.join("sub")).unwrap();
    fs::create_dir_all(root.join("spaces and (parens) [brackets]")).unwrap();
    fs::create_dir_all(root.join("dept_a")).unwrap();
    fs::create_dir_all(root.join("dept_b")).unwrap();

    // 0-byte empty file
    fs::write(root.join("empty.txt"), b"").unwrap();
    // 1-byte file
    fs::write(root.join("one_byte.bin"), [0x42u8]).unwrap();
    // Tiny UTF-8 + CJK + CRLF + LF
    fs::write(
        root.join("tiny_utf8.txt"),
        "Hello Mizar!\r\n简体中文 & 日本語 & 🚀\nLine 3\n",
    )
    .unwrap();
    // Nested CJK path & filename
    fs::write(
        root.join("中文目录/深层/嵌套/配置_2026.json"),
        "{\"app\":\"Mizar\",\"version\":\"0.2.0\",\"note\":\"中文路径完整性测试\"}\n",
    )
    .unwrap();
    // Duplicate files (whole-file dedup check)
    let dup_payload = "Mizar deduplication verification line 1234567890.\n".repeat(120);
    fs::write(root.join("dup_a.txt"), &dup_payload).unwrap();
    fs::write(root.join("dup_b.txt"), &dup_payload).unwrap();
    // Small binary file
    let mut small_bin = vec![0u8; 3789];
    fill_prng(&mut small_bin, 0x1122_3344_5566_7788);
    fs::write(root.join("sub/small_bin.dat"), &small_bin).unwrap();
    // Searchable source file
    let mut code = String::new();
    for i in 0..800 {
        if i == 512 {
            code.push_str("const SECRET_TAG: &str = \"MIZAR_EDGE_NEEDLE_7788\";\n");
        } else {
            code.push_str(&format!("pub fn worker_{i}(x: u64) -> u64 {{ x.wrapping_mul({i}) }}\n"));
        }
    }
    fs::write(root.join("sub/code.rs"), &code).unwrap();
    // Special chars in path
    fs::write(
        root.join("spaces and (parens) [brackets]/readme.md"),
        "# Special Path Test\nWorks cleanly!\n",
    )
    .unwrap();
    // Scoped folders for MultiScope test
    fs::write(root.join("dept_a/report.txt"), "Department A confidential report\n").unwrap();
    fs::write(root.join("dept_b/budget.txt"), "Department B confidential budget\n").unwrap();

    snapshot_dir_hashes(root)
}

fn write_large_structured_log(path: &Path, target_bytes: usize, needle: &str, needle_at_approx: usize) {
    let f = File::create(path).unwrap();
    let mut w = BufWriter::with_capacity(256 * 1024, f);
    let mut written = 0usize;
    let mut line_no = 0u64;
    let mut needle_written = false;
    while written < target_bytes {
        let line = if !needle_written && written >= needle_at_approx {
            needle_written = true;
            format!(
                "2026-12-13T18:00:00Z [ALERT] req={line_no:08} marker={needle} status=200 latency_ms=1.23\n"
            )
        } else {
            format!(
                "2026-12-13T18:{:02}:{:02}Z [INFO] req={line_no:08} worker={} payload=alpha-beta-gamma-delta-{:04}\n",
                (line_no / 60) % 60,
                line_no % 60,
                line_no % 16,
                line_no % 4096
            )
        };
        w.write_all(line.as_bytes()).unwrap();
        written += line.len();
        line_no += 1;
    }
    w.flush().unwrap();
}

fn write_large_random_file(path: &Path, total_bytes: usize, seed_base: u64) {
    let f = File::create(path).unwrap();
    let mut w = BufWriter::with_capacity(256 * 1024, f);
    let mut chunk = vec![0u8; 1024 * 1024];
    let mut remaining = total_bytes;
    let mut idx = 0u64;
    while remaining > 0 {
        let take = remaining.min(chunk.len());
        fill_prng(&mut chunk[..take], seed_base.wrapping_add(idx.wrapping_mul(0x9E37_79B9_7F4A_7C15)));
        w.write_all(&chunk[..take]).unwrap();
        remaining -= take;
        idx += 1;
    }
    w.flush().unwrap();
}

fn write_large_mixed_binary(path: &Path, total_bytes: usize) {
    let f = File::create(path).unwrap();
    let mut w = BufWriter::with_capacity(256 * 1024, f);
    let mut block = vec![0u8; 512 * 1024];
    let mut remaining = total_bytes;
    let mut idx = 0u64;
    while remaining > 0 {
        let take = remaining.min(block.len());
        if idx % 2 == 0 {
            // Compressible structured binary pattern (simulates database pages / assets)
            for (j, b) in block[..take].iter_mut().enumerate() {
                *b = ((j / 16) as u8).wrapping_add((idx as u8).wrapping_mul(3));
            }
        } else {
            // High-entropy section
            fill_prng(&mut block[..take], 0xCAFE_BABE_0000_0001u64.wrapping_add(idx));
        }
        w.write_all(&block[..take]).unwrap();
        remaining -= take;
        idx += 1;
    }
    w.flush().unwrap();
}

#[test]
fn small_and_edge_files_mizar_all_tiers_and_modes() {
    let tmp = TempDirGuard::new("small-mizar");
    let src = tmp.path().join("src");
    let expected = build_small_edge_dataset(&src);

    let cases: Vec<(&str, Tier, EncryptionMode, Option<&str>)> = vec![
        ("fast_plain", Tier::Fast, EncryptionMode::None, None),
        ("bal_plain", Tier::Balanced, EncryptionMode::None, None),
        ("ext_plain", Tier::Extreme, EncryptionMode::None, None),
        ("bal_content_enc", Tier::Balanced, EncryptionMode::ContentOnly, Some("PwContent#1")),
        ("bal_stealth_enc", Tier::Balanced, EncryptionMode::FullStealth, Some("PwStealth#2")),
        ("ext_stealth_enc", Tier::Extreme, EncryptionMode::FullStealth, Some("PwExtreme#3")),
    ];

    for (name, tier, enc, pw) in cases {
        let out_arc = tmp.path().join(format!("{name}.{}", tier.extension()));
        let opts = PackOptions {
            tier,
            encryption: enc,
            password: pw.map(|s| Zeroizing::new(s.to_string())),
            kdf_preset: KdfPreset::Standard,
            build_index: true,
            ..Default::default()
        };
        let stats = pack_paths_with_progress(&[src.clone()], &out_arc, &opts, None)
            .unwrap_or_else(|e| panic!("[{name}] pack failed: {e}"));
        assert_eq!(stats.file_count, expected.len(), "[{name}] packed file count mismatch");

        let arc = MizarArchive::open(&stats.output_path, pw)
            .unwrap_or_else(|e| panic!("[{name}] open failed: {e}"));
        let ver = arc.verify().unwrap_or_else(|e| panic!("[{name}] verify failed: {e}"));
        assert_eq!(ver.files_checked, expected.len());

        // Verify 0-byte & 1-byte direct memory read
        assert!(arc.read_file("empty.txt").unwrap().is_empty());
        assert_eq!(arc.read_file("one_byte.bin").unwrap(), vec![0x42u8]);

        // Verify full-text search on small edge archive
        let sr = arc
            .search("MIZAR_EDGE_NEEDLE_7788", &SearchOptions::default())
            .unwrap_or_else(|e| panic!("[{name}] search failed: {e}"));
        assert_eq!(sr.hits.len(), 1, "[{name}] expected 1 search hit");
        assert_eq!(sr.hits[0].path, "sub/code.rs");

        // Extract & verify byte-for-byte BLAKE3 equality
        let dst = tmp.path().join(format!("ext_{name}"));
        let estats = arc
            .extract_all_with_progress(&dst, &ExtractOptions::default(), None)
            .unwrap_or_else(|e| panic!("[{name}] extract failed: {e}"));
        assert_eq!(estats.files_extracted, expected.len());
        assert_dirs_identical(name, &expected, &dst);
        println!(
            "[PASS small-mizar] {:<16} raw={} B -> arc={} B ({:.1}%) pack={}ms ext={}ms",
            name,
            stats.raw_bytes,
            stats.archive_bytes,
            (stats.archive_bytes as f64 / stats.raw_bytes.max(1) as f64) * 100.0,
            stats.elapsed_ms,
            estats.elapsed_ms
        );
    }

    // MultiScope edge case (ensure 0-byte, 1-byte, and scoped isolation all work together)
    let multi_arc = tmp.path().join("small_multi.mzb");
    let multi_opts = PackOptions {
        tier: Tier::Balanced,
        encryption: EncryptionMode::MultiScope,
        password: Some(Zeroizing::new("MasterKey#99".to_string())),
        scope_keys: vec![ScopeKeySpec {
            label: "DeptA".to_string(),
            password: Zeroizing::new("DeptAKey#11".to_string()),
            scopes: vec!["dept_a".to_string(), "empty.txt".to_string()],
        }],
        build_index: true,
        ..Default::default()
    };
    pack_paths_with_progress(&[src.clone()], &multi_arc, &multi_opts, None).unwrap();

    let master_open = MizarArchive::open(&multi_arc, Some("MasterKey#99")).unwrap();
    let dst_master = tmp.path().join("ext_multi_master");
    master_open.extract_all(&dst_master, &ExtractOptions::default()).unwrap();
    assert_dirs_identical("multi_master", &expected, &dst_master);

    let scoped_open = MizarArchive::open(&multi_arc, Some("DeptAKey#11")).unwrap();
    let scoped_paths: Vec<&str> = scoped_open.files().iter().map(|f| f.path.as_str()).collect();
    assert!(scoped_paths.contains(&"dept_a/report.txt"));
    assert!(scoped_paths.contains(&"empty.txt"));
    assert!(!scoped_paths.contains(&"dept_b/budget.txt"));
}

#[test]
fn small_and_edge_files_legacy_pack_extract_and_convert() {
    let tmp = TempDirGuard::new("small-legacy");
    let src = tmp.path().join("src");
    let expected = build_small_edge_dataset(&src);

    let formats = [
        LegacyFormat::Zip,
        LegacyFormat::SevenZ,
        LegacyFormat::Tar,
        LegacyFormat::TarGz,
    ];

    for fmt in formats {
        let leg_path = tmp.path().join(format!("small_edge.{}", fmt.extension()));
        let pstats = pack_legacy_with_progress(&[src.clone()], &leg_path, fmt, None)
            .unwrap_or_else(|e| panic!("[legacy {:?}] pack failed: {e}", fmt));
        assert_eq!(pstats.file_count, expected.len());

        // List & random single-file reads on edge entries (0-byte, 1-byte, CJK path)
        let listed = list_legacy(&leg_path, None)
            .unwrap_or_else(|e| panic!("[legacy {:?}] list failed: {e}", fmt));
        assert_eq!(listed.len(), expected.len(), "[legacy {:?}] listed count mismatch", fmt);

        let empty_bytes = read_legacy_file(&leg_path, "empty.txt", None)
            .unwrap_or_else(|e| panic!("[legacy {:?}] read empty.txt failed: {e}", fmt));
        assert!(empty_bytes.is_empty(), "[legacy {:?}] empty.txt not 0 bytes", fmt);

        let one_byte = read_legacy_file(&leg_path, "one_byte.bin", None)
            .unwrap_or_else(|e| panic!("[legacy {:?}] read one_byte.bin failed: {e}", fmt));
        assert_eq!(one_byte, vec![0x42u8]);

        let cjk_bytes = read_legacy_file(&leg_path, "中文目录/深层/嵌套/配置_2026.json", None)
            .unwrap_or_else(|e| panic!("[legacy {:?}] read CJK file failed: {e}", fmt));
        assert!(String::from_utf8_lossy(&cjk_bytes).contains("中文路径完整性测试"));

        // Extract legacy & verify 100% BLAKE3 match
        let ext_dir = tmp.path().join(format!("ext_{}", fmt.extension().replace('.', "_")));
        let estats = extract_legacy_with_progress(&leg_path, &ext_dir, &ExtractOptions::default(), None, None)
            .unwrap_or_else(|e| panic!("[legacy {:?}] extract failed: {e}", fmt));
        assert_eq!(estats.files_extracted, expected.len());
        assert_dirs_identical(&format!("legacy_extract_{:?}", fmt), &expected, &ext_dir);

        // Convert legacy -> ALL 3 Mizar tiers (.mzf / .mzb / .mzx)
        for tier in [Tier::Fast, Tier::Balanced, Tier::Extreme] {
            let conv_out = tmp.path().join(format!(
                "conv_{}_to_{}.{}",
                fmt.extension().replace('.', "_"),
                tier.extension(),
                tier.extension()
            ));
            let cstats = convert_legacy_to_mizar_with_progress(
                &leg_path,
                &conv_out,
                None,
                &PackOptions {
                    tier,
                    build_index: true,
                    ..Default::default()
                },
                None,
            )
            .unwrap_or_else(|e| panic!("[convert {:?} -> {:?}] failed: {e}", fmt, tier));

            let arc = MizarArchive::open(&cstats.output_path, None).unwrap();
            arc.verify().unwrap();
            let sr = arc
                .search("MIZAR_EDGE_NEEDLE_7788", &SearchOptions::default())
                .unwrap();
            assert_eq!(sr.hits.len(), 1, "[convert {:?} -> {:?}] search miss", fmt, tier);

            let conv_ext = tmp.path().join(format!(
                "conv_ext_{}_{}",
                fmt.extension().replace('.', "_"),
                tier.extension()
            ));
            arc.extract_all(&conv_ext, &ExtractOptions::default()).unwrap();
            assert_dirs_identical(
                &format!("convert_{:?}_to_{:?}", fmt, tier),
                &expected,
                &conv_ext,
            );
        }

        println!(
            "[PASS small-legacy+conv] {:<6} pack={}ms ext={}ms arc={} B -> .mzf/.mzb/.mzx all verified",
            fmt.display_name(),
            pstats.elapsed_ms,
            estats.elapsed_ms,
            pstats.archive_bytes
        );
    }
}

#[test]
fn large_files_mizar_pack_extract_split_and_incremental() {
    let tmp = TempDirGuard::new("large-mizar");
    let src = tmp.path().join("large_src");
    fs::create_dir_all(src.join("logs")).unwrap();
    fs::create_dir_all(src.join("media")).unwrap();
    fs::create_dir_all(src.join("data")).unwrap();

    // Realistic mixed large dataset: full 112 MiB in --release, scaled 12 MiB (still multi-chunk) in debug
    let (log_mb, mp4_mb, bin_mb, split_mb, compact_expect_mb): (usize, usize, usize, u64, u64) =
        if cfg!(debug_assertions) {
            (4, 4, 4, 2, 3)
        } else {
            (48, 32, 32, 16, 30)
        };
    let needle = "MIZAR_LARGE_NEEDLE_9942";
    write_large_structured_log(
        &src.join("logs/server_48m.log"),
        log_mb * 1024 * 1024,
        needle,
        (log_mb * 5 / 6) * 1024 * 1024,
    );
    write_large_random_file(&src.join("media/clip_32m.mp4"), mp4_mb * 1024 * 1024, 0xA1B2_C3D4_E5F6_0718);
    write_large_mixed_binary(&src.join("data/bundle_32m.bin"), bin_mb * 1024 * 1024);
    fs::write(src.join("zero_alongside_large.txt"), b"").unwrap();

    let expected = snapshot_dir_hashes(&src);
    let total_raw: u64 = expected.values().map(|(sz, _)| *sz).sum();
    assert!(total_raw >= ((log_mb + mp4_mb + bin_mb) as u64 - 1) * 1024 * 1024);

    // 1. Fast (.mzf) plain
    {
        let arc_path = tmp.path().join("large.mzf");
        let pstats = pack_paths_with_progress(
            &[src.clone()],
            &arc_path,
            &PackOptions { tier: Tier::Fast, build_index: true, ..Default::default() },
            None,
        )
        .unwrap();
        let arc = MizarArchive::open(&pstats.output_path, None).unwrap();
        assert!(arc.chunk_count() > 5, "expected multi-chunk splitting");
        arc.verify().unwrap();
        let sr = arc.search(needle, &SearchOptions::default()).unwrap();
        assert_eq!(sr.hits.len(), 1);
        assert!(sr.candidate_chunks < sr.total_chunks, "index should prune chunks on 48 MiB log");
        let dst = tmp.path().join("ext_mzf");
        let estats = arc.extract_all_with_progress(&dst, &ExtractOptions::default(), None).unwrap();
        assert_dirs_identical("large_mzf", &expected, &dst);
        println!(
            "[PASS large-mizar] .mzf (Fast)      raw={:.1} MiB -> arc={:.1} MiB ({:.1}%) chunks={} pack={}ms ext={}ms search_pruned={}/{}",
            pstats.raw_bytes as f64 / 1048576.0,
            pstats.archive_bytes as f64 / 1048576.0,
            (pstats.archive_bytes as f64 / pstats.raw_bytes as f64) * 100.0,
            arc.chunk_count(),
            pstats.elapsed_ms,
            estats.elapsed_ms,
            sr.candidate_chunks,
            sr.total_chunks
        );
    }

    // 2. Balanced (.mzb) FullStealth encrypted + random range read + smart split & merge
    {
        let pw = "LargeStealth#2026!";
        let arc_path = tmp.path().join("large_enc.mzb");
        let pstats = pack_paths_with_progress(
            &[src.clone()],
            &arc_path,
            &PackOptions {
                tier: Tier::Balanced,
                encryption: EncryptionMode::FullStealth,
                password: Some(Zeroizing::new(pw.to_string())),
                build_index: true,
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let arc = MizarArchive::open(&pstats.output_path, Some(pw)).unwrap();
        arc.verify().unwrap();

        // Random mid-file byte-range seek test
        let bin_idx = arc
            .files()
            .iter()
            .position(|f| f.path == "data/bundle_32m.bin")
            .unwrap();
        let seek_off = (bin_mb / 2) * 1024 * 1024;
        let range_bytes = arc.read_file_range_by_index(bin_idx, seek_off as u64, 65536).unwrap();
        let orig_full = fs::read(src.join("data/bundle_32m.bin")).unwrap();
        assert_eq!(&range_bytes[..], &orig_full[seek_off..seek_off + 65536]);

        let sr = arc.search(needle, &SearchOptions::default()).unwrap();
        assert_eq!(sr.hits.len(), 1);

        let dst = tmp.path().join("ext_mzb_enc");
        let estats = arc.extract_all_with_progress(&dst, &ExtractOptions::default(), None).unwrap();
        assert_dirs_identical("large_mzb_enc", &expected, &dst);

        // Split into multi-volume parts -> open part 1 directly without merging -> extract & verify -> merge
        let orig_arc_hash = blake3::hash(&fs::read(&arc_path).unwrap());
        let sp = split_archive_volumes_with_progress(&arc_path, split_mb * 1024 * 1024, false, None).unwrap();
        assert!(sp.part_paths.len() >= 2, "expected >= 2 split parts");
        let split_open = MizarArchive::open(&sp.part_paths[0], Some(pw)).unwrap();
        split_open.verify().unwrap();
        let dst_split = tmp.path().join("ext_mzb_split");
        split_open.extract_all(&dst_split, &ExtractOptions::default()).unwrap();
        assert_dirs_identical("large_mzb_split", &expected, &dst_split);

        let merged_out = tmp.path().join("large_enc_merged.mzb");
        let mg = merge_archive_volumes_with_progress(&sp.part_paths[0], Some(&merged_out), None).unwrap();
        assert_eq!(mg.parts_merged, sp.part_paths.len());
        let merged_hash = blake3::hash(&fs::read(&mg.output_path).unwrap());
        assert_eq!(orig_arc_hash, merged_hash, "merged archive must be byte-identical to original");

        // Incremental append + remove + compact on large encrypted archive
        let extra_file = tmp.path().join("appended_extra.bin");
        write_large_mixed_binary(&extra_file, (bin_mb / 4).max(1) * 1024 * 1024);
        let app_st = append_paths_with_progress(&merged_out, &[extra_file], Some(pw), None).unwrap();
        assert_eq!(app_st.new_version, 2);
        let rm_st = remove_paths_with_progress(
            &merged_out,
            &["media/clip_32m.mp4".to_string()],
            Some(pw),
            None,
        )
        .unwrap();
        assert_eq!(rm_st.new_version, 3);
        let cmp_st = compact_archive_with_progress(&merged_out, Some(pw), None).unwrap();
        assert!(
            cmp_st.bytes_reclaimed >= compact_expect_mb * 1024 * 1024,
            "compacting after removing mp4 should reclaim >= {} MiB (got {})",
            compact_expect_mb,
            cmp_st.bytes_reclaimed
        );
        let post_compact = MizarArchive::open(&merged_out, Some(pw)).unwrap();
        post_compact.verify().unwrap();

        println!(
            "[PASS large-mizar] .mzb (Stealth)   raw={:.1} MiB -> arc={:.1} MiB ({:.1}%) pack={}ms ext={}ms split={} parts compact_reclaimed={:.1} MiB",
            pstats.raw_bytes as f64 / 1048576.0,
            pstats.archive_bytes as f64 / 1048576.0,
            (pstats.archive_bytes as f64 / pstats.raw_bytes as f64) * 100.0,
            pstats.elapsed_ms,
            estats.elapsed_ms,
            sp.part_paths.len(),
            cmp_st.bytes_reclaimed as f64 / 1048576.0
        );
    }

    // 3. Extreme (.mzx) on large multi-chunk dataset
    {
        let arc_path = tmp.path().join("large.mzx");
        let pstats = pack_paths_with_progress(
            &[src.clone()],
            &arc_path,
            &PackOptions { tier: Tier::Extreme, build_index: true, ..Default::default() },
            None,
        )
        .unwrap();
        let arc = MizarArchive::open(&pstats.output_path, None).unwrap();
        arc.verify().unwrap();
        let sr = arc.search(needle, &SearchOptions::default()).unwrap();
        assert_eq!(sr.hits.len(), 1);
        let dst = tmp.path().join("ext_mzx");
        let estats = arc.extract_all_with_progress(&dst, &ExtractOptions::default(), None).unwrap();
        assert_dirs_identical("large_mzx", &expected, &dst);
        println!(
            "[PASS large-mizar] .mzx (Extreme)   raw={:.1} MiB -> arc={:.1} MiB ({:.1}%) pack={}ms ext={}ms",
            pstats.raw_bytes as f64 / 1048576.0,
            pstats.archive_bytes as f64 / 1048576.0,
            (pstats.archive_bytes as f64 / pstats.raw_bytes as f64) * 100.0,
            pstats.elapsed_ms,
            estats.elapsed_ms
        );
    }
}

#[test]
fn large_files_legacy_pack_extract_and_convert() {
    let tmp = TempDirGuard::new("large-legacy");
    let src = tmp.path().join("large_leg_src");
    fs::create_dir_all(src.join("日志")).unwrap();
    fs::create_dir_all(src.join("bin")).unwrap();

    // Full 64 MiB in --release, scaled 6 MiB in debug so `cargo test --workspace` stays fast
    let (log_mb, bin_mb, mp4_mb): (usize, usize, usize) = if cfg!(debug_assertions) {
        (3, 2, 1)
    } else {
        (32, 20, 12)
    };
    let needle = "MIZAR_CONVERT_LARGE_NEEDLE_5566";
    write_large_structured_log(
        &src.join("日志/access_32m.log"),
        log_mb * 1024 * 1024,
        needle,
        (log_mb * 3 / 4) * 1024 * 1024,
    );
    write_large_mixed_binary(&src.join("bin/data_20m.bin"), bin_mb * 1024 * 1024);
    write_large_random_file(&src.join("bin/video_12m.mp4"), mp4_mb * 1024 * 1024, 0xDEAD_BEEF_1234_5678);
    fs::write(src.join("empty.txt"), b"").unwrap();
    fs::write(src.join("single.bin"), [0x7Fu8]).unwrap();

    let expected = snapshot_dir_hashes(&src);

    let formats = [
        LegacyFormat::Zip,
        LegacyFormat::Tar,
        LegacyFormat::TarGz,
        LegacyFormat::SevenZ,
    ];

    for fmt in formats {
        let leg_path = tmp.path().join(format!("large_test.{}", fmt.extension()));
        let pstats = pack_legacy_with_progress(&[src.clone()], &leg_path, fmt, None)
            .unwrap_or_else(|e| panic!("[large legacy {:?}] pack failed: {e}", fmt));
        assert_eq!(pstats.file_count, expected.len());

        let ext_dir = tmp.path().join(format!("ext_large_{}", fmt.extension().replace('.', "_")));
        let estats = extract_legacy_with_progress(&leg_path, &ext_dir, &ExtractOptions::default(), None, None)
            .unwrap_or_else(|e| panic!("[large legacy {:?}] extract failed: {e}", fmt));
        assert_eq!(estats.files_extracted, expected.len());
        assert_dirs_identical(&format!("large_legacy_ext_{:?}", fmt), &expected, &ext_dir);

        // Convert large legacy -> .mzb (and for ZIP also verify -> .mzf and -> .mzx)
        let target_tiers: &[Tier] = if fmt == LegacyFormat::Zip {
            &[Tier::Fast, Tier::Balanced, Tier::Extreme]
        } else {
            &[Tier::Balanced]
        };

        for &tier in target_tiers {
            let conv_path = tmp.path().join(format!(
                "large_conv_{}_to.{}",
                fmt.extension().replace('.', "_"),
                tier.extension()
            ));
            let t0 = Instant::now();
            let cstats = convert_legacy_to_mizar_with_progress(
                &leg_path,
                &conv_path,
                None,
                &PackOptions { tier, build_index: true, ..Default::default() },
                None,
            )
            .unwrap_or_else(|e| panic!("[large convert {:?} -> {:?}] failed: {e}", fmt, tier));
            let conv_ms = t0.elapsed().as_millis();

            let arc = MizarArchive::open(&cstats.output_path, None).unwrap();
            arc.verify().unwrap();
            let sr = arc.search(needle, &SearchOptions::default()).unwrap();
            assert_eq!(sr.hits.len(), 1, "[large convert {:?} -> {:?}] search miss", fmt, tier);

            let conv_ext = tmp.path().join(format!(
                "large_conv_ext_{}_{}",
                fmt.extension().replace('.', "_"),
                tier.extension()
            ));
            arc.extract_all(&conv_ext, &ExtractOptions::default()).unwrap();
            assert_dirs_identical(
                &format!("large_convert_{:?}_to_{:?}", fmt, tier),
                &expected,
                &conv_ext,
            );
            println!(
                "[PASS large-legacy+conv] {:<6} -> .{:<3}  raw={:.1} MiB leg={:.1} MiB mizar={:.1} MiB  leg_pack={}ms leg_ext={}ms conv={}ms",
                fmt.display_name(),
                tier.extension(),
                pstats.raw_bytes as f64 / 1048576.0,
                pstats.archive_bytes as f64 / 1048576.0,
                cstats.archive_bytes as f64 / 1048576.0,
                pstats.elapsed_ms,
                estats.elapsed_ms,
                conv_ms
            );
        }
    }
}

/// Explicitly exercises the `> 256 MiB` single-file windowed streaming extraction branch (`lib.rs`)
/// and > 256 MiB legacy ZIP pack / extract / ZIP->Mizar conversion!
#[test]
fn single_huge_file_over_256mib_windowed_extract_and_zip_convert() {
    if cfg!(debug_assertions) {
        // Run full 280 MiB single-file stress test in --release; keep debug `cargo test --workspace` snappy.
        return;
    }
    let tmp = TempDirGuard::new("huge-280m");
    let src = tmp.path().join("huge_src");
    fs::create_dir_all(&src).unwrap();

    // 280 MiB single mixed file (exceeds 256 MiB EXTRACT_WINDOW_BYTES & 256 MiB ratio check threshold!)
    let huge_file = src.join("single_280m.bin");
    write_large_mixed_binary(&huge_file, 280 * 1024 * 1024);
    let expected = snapshot_dir_hashes(&src);

    // 1. Direct Mizar .mzf pack + windowed >256 MiB extract + BLAKE3 check
    let mzf_path = tmp.path().join("huge_280m.mzf");
    let pstats = pack_paths_with_progress(
        &[src.clone()],
        &mzf_path,
        &PackOptions { tier: Tier::Fast, build_index: false, ..Default::default() },
        None,
    )
    .unwrap();
    let arc = MizarArchive::open(&pstats.output_path, None).unwrap();
    arc.verify().unwrap();
    let ext_mzf = tmp.path().join("ext_huge_mzf");
    let estats = arc.extract_all_with_progress(&ext_mzf, &ExtractOptions::default(), None).unwrap();
    assert_dirs_identical("huge_280m_mzf", &expected, &ext_mzf);
    println!(
        "[PASS huge-280m-mizar] .mzf raw={:.1} MiB -> arc={:.1} MiB ({:.1}%) chunks={} pack={}ms ext={}ms",
        pstats.raw_bytes as f64 / 1048576.0,
        pstats.archive_bytes as f64 / 1048576.0,
        (pstats.archive_bytes as f64 / pstats.raw_bytes as f64) * 100.0,
        arc.chunk_count(),
        pstats.elapsed_ms,
        estats.elapsed_ms
    );

    // 2. Legacy ZIP pack -> extract -> zero-temp ZIP -> .mzb conversion on 280 MiB single file
    let zip_path = tmp.path().join("huge_280m.zip");
    let zp = pack_legacy_with_progress(&[src.clone()], &zip_path, LegacyFormat::Zip, None).unwrap();
    let ext_zip = tmp.path().join("ext_huge_zip");
    let ze = extract_legacy_with_progress(&zip_path, &ext_zip, &ExtractOptions::default(), None, None).unwrap();
    assert_dirs_identical("huge_280m_zip", &expected, &ext_zip);

    let conv_mzb = tmp.path().join("huge_280m_conv.mzb");
    let t0 = Instant::now();
    let cs = convert_legacy_to_mizar_with_progress(
        &zip_path,
        &conv_mzb,
        None,
        &PackOptions { tier: Tier::Balanced, build_index: false, ..Default::default() },
        None,
    )
    .unwrap();
    let conv_ms = t0.elapsed().as_millis();
    let conv_arc = MizarArchive::open(&cs.output_path, None).unwrap();
    conv_arc.verify().unwrap();
    let ext_conv = tmp.path().join("ext_huge_conv");
    let ce = conv_arc.extract_all_with_progress(&ext_conv, &ExtractOptions::default(), None).unwrap();
    assert_dirs_identical("huge_280m_zip_to_mzb", &expected, &ext_conv);
    println!(
        "[PASS huge-280m-zip+conv] ZIP -> .mzb raw={:.1} MiB zip={:.1} MiB mzb={:.1} MiB zip_pack={}ms zip_ext={}ms conv={}ms mzb_ext={}ms",
        zp.raw_bytes as f64 / 1048576.0,
        zp.archive_bytes as f64 / 1048576.0,
        cs.archive_bytes as f64 / 1048576.0,
        zp.elapsed_ms,
        ze.elapsed_ms,
        conv_ms,
        ce.elapsed_ms
    );
}

/// Exercises true disk-to-disk streaming low-memory compression paths:
/// 1) > 64 MiB single file streaming in Mizar Balanced & Extreme + streaming incremental append
/// 2) > 128 MiB single compressible file + > 64 MiB Copy file disk-to-disk streaming `.7z`!
#[test]
fn streaming_large_file_mizar_extreme_append_and_7z_disk_to_disk() {
    if cfg!(debug_assertions) {
        return;
    }
    let tmp = TempDirGuard::new("stream-large");
    let src = tmp.path().join("src");
    fs::create_dir_all(&src).unwrap();

    // 70 MiB structured binary (> 64 MiB STREAM_LARGE_FILE_THRESHOLD)
    let file_70m = src.join("stream_70m.bin");
    write_large_mixed_binary(&file_70m, 70 * 1024 * 1024);
    let expected_v1 = snapshot_dir_hashes(&src);

    // 1. Streaming Extreme (.mzx) pack + verify + extract
    let mzx_path = tmp.path().join("stream_70m.mzx");
    let pstats = pack_paths_with_progress(
        &[src.clone()],
        &mzx_path,
        &PackOptions {
            tier: Tier::Extreme,
            build_index: false,
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let arc_v1 = MizarArchive::open(&pstats.output_path, None).unwrap();
    arc_v1.verify().unwrap();
    let ext_v1 = tmp.path().join("ext_v1");
    arc_v1
        .extract_all_with_progress(&ext_v1, &ExtractOptions::default(), None)
        .unwrap();
    assert_dirs_identical("stream_70m_mzx_v1", &expected_v1, &ext_v1);
    drop(arc_v1);

    // 2. Streaming incremental append: unchanged 70 MiB file skipped + new 70 MiB file streamed
    let file_70m_v2 = src.join("stream_70m_extra.bin");
    write_large_structured_log(&file_70m_v2, 70 * 1024 * 1024, "STREAM_APPEND_NEEDLE_99", 50 * 1024 * 1024);
    let expected_v2 = snapshot_dir_hashes(&src);
    let astats = append_paths_with_progress(&pstats.output_path, &[src.clone()], None, None).unwrap();
    assert_eq!(astats.files_unchanged, 1);
    assert_eq!(astats.files_added, 1);
    let arc_v2 = MizarArchive::open(&pstats.output_path, None).unwrap();
    arc_v2.verify().unwrap();
    let hit = arc_v2
        .search("STREAM_APPEND_NEEDLE_99", &SearchOptions::default())
        .unwrap();
    assert_eq!(hit.hits.len(), 1);
    let ext_v2 = tmp.path().join("ext_v2");
    arc_v2
        .extract_all_with_progress(&ext_v2, &ExtractOptions::default(), None)
        .unwrap();
    assert_dirs_identical("stream_70m_mzx_v2", &expected_v2, &ext_v2);

    // 3. Streaming disk-to-disk `.7z` (> 128 MiB compressible + > 64 MiB Copy media)
    let sz_src = tmp.path().join("sz_src");
    fs::create_dir_all(&sz_src).unwrap();
    let file_135m_comp = sz_src.join("big_compressible_135m.log");
    write_large_structured_log(&file_135m_comp, 135 * 1024 * 1024, "SEVENZ_STREAM_OK", 90 * 1024 * 1024);
    let file_66m_copy = sz_src.join("big_media_66m.mp4");
    write_large_mixed_binary(&file_66m_copy, 66 * 1024 * 1024);
    let expected_7z = snapshot_dir_hashes(&sz_src);

    let sz_out = tmp.path().join("stream_200m.7z");
    let zp = pack_legacy_with_progress(&[sz_src.clone()], &sz_out, LegacyFormat::SevenZ, None).unwrap();
    let ext_7z = tmp.path().join("ext_7z");
    extract_legacy_with_progress(&sz_out, &ext_7z, &ExtractOptions::default(), None, None).unwrap();
    assert_dirs_identical("stream_200m_7z", &expected_7z, &ext_7z);

    // Also verify against official 7-Zip (`7za.exe t`) when available on the host!
    for candidate in ["7z", "7za", r"C:\Program Files\7-Zip\7z.exe"] {
        if let Ok(out) = std::process::Command::new(candidate)
            .args(["t", "-y"])
            .arg(&sz_out)
            .output()
        {
            assert!(
                out.status.success(),
                "official 7-Zip failed to verify streaming .7z:\n{}",
                String::from_utf8_lossy(&out.stdout)
            );
            break;
        }
    }
    println!(
        "[PASS stream-large] .mzx 70MiB={}ms append={}ms | .7z 201MiB -> {:.1} MiB ({}ms)",
        pstats.elapsed_ms,
        astats.elapsed_ms,
        zp.archive_bytes as f64 / 1048576.0,
        zp.elapsed_ms
    );
}
