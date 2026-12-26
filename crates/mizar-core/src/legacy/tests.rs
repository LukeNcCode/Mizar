use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use flate2::write::GzEncoder;
use flate2::Compression as GzCompression;
use tempfile::tempdir;
use ::tar;
use ::zip;
use ::zip::write::SimpleFileOptions;

use super::{
    convert_legacy_to_mizar_with_progress, detect_legacy_format, effective_legacy_max_bytes,
    extract_legacy_selected_with_progress, extract_legacy_with_progress,
    is_legacy_archive_encrypted, list_legacy, list_legacy_with_meta,
    pack_legacy_with_options_and_progress, pack_legacy_with_password_and_progress,
    pack_legacy_with_progress, read_legacy_file, LegacyFormat, ZipEncryptionMode,
};
use crate::{pack_paths_with_progress, ExtractOptions, MizarArchive, MizarError, PackOptions};

#[test]
fn converts_zip_and_targz_to_mizar_zero_temp() {
    let dir = tempdir().unwrap();
    let zip_path = dir.path().join("legacy.zip");
    {
        let f = File::create(&zip_path).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        let opts = SimpleFileOptions::default();
        zw.start_file("docs/hello.txt", opts).unwrap();
        zw.write_all(b"Hello from legacy ZIP! Mizar conversion test.\n").unwrap();
        zw.start_file("notes/cn.md", opts).unwrap();
        zw.write_all("中文内容无缝转换测试\n星辰大海\n".as_bytes()).unwrap();
        zw.finish().unwrap();
    }

    // List & read single file from legacy ZIP
    let list = list_legacy(&zip_path, None).unwrap();
    assert_eq!(list.len(), 2);
    let raw_txt = read_legacy_file(&zip_path, "docs/hello.txt", None).unwrap();
    assert!(String::from_utf8(raw_txt).unwrap().contains("Mizar conversion"));

    // Stream-convert ZIP -> .mzb
    let mzb_base = dir.path().join("converted");
    let stats = convert_legacy_to_mizar_with_progress(
        &zip_path,
        &mzb_base,
        None,
        &PackOptions::default(),
        None,
    )
    .unwrap();
    assert_eq!(stats.file_count, 2);

    let arc = MizarArchive::open(&stats.output_path, None).unwrap();
    let rep = arc.search("星辰大海", &Default::default()).unwrap();
    assert_eq!(rep.hits.len(), 1);
    assert_eq!(rep.hits[0].path, "notes/cn.md");
}

#[test]
fn packs_and_extracts_legacy_zip_7z_and_targz() {
    let dir = tempdir().unwrap();
    let src = dir.path().join("sample");
    fs::create_dir_all(src.join("sub")).unwrap();
    fs::write(src.join("hello.txt"), "hello legacy world\n").unwrap();
    fs::write(src.join("sub").join("cn.md"), "中文传统格式打包解压测试\n").unwrap();

    for (fmt, name) in [
        (LegacyFormat::Zip, "out.zip"),
        (LegacyFormat::SevenZ, "out.7z"),
        (LegacyFormat::TarGz, "out.tar.gz"),
    ] {
        let out_arc = dir.path().join(name);
        let st = pack_legacy_with_progress(&[src.clone()], &out_arc, fmt, None).unwrap();
        assert_eq!(st.file_count, 2);
        assert!(out_arc.exists());

        let listed = list_legacy(&out_arc, None).unwrap();
        assert_eq!(listed.len(), 2);

        let ext_dir = dir.path().join(format!("ext_{}", fmt.extension().replace('.', "_")));
        let ext_st = extract_legacy_with_progress(
            &out_arc,
            &ext_dir,
            &ExtractOptions::default(),
            None,
            None,
        )
        .unwrap();
        assert_eq!(ext_st.files_extracted, 2);
        assert_eq!(
            fs::read_to_string(ext_dir.join("sub").join("cn.md")).unwrap(),
            "中文传统格式打包解压测试\n"
        );
    }
}

#[test]
fn diagnoses_invalid_zip_and_signature_mismatches_as_invalid_archive() {
    let dir = tempdir().unwrap();

    // 1. GZIP stream renamed to .zip -> InvalidArchive mentioning GZIP (.gz)
    let fake_gz_zip = dir.path().join("bomb_as_gz.zip");
    {
        let mut gz = GzEncoder::new(File::create(&fake_gz_zip).unwrap(), GzCompression::fast());
        gz.write_all(&vec![0u8; 4096]).unwrap();
        gz.finish().unwrap();
    }
    let err = extract_legacy_with_progress(
        &fake_gz_zip,
        &dir.path().join("out1"),
        &ExtractOptions::default(),
        None,
        None,
    )
    .unwrap_err();
    match err {
        MizarError::InvalidArchive(msg) => {
            assert!(msg.contains("GZIP"), "expected GZIP diagnosis, got: {msg}");
        }
        other => panic!("expected InvalidArchive, got {other:?}"),
    }

    // 2. Truncated ZIP (starts with PK\x03\x04 but missing EOCD) -> InvalidArchive mentioning EOCD/truncated
    let truncated_zip = dir.path().join("truncated.zip");
    fs::write(&truncated_zip, b"PK\x03\x04\x14\x00\x00\x00\x08\x00truncated_payload").unwrap();
    let err2 = list_legacy(&truncated_zip, None).unwrap_err();
    match err2 {
        MizarError::InvalidArchive(msg) => {
            assert!(
                msg.contains("End of Central Directory") || msg.contains("EOCD"),
                "expected EOCD diagnosis, got: {msg}"
            );
        }
        other => panic!("expected InvalidArchive, got {other:?}"),
    }

    // 3. RAR bytes renamed to .zip -> InvalidArchive mentioning RAR (.rar)
    let fake_rar_zip = dir.path().join("rar_disguised.zip");
    fs::write(&fake_rar_zip, b"Rar!\x1a\x07\x01\x00fake_rar_body").unwrap();
    let err3 = list_legacy(&fake_rar_zip, None).unwrap_err();
    match err3 {
        MizarError::InvalidArchive(msg) => {
            assert!(msg.contains("RAR"), "expected RAR diagnosis, got: {msg}");
        }
        other => panic!("expected InvalidArchive, got {other:?}"),
    }
}

#[test]
fn effective_legacy_max_bytes_caps_streaming_bombs_tightly() {
    let default_opts = ExtractOptions::default();
    // A 50 KiB bomb at 1000x ratio must be capped at 256 MiB, NOT 100 GiB.
    assert_eq!(effective_legacy_max_bytes(50 * 1024, &default_opts), 256 * 1024 * 1024);
    // A 1 MiB archive at 1000x ratio is capped at 1000 MiB.
    assert_eq!(
        effective_legacy_max_bytes(1024 * 1024, &default_opts),
        1000 * 1024 * 1024
    );
    // Explicit low max_total_bytes always wins.
    let tight = ExtractOptions {
        max_total_bytes: 2 * 1024 * 1024,
        ..Default::default()
    };
    assert_eq!(effective_legacy_max_bytes(50 * 1024, &tight), 2 * 1024 * 1024);
}

#[test]
fn streaming_targz_bomb_aborts_mid_stream_and_cleans_partial_file() {
    let dir = tempdir().unwrap();
    let tgz_path = dir.path().join("bomb.tar.gz");
    {
        let gz = GzEncoder::new(File::create(&tgz_path).unwrap(), GzCompression::best());
        let mut tb = tar::Builder::new(gz);
        let payload = vec![0u8; 4 * 1024 * 1024]; // 4 MiB of zeros compresses to ~4 KiB!
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(payload.len() as u64);
        hdr.set_mode(0o644);
        hdr.set_cksum();
        tb.append_data(&mut hdr, "zeros.bin", payload.as_slice()).unwrap();
        let gz = tb.into_inner().unwrap();
        gz.finish().unwrap();
    }
    let out_dir = dir.path().join("out_bomb");
    let opts = ExtractOptions {
        max_total_bytes: 512 * 1024, // 512 KiB hard cap for fast test
        max_expansion_ratio: 10.0,
        allow_high_ratio: false,
        overwrite: true,
    };
    let res = extract_legacy_with_progress(&tgz_path, &out_dir, &opts, None, None);
    assert!(
        matches!(res, Err(MizarError::ZipBombDetected(_))),
        "expected ZipBombDetected, got {res:?}"
    );
    assert!(
        !out_dir.join("zeros.bin").exists(),
        "partial extracted bomb file must be removed on abort"
    );
    assert!(
        !out_dir.exists(),
        "newly created destination directory must be removed on abort"
    );
}

#[test]
fn failed_extraction_cleans_nested_dirs_but_preserves_existing_files() {
    let dir = tempdir().unwrap();
    let tgz_path = dir.path().join("partial_then_bomb.tar.gz");
    {
        let gz = GzEncoder::new(File::create(&tgz_path).unwrap(), GzCompression::best());
        let mut tb = tar::Builder::new(gz);
        // File 1: small legitimate file inside a nested directory
        let ok_data = b"hello before bomb";
        let mut h1 = tar::Header::new_gnu();
        h1.set_size(ok_data.len() as u64);
        h1.set_mode(0o644);
        h1.set_cksum();
        tb.append_data(&mut h1, "nested/sub/ok.txt", ok_data.as_slice()).unwrap();

        // File 2: zip-bomb payload exceeding cap
        let bomb_data = vec![0u8; 2 * 1024 * 1024];
        let mut h2 = tar::Header::new_gnu();
        h2.set_size(bomb_data.len() as u64);
        h2.set_mode(0o644);
        h2.set_cksum();
        tb.append_data(&mut h2, "nested/sub/bomb.bin", bomb_data.as_slice()).unwrap();
        let gz = tb.into_inner().unwrap();
        gz.finish().unwrap();
    }

    // Case A: Extracting into a new folder -> entire folder must vanish on abort
    let new_out = dir.path().join("fresh_sub");
    let opts = ExtractOptions {
        max_total_bytes: 256 * 1024,
        max_expansion_ratio: 10.0,
        allow_high_ratio: false,
        overwrite: true,
    };
    assert!(matches!(
        extract_legacy_with_progress(&tgz_path, &new_out, &opts, None, None),
        Err(MizarError::ZipBombDetected(_))
    ));
    assert!(!new_out.exists(), "new destination folder must be removed on abort");

    // Case B: Extracting into an existing folder with user files -> remove only newly created items
    let existing_out = dir.path().join("existing_dir");
    fs::create_dir_all(&existing_out).unwrap();
    let keep_file = existing_out.join("keep_me.txt");
    fs::write(&keep_file, "pre-existing user file").unwrap();
    assert!(matches!(
        extract_legacy_with_progress(&tgz_path, &existing_out, &opts, None, None),
        Err(MizarError::ZipBombDetected(_))
    ));
    assert!(keep_file.exists(), "pre-existing user file must remain untouched");
    assert!(
        !existing_out.join("nested").exists(),
        "newly created nested folder must be removed on abort"
    );
}

#[test]
fn detects_rar_and_extracts_minimal_rar5_archive() {
    let dir = tempdir().unwrap();
    assert_eq!(detect_legacy_format(Path::new("demo.rar")), Some(LegacyFormat::Rar));
    assert_eq!(detect_legacy_format(Path::new("DEMO.RAR")), Some(LegacyFormat::Rar));

    // Build a minimal valid stored RAR5 archive in-memory (no proprietary compressor needed):
    // Signature + Main Archive Header + File Header (store) + End of Archive Header
    fn encode_vint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let mut byte = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if v == 0 {
                break;
            }
        }
    }
    fn push_rar5_block(out: &mut Vec<u8>, body: &[u8]) {
        let mut size_vint = Vec::new();
        encode_vint(body.len() as u64, &mut size_vint);
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(&size_vint);
        hasher.update(body);
        let crc = hasher.finalize();
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size_vint);
        out.extend_from_slice(body);
    }

    let payload = b"Hello from RAR5 inside Mizar!\n";
    let payload_crc = crc32fast::hash(payload);
    let name = b"docs/hello.txt";

    let mut rar_bytes = Vec::new();
    // RAR5 8-byte signature
    rar_bytes.extend_from_slice(&[0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00]);
    // Main archive header (type=1, header_flags=0, archive_flags=0)
    push_rar5_block(&mut rar_bytes, &[1, 0, 0]);
    // File header (type=2, header_flags=0x0002 (has data area))
    let mut fh = Vec::new();
    encode_vint(2, &mut fh); // header type = File
    encode_vint(0x02, &mut fh); // header flags: data area present
    encode_vint(payload.len() as u64, &mut fh); // data size
    encode_vint(0x04, &mut fh); // file flags: CRC32 present
    encode_vint(payload.len() as u64, &mut fh); // unpacked size
    encode_vint(0x20, &mut fh); // attributes
    fh.extend_from_slice(&payload_crc.to_le_bytes()); // data CRC32
    encode_vint(0, &mut fh); // compression info: v0, stored (method=0)
    encode_vint(0, &mut fh); // host OS: Windows
    encode_vint(name.len() as u64, &mut fh); // name len
    fh.extend_from_slice(name);
    push_rar5_block(&mut rar_bytes, &fh);
    rar_bytes.extend_from_slice(payload);
    // End of archive header (type=5, header_flags=0, end_flags=0)
    push_rar5_block(&mut rar_bytes, &[5, 0, 0]);

    let rar_path = dir.path().join("sample.rar");
    fs::write(&rar_path, &rar_bytes).unwrap();

    let entries = list_legacy(&rar_path, None).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].path, "docs/hello.txt");
    assert_eq!(entries[0].size, payload.len() as u64);

    let mem = read_legacy_file(&rar_path, "docs/hello.txt", None).unwrap();
    assert_eq!(mem, payload);

    let out_dir = dir.path().join("rar_out");
    let st = extract_legacy_with_progress(&rar_path, &out_dir, &ExtractOptions::default(), None, None).unwrap();
    assert_eq!(st.files_extracted, 1);
    assert_eq!(fs::read(out_dir.join("docs").join("hello.txt")).unwrap(), payload);

    // Selected extraction also works
    let sel_dir = dir.path().join("rar_sel");
    let sel_st = extract_legacy_selected_with_progress(
        &rar_path,
        &["docs".to_string()],
        &sel_dir,
        &ExtractOptions::default(),
        None,
        None,
    )
    .unwrap();
    assert_eq!(sel_st.files_extracted, 1);
    assert_eq!(fs::read(sel_dir.join("docs").join("hello.txt")).unwrap(), payload);

    // Convert RAR -> .mzb
    let mzb_out = dir.path().join("from_rar");
    let conv = convert_legacy_to_mizar_with_progress(&rar_path, &mzb_out, None, &PackOptions::default(), None).unwrap();
    assert_eq!(conv.file_count, 1);

    // Corrupted .rar returns InvalidArchive and does not leave an empty output folder
    let bad_rar = dir.path().join("corrupt.rar");
    fs::write(&bad_rar, b"not a rar file").unwrap();
    let bad_out = dir.path().join("should_not_exist");
    let err = extract_legacy_with_progress(&bad_rar, &bad_out, &ExtractOptions::default(), None, None).unwrap_err();
    assert!(matches!(err, MizarError::InvalidArchive(_)));
    assert!(!bad_out.exists(), "failed RAR extraction must not leave empty folder");
}

#[test]
fn encrypted_zip_and_7z_pack_extract_and_convert_preserve_password() {
    let dir = tempdir().unwrap();
    let src_dir = dir.path().join("secret_src");
    fs::create_dir_all(src_dir.join("sub")).unwrap();
    let secret_text = b"top-secret mizar payload 1234567890";
    fs::write(src_dir.join("sub").join("note.txt"), secret_text).unwrap();

    let pw = "Mizar@2026!";

    // 1a. Pack default (ZipCrypto, Windows Explorer compatible) encrypted ZIP
    let zip_path = dir.path().join("secret_zipcrypto.zip");
    pack_legacy_with_password_and_progress(
        &[src_dir.clone()],
        &zip_path,
        LegacyFormat::Zip,
        Some(pw),
        None,
    )
    .unwrap();
    assert!(is_legacy_archive_encrypted(&zip_path));
    let zc_entries = list_legacy(&zip_path, Some(pw)).unwrap();
    assert!(
        zc_entries[0].extra_info.as_deref().unwrap_or("").contains("ZipCrypto"),
        "expected ZipCrypto label, got {:?}",
        zc_entries[0].extra_info
    );

    // 1b. Pack AES-256 encrypted ZIP explicitly
    let zip_aes_path = dir.path().join("secret_aes.zip");
    pack_legacy_with_options_and_progress(
        &[src_dir.clone()],
        &zip_aes_path,
        LegacyFormat::Zip,
        Some(pw),
        ZipEncryptionMode::Aes256,
        None,
    )
    .unwrap();
    assert!(is_legacy_archive_encrypted(&zip_aes_path));
    let aes_entries = list_legacy(&zip_aes_path, Some(pw)).unwrap();
    assert!(
        aes_entries[0].extra_info.as_deref().unwrap_or("").contains("AES"),
        "expected AES label, got {:?}",
        aes_entries[0].extra_info
    );
    let ok_aes_out = dir.path().join("zip_aes_ok");
    extract_legacy_with_progress(
        &zip_aes_path,
        &ok_aes_out,
        &ExtractOptions::default(),
        Some(pw),
        None,
    )
    .unwrap();
    assert_eq!(fs::read(ok_aes_out.join("sub").join("note.txt")).unwrap(), secret_text);

    // Extracting encrypted ZIP without password must return PasswordRequired and leave no folder
    let no_pw_out = dir.path().join("zip_nopw");
    let err = extract_legacy_with_progress(&zip_path, &no_pw_out, &ExtractOptions::default(), None, None)
        .unwrap_err();
    assert!(matches!(err, MizarError::PasswordRequired), "got {err:?}");
    assert!(!no_pw_out.exists());

    // Wrong password must return DecryptionFailed
    let bad_pw_out = dir.path().join("zip_badpw");
    let err = extract_legacy_with_progress(
        &zip_path,
        &bad_pw_out,
        &ExtractOptions::default(),
        Some("wrong-pass"),
        None,
    )
    .unwrap_err();
    assert!(
        matches!(err, MizarError::Crypto(mizar_crypto::CryptoError::DecryptionFailed)),
        "got {err:?}"
    );
    assert!(!bad_pw_out.exists());

    // Right password succeeds
    let ok_zip_out = dir.path().join("zip_ok");
    extract_legacy_with_progress(&zip_path, &ok_zip_out, &ExtractOptions::default(), Some(pw), None)
        .unwrap();
    assert_eq!(fs::read(ok_zip_out.join("sub").join("note.txt")).unwrap(), secret_text);

    // 2. Convert encrypted ZIP -> encrypted .mzb preserving password
    let mzb_path = dir.path().join("converted.mzb");
    let mut pack_opts = PackOptions::default();
    pack_opts.encryption = mizar_format::EncryptionMode::FullStealth;
    pack_opts.password = Some(zeroize::Zeroizing::new(pw.to_string()));
    convert_legacy_to_mizar_with_progress(&zip_path, &mzb_path, Some(pw), &pack_opts, None)
        .unwrap();
    assert!(matches!(MizarArchive::open(&mzb_path, None), Err(MizarError::PasswordRequired)));
    let arc = MizarArchive::open(&mzb_path, Some(pw)).unwrap();
    assert!(arc.header.encryption_mode.is_encrypted());
    assert_eq!(arc.read_file("sub/note.txt").unwrap(), secret_text);

    // 3. Pack AES-256 encrypted 7z
    let sz_path = dir.path().join("secret.7z");
    pack_legacy_with_password_and_progress(
        &[src_dir.clone()],
        &sz_path,
        LegacyFormat::SevenZ,
        Some(pw),
        None,
    )
    .unwrap();
    assert!(is_legacy_archive_encrypted(&sz_path));

    let sz_nopw_out = dir.path().join("sz_nopw");
    let sz_nopw_err = extract_legacy_with_progress(
        &sz_path,
        &sz_nopw_out,
        &ExtractOptions::default(),
        None,
        None,
    )
    .unwrap_err();
    assert!(matches!(sz_nopw_err, MizarError::PasswordRequired), "got {sz_nopw_err:?}");
    assert!(!sz_nopw_out.exists());

    let sz_bad_out = dir.path().join("sz_bad");
    let sz_bad_err = extract_legacy_with_progress(
        &sz_path,
        &sz_bad_out,
        &ExtractOptions::default(),
        Some("wrong-pass"),
        None,
    )
    .unwrap_err();
    assert!(
        matches!(sz_bad_err, MizarError::Crypto(mizar_crypto::CryptoError::DecryptionFailed)),
        "got {sz_bad_err:?}"
    );
    assert!(!sz_bad_out.exists());

    let sz_ok_out = dir.path().join("sz_ok");
    extract_legacy_with_progress(&sz_path, &sz_ok_out, &ExtractOptions::default(), Some(pw), None)
        .unwrap();
    assert_eq!(fs::read(sz_ok_out.join("sub").join("note.txt")).unwrap(), secret_text);

    // 4. Encrypted TAR.GZ must be rejected instead of silently writing plaintext
    let tgz_path = dir.path().join("should_fail.tar.gz");
    assert!(pack_legacy_with_password_and_progress(
        &[src_dir],
        &tgz_path,
        LegacyFormat::TarGz,
        Some(pw),
        None,
    )
    .is_err());
    assert!(!tgz_path.exists());
}

#[test]
fn lists_rich_file_metadata_for_zip_7z_targz_and_mizar() {
    let dir = tempdir().unwrap();

    // 1. ZIP with per-file comment, archive comment, explicit mtime, CRC-32, Deflate method
    let zip_path = dir.path().join("meta.zip");
    let payload = b"hello metadata preview world ".repeat(200);
    let expected_crc = crc32fast::hash(&payload);
    {
        let f = File::create(&zip_path).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        zw.set_comment("Archive level note");
        let dt = zip::DateTime::from_date_and_time(2026, 12, 23, 9, 30, 12).unwrap();
        let opts = SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .last_modified_time(dt)
            .unix_permissions(0o644);
        zw.start_file("docs/report.txt", opts).unwrap();
        zw.write_all(&payload).unwrap();
        zw.finish().unwrap();
    }
    // Inject a genuine ZIP Central Directory per-file comment to verify entry.comment() parsing.
    {
        let mut raw = fs::read(&zip_path).unwrap();
        let file_comment = b"Important Q4 file comment";
        let cd_pos = raw.windows(4).position(|w| w == [0x50, 0x4b, 0x01, 0x02]).unwrap();
        let eocd_pos = raw.windows(4).rposition(|w| w == [0x50, 0x4b, 0x05, 0x06]).unwrap();
        let name_len = u16::from_le_bytes([raw[cd_pos + 28], raw[cd_pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([raw[cd_pos + 30], raw[cd_pos + 31]]) as usize;
        let old_clen = u16::from_le_bytes([raw[cd_pos + 32], raw[cd_pos + 33]]) as usize;
        assert_eq!(old_clen, 0);
        let new_clen = file_comment.len() as u16;
        raw[cd_pos + 32..cd_pos + 34].copy_from_slice(&new_clen.to_le_bytes());
        let old_cd_size = u32::from_le_bytes(raw[eocd_pos + 12..eocd_pos + 16].try_into().unwrap());
        let new_cd_size = old_cd_size + file_comment.len() as u32;
        raw[eocd_pos + 12..eocd_pos + 16].copy_from_slice(&new_cd_size.to_le_bytes());
        let insert_at = cd_pos + 46 + name_len + extra_len;
        raw.splice(insert_at..insert_at, file_comment.iter().copied());
        fs::write(&zip_path, raw).unwrap();
    }
    let zip_listing = list_legacy_with_meta(&zip_path, None).unwrap();
    assert_eq!(zip_listing.archive_comment.as_deref(), Some("Archive level note"));
    assert_eq!(zip_listing.entries.len(), 1);
    let ze = &zip_listing.entries[0];
    assert_eq!(ze.size, payload.len() as u64);
    assert!(ze.compressed_size.unwrap() < ze.size);
    assert!(!ze.compressed_is_solid);
    assert_eq!(ze.crc32, Some(expected_crc));
    assert_eq!(ze.checksum_hex.as_deref(), Some(format!("{expected_crc:08X}").as_str()));
    assert_eq!(ze.checksum_algo, Some("CRC-32"));
    assert_eq!(ze.mtime_local.as_deref(), Some("2026-12-23 09:30:12"));
    assert!(ze.mtime > 0);
    assert_eq!(ze.comment.as_deref(), Some("Important Q4 file comment"));
    let z_extra = ze.extra_info.as_deref().unwrap_or("");
    assert!(z_extra.contains("Deflate"), "got {z_extra}");
    assert!(z_extra.contains("0644"), "got {z_extra}");

    // 2. 7z metadata: CRC-32, compressed size, LZMA2 extra info
    let src_dir = dir.path().join("src");
    fs::create_dir_all(&src_dir).unwrap();
    let f1 = src_dir.join("notes.txt");
    fs::write(&f1, &payload).unwrap();
    let sz_path = dir.path().join("meta.7z");
    pack_legacy_with_progress(&[src_dir.clone()], &sz_path, LegacyFormat::SevenZ, None).unwrap();
    let sz_entries = list_legacy(&sz_path, None).unwrap();
    assert_eq!(sz_entries.len(), 1);
    assert_eq!(sz_entries[0].size, payload.len() as u64);
    assert!(sz_entries[0].compressed_size.unwrap() < sz_entries[0].size);
    assert_eq!(sz_entries[0].crc32, Some(expected_crc));
    assert_eq!(sz_entries[0].checksum_algo, Some("CRC-32"));
    assert!(sz_entries[0].extra_info.as_deref().unwrap_or("").contains("LZMA2"));

    // 3. TAR.GZ metadata: mtime present, compressed_size None (stream), GZIP Stream extra info
    let tgz_path = dir.path().join("meta.tar.gz");
    pack_legacy_with_progress(&[src_dir.clone()], &tgz_path, LegacyFormat::TarGz, None).unwrap();
    let tgz_entries = list_legacy(&tgz_path, None).unwrap();
    assert_eq!(tgz_entries.len(), 1);
    assert_eq!(tgz_entries[0].size, payload.len() as u64);
    assert_eq!(tgz_entries[0].compressed_size, None);
    assert!(tgz_entries[0].mtime > 0);
    assert!(tgz_entries[0].extra_info.as_deref().unwrap_or("").contains("GZIP"));

    // 4. MZAR metadata: compressed size, codecs, mtime, BLAKE3
    let mzb_path = dir.path().join("meta.mzb");
    pack_paths_with_progress(&[src_dir], &mzb_path, &PackOptions::default(), None).unwrap();
    let arc = MizarArchive::open(&mzb_path, None).unwrap();
    let mf = &arc.files()[0];
    let (comp, _solid) = arc.file_compressed_size(mf);
    assert!(comp > 0 && comp < mf.size);
    assert!(!arc.file_codecs(mf).is_empty());
    assert!(mf.mtime > 0);
}

#[test]
fn previews_and_extracts_apk_tar_xz_and_tar_zst() {
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();

    // 1. APK (ZIP-based Android package)
    let apk_path = dir.path().join("sample-app.apk");
    assert_eq!(detect_legacy_format(&apk_path), Some(LegacyFormat::Zip));
    assert_eq!(super::detect_legacy_display_name(&apk_path, LegacyFormat::Zip), "APK");
    {
        let f = File::create(&apk_path).unwrap();
        let mut zw = ::zip::ZipWriter::new(f);
        let opts = ::zip::write::SimpleFileOptions::default();
        zw.start_file("META-INF/MANIFEST.MF", opts).unwrap();
        zw.write_all(b"Manifest-Version: 1.0\nCreated-By: MizarTest\n").unwrap();
        zw.start_file("res/values/strings.xml", opts).unwrap();
        zw.write_all(b"<resources><string name=\"app\">Mizar</string></resources>").unwrap();
        zw.finish().unwrap();
    }
    let apk_entries = list_legacy(&apk_path, None).unwrap();
    assert_eq!(apk_entries.len(), 2);
    let manifest_bytes = read_legacy_file(&apk_path, "META-INF/MANIFEST.MF", None).unwrap();
    assert!(String::from_utf8_lossy(&manifest_bytes).contains("MizarTest"));

    // 2. TAR.XZ
    let txz_path = dir.path().join("bundle.tar.xz");
    assert_eq!(detect_legacy_format(&txz_path), Some(LegacyFormat::TarXz));
    {
        let f = File::create(&txz_path).unwrap();
        let enc = liblzma::write::XzEncoder::new(f, 1);
        let mut tb = ::tar::Builder::new(enc);
        let data = b"hello tar xz world";
        let mut hdr = ::tar::Header::new_gnu();
        hdr.set_size(data.len() as u64);
        hdr.set_mode(0o644);
        hdr.set_cksum();
        tb.append_data(&mut hdr, "notes/hello.txt", &data[..]).unwrap();
        let enc = tb.into_inner().unwrap();
        enc.finish().unwrap();
    }
    let txz_entries = list_legacy(&txz_path, None).unwrap();
    assert_eq!(txz_entries.len(), 1);
    assert_eq!(txz_entries[0].path, "notes/hello.txt");
    assert!(txz_entries[0].extra_info.as_deref().unwrap_or("").contains("XZ"));
    assert_eq!(
        read_legacy_file(&txz_path, "notes/hello.txt", None).unwrap(),
        b"hello tar xz world"
    );
    let out_xz = dir.path().join("out_xz");
    extract_legacy_with_progress(&txz_path, &out_xz, &ExtractOptions::default(), None, None).unwrap();
    assert_eq!(fs::read(out_xz.join("notes/hello.txt")).unwrap(), b"hello tar xz world");

    // 3. TAR.ZST
    let tzst_path = dir.path().join("bundle.tar.zst");
    assert_eq!(detect_legacy_format(&tzst_path), Some(LegacyFormat::TarZst));
    {
        let f = File::create(&tzst_path).unwrap();
        let enc = zstd::stream::write::Encoder::new(f, 1).unwrap();
        let mut tb = ::tar::Builder::new(enc);
        let data = b"hello tar zst world";
        let mut hdr = ::tar::Header::new_gnu();
        hdr.set_size(data.len() as u64);
        hdr.set_mode(0o644);
        hdr.set_cksum();
        tb.append_data(&mut hdr, "src/lib.rs", &data[..]).unwrap();
        let enc = tb.into_inner().unwrap();
        enc.finish().unwrap();
    }
    let tzst_entries = list_legacy(&tzst_path, None).unwrap();
    assert_eq!(tzst_entries.len(), 1);
    assert!(tzst_entries[0].extra_info.as_deref().unwrap_or("").contains("Zstd"));
    assert_eq!(
        read_legacy_file(&tzst_path, "src/lib.rs", None).unwrap(),
        b"hello tar zst world"
    );
}

#[test]
fn write_zip_preserves_source_file_mtime() {
    let dir = tempdir().unwrap();
    let src_file = dir.path().join("recent.txt");
    fs::write(&src_file, "timestamp check").unwrap();

    let zip_path = dir.path().join("timed.zip");
    pack_legacy_with_password_and_progress(
        &[src_file],
        &zip_path,
        LegacyFormat::Zip,
        Some("pw123"),
        None,
    )
    .unwrap();

    let entries = list_legacy(&zip_path, Some("pw123")).unwrap();
    assert_eq!(entries.len(), 1);
    let mtime_str = entries[0].mtime_local.as_deref().unwrap_or("");
    assert!(
        !mtime_str.starts_with("1980-01-01"),
        "expected real file modification time, got default {mtime_str:?}"
    );
    assert!(entries[0].mtime > 1_577_836_800, "expected modern timestamp, got {}", entries[0].mtime);
}

#[test]
fn zipcrypto_header_matches_windows_explorer_pkware_spec() {
    let dir = tempdir().unwrap();
    let src_dir = dir.path().join("微机原理");
    fs::create_dir_all(&src_dir).unwrap();
    let payload = "<html><body>第七章 中断系统</body></html>\n".repeat(32);
    let expected_crc = crc32fast::hash(payload.as_bytes());
    fs::write(src_dir.join("第七章.html"), &payload).unwrap();

    let zip_path = dir.path().join("微机原理.zip");
    pack_legacy_with_options_and_progress(
        &[src_dir],
        &zip_path,
        LegacyFormat::Zip,
        Some("123456"),
        ZipEncryptionMode::ZipCrypto,
        None,
    )
    .unwrap();

    // Verify exact PKWARE Local File Header bytes expected by Windows Explorer (zipfldr.dll)
    let raw = fs::read(&zip_path).unwrap();
    assert_eq!(&raw[0..4], b"PK\x03\x04");
    let ver_needed = u16::from_le_bytes([raw[4], raw[5]]);
    let flags = u16::from_le_bytes([raw[6], raw[7]]);
    let method = u16::from_le_bytes([raw[8], raw[9]]);
    let mod_date = u16::from_le_bytes([raw[12], raw[13]]);
    let hdr_crc = u32::from_le_bytes([raw[14], raw[15], raw[16], raw[17]]);
    let dos_year = (mod_date >> 9) + 1980;

    assert!(ver_needed <= 20, "Windows Explorer requires version_needed <= 20, got {ver_needed}");
    assert_ne!(flags & 0x0001, 0, "encrypted flag bit 0 must be set");
    assert_eq!(flags & 0x0008, 0, "data descriptor bit 3 should be 0 for standard CRC check");
    assert_ne!(flags & 0x0800, 0, "UTF-8 flag bit 11 must be set for CJK filename");
    assert_eq!(method, 8, "method must be Deflate (8), NOT AES (99)");
    assert!(dos_year >= 2020, "DOS year must reflect real file mtime, got {dos_year}");
    assert_eq!(hdr_crc, expected_crc, "plaintext CRC-32 must be stored for ZipCrypto");

    // Verify full roundtrip read with correct password
    let out_bytes = read_legacy_file(&zip_path, "第七章.html", Some("123456")).unwrap();
    assert_eq!(out_bytes, payload.as_bytes());

    // Verify CSPRNG 11-byte encryption header is randomized across runs (NOT zip-2.6.1's [0u8; 11]!)
    let zip_path2 = dir.path().join("微机原理2.zip");
    pack_legacy_with_options_and_progress(
        &[dir.path().join("微机原理")],
        &zip_path2,
        LegacyFormat::Zip,
        Some("123456"),
        ZipEncryptionMode::ZipCrypto,
        None,
    )
    .unwrap();
    let raw2 = fs::read(&zip_path2).unwrap();
    let name_len = u16::from_le_bytes([raw[26], raw[27]]) as usize;
    let extra_len = u16::from_le_bytes([raw[28], raw[29]]) as usize;
    let data_off = 30 + name_len + extra_len;
    assert_ne!(
        &raw[data_off..data_off + 11],
        &raw2[data_off..data_off + 11],
        "ZipCrypto 11-byte encryption header must be randomized per archive"
    );
}

#[test]
fn encrypted_7z_always_encrypts_headers_and_handles_zero_byte_files() {
    let dir = tempdir().unwrap();

    // 1. Tiny 1-file encrypted 7z: filenames must NEVER leak in plaintext (even when tiny!)
    let src_tiny = dir.path().join("tiny");
    fs::create_dir_all(&src_tiny).unwrap();
    fs::write(src_tiny.join("SecretBlueprint.txt"), b"top secret").unwrap();
    let tiny_7z = dir.path().join("tiny_enc.7z");
    pack_legacy_with_password_and_progress(
        &[src_tiny],
        &tiny_7z,
        LegacyFormat::SevenZ,
        Some("UltraSecret#1"),
        None,
    )
    .unwrap();
    let raw_bytes = fs::read(&tiny_7z).unwrap();
    let utf16_marker: Vec<u8> = "SecretBlueprint"
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    assert!(
        !raw_bytes.windows(utf16_marker.len()).any(|w| w == utf16_marker.as_slice()),
        "encrypted 7z must NEVER store filenames in plaintext header"
    );
    assert!(list_legacy(&tiny_7z, None).is_err());
    assert!(list_legacy(&tiny_7z, Some("wrong")).is_err());
    let listed = list_legacy(&tiny_7z, Some("UltraSecret#1")).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].path, "SecretBlueprint.txt");
    assert!(listed[0].is_encrypted);
    assert_eq!(
        read_legacy_file(&tiny_7z, "SecretBlueprint.txt", Some("UltraSecret#1")).unwrap(),
        b"top secret"
    );

    // 2. 0-byte-only encrypted 7z must still reject wrong password (header is encrypted!)
    let src_zero = dir.path().join("zero_only");
    fs::create_dir_all(&src_zero).unwrap();
    fs::write(src_zero.join("EmptySecret.dat"), b"").unwrap();
    let zero_7z = dir.path().join("zero_enc.7z");
    pack_legacy_with_password_and_progress(
        &[src_zero],
        &zero_7z,
        LegacyFormat::SevenZ,
        Some("ZeroPw!"),
        None,
    )
    .unwrap();
    assert!(list_legacy(&zero_7z, None).is_err());
    assert!(list_legacy(&zero_7z, Some("wrong")).is_err());
    let zero_listed = list_legacy(&zero_7z, Some("ZeroPw!")).unwrap();
    assert_eq!(zero_listed.len(), 1);
    assert_eq!(zero_listed[0].path, "EmptySecret.dat");
}

#[test]
fn tar_leading_dotslash_and_7z_header_oom_preflight_work() {
    let dir = tempdir().unwrap();

    // 1. Standard GNU/BSD tar with leading `./` segments
    let tar_path = dir.path().join("dotslash.tar.gz");
    {
        let gz = GzEncoder::new(File::create(&tar_path).unwrap(), GzCompression::fast());
        let mut tb = tar::Builder::new(gz);
        let data = b"hello from ./ tarball";
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(data.len() as u64);
        hdr.set_mode(0o644);
        hdr.set_cksum();
        tb.append_data(&mut hdr, "./docs/readme.txt", data.as_slice()).unwrap();
        let gz = tb.into_inner().unwrap();
        gz.finish().unwrap();
    }
    let listed = list_legacy(&tar_path, None).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].path, "docs/readme.txt");
    let out_dir = dir.path().join("dotslash_out");
    extract_legacy_with_progress(&tar_path, &out_dir, &ExtractOptions::default(), None, None)
        .unwrap();
    assert_eq!(fs::read(out_dir.join("docs/readme.txt")).unwrap(), b"hello from ./ tarball");

    // 2. Crafted 32-byte 7z declaring 16 GiB next_header_size must be rejected preflight (no OOM)
    let evil_7z = dir.path().join("evil_hdr.7z");
    let mut hdr = [0u8; 32];
    hdr[0..6].copy_from_slice(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]);
    hdr[6] = 0;
    hdr[7] = 4;
    hdr[12..20].copy_from_slice(&0u64.to_le_bytes());
    hdr[20..28].copy_from_slice(&(16u64 * 1024 * 1024 * 1024).to_le_bytes());
    hdr[28..32].copy_from_slice(&0u32.to_le_bytes());
    let crc = crc32fast::hash(&hdr[12..32]);
    hdr[8..12].copy_from_slice(&crc.to_le_bytes());
    fs::write(&evil_7z, hdr).unwrap();
    let err = list_legacy(&evil_7z, None).unwrap_err();
    assert!(matches!(err, MizarError::ZipBombDetected(_)), "expected ZipBombDetected, got {err:?}");
}
