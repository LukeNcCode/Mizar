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
    is_legacy_archive_encrypted, list_legacy, pack_legacy_with_password_and_progress,
    pack_legacy_with_progress, read_legacy_file, LegacyFormat,
};
use crate::{ExtractOptions, MizarArchive, MizarError, PackOptions};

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

    // 1. Pack AES-256 encrypted ZIP
    let zip_path = dir.path().join("secret.zip");
    pack_legacy_with_password_and_progress(
        &[src_dir.clone()],
        &zip_path,
        LegacyFormat::Zip,
        Some(pw),
        None,
    )
    .unwrap();
    assert!(is_legacy_archive_encrypted(&zip_path));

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
