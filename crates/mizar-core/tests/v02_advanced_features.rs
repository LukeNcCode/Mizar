use std::fs;

use mizar_core::{
    add_multi_scope_key, add_multi_scope_key_by_domains, change_archive_password_with_progress,
    list_multi_scope_keys,
    merge_archive_volumes_with_progress, pack_paths, reset_multi_scope_key_password,
    revoke_multi_scope_key, search_multiple_archives, split_archive_volumes_with_progress,
    MizarArchive, MultiSearchOptions, PackOptions, ScopeKeySpec, SearchOptions,
};
use mizar_format::{EncryptionMode, Tier};
use zeroize::Zeroizing;

fn pseudo_random(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed ^ 0xA076_1D64_78BD_642F;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.extend_from_slice(&x.to_le_bytes());
    }
    out.truncate(len);
    out
}

#[test]
fn split_volumes_zero_merge_browse_search_extract_and_merge() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    fs::create_dir_all(src.join("docs")).unwrap();
    fs::write(src.join("blob.bin"), pseudo_random(42, 320 * 1024)).unwrap();
    fs::write(
        src.join("docs").join("notes.txt"),
        "分卷直读测试文档\n关键锚点：SPLIT_VOLUME_DIRECT_SEARCH_OK\n",
    )
    .unwrap();

    let arc_path = tmp.path().join("bundle.mzb");
    let opts = PackOptions {
        tier: Tier::Balanced,
        encryption: EncryptionMode::FullStealth,
        password: Some(Zeroizing::new("SplitPass#1".to_string())),
        build_index: true,
        ..Default::default()
    };
    pack_paths(&[src], &arc_path, &opts).unwrap();
    let orig_bytes = fs::read(&arc_path).unwrap();

    // Split into 64 KiB parts (produces >= 5 parts named bundle.part001.mzb .. bundle.part00N.mzb)
    let st = split_archive_volumes_with_progress(&arc_path, 64 * 1024, true, None).unwrap();
    assert!(st.part_paths.len() >= 5);
    assert!(!arc_path.exists(), "original should be removed when remove_source=true");
    assert!(
        st.part_paths[0]
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap()
            .ends_with(".part001.mzb"),
        "expected .part001.mzb naming so every volume inherits Mizar icon, got {:?}",
        st.part_paths[0]
    );

    // Open directly from ANY part (e.g. .part002.mzb) WITHOUT merging!
    let arc = MizarArchive::open(&st.part_paths[1], Some("SplitPass#1")).unwrap();
    assert_eq!(arc.volume_count(), st.part_paths.len());
    assert_eq!(arc.files().len(), 2);

    let rep = arc
        .search("SPLIT_VOLUME_DIRECT_SEARCH_OK", &SearchOptions::default())
        .unwrap();
    assert_eq!(rep.hits.len(), 1);
    assert_eq!(rep.hits[0].path, "docs/notes.txt");

    let verify_rep = arc.verify().unwrap();
    assert_eq!(verify_rep.files_checked, 2);
    drop(arc);

    // Merge back from an arbitrary part (e.g. .part003.mzb) and verify byte-exact equality!
    let merged_path = tmp.path().join("merged.mzb");
    let mst = merge_archive_volumes_with_progress(&st.part_paths[2], Some(&merged_path), None).unwrap();
    assert_eq!(mst.parts_merged, st.part_paths.len());
    assert_eq!(fs::read(&merged_path).unwrap(), orig_bytes);

    // Also verify backward compatibility with legacy .mzb.001/.002 trailing-digit volumes!
    let legacy_dir = tmp.path().join("legacy_vols");
    fs::create_dir_all(&legacy_dir).unwrap();
    for (i, src_part) in st.part_paths.iter().enumerate() {
        let dst = legacy_dir.join(format!("old.mzb.{:03}", i + 1));
        fs::copy(src_part, &dst).unwrap();
    }
    let leg_arc = MizarArchive::open(&legacy_dir.join("old.mzb.001"), Some("SplitPass#1")).unwrap();
    assert_eq!(leg_arc.volume_count(), st.part_paths.len());
    assert_eq!(leg_arc.files().len(), 2);
}

#[test]
fn instant_rekey_single_key_and_multi_scope_keyring_management() {
    let tmp = tempfile::tempdir().unwrap();

    // 1. Single-key FullStealth zero-recompression password change
    let src1 = tmp.path().join("single");
    fs::create_dir_all(&src1).unwrap();
    fs::write(src1.join("secret.txt"), "SINGLE_KEY_REKEY_TOKEN\n").unwrap();
    let single_arc = tmp.path().join("single.mzb");
    pack_paths(
        &[src1],
        &single_arc,
        &PackOptions {
            tier: Tier::Balanced,
            encryption: EncryptionMode::FullStealth,
            password: Some(Zeroizing::new("OldSingle#1".to_string())),
            build_index: true,
            ..Default::default()
        },
    )
    .unwrap();

    let rs1 =
        change_archive_password_with_progress(&single_arc, "OldSingle#1", "NewSingle#2", None)
            .unwrap();
    assert_eq!(rs1.encryption, EncryptionMode::FullStealth);
    assert!(MizarArchive::open(&single_arc, Some("OldSingle#1")).is_err());
    let reopened = MizarArchive::open(&single_arc, Some("NewSingle#2")).unwrap();
    assert_eq!(
        reopened
            .search("SINGLE_KEY_REKEY_TOKEN", &SearchOptions::default())
            .unwrap()
            .hits
            .len(),
        1
    );
    assert!(reopened.verify().is_ok());

    // 2. MultiScope in-place KeyRing management (list, change master, add, reset, revoke)
    let src2 = tmp.path().join("corp");
    fs::create_dir_all(src2.join("finance")).unwrap();
    fs::create_dir_all(src2.join("dev")).unwrap();
    fs::create_dir_all(src2.join("public")).unwrap();
    fs::create_dir_all(src2.join("board")).unwrap();
    fs::write(src2.join("finance").join("q4.txt"), "FIN_DATA").unwrap();
    fs::write(src2.join("dev").join("code.txt"), "DEV_DATA").unwrap();
    fs::write(src2.join("public").join("info.txt"), "PUB_DATA").unwrap();
    fs::write(src2.join("board").join("memo.txt"), "BOARD_DATA").unwrap();

    let multi_arc = tmp.path().join("multi.mzb");
    pack_paths(
        &[src2],
        &multi_arc,
        &PackOptions {
            tier: Tier::Balanced,
            encryption: EncryptionMode::MultiScope,
            password: Some(Zeroizing::new("MasterOld#1".to_string())),
            scope_keys: vec![
                ScopeKeySpec {
                    label: "财务部".to_string(),
                    password: Zeroizing::new("FinOld#1".to_string()),
                    scopes: vec!["finance".to_string(), "public".to_string()],
                },
                ScopeKeySpec {
                    label: "研发部".to_string(),
                    password: Zeroizing::new("DevOld#1".to_string()),
                    scopes: vec!["dev".to_string(), "public".to_string()],
                },
            ],
            build_index: true,
            ..Default::default()
        },
    )
    .unwrap();

    // List slots as Master
    let overview = list_multi_scope_keys(&multi_arc, "MasterOld#1").unwrap();
    assert_eq!(overview.slots.len(), 3);
    assert_eq!(overview.slots[1].label, "财务部");
    assert_eq!(overview.slots[2].label, "研发部");

    // Rotate Master password in place
    let rm = change_archive_password_with_progress(&multi_arc, "MasterOld#1", "MasterNew#2", None)
        .unwrap();
    assert!(rm.zero_data_rewrite);
    assert!(MizarArchive::open(&multi_arc, Some("MasterOld#1")).is_err());
    assert_eq!(
        MizarArchive::open(&multi_arc, Some("MasterNew#2"))
            .unwrap()
            .files()
            .len(),
        4
    );

    // Add a new Auditor key aligned with finance + public compartments
    let ra = add_multi_scope_key(
        &multi_arc,
        "MasterNew#2",
        ScopeKeySpec {
            label: "审计组".to_string(),
            password: Zeroizing::new("Audit#2026".to_string()),
            scopes: vec!["finance".to_string(), "public".to_string()],
        },
    )
    .unwrap();
    assert!(ra.zero_data_rewrite);
    assert_eq!(ra.slot_count, 4);
    let audit_arc = MizarArchive::open(&multi_arc, Some("Audit#2026")).unwrap();
    assert_eq!(audit_arc.access_scope().unwrap().label, "审计组");
    assert_eq!(audit_arc.files().len(), 2);
    drop(audit_arc);

    // Admin reset Dev's forgotten password
    let rr = reset_multi_scope_key_password(&multi_arc, "MasterNew#2", 2, "DevReset#9").unwrap();
    assert!(rr.zero_data_rewrite);
    assert!(MizarArchive::open(&multi_arc, Some("DevOld#1")).is_err());
    let dev_arc = MizarArchive::open(&multi_arc, Some("DevReset#9")).unwrap();
    assert_eq!(dev_arc.access_scope().unwrap().label, "研发部");
    assert_eq!(dev_arc.files().len(), 2);
    drop(dev_arc);

    // Revoke Finance slot (#1)
    let rv = revoke_multi_scope_key(&multi_arc, "MasterNew#2", 1).unwrap();
    assert!(rv.zero_data_rewrite);
    assert_eq!(rv.slot_count, 3);
    assert!(MizarArchive::open(&multi_arc, Some("FinOld#1")).is_err());
    // Auditor, Dev, and Master remain 100% functional!
    assert_eq!(
        MizarArchive::open(&multi_arc, Some("Audit#2026"))
            .unwrap()
            .files()
            .len(),
        2
    );
    assert_eq!(
        MizarArchive::open(&multi_arc, Some("DevReset#9"))
            .unwrap()
            .files()
            .len(),
        2
    );
    assert_eq!(
        MizarArchive::open(&multi_arc, Some("MasterNew#2"))
            .unwrap()
            .files()
            .len(),
        4
    );

    // Add a new key by selecting compartment domain_ids directly from list_multi_scope_keys
    let ov2 = list_multi_scope_keys(&multi_arc, "MasterNew#2").unwrap();
    let board_dom = ov2
        .compartments
        .iter()
        .find(|c| c.display_scopes.iter().any(|s| s.starts_with("board")))
        .expect("board compartment should have unambiguous display_scopes")
        .domain_id;
    let rdom = add_multi_scope_key_by_domains(
        &multi_arc,
        "MasterNew#2",
        "董事会".to_string(),
        Zeroizing::new("Board#2026".to_string()),
        &[board_dom],
    )
    .unwrap();
    assert!(rdom.zero_data_rewrite);
    let board_arc = MizarArchive::open(&multi_arc, Some("Board#2026")).unwrap();
    assert_eq!(board_arc.access_scope().unwrap().label, "董事会");
    assert_eq!(board_arc.files().len(), 1);
    assert!(board_arc.files()[0].path.starts_with("board/"));
}

#[test]
fn cross_archive_parallel_multi_search_including_split_volumes_and_locked_skip() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("vaults");
    fs::create_dir_all(&repo).unwrap();

    // Archive 1: plain .mzb
    let s1 = tmp.path().join("s1");
    fs::create_dir_all(&s1).unwrap();
    fs::write(s1.join("a.txt"), "项目总结\n发现目标：GLOBAL_MULTI_NEEDLE_777\n").unwrap();
    pack_paths(&[s1], &repo.join("2024.mzb"), &PackOptions::default()).unwrap();

    // Archive 2: split volume .mzb.001..00N
    let s2 = tmp.path().join("s2");
    fs::create_dir_all(&s2).unwrap();
    fs::write(s2.join("pad.bin"), pseudo_random(7, 160 * 1024)).unwrap();
    fs::write(s2.join("b.txt"), "第二份归档命中 GLOBAL_MULTI_NEEDLE_777 结尾\n").unwrap();
    let p2 = repo.join("2025_split.mzb");
    pack_paths(&[s2], &p2, &PackOptions::default()).unwrap();
    split_archive_volumes_with_progress(&p2, 64 * 1024, true, None).unwrap();

    // Archive 3: stealth-encrypted .mzb
    let s3 = tmp.path().join("s3");
    fs::create_dir_all(&s3).unwrap();
    fs::write(s3.join("c.txt"), "加密归档命中 GLOBAL_MULTI_NEEDLE_777\n").unwrap();
    pack_paths(
        &[s3],
        &repo.join("2026_secret.mzb"),
        &PackOptions {
            encryption: EncryptionMode::FullStealth,
            password: Some(Zeroizing::new("VaultKey#3".to_string())),
            build_index: true,
            ..Default::default()
        },
    )
    .unwrap();

    // Search without password: finds 2 hits across plain + split, cleanly skips 1 locked vault
    let rep1 = search_multiple_archives(
        &[repo.clone()],
        "GLOBAL_MULTI_NEEDLE_777",
        &MultiSearchOptions::default(),
    )
    .unwrap();
    assert_eq!(rep1.archives_discovered, 3);
    assert_eq!(rep1.archives_searched, 2);
    assert_eq!(rep1.archives_matched, 2);
    assert_eq!(rep1.archives_skipped_locked, 1);
    assert_eq!(rep1.hits.len(), 2);

    // Search with password: hits all 3 archives!
    let rep2 = search_multiple_archives(
        &[repo],
        "GLOBAL_MULTI_NEEDLE_777",
        &MultiSearchOptions {
            passwords: vec![Zeroizing::new("VaultKey#3".to_string())],
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(rep2.archives_matched, 3);
    assert_eq!(rep2.archives_skipped_locked, 0);
    assert_eq!(rep2.hits.len(), 3);
}

#[cfg(all(windows, feature = "mount"))]
#[test]
fn windows_native_virtual_drive_mount_read_and_unmount() {
    use std::sync::Arc;
    use mizar_core::mount_archive_drive;

    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("mount_src");
    fs::create_dir_all(src.join("finance")).unwrap();
    fs::create_dir_all(src.join("dev")).unwrap();
    fs::create_dir_all(src.join("public")).unwrap();

    let big_bin = pseudo_random(2026, 256 * 1024 + 137);
    let report_txt = "财务机密报告：Mizar 虚拟盘按需解密测试 100% 正常！\n";
    fs::write(src.join("finance").join("report.txt"), report_txt).unwrap();
    fs::write(src.join("public").join("payload.bin"), &big_bin).unwrap();
    fs::write(src.join("dev").join("secret.txt"), "SHOULD_NOT_EXIST_ON_DRIVE").unwrap();

    let arc_path = tmp.path().join("mount_test.mzb");
    pack_paths(
        &[src],
        &arc_path,
        &PackOptions {
            tier: Tier::Balanced,
            encryption: EncryptionMode::MultiScope,
            password: Some(Zeroizing::new("MntMaster#1".to_string())),
            scope_keys: vec![ScopeKeySpec {
                label: "财务部".to_string(),
                password: Zeroizing::new("MntFin#1".to_string()),
                scopes: vec!["finance".to_string(), "public".to_string()],
            }],
            build_index: true,
            ..Default::default()
        },
    )
    .unwrap();

    let arc = Arc::new(MizarArchive::open(&arc_path, Some("MntFin#1")).unwrap());
    let mut mounted = match mount_archive_drive(arc, "mount_test.mzb", None) {
        Ok(m) => m,
        Err(e) if std::env::var_os("CI").is_some() => {
            eprintln!("Skipping live cldflt mount assertion on headless CI Windows Server runner: {e}");
            return;
        }
        Err(e) => panic!("mount_archive_drive failed on Windows desktop: {e}"),
    };
    let drive_root = mounted.info().drive_root.clone();
    let mount_dir = mounted.info().mount_dir.clone();

    // 1. Read decrypted files straight through normal Windows drive path (e.g. M:\finance\report.txt)!
    let read_txt = fs::read_to_string(format!("{drive_root}finance\\report.txt")).unwrap();
    assert_eq!(read_txt, report_txt);

    let read_bin = fs::read(format!("{drive_root}public\\payload.bin")).unwrap();
    assert_eq!(read_bin, big_bin);

    // 2. Unauthorized compartment must NOT exist on the virtual drive!
    assert!(!std::path::Path::new(&format!("{drive_root}dev")).exists());

    // 3. Read-only protection: file is marked read-only and overwriting it must fail with PermissionDenied!
    let meta = fs::metadata(format!("{drive_root}finance\\report.txt")).unwrap();
    assert!(meta.permissions().readonly(), "mounted virtual file must be read-only");
    assert!(
        fs::write(format!("{drive_root}finance\\report.txt"), b"tamper").is_err(),
        "overwriting read-only virtual drive file must fail"
    );

    // 4. Clean unmount removes drive letter and sync root folder completely!
    mounted.unmount().unwrap();
    assert!(!mount_dir.exists(), "mount dir should be removed on unmount");
}
