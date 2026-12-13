use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;

use base64::Engine as _;
use mizar_core::{
    pack_paths, MizarArchive, PackOptions, RemoteAuth, RemoteOptions, ScopeKeySpec, SearchOptions,
};
use mizar_format::{EncryptionMode, Tier};
use zeroize::Zeroizing;

struct MockServerConfig {
    data: Vec<u8>,
    etag: RwLock<String>,
    expected_auth: Option<String>,
    forbid_auth: bool,
    redirect_to: Option<String>,
    support_range: bool,
    auth_leak_detected: AtomicBool,
    range_requests: AtomicUsize,
}

fn spawn_mock_http_server(cfg: Arc<MockServerConfig>) -> (String, Arc<AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local_addr");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = stop.clone();

    thread::spawn(move || {
        let _ = listener.set_nonblocking(true);
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let cfg = cfg.clone();
                    thread::spawn(move || {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                        loop {
                            let mut reader = BufReader::new(match stream.try_clone() {
                                Ok(s) => s,
                                Err(_) => return,
                            });
                            let mut req_line = String::new();
                            match reader.read_line(&mut req_line) {
                                Ok(0) | Err(_) => return,
                                Ok(_) => {}
                            }
                            let mut headers = HashMap::new();
                            loop {
                                let mut line = String::new();
                                match reader.read_line(&mut line) {
                                    Ok(0) | Err(_) => break,
                                    Ok(_) => {
                                        let t = line.trim();
                                        if t.is_empty() {
                                            break;
                                        }
                                        if let Some((k, v)) = t.split_once(':') {
                                            headers.insert(
                                                k.trim().to_ascii_lowercase(),
                                                v.trim().to_string(),
                                            );
                                        }
                                    }
                                }
                            }

                            if cfg.forbid_auth && headers.contains_key("authorization") {
                                cfg.auth_leak_detected.store(true, Ordering::SeqCst);
                                let _ = stream.write_all(
                                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                );
                                return;
                            }

                            if let Some(ref expected) = cfg.expected_auth {
                                if headers.get("authorization").map(|s| s.as_str())
                                    != Some(expected.as_str())
                                {
                                    let _ = stream.write_all(
                                        b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"Mizar\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                    );
                                    return;
                                }
                            }

                            if let Some(ref loc) = cfg.redirect_to {
                                let resp = format!(
                                    "HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                );
                                let _ = stream.write_all(resp.as_bytes());
                                return;
                            }

                            if !cfg.support_range {
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    cfg.data.len()
                                );
                                let _ = stream.write_all(resp.as_bytes());
                                let _ = stream.write_all(&cfg.data);
                                return;
                            }

                            let Some(range_val) = headers.get("range") else {
                                let _ = stream.write_all(
                                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                );
                                return;
                            };
                            let Some(spec) = range_val.strip_prefix("bytes=") else {
                                return;
                            };
                            let Some((s_str, e_str)) = spec.split_once('-') else {
                                return;
                            };
                            let start: usize = match s_str.parse() {
                                Ok(v) => v,
                                Err(_) => return,
                            };
                            let total = cfg.data.len();
                            if start >= total {
                                let resp = format!(
                                    "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{total}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                );
                                let _ = stream.write_all(resp.as_bytes());
                                return;
                            }
                            let end = e_str
                                .parse::<usize>()
                                .unwrap_or(total - 1)
                                .min(total - 1);
                            let slice = &cfg.data[start..=end];
                            cfg.range_requests.fetch_add(1, Ordering::Relaxed);
                            let etag = cfg.etag.read().unwrap().clone();
                            let resp_head = format!(
                                "HTTP/1.1 206 Partial Content\r\nAccept-Ranges: bytes\r\nETag: {etag}\r\nContent-Range: bytes {start}-{end}/{total}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                                slice.len()
                            );
                            if stream.write_all(resp_head.as_bytes()).is_err()
                                || stream.write_all(slice).is_err()
                            {
                                return;
                            }
                        }
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    (format!("http://127.0.0.1:{}/archive.mzb", addr.port()), stop)
}

fn pseudo_random_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed ^ 0x9E37_79B9_7F4A_7C15;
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
fn http_range_zero_full_download_ls_search_and_single_extract() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    std::fs::create_dir_all(src.join("media")).unwrap();
    std::fs::create_dir_all(src.join("docs")).unwrap();

    // 8 x 512 KiB = 4 MiB of incompressible binary payloads (skips compression -> stays ~4 MiB)
    for i in 0..8u64 {
        std::fs::write(
            src.join("media").join(format!("video_{i}.mp4")),
            pseudo_random_bytes(100 + i, 512 * 1024),
        )
        .unwrap();
    }
    let report_body = "2026 年度系统架构备忘录\n关键线索：MIZAR_REMOTE_NEEDLE_2026 位于第二行\n结尾段落\n";
    std::fs::write(src.join("docs").join("report.txt"), report_body).unwrap();
    for i in 0..4 {
        std::fs::write(
            src.join("docs").join(format!("log_{i}.txt")),
            format!("ordinary log line {i}\n").repeat(200),
        )
        .unwrap();
    }

    let archive_path = tmp.path().join("big_remote.mzb");
    let opts = PackOptions {
        tier: Tier::Balanced,
        encryption: EncryptionMode::FullStealth,
        password: Some(Zeroizing::new("RemoteVault#2026".to_string())),
        build_index: true,
        ..Default::default()
    };
    pack_paths(&[src], &archive_path, &opts).unwrap();
    let raw_archive = std::fs::read(&archive_path).unwrap();
    let archive_len = raw_archive.len() as u64;
    assert!(archive_len > 3_500_000, "archive should be > 3.5 MiB");

    let cfg = Arc::new(MockServerConfig {
        data: raw_archive,
        etag: RwLock::new("\"etag-v1\"".to_string()),
        expected_auth: None,
        forbid_auth: false,
        redirect_to: None,
        support_range: true,
        auth_leak_detected: AtomicBool::new(false),
        range_requests: AtomicUsize::new(0),
    });
    let (url, stop) = spawn_mock_http_server(cfg.clone());

    let remote_opts = RemoteOptions {
        tail_prefetch_bytes: 128 * 1024,
        ..Default::default()
    };

    // 1. Open remote stealth-encrypted archive
    let arc = MizarArchive::open_url(&url, Some("RemoteVault#2026"), &remote_opts).unwrap();
    assert_eq!(arc.files().len(), 13);
    let st_open = arc.remote_stats().expect("must have remote stats");
    assert_eq!(st_open.total_size, archive_len);
    assert!(
        st_open.bytes_downloaded < archive_len / 10,
        "opening should download <10% of archive, got {} / {}",
        st_open.bytes_downloaded,
        archive_len
    );

    // 2. Zero-extract remote full-text search (should NEVER download the 4 MiB video chunks!)
    let rep = arc
        .search("MIZAR_REMOTE_NEEDLE_2026", &SearchOptions::default())
        .unwrap();
    assert_eq!(rep.hits.len(), 1);
    assert_eq!(rep.hits[0].path, "docs/report.txt");
    assert_eq!(rep.hits[0].line_number, 2);

    let st_search = arc.remote_stats().unwrap();
    assert!(
        st_search.bytes_downloaded < archive_len / 6,
        "search must skip unrelated binary chunks, got {} / {}",
        st_search.bytes_downloaded,
        archive_len
    );

    // 3. Single-file read & verify second read hits RAM cache with 0 extra network bytes!
    let content = arc.read_file("docs/report.txt").unwrap();
    assert_eq!(String::from_utf8(content).unwrap(), report_body);
    let st_after_first_read = arc.remote_stats().unwrap();

    let content2 = arc.read_file("docs/report.txt").unwrap();
    assert_eq!(String::from_utf8(content2).unwrap(), report_body);
    let st_after_second_read = arc.remote_stats().unwrap();
    assert_eq!(
        st_after_first_read.bytes_downloaded, st_after_second_read.bytes_downloaded,
        "second read must be served strictly from RAM cache"
    );
    assert!(st_after_second_read.cache_hits > st_after_first_read.cache_hits);

    stop.store(true, Ordering::Relaxed);
}

#[test]
fn http_range_multi_scope_with_basic_auth_and_redirect_credential_isolation() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("corp");
    std::fs::create_dir_all(src.join("finance")).unwrap();
    std::fs::create_dir_all(src.join("dev")).unwrap();
    std::fs::create_dir_all(src.join("public")).unwrap();

    // Put 2 MiB binary blob in dev/ so we prove finance key never downloads dev's bytes!
    std::fs::write(
        src.join("dev").join("kernel_dump.bin"),
        pseudo_random_bytes(999, 2 * 1024 * 1024),
    )
    .unwrap();
    std::fs::write(src.join("dev").join("secret.txt"), "DEV_ONLY_TOP_SECRET").unwrap();
    std::fs::write(src.join("finance").join("q4.txt"), "FIN_Q4_REVENUE_9999").unwrap();
    std::fs::write(src.join("public").join("readme.txt"), "PUBLIC_SHARED_INFO").unwrap();

    let archive_path = tmp.path().join("corp_multi.mzb");
    let opts = PackOptions {
        tier: Tier::Balanced,
        encryption: EncryptionMode::MultiScope,
        password: Some(Zeroizing::new("MasterKey#1".to_string())),
        scope_keys: vec![
            ScopeKeySpec {
                label: "财务部".to_string(),
                password: Zeroizing::new("FinKey#1".to_string()),
                scopes: vec!["finance".to_string(), "public".to_string()],
            },
            ScopeKeySpec {
                label: "研发部".to_string(),
                password: Zeroizing::new("DevKey#1".to_string()),
                scopes: vec!["dev".to_string(), "public".to_string()],
            },
        ],
        build_index: true,
        ..Default::default()
    };
    pack_paths(&[src], &archive_path, &opts).unwrap();
    let raw_archive = std::fs::read(&archive_path).unwrap();
    let archive_len = raw_archive.len() as u64;

    // Server B: CDN target on different port — strictly forbids receiving Authorization header!
    let cdn_cfg = Arc::new(MockServerConfig {
        data: raw_archive,
        etag: RwLock::new("\"cdn-etag-1\"".to_string()),
        expected_auth: None,
        forbid_auth: true,
        redirect_to: None,
        support_range: true,
        auth_leak_detected: AtomicBool::new(false),
        range_requests: AtomicUsize::new(0),
    });
    let (cdn_url, stop_cdn) = spawn_mock_http_server(cdn_cfg.clone());

    // Server A: Auth gateway requiring Basic Auth then issuing 302 -> Server B (different port = different origin)
    let expected_basic = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("nas_user:nas_pass_2026")
    );
    let gw_cfg = Arc::new(MockServerConfig {
        data: Vec::new(),
        etag: RwLock::new(String::new()),
        expected_auth: Some(expected_basic),
        forbid_auth: false,
        redirect_to: Some(cdn_url),
        support_range: true,
        auth_leak_detected: AtomicBool::new(false),
        range_requests: AtomicUsize::new(0),
    });
    let (gw_url, stop_gw) = spawn_mock_http_server(gw_cfg.clone());

    // 1. Missing Basic Auth must be rejected
    let unauth = MizarArchive::open_url(&gw_url, Some("FinKey#1"), &RemoteOptions::default());
    assert!(unauth.is_err(), "missing Basic Auth must fail with 401");

    // 2. With Basic Auth -> redirects cleanly, strips Authorization for CDN, unlocks ONLY Finance + Public!
    let auth_opts = RemoteOptions {
        auth: RemoteAuth {
            username: Some("nas_user".to_string()),
            password: Some(Zeroizing::new("nas_pass_2026".to_string())),
            ..Default::default()
        },
        tail_prefetch_bytes: 64 * 1024,
        ..Default::default()
    };
    let fin_arc = MizarArchive::open_url(&gw_url, Some("FinKey#1"), &auth_opts).unwrap();
    assert!(
        !cdn_cfg.auth_leak_detected.load(Ordering::SeqCst),
        "Authorization header MUST NOT leak across redirect origins"
    );

    let names: Vec<&str> = fin_arc.files().iter().map(|f| f.path.as_str()).collect();
    assert_eq!(names, vec!["finance/q4.txt", "public/readme.txt"]);
    assert_eq!(fin_arc.access_scope().unwrap().label, "财务部");

    let hit_fin = fin_arc
        .search("FIN_Q4_REVENUE_9999", &SearchOptions::default())
        .unwrap();
    assert_eq!(hit_fin.hits.len(), 1);

    let hit_dev = fin_arc
        .search("DEV_ONLY_TOP_SECRET", &SearchOptions::default())
        .unwrap();
    assert_eq!(hit_dev.hits.len(), 0);

    // Finance never downloaded dev's 2 MiB binary blob!
    let st = fin_arc.remote_stats().unwrap();
    assert!(
        st.bytes_downloaded < archive_len / 5,
        "finance scope should never download dev's 2 MiB blob (got {} / {})",
        st.bytes_downloaded,
        archive_len
    );

    stop_gw.store(true, Ordering::Relaxed);
    stop_cdn.store(true, Ordering::Relaxed);
}

#[test]
fn http_range_rejects_non_range_server_and_detects_etag_change() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("a.bin"), pseudo_random_bytes(1, 512 * 1024)).unwrap();
    std::fs::write(src.join("b.bin"), pseudo_random_bytes(2, 512 * 1024)).unwrap();
    let archive_path = tmp.path().join("test.mzb");
    pack_paths(&[src], &archive_path, &PackOptions::default()).unwrap();
    let raw = std::fs::read(&archive_path).unwrap();

    // 1. Server ignoring Range (returning 200 OK) must fail fast with clear message
    let no_range_cfg = Arc::new(MockServerConfig {
        data: raw.clone(),
        etag: RwLock::new("\"e1\"".to_string()),
        expected_auth: None,
        forbid_auth: false,
        redirect_to: None,
        support_range: false,
        auth_leak_detected: AtomicBool::new(false),
        range_requests: AtomicUsize::new(0),
    });
    let (no_range_url, stop1) = spawn_mock_http_server(no_range_cfg);
    let err = MizarArchive::open_url(&no_range_url, None, &RemoteOptions::default())
        .err()
        .expect("200 OK server without Range must fail");
    assert!(
        err.to_string().contains("Range") || err.to_string().contains("206"),
        "unexpected error: {err}"
    );
    stop1.store(true, Ordering::Relaxed);

    // 2. Mid-session ETag change must be caught cleanly
    let etag_cfg = Arc::new(MockServerConfig {
        data: raw,
        etag: RwLock::new("\"etag-before\"".to_string()),
        expected_auth: None,
        forbid_auth: false,
        redirect_to: None,
        support_range: true,
        auth_leak_detected: AtomicBool::new(false),
        range_requests: AtomicUsize::new(0),
    });
    let (etag_url, stop2) = spawn_mock_http_server(etag_cfg.clone());
    let small_prefetch = RemoteOptions {
        tail_prefetch_bytes: 16 * 1024,
        ..Default::default()
    };
    let arc = MizarArchive::open_url(&etag_url, None, &small_prefetch).unwrap();

    // Mutate ETag on server before reading uncached data chunk
    *etag_cfg.etag.write().unwrap() = "\"etag-after\"".to_string();
    let read_res = arc.read_file("a.bin");
    assert!(
        read_res.is_err(),
        "reading uncached chunk after remote ETag change must fail"
    );
    assert!(
        read_res.unwrap_err().to_string().contains("ETag"),
        "error should explain ETag change"
    );
    stop2.store(true, Ordering::Relaxed);
}
