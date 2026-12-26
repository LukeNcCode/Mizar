use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, UNIX_EPOCH};

use anyhow::{bail, Result};
use base64::Engine as _;
use zeroize::Zeroizing;

const MAX_CONCURRENT_CONNS: usize = 64;
const MAX_REQ_LINE_BYTES: usize = 8 * 1024;
const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;
const MAX_HEADER_COUNT: usize = 64;
const MAX_TOTAL_HEADER_BYTES: usize = 32 * 1024;

struct ServeState {
    single_file: Option<(String, PathBuf)>,
    root_dir: PathBuf,
    expected_basic_b64: Option<Zeroizing<String>>,
    throttle_kbps: u64,
    transferred_per_file: Mutex<HashMap<PathBuf, Arc<AtomicU64>>>,
    active_conns: AtomicUsize,
}

struct ActiveConnGuard(Arc<ServeState>);

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.active_conns.fetch_sub(1, Ordering::AcqRel);
    }
}

pub fn run_serve(
    target: PathBuf,
    bind: String,
    port: u16,
    auth: Option<String>,
    throttle_kbps: u64,
) -> Result<()> {
    let canonical = fs::canonicalize(&target)?;
    let (single_file, root_dir) = if canonical.is_file() {
        if !is_mizar_ext(&canonical) {
            bail!(
                "only .mzf / .mzb / .mzx archives can be served (got '{}')",
                canonical.display()
            );
        }
        let name = canonical
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("archive.mzb")
            .to_string();
        let parent = canonical
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        (Some((name, canonical)), parent)
    } else if canonical.is_dir() {
        (None, canonical)
    } else {
        bail!("path does not exist: {}", target.display());
    };

    let expected_basic_b64 = match auth.map(Zeroizing::new) {
        Some(creds) if !creds.trim().is_empty() => {
            if !creds.contains(':') {
                bail!("--auth must be in 'username:password' format");
            }
            let b64 = base64::engine::general_purpose::STANDARD.encode(creds.as_bytes());
            Some(Zeroizing::new(b64))
        }
        _ => None,
    };

    let listener = TcpListener::bind((bind.as_str(), port))?;
    let actual_addr = listener.local_addr()?;

    println!("Mizar HTTP Range Server listening on http://{actual_addr}");
    if expected_basic_b64.is_some() {
        println!("  Auth     : HTTP Basic Auth ENABLED");
    }
    if throttle_kbps > 0 {
        println!("  Throttle : {throttle_kbps} KiB/s simulated bandwidth cap");
    }
    println!("  Security : Only .mzf / .mzb / .mzx archives are served (read-only Range)");
    println!("\nAvailable archive URLs (paste into Mizar GUI '打开远程压缩包' or CLI):");

    let host_display = match actual_addr.ip() {
        IpAddr::V4(v4) if v4.is_unspecified() => "127.0.0.1".to_string(),
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) if v6.is_unspecified() => "[::1]".to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    };

    if let Some((ref name, ref path)) = single_file {
        let sz = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        println!(
            "  http://{host_display}:{}/{}  ({})",
            actual_addr.port(),
            percent_encode_path_segment(name),
            crate::format_bytes(sz)
        );
    } else if let Ok(rd) = fs::read_dir(&root_dir) {
        let mut found = Vec::new();
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_file() && is_mizar_ext(&p) {
                if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                    let sz = ent.metadata().map(|m| m.len()).unwrap_or(0);
                    found.push((name.to_string(), sz));
                }
            }
        }
        found.sort_by(|a, b| a.0.cmp(&b.0));
        if found.is_empty() {
            println!("  (No .mzf/.mzb/.mzx files in top-level directory yet)");
        } else {
            for (name, sz) in found {
                println!(
                    "  http://{host_display}:{}/{}  ({})",
                    actual_addr.port(),
                    percent_encode_path_segment(&name),
                    crate::format_bytes(sz)
                );
            }
        }
    }
    println!("\nPress Ctrl+C to stop.\n");

    let state = Arc::new(ServeState {
        single_file,
        root_dir,
        expected_basic_b64,
        throttle_kbps,
        transferred_per_file: Mutex::new(HashMap::new()),
        active_conns: AtomicUsize::new(0),
    });

    for conn in listener.incoming() {
        let Ok(mut stream) = conn else {
            continue;
        };
        let prev = state.active_conns.fetch_add(1, Ordering::AcqRel);
        if prev >= MAX_CONCURRENT_CONNS {
            state.active_conns.fetch_sub(1, Ordering::AcqRel);
            let _ = write_simple(&mut stream, 503, "Service Unavailable", "Too many connections\n", false);
            continue;
        }
        let guard = ActiveConnGuard(state.clone());
        let st = state.clone();
        if thread::Builder::new()
            .spawn(move || {
                let _guard = guard;
                handle_client(stream, st);
            })
            .is_err()
        {
            // ActiveConnGuard drop decrements active_conns automatically
        }
    }
    Ok(())
}

enum LineReadOutcome {
    Eof,
    Line(String),
    TooLong,
    IoErr,
}

fn read_bounded_http_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> LineReadOutcome {
    let mut buf = Vec::new();
    loop {
        let avail = match reader.fill_buf() {
            Ok(b) => b,
            Err(_) => return LineReadOutcome::IoErr,
        };
        if avail.is_empty() {
            if buf.is_empty() {
                return LineReadOutcome::Eof;
            }
            break;
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let chunk = &avail[..=pos];
            if buf.len().saturating_add(chunk.len()) > max_bytes {
                reader.consume(pos + 1);
                return LineReadOutcome::TooLong;
            }
            buf.extend_from_slice(chunk);
            reader.consume(pos + 1);
            break;
        }
        let n = avail.len();
        if buf.len().saturating_add(n) > max_bytes {
            return LineReadOutcome::TooLong;
        }
        buf.extend_from_slice(avail);
        reader.consume(n);
    }
    LineReadOutcome::Line(String::from_utf8_lossy(&buf).into_owned())
}

fn ct_eq_secret(a: &[u8], b: &[u8]) -> bool {
    let ha = blake3::hash(a);
    let hb = blake3::hash(b);
    let mut diff = 0u8;
    for (x, y) in ha.as_bytes().iter().zip(hb.as_bytes().iter()) {
        diff |= x ^ y;
    }
    diff == 0 && a.len() == b.len()
}

fn verify_basic_auth(auth_hdr: Option<&str>, expected_b64: &str) -> bool {
    let Some(raw) = auth_hdr else {
        return false;
    };
    let Some((scheme, token)) = raw.trim().split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("basic") {
        return false;
    }
    ct_eq_secret(token.trim().as_bytes(), expected_b64.as_bytes())
}

fn handle_client(mut stream: TcpStream, state: Arc<ServeState>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
    let Ok(read_stream) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::with_capacity(8192, read_stream);

    loop {
        let req_line = match read_bounded_http_line(&mut reader, MAX_REQ_LINE_BYTES) {
            LineReadOutcome::Line(l) => l,
            LineReadOutcome::TooLong => {
                let _ = write_simple(&mut stream, 414, "URI Too Long", "", false);
                return;
            }
            LineReadOutcome::Eof | LineReadOutcome::IoErr => return,
        };
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let raw_target = parts.next().unwrap_or("/");
        let version = parts.next().unwrap_or("HTTP/1.1");

        let mut headers = HashMap::new();
        let mut total_hdr_bytes = 0usize;
        loop {
            let line = match read_bounded_http_line(&mut reader, MAX_HEADER_LINE_BYTES) {
                LineReadOutcome::Line(l) => l,
                LineReadOutcome::TooLong => {
                    let _ = write_simple(
                        &mut stream,
                        431,
                        "Request Header Fields Too Large",
                        "",
                        false,
                    );
                    return;
                }
                LineReadOutcome::Eof | LineReadOutcome::IoErr => return,
            };
            total_hdr_bytes = total_hdr_bytes.saturating_add(line.len());
            if total_hdr_bytes > MAX_TOTAL_HEADER_BYTES {
                let _ = write_simple(
                    &mut stream,
                    431,
                    "Request Header Fields Too Large",
                    "",
                    false,
                );
                return;
            }
            let t = line.trim();
            if t.is_empty() {
                break;
            }
            if headers.len() >= MAX_HEADER_COUNT {
                let _ = write_simple(
                    &mut stream,
                    431,
                    "Request Header Fields Too Large",
                    "",
                    false,
                );
                return;
            }
            if let Some((k, v)) = t.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }

        let default_keep_alive = version.eq_ignore_ascii_case("HTTP/1.1");
        let keep_alive = match headers.get("connection").map(|v| v.to_ascii_lowercase()) {
            Some(ref v) if v.split(',').any(|t| t.trim() == "close") => false,
            Some(ref v) if v.split(',').any(|t| t.trim() == "keep-alive") => true,
            _ => default_keep_alive,
        };

        if !matches!(method, "GET" | "HEAD") {
            let _ = write_simple(&mut stream, 405, "Method Not Allowed", "", false);
            return;
        }

        if let Some(ref expected_b64) = state.expected_basic_b64 {
            if !verify_basic_auth(headers.get("authorization").map(String::as_str), expected_b64) {
                let _ = stream.write_all(
                    b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"Mizar Range Server\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                return;
            }
        }

        let path_part = raw_target.split('?').next().unwrap_or("/");
        let decoded = percent_decode(path_part.trim_start_matches('/'));
        let Some((display_name, file_path)) = resolve_served_file(&state, &decoded) else {
            let _ = write_simple(&mut stream, 404, "Not Found", "Not Found\n", keep_alive);
            if !keep_alive {
                return;
            }
            continue;
        };

        let Ok(mut file) = File::open(&file_path) else {
            let _ = write_simple(&mut stream, 404, "Not Found", "Not Found\n", false);
            return;
        };
        let Ok(meta) = file.metadata() else {
            return;
        };
        let total = meta.len();
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let etag = format!("\"{total:x}-{mtime:x}\"");
        let conn_hdr = if keep_alive { "keep-alive" } else { "close" };

        if method == "HEAD" {
            let resp = format!(
                "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nETag: {etag}\r\nContent-Type: application/octet-stream\r\nContent-Length: {total}\r\nConnection: {conn_hdr}\r\n\r\n"
            );
            if stream.write_all(resp.as_bytes()).is_err() || !keep_alive {
                return;
            }
            continue;
        }

        let (status_line, start, end, extra_hdr) = if let Some(range_hdr) = headers.get("range") {
            match parse_http_range(range_hdr, total) {
                RangeParse::Single(s, e) => (
                    "HTTP/1.1 206 Partial Content",
                    s,
                    e,
                    format!("Content-Range: bytes {s}-{e}/{total}\r\n"),
                ),
                RangeParse::FallbackFull => {
                    ("HTTP/1.1 200 OK", 0, total.saturating_sub(1), String::new())
                }
                RangeParse::Unsatisfiable => {
                    let resp = format!(
                        "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{total}\r\nContent-Length: 0\r\nConnection: {conn_hdr}\r\n\r\n"
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    if !keep_alive {
                        return;
                    }
                    continue;
                }
            }
        } else {
            ("HTTP/1.1 200 OK", 0, total.saturating_sub(1), String::new())
        };

        let len = if total == 0 { 0 } else { end - start + 1 };
        let resp_head = format!(
            "{status_line}\r\nAccept-Ranges: bytes\r\nETag: {etag}\r\nContent-Type: application/octet-stream\r\n{extra_hdr}Content-Length: {len}\r\nConnection: {conn_hdr}\r\n\r\n"
        );
        if stream.write_all(resp_head.as_bytes()).is_err() {
            return;
        }
        if file.seek(SeekFrom::Start(start)).is_err() {
            return;
        }

        let mut remaining = len;
        let mut buf = [0u8; 64 * 1024];
        while remaining > 0 {
            let to_read = (remaining as usize).min(buf.len());
            match file.read(&mut buf[..to_read]) {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    if state.throttle_kbps > 0 {
                        let delay_us = (n as u64).saturating_mul(1_000_000)
                            / (state.throttle_kbps.saturating_mul(1024).max(1));
                        if delay_us > 0 {
                            thread::sleep(Duration::from_micros(delay_us));
                        }
                    }
                    if stream.write_all(&buf[..n]).is_err() {
                        return;
                    }
                    remaining -= n as u64;
                }
            }
        }

        let counter = {
            let mut map = state
                .transferred_per_file
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.entry(file_path.clone())
                .or_insert_with(|| Arc::new(AtomicU64::new(0)))
                .clone()
        };
        let cum = counter.fetch_add(len, Ordering::Relaxed) + len;
        let pct = if total > 0 {
            (cum as f64 / total as f64) * 100.0
        } else {
            0.0
        };
        println!(
            "[{}] {} bytes={}-{} ({}) | cumulative {} / {} ({:.2}%)",
            if extra_hdr.is_empty() { "200" } else { "206" },
            display_name,
            start,
            end,
            crate::format_bytes(len),
            crate::format_bytes(cum),
            crate::format_bytes(total),
            pct
        );

        if !keep_alive {
            return;
        }
    }
}

fn resolve_served_file(state: &ServeState, req_rel: &str) -> Option<(String, PathBuf)> {
    if req_rel.is_empty() || req_rel.contains('\\') || req_rel.contains('\0') {
        return None;
    }
    let rel_path = Path::new(req_rel);
    let mut normalized_rel = PathBuf::new();
    for comp in rel_path.components() {
        match comp {
            Component::Normal(seg) => normalized_rel.push(seg),
            _ => return None,
        }
    }
    if normalized_rel.as_os_str().is_empty() {
        return None;
    }

    if let Some((ref name, ref path)) = state.single_file {
        if normalized_rel == Path::new(name) {
            return Some((name.clone(), path.clone()));
        }
        return None;
    }
    let joined = state.root_dir.join(&normalized_rel);
    let canon = fs::canonicalize(&joined).ok()?;
    if !canon.starts_with(&state.root_dir) || !canon.is_file() || !is_mizar_ext(&canon) {
        return None;
    }
    let display = canon
        .strip_prefix(&state.root_dir)
        .ok()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|| req_rel.to_string());
    Some((display, canon))
}

enum RangeParse {
    Single(u64, u64),
    FallbackFull,
    Unsatisfiable,
}

fn parse_http_range(hdr: &str, total: u64) -> RangeParse {
    let trimmed = hdr.trim();
    if trimmed.len() < 6 || !trimmed[..6].eq_ignore_ascii_case("bytes=") {
        return RangeParse::FallbackFull;
    }
    if total == 0 {
        return RangeParse::Unsatisfiable;
    }
    let spec = &trimmed[6..];
    // Per RFC 9110 §14.2, serve full 200 OK instead of partial malformed response for multi-range.
    if spec.contains(',') {
        return RangeParse::FallbackFull;
    }
    let Some((s_str, e_str)) = spec.trim().split_once('-') else {
        return RangeParse::Unsatisfiable;
    };
    if s_str.is_empty() {
        let Ok(suffix) = e_str.trim().parse::<u64>() else {
            return RangeParse::Unsatisfiable;
        };
        if suffix == 0 {
            return RangeParse::Unsatisfiable;
        }
        let start = total.saturating_sub(suffix);
        RangeParse::Single(start, total - 1)
    } else {
        let Ok(start) = s_str.trim().parse::<u64>() else {
            return RangeParse::Unsatisfiable;
        };
        if start >= total {
            return RangeParse::Unsatisfiable;
        }
        let end = if e_str.trim().is_empty() {
            total - 1
        } else {
            match e_str.trim().parse::<u64>() {
                Ok(v) => v.min(total - 1),
                Err(_) => return RangeParse::Unsatisfiable,
            }
        };
        if end < start {
            return RangeParse::Unsatisfiable;
        }
        RangeParse::Single(start, end)
    }
}

fn write_simple(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    body: &str,
    keep_alive: bool,
) -> std::io::Result<()> {
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: {conn}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes())
}

fn is_mizar_ext(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| matches!(e.to_ascii_lowercase().as_str(), "mzf" | "mzb" | "mzx"))
        .unwrap_or(false)
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn percent_encode_path_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
