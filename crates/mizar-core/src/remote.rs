use std::io::{self, Read};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use base64::Engine as _;
use mizar_format::FormatError;
use url::Url;
use zeroize::Zeroizing;

use crate::{ArchiveReader, MizarError, RemoteStats};

const DEFAULT_TAIL_PREFETCH_BYTES: u64 = 256 * 1024;
const DEFAULT_MAX_CACHE_BYTES: usize = 32 * 1024 * 1024;
const DEFAULT_TIMEOUT_SECS: u64 = 30;
const MAX_REDIRECT_HOPS: usize = 10;
const HEADER_PROBE_LEN: u64 = 96;

/// Returns `true` if `s` looks like an `http://` or `https://` URL.
pub fn is_http_url(s: &str) -> bool {
    let t = s.trim();
    t.len() >= 8
        && (t[..7].eq_ignore_ascii_case("http://") || t[..8].eq_ignore_ascii_case("https://"))
}

/// Optional authentication credentials for private NAS / WebDAV / object-storage URLs.
#[derive(Debug, Clone, Default)]
pub struct RemoteAuth {
    pub username: Option<String>,
    pub password: Option<Zeroizing<String>>,
    pub bearer_token: Option<Zeroizing<String>>,
    pub extra_headers: Vec<(String, String)>,
}

impl RemoteAuth {
    fn build_auth_header(&self) -> Option<Zeroizing<String>> {
        if let Some(ref tok) = self.bearer_token {
            let trimmed = tok.trim();
            if !trimmed.is_empty() {
                return Some(Zeroizing::new(format!("Bearer {trimmed}")));
            }
        }
        if let Some(ref user) = self.username {
            if !user.is_empty() {
                let pw = self.password.as_deref().map(|s| s.as_str()).unwrap_or("");
                let raw = Zeroizing::new(format!("{user}:{pw}"));
                let b64 = base64::engine::general_purpose::STANDARD.encode(raw.as_bytes());
                return Some(Zeroizing::new(format!("Basic {b64}")));
            }
        }
        None
    }
}

/// Configuration for remote HTTP / HTTPS / WebDAV Range direct-read access.
#[derive(Debug, Clone)]
pub struct RemoteOptions {
    pub auth: RemoteAuth,
    /// Bytes prefetched from the tail of the archive on open so Footer + ChunkTable + Manifest + IndexDir
    /// are loaded in a single Range round-trip (default 256 KiB).
    pub tail_prefetch_bytes: u64,
    /// Maximum RAM budget for the in-memory range cache (default 32 MiB).
    pub max_cache_bytes: usize,
    /// Socket read/write timeout in seconds (default 30s).
    pub timeout_secs: u64,
    /// Optional explicit HTTP/HTTPS proxy URL (if `None`, respects `HTTPS_PROXY`/`HTTP_PROXY` for non-loopback hosts).
    pub proxy: Option<String>,
}

impl Default for RemoteOptions {
    fn default() -> Self {
        Self {
            auth: RemoteAuth::default(),
            tail_prefetch_bytes: DEFAULT_TAIL_PREFETCH_BYTES,
            max_cache_bytes: DEFAULT_MAX_CACHE_BYTES,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            proxy: None,
        }
    }
}

struct CachedSpan {
    start: u64,
    data: Vec<u8>,
    last_used: u64,
}

impl CachedSpan {
    fn end(&self) -> u64 {
        self.start.saturating_add(self.data.len() as u64)
    }
}

struct RangeCache {
    spans: Vec<CachedSpan>,
    total_bytes: usize,
    max_bytes: usize,
    tick: u64,
}

impl RangeCache {
    fn new(max_bytes: usize) -> Self {
        Self {
            spans: Vec::new(),
            total_bytes: 0,
            max_bytes,
            tick: 0,
        }
    }

    fn try_read(&mut self, offset: u64, buf: &mut [u8]) -> bool {
        if buf.is_empty() {
            return true;
        }
        let end = match offset.checked_add(buf.len() as u64) {
            Some(e) => e,
            None => return false,
        };

        // Fast path: single covering span
        for span in &mut self.spans {
            if span.start <= offset && end <= span.end() {
                self.tick = self.tick.wrapping_add(1);
                span.last_used = self.tick;
                let rel = (offset - span.start) as usize;
                buf.copy_from_slice(&span.data[rel..rel + buf.len()]);
                return true;
            }
        }

        // Multi-span path: check whether contiguous spans cover the entire range before copying
        let mut cursor = offset;
        let mut plan: Vec<(usize, usize, usize)> = Vec::new(); // (span_idx, rel_in_span, take_len)
        while cursor < end {
            let mut found = None;
            for (i, span) in self.spans.iter().enumerate() {
                if span.start <= cursor && cursor < span.end() {
                    let avail = (span.end() - cursor) as usize;
                    let need = (end - cursor) as usize;
                    let take = avail.min(need);
                    found = Some((i, (cursor - span.start) as usize, take));
                    break;
                }
            }
            match found {
                Some((idx, rel, take)) => {
                    plan.push((idx, rel, take));
                    cursor += take as u64;
                }
                None => return false,
            }
        }

        self.tick = self.tick.wrapping_add(1);
        let tick = self.tick;
        let mut out_pos = 0usize;
        for (idx, rel, take) in plan {
            let span = &mut self.spans[idx];
            span.last_used = tick;
            buf[out_pos..out_pos + take].copy_from_slice(&span.data[rel..rel + take]);
            out_pos += take;
        }
        true
    }

    fn insert(&mut self, start: u64, data: Vec<u8>) {
        if data.is_empty() || self.max_bytes == 0 {
            return;
        }
        // Avoid evicting metadata/small chunks for one giant chunk exceeding half the cache budget
        if data.len() > (self.max_bytes / 2).max(256 * 1024) {
            return;
        }
        let end = start.saturating_add(data.len() as u64);
        // Remove any existing spans completely subsumed by the new span
        let mut i = 0;
        while i < self.spans.len() {
            if self.spans[i].start >= start && self.spans[i].end() <= end {
                let removed = self.spans.swap_remove(i);
                self.total_bytes = self.total_bytes.saturating_sub(removed.data.len());
            } else {
                i += 1;
            }
        }

        while self.total_bytes.saturating_add(data.len()) > self.max_bytes && !self.spans.is_empty()
        {
            if let Some((evict_idx, _)) = self
                .spans
                .iter()
                .enumerate()
                .min_by_key(|(_, s)| s.last_used)
            {
                let removed = self.spans.swap_remove(evict_idx);
                self.total_bytes = self.total_bytes.saturating_sub(removed.data.len());
            } else {
                break;
            }
        }

        self.tick = self.tick.wrapping_add(1);
        self.total_bytes += data.len();
        self.spans.push(CachedSpan {
            start,
            data,
            last_used: self.tick,
        });
    }
}

/// Random-access `ArchiveReader` backed by HTTP/HTTPS/WebDAV `Range` requests with bounded in-RAM caching.
pub struct HttpArchiveReader {
    agent: ureq::Agent,
    original_url: Url,
    resolved_url: RwLock<Url>,
    auth_header: Option<Zeroizing<String>>,
    extra_headers: Vec<(String, String)>,
    total_size: u64,
    etag: Option<String>,
    cache: Mutex<RangeCache>,
    requests: AtomicU64,
    bytes_downloaded: AtomicU64,
    cache_hits: AtomicU64,
}

impl HttpArchiveReader {
    /// Probes the remote archive using a single 96-byte `Range` request, verifies Range support,
    /// captures total file size & ETag, and prefetches the tail metadata window in 1 round-trip.
    pub fn open(url_str: &str, opts: &RemoteOptions) -> Result<Self, MizarError> {
        let parsed = Url::parse(url_str.trim())
            .map_err(|e| MizarError::InvalidInput(format!("无效的网络压缩包 URL：{e}")))?;
        match parsed.scheme() {
            "http" | "https" => {}
            other => {
                return Err(MizarError::InvalidInput(format!(
                    "不支持的网络协议 '{other}'，仅支持 http:// 与 https://"
                )));
            }
        }

        let timeout = Duration::from_secs(opts.timeout_secs.max(5));
        let mut builder = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(15))
            .timeout_read(timeout)
            .timeout_write(timeout)
            .redirects(0)
            .user_agent(concat!("Mizar/", env!("CARGO_PKG_VERSION")));

        #[cfg(not(target_os = "linux"))]
        {
            let tls = native_tls::TlsConnector::new()
                .map_err(|e| MizarError::InvalidInput(format!("初始化 TLS 引擎失败：{e}")))?;
            builder = builder.tls_connector(Arc::new(tls));
        }

        if let Some(proxy_str) = resolve_proxy_url(&parsed, opts.proxy.as_deref()) {
            let proxy = ureq::Proxy::new(&proxy_str)
                .map_err(|e| MizarError::InvalidInput(format!("代理地址格式无效：{e}")))?;
            builder = builder.proxy(proxy);
        }

        let agent = builder.build();
        let auth_header = opts.auth.build_auth_header();

        let reader = Self {
            agent,
            original_url: parsed.clone(),
            resolved_url: RwLock::new(parsed),
            auth_header,
            extra_headers: opts.auth.extra_headers.clone(),
            total_size: 0,
            etag: None,
            cache: Mutex::new(RangeCache::new(opts.max_cache_bytes)),
            requests: AtomicU64::new(0),
            bytes_downloaded: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
        };

        // 1. Single 96-byte Range probe -> confirms 206 Range support, extracts total_size & ETag, caches FileHeader!
        let (header_bytes, total_size, etag) = reader
            .fetch_range_inner(0, HEADER_PROBE_LEN - 1, true)
            .map_err(|e| map_http_err(e))?;

        if total_size < (mizar_format::HEADER_SIZE + mizar_format::FOOTER_SIZE) as u64 {
            return Err(MizarError::Format(FormatError::Malformed(
                "remote file too small to be a valid Mizar archive".into(),
            )));
        }
        if header_bytes.len() < mizar_format::HEADER_SIZE {
            return Err(MizarError::Format(FormatError::Malformed(
                "remote file header truncated".into(),
            )));
        }

        let reader = Self {
            total_size,
            etag,
            ..reader
        };
        {
            let mut cache = reader.cache.lock().unwrap_or_else(|e| e.into_inner());
            cache.insert(0, header_bytes);
        }

        // 2. Single tail prefetch so Footer + ChunkTable + Manifest + IndexDir/KeyRing hit RAM in 1 RTT!
        let prefetch_len = opts.tail_prefetch_bytes.min(total_size);
        let tail_start = total_size
            .saturating_sub(prefetch_len)
            .max(HEADER_PROBE_LEN);
        if tail_start < total_size {
            if let Ok((tail_bytes, _, _)) =
                reader.fetch_range_inner(tail_start, total_size - 1, false)
            {
                let mut cache = reader.cache.lock().unwrap_or_else(|e| e.into_inner());
                cache.insert(tail_start, tail_bytes);
            }
        }

        Ok(reader)
    }

    pub fn url(&self) -> &str {
        self.original_url.as_str()
    }

    pub fn stats(&self) -> RemoteStats {
        RemoteStats {
            total_size: self.total_size,
            requests: self.requests.load(Ordering::Relaxed),
            bytes_downloaded: self.bytes_downloaded.load(Ordering::Relaxed),
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
        }
    }

    fn fetch_range_inner(
        &self,
        start: u64,
        end: u64,
        is_probe: bool,
    ) -> Result<(Vec<u8>, u64, Option<String>), io::Error> {
        let mut last_err: Option<io::Error> = None;
        for attempt in 0..3u32 {
            if attempt > 0 {
                std::thread::sleep(Duration::from_millis(150 * attempt as u64));
            }
            match self.fetch_range_once(start, end, is_probe) {
                Ok(ok) => return Ok(ok),
                Err((err, retryable)) => {
                    last_err = Some(err);
                    if !retryable {
                        break;
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("HTTP Range request failed")))
    }

    fn fetch_range_once(
        &self,
        start: u64,
        end: u64,
        is_probe: bool,
    ) -> Result<(Vec<u8>, u64, Option<String>), (io::Error, bool)> {
        let range_hdr = format!("bytes={start}-{end}");
        let mut current_url = self
            .resolved_url
            .read()
            .map(|u| u.clone())
            .unwrap_or_else(|_| self.original_url.clone());
        let mut used_cached_redirect = current_url != self.original_url;

        for _hop in 0..=MAX_REDIRECT_HOPS {
            let mut req = self
                .agent
                .get(current_url.as_str())
                .set("Range", &range_hdr)
                .set("Accept-Encoding", "identity");

            // SECURITY: Only send credentials to the exact same origin as original_url
            if same_origin(&self.original_url, &current_url) {
                if let Some(ref auth) = self.auth_header {
                    req = req.set("Authorization", auth.as_str());
                }
                for (k, v) in &self.extra_headers {
                    req = req.set(k, v);
                }
            }

            self.requests.fetch_add(1, Ordering::Relaxed);
            match req.call() {
                Ok(resp) => {
                    let status = resp.status();
                    if matches!(status, 301 | 302 | 303 | 307 | 308) {
                        let loc = resp.header("Location").ok_or_else(|| {
                            (
                                io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!("服务器返回重定向 HTTP {status} 但缺少 Location 头"),
                                ),
                                false,
                            )
                        })?;
                        let next_url = current_url.join(loc).map_err(|e| {
                            (
                                io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!("重定向地址无效：{e}"),
                                ),
                                false,
                            )
                        })?;
                        if !matches!(next_url.scheme(), "http" | "https") {
                            return Err((
                                io::Error::new(
                                    io::ErrorKind::PermissionDenied,
                                    format!("已拦截不安全的重定向协议：{}", next_url.scheme()),
                                ),
                                false,
                            ));
                        }
                        current_url = next_url;
                        continue;
                    }

                    if status == 200 {
                        // Drop response immediately without downloading a potentially huge archive body!
                        drop(resp);
                        return Err((
                            io::Error::new(
                                io::ErrorKind::Unsupported,
                                "远程服务器不支持 HTTP Range 分片直读（返回 200 而非 206），无法免全量下载直读",
                            ),
                            false,
                        ));
                    }

                    if status != 206 {
                        return Err((
                            io::Error::other(format!("远程服务器返回异常状态码 HTTP {status}")),
                            matches!(status, 429 | 500 | 502 | 503 | 504),
                        ));
                    }

                    // Cache resolved final URL for 1-RTT subsequent requests (e.g. GitHub Release CDN)
                    if current_url != self.original_url {
                        if let Ok(mut guard) = self.resolved_url.write() {
                            *guard = current_url.clone();
                        }
                    }

                    let content_range = resp.header("Content-Range").ok_or_else(|| {
                        (
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "远程服务器返回 206 但缺少 Content-Range 响应头",
                            ),
                            false,
                        )
                    })?;
                    let (cr_start, cr_end, total_size) =
                        parse_content_range(content_range).ok_or_else(|| {
                            (
                                io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!("无法解析 Content-Range：{content_range}"),
                                ),
                                false,
                            )
                        })?;

                    if cr_start != start || cr_end < cr_start {
                        return Err((
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "服务器返回的 Range 偏移不匹配（期望 {start}-..，实际 {cr_start}-{cr_end}）"
                                ),
                            ),
                            false,
                        ));
                    }

                    let etag = resp
                        .header("ETag")
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty());

                    if !is_probe {
                        if let (Some(ref expected), Some(ref got)) = (&self.etag, &etag) {
                            if expected != got {
                                return Err((
                                    io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "远程压缩包在读取期间已被修改（ETag 变更），请重新打开",
                                    ),
                                    false,
                                ));
                            }
                        }
                    }

                    let expected_len_u64 = cr_end
                        .checked_sub(cr_start)
                        .and_then(|d| d.checked_add(1))
                        .ok_or_else(|| {
                            (
                                io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "服务器返回的 Content-Range 长度溢出",
                                ),
                                false,
                            )
                        })?;
                    let req_max_len_u64 = end
                        .checked_sub(start)
                        .and_then(|d| d.checked_add(1))
                        .ok_or_else(|| {
                            (
                                io::Error::new(
                                    io::ErrorKind::InvalidInput,
                                    "请求 Range 长度溢出",
                                ),
                                false,
                            )
                        })?;
                    if expected_len_u64 > req_max_len_u64 {
                        return Err((
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "服务器返回字节数超出请求范围（请求 {req_max_len_u64}，返回 {expected_len_u64}）"
                                ),
                            ),
                            false,
                        ));
                    }
                    let expected_len = expected_len_u64 as usize;

                    let mut data = Vec::with_capacity(expected_len);
                    resp.into_reader()
                        .take(expected_len as u64)
                        .read_to_end(&mut data)
                        .map_err(|e| (e, true))?;
                    self.bytes_downloaded
                        .fetch_add(data.len() as u64, Ordering::Relaxed);

                    if data.len() != expected_len {
                        return Err((
                            io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                format!(
                                    "网络传输被截断（期望 {expected_len} 字节，仅收到 {} 字节）",
                                    data.len()
                                ),
                            ),
                            true,
                        ));
                    }

                    return Ok((data, total_size, etag));
                }
                Err(ureq::Error::Status(code, _resp)) => {
                    // If a cached redirected CDN URL expired (401/403), transparently re-resolve from original_url!
                    if used_cached_redirect && matches!(code, 401 | 403 | 404 | 410) {
                        if let Ok(mut guard) = self.resolved_url.write() {
                            *guard = self.original_url.clone();
                        }
                        current_url = self.original_url.clone();
                        used_cached_redirect = false;
                        continue;
                    }
                    let msg = match code {
                        401 | 403 => format!(
                            "远程服务器拒绝访问（HTTP {code}），请检查账号密码、Token 或直链权限"
                        ),
                        404 => "远程压缩包文件不存在（HTTP 404），请检查 URL 是否正确".to_string(),
                        416 => "远程压缩包分片偏移越界（HTTP 416），文件可能已被截断或过小"
                            .to_string(),
                        other => format!("远程服务器返回 HTTP {other}"),
                    };
                    let retryable = matches!(code, 429 | 500 | 502 | 503 | 504);
                    return Err((io::Error::other(msg), retryable));
                }
                Err(ureq::Error::Transport(t)) => {
                    let kind = t.kind();
                    let detail = t
                        .message()
                        .map(sanitize_transport_msg)
                        .filter(|s| !s.is_empty());
                    let msg = match detail {
                        Some(d) => format!("网络连接失败（{kind:?}）：{d}"),
                        None => format!("网络连接失败（{kind:?}）"),
                    };
                    return Err((
                        io::Error::new(io::ErrorKind::ConnectionAborted, msg),
                        true,
                    ));
                }
            }
        }

        Err((
            io::Error::other("HTTP 重定向次数过多（超过 10 次）"),
            false,
        ))
    }
}

impl ArchiveReader for HttpArchiveReader {
    fn len(&self) -> u64 {
        self.total_size
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let end_excl = offset.checked_add(buf.len() as u64).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "range offset overflow")
        })?;
        if end_excl > self.total_size {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "requested range {offset}..{end_excl} exceeds remote archive size {}",
                    self.total_size
                ),
            ));
        }

        {
            let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if cache.try_read(offset, buf) {
                self.cache_hits.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }
        }

        let (data, _, _) = self.fetch_range_inner(offset, end_excl - 1, false)?;
        if data.len() != buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "short remote range read (expected {} bytes, got {})",
                    buf.len(),
                    data.len()
                ),
            ));
        }
        buf.copy_from_slice(&data);

        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.insert(offset, data);
        Ok(())
    }

    fn remote_stats(&self) -> Option<RemoteStats> {
        Some(self.stats())
    }
}

fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
}

fn is_loopback_host(url: &Url) -> bool {
    matches!(
        url.host_str(),
        Some("localhost") | Some("127.0.0.1") | Some("::1") | Some("[::1]")
    )
}

fn resolve_proxy_url(target: &Url, explicit: Option<&str>) -> Option<String> {
    if let Some(p) = explicit {
        let t = p.trim();
        if !t.is_empty() {
            return Some(normalize_proxy_scheme(t));
        }
    }
    if is_loopback_host(target) {
        return None;
    }
    let host = target.host_str().unwrap_or("");
    if matches_env_no_proxy(host) {
        return None;
    }
    let keys: &[&str] = if target.scheme() == "https" {
        &["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"]
    } else {
        &["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"]
    };
    for k in keys {
        if let Ok(v) = std::env::var(k) {
            let t = v.trim();
            if !t.is_empty() {
                return Some(normalize_proxy_scheme(t));
            }
        }
    }
    #[cfg(windows)]
    {
        if let Some(sys_proxy) = read_windows_system_proxy(target.scheme(), host) {
            return Some(sys_proxy);
        }
    }
    None
}

fn normalize_proxy_scheme(raw: &str) -> String {
    let t = raw.trim();
    if t.contains("://") {
        t.to_string()
    } else {
        format!("http://{t}")
    }
}

fn matches_env_no_proxy(host: &str) -> bool {
    let no_proxy = std::env::var("NO_PROXY")
        .or_else(|_| std::env::var("no_proxy"))
        .unwrap_or_default();
    if no_proxy.trim().is_empty() {
        return false;
    }
    let host_lc = host.to_ascii_lowercase();
    for entry in no_proxy.split(',') {
        let pat = entry.trim().to_ascii_lowercase();
        if pat.is_empty() {
            continue;
        }
        if pat == "*" || pat == host_lc {
            return true;
        }
        let suffix = pat.trim_start_matches('.');
        if !suffix.is_empty() && (host_lc == suffix || host_lc.ends_with(&format!(".{suffix}"))) {
            return true;
        }
    }
    false
}

#[cfg(any(windows, test))]
fn parse_windows_proxy_server(raw: &str, scheme: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if !trimmed.contains('=') {
        return Some(normalize_proxy_scheme(trimmed));
    }
    let mut http_proxy: Option<String> = None;
    let mut https_proxy: Option<String> = None;
    for part in trimmed.split(';') {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        let k_lc = k.trim().to_ascii_lowercase();
        let v_tr = v.trim();
        if v_tr.is_empty() {
            continue;
        }
        if k_lc == "https" {
            https_proxy = Some(normalize_proxy_scheme(v_tr));
        } else if k_lc == "http" {
            http_proxy = Some(normalize_proxy_scheme(v_tr));
        }
    }
    if scheme.eq_ignore_ascii_case("https") {
        https_proxy.or(http_proxy)
    } else {
        http_proxy.or(https_proxy)
    }
}

#[cfg(any(windows, test))]
fn matches_proxy_override(override_list: &str, host: &str) -> bool {
    let host_lc = host.to_ascii_lowercase();
    for raw_pat in override_list.split(';') {
        let pat = raw_pat.trim().to_ascii_lowercase();
        if pat.is_empty() {
            continue;
        }
        if pat == "<local>" {
            if !host_lc.contains('.') {
                return true;
            }
            continue;
        }
        // Strip optional port suffix in override rule (e.g. "192.168.*:80")
        let pat_host = pat.split(':').next().unwrap_or(&pat);
        if wildcard_match(pat_host, &host_lc) {
            return true;
        }
    }
    false
}

#[cfg(any(windows, test))]
fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(s) = star_idx {
            pi = s + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(windows)]
fn read_windows_system_proxy(scheme: &str, host: &str) -> Option<String> {
    use std::ffi::c_void;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            hkey: isize,
            lp_sub_key: *const u16,
            ul_options: u32,
            sam_desired: u32,
            phk_result: *mut isize,
        ) -> i32;
        fn RegQueryValueExW(
            hkey: isize,
            lp_value_name: *const u16,
            lp_reserved: *mut u32,
            lp_type: *mut u32,
            lp_data: *mut u8,
            lpcb_data: *mut u32,
        ) -> i32;
        fn RegCloseKey(hkey: isize) -> i32;
    }

    const HKEY_CURRENT_USER: isize = 0x8000_0001u32 as i32 as isize;
    const KEY_READ: u32 = 0x20019;
    const REG_SZ: u32 = 1;
    const REG_EXPAND_SZ: u32 = 2;
    const REG_DWORD: u32 = 4;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    let subkey = wide(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
    let mut hkey: isize = 0;
    let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
    if rc != 0 || hkey == 0 {
        return None;
    }

    struct KeyGuard(isize);
    impl Drop for KeyGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
    let _guard = KeyGuard(hkey);

    // 1. Check ProxyEnable == 1
    let enable_name = wide("ProxyEnable");
    let mut val_type: u32 = 0;
    let mut dword_val: u32 = 0;
    let mut dword_len: u32 = 4;
    let rc_en = unsafe {
        RegQueryValueExW(
            hkey,
            enable_name.as_ptr(),
            std::ptr::null_mut(),
            &mut val_type,
            (&mut dword_val as *mut u32) as *mut u8,
            &mut dword_len,
        )
    };
    if rc_en != 0 || val_type != REG_DWORD || dword_val == 0 {
        return None;
    }

    let query_string = |name: &str| -> Option<String> {
        let wname = wide(name);
        let mut ty: u32 = 0;
        let mut bytes_len: u32 = 0;
        let r1 = unsafe {
            RegQueryValueExW(
                hkey,
                wname.as_ptr(),
                std::ptr::null_mut(),
                &mut ty,
                std::ptr::null_mut::<c_void>() as *mut u8,
                &mut bytes_len,
            )
        };
        if r1 != 0 || bytes_len == 0 || bytes_len > 32 * 1024 || (ty != REG_SZ && ty != REG_EXPAND_SZ)
        {
            return None;
        }
        let mut buf = vec![0u8; bytes_len as usize];
        let r2 = unsafe {
            RegQueryValueExW(
                hkey,
                wname.as_ptr(),
                std::ptr::null_mut(),
                &mut ty,
                buf.as_mut_ptr(),
                &mut bytes_len,
            )
        };
        if r2 != 0 {
            return None;
        }
        let u16s: Vec<u16> = buf[..(bytes_len as usize) & !1]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&ch| ch != 0)
            .collect();
        Some(String::from_utf16_lossy(&u16s))
    };

    // 2. Respect ProxyOverride (bypass local LAN NAS, <local>, 192.168.*, etc.)
    if let Some(overrides) = query_string("ProxyOverride") {
        if matches_proxy_override(&overrides, host) {
            return None;
        }
    }

    // 3. Parse ProxyServer
    let server = query_string("ProxyServer")?;
    parse_windows_proxy_server(&server, scheme)
}

fn parse_content_range(hdr: &str) -> Option<(u64, u64, u64)> {
    let rest = hdr.trim().strip_prefix("bytes ")?;
    let (range_part, total_part) = rest.split_once('/')?;
    let total = total_part.trim().parse::<u64>().ok()?;
    let (start_s, end_s) = range_part.trim().split_once('-')?;
    let start = start_s.trim().parse::<u64>().ok()?;
    let end = end_s.trim().parse::<u64>().ok()?;
    Some((start, end, total))
}

fn sanitize_transport_msg(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(idx) = rest.find("http://").or_else(|| rest.find("https://")) {
        out.push_str(&rest[..idx]);
        let after = &rest[idx..];
        let end = after
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | '>'))
            .unwrap_or(after.len());
        let token = &after[..end];
        if let Ok(mut u) = Url::parse(token) {
            let _ = u.set_username("");
            let _ = u.set_password(None);
            u.set_query(None);
            u.set_fragment(None);
            out.push_str(u.as_str());
        } else {
            out.push_str("<url>");
        }
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

fn map_http_err(err: io::Error) -> MizarError {
    MizarError::InvalidInput(err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_windows_proxy_formats_and_overrides() {
        assert_eq!(
            parse_windows_proxy_server("127.0.0.1:7897", "https").as_deref(),
            Some("http://127.0.0.1:7897")
        );
        assert_eq!(
            parse_windows_proxy_server("http=127.0.0.1:8080;https=127.0.0.1:8443", "https")
                .as_deref(),
            Some("http://127.0.0.1:8443")
        );
        assert_eq!(
            parse_windows_proxy_server("http=127.0.0.1:8080;socks=127.0.0.1:1080", "https")
                .as_deref(),
            Some("http://127.0.0.1:8080")
        );

        let ov = "localhost;127.*;10.*;192.168.*;*.local;<local>";
        assert!(matches_proxy_override(ov, "192.168.1.55"));
        assert!(matches_proxy_override(ov, "nas.local"));
        assert!(matches_proxy_override(ov, "mynas"));
        assert!(!matches_proxy_override(ov, "github.com"));
        assert!(!matches_proxy_override(ov, "release-assets.githubusercontent.com"));
    }
}
