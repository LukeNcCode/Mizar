//! Cross-platform self-update discovery, China GitHub acceleration mirrors,
//! parallel node latency probing, and SHA-256-verified streaming download.
//!
//! Designed so any older version (e.g. `0.2.4`) jumps directly in a single step
//! to the newest stable GitHub Release (`0.5.0`, etc.), using fast Mainland China
//! acceleration nodes when GitHub direct access is slow or blocked, while keeping
//! strict HTTPS + SHA-256 verification as the trust anchor.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

pub const REPO_OWNER: &str = "LukeNcCode";
pub const REPO_NAME: &str = "Mizar";
pub const GITHUB_API_LATEST: &str = "https://api.github.com/repos/LukeNcCode/Mizar/releases/latest";
pub const GITHUB_RELEASES_PAGE: &str = "https://github.com/LukeNcCode/Mizar/releases";
pub const GITHUB_LATEST_MANIFEST_URL: &str =
    "https://github.com/LukeNcCode/Mizar/releases/latest/download/latest.json";
pub const GITHUB_RAW_CHANGELOG_URL: &str =
    "https://raw.githubusercontent.com/LukeNcCode/Mizar/main/CHANGELOG.md";
pub const GITHUB_PROBE_URL: &str =
    "https://raw.githubusercontent.com/LukeNcCode/Mizar/main/Cargo.toml";

const MAX_MANIFEST_BYTES: usize = 2 * 1024 * 1024; // 2 MiB
const MAX_DOWNLOAD_BYTES: u64 = 256 * 1024 * 1024; // 256 MiB
const MAX_REDIRECT_HOPS: usize = 10;

/// Built-in mirror node definition.
#[derive(Debug, Clone, Serialize)]
pub struct MirrorPreset {
    pub id: &'static str,
    pub name: &'static str,
    pub region: &'static str,
    pub prefix: &'static str,
    pub is_direct: bool,
}

/// Curated acceleration nodes verified against GitHub Releases & raw files in Mainland China,
/// plus official direct GitHub access.
pub const BUILTIN_MIRRORS: &[MirrorPreset] = &[
    MirrorPreset {
        id: "cdn_gh_proxy",
        name: "GH-Proxy CDN",
        region: "cn",
        prefix: "https://cdn.gh-proxy.org/",
        is_direct: false,
    },
    MirrorPreset {
        id: "edgeone_gh_proxy",
        name: "GH-Proxy EdgeOne",
        region: "cn",
        prefix: "https://edgeone.gh-proxy.org/",
        is_direct: false,
    },
    MirrorPreset {
        id: "hk_gh_proxy",
        name: "GH-Proxy Hong Kong",
        region: "hk",
        prefix: "https://hk.gh-proxy.org/",
        is_direct: false,
    },
    MirrorPreset {
        id: "gh_proxy_org",
        name: "GH-Proxy Main",
        region: "cn",
        prefix: "https://gh-proxy.org/",
        is_direct: false,
    },
    MirrorPreset {
        id: "gh_proxy_com",
        name: "GH-Proxy Backup",
        region: "cn",
        prefix: "https://gh-proxy.com/",
        is_direct: false,
    },
    MirrorPreset {
        id: "ghproxy_net",
        name: "GHProxy.net",
        region: "cn",
        prefix: "https://ghproxy.net/",
        is_direct: false,
    },
    MirrorPreset {
        id: "direct",
        name: "GitHub Direct",
        region: "global",
        prefix: "",
        is_direct: true,
    },
];

pub fn builtin_mirrors() -> &'static [MirrorPreset] {
    BUILTIN_MIRRORS
}

pub fn find_builtin_mirror(id: &str) -> Option<&'static MirrorPreset> {
    BUILTIN_MIRRORS.iter().find(|m| m.id == id)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub is_prerelease: bool,
}

impl SemVer {
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let without_v = trimmed
            .strip_prefix('v')
            .or_else(|| trimmed.strip_prefix('V'))
            .unwrap_or(trimmed);
        // Strip build metadata (+...)
        let no_build = without_v.split('+').next().unwrap_or(without_v);
        let (core, is_prerelease) = match no_build.split_once('-') {
            Some((c, pre)) => (c, !pre.trim().is_empty()),
            None => (no_build, false),
        };
        let mut parts = core.split('.');
        let major = parts.next()?.parse::<u64>().ok()?;
        let minor = parts.next()?.parse::<u64>().ok()?;
        let patch = parts.next()?.parse::<u64>().ok()?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self {
            major,
            minor,
            patch,
            is_prerelease,
        })
    }

    /// Returns `true` when `self` is a stable release strictly newer than `current`.
    /// Allows jumping across any number of intermediate versions in a single step.
    pub fn is_newer_stable_than(&self, current: &SemVer) -> bool {
        if self.is_prerelease {
            return false;
        }
        let mine = (self.major, self.minor, self.patch);
        let cur = (current.major, current.minor, current.patch);
        if mine > cur {
            return true;
        }
        mine == cur && current.is_prerelease
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Platform/package asset keys matching official release filenames & `latest.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UpdateAssetKey {
    WindowsX8664Setup,
    WindowsX8664Portable,
    MacosUniversalDmg,
    MacosAarch64Cli,
    LinuxX8664Appimage,
    LinuxX8664Deb,
    LinuxX8664Cli,
}

impl UpdateAssetKey {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WindowsX8664Setup => "windows-x86_64-setup",
            Self::WindowsX8664Portable => "windows-x86_64-portable",
            Self::MacosUniversalDmg => "macos-universal-dmg",
            Self::MacosAarch64Cli => "macos-aarch64-cli",
            Self::LinuxX8664Appimage => "linux-x86_64-appimage",
            Self::LinuxX8664Deb => "linux-x86_64-deb",
            Self::LinuxX8664Cli => "linux-x86_64-cli",
        }
    }

    pub fn expected_filename(self, tag: &str) -> String {
        let normalized_tag = if tag.starts_with('v') {
            tag.to_string()
        } else {
            format!("v{tag}")
        };
        match self {
            Self::WindowsX8664Setup => format!("Mizar-{normalized_tag}-windows-x86_64-setup.exe"),
            Self::WindowsX8664Portable => format!("Mizar-{normalized_tag}-windows-x86_64.zip"),
            Self::MacosUniversalDmg => format!("Mizar-{normalized_tag}-macos-universal.dmg"),
            Self::MacosAarch64Cli => format!("mizar-{normalized_tag}-macos-aarch64.tar.gz"),
            Self::LinuxX8664Appimage => format!("Mizar-{normalized_tag}-linux-x86_64.AppImage"),
            Self::LinuxX8664Deb => format!("Mizar-{normalized_tag}-linux-x86_64.deb"),
            Self::LinuxX8664Cli => format!("mizar-{normalized_tag}-linux-x86_64.tar.gz"),
        }
    }

    pub fn from_filename(name: &str) -> Option<Self> {
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".sha256") {
            return None;
        }
        if lower.ends_with("-windows-x86_64-setup.exe") {
            Some(Self::WindowsX8664Setup)
        } else if lower.ends_with("-windows-x86_64.zip") {
            Some(Self::WindowsX8664Portable)
        } else if lower.ends_with("-macos-universal.dmg") {
            Some(Self::MacosUniversalDmg)
        } else if lower.ends_with("-macos-aarch64.tar.gz") {
            Some(Self::MacosAarch64Cli)
        } else if lower.ends_with("-linux-x86_64.appimage") {
            Some(Self::LinuxX8664Appimage)
        } else if lower.ends_with("-linux-x86_64.deb") {
            Some(Self::LinuxX8664Deb)
        } else if lower.ends_with("-linux-x86_64.tar.gz") {
            Some(Self::LinuxX8664Cli)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestAsset {
    pub name: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub sha256: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseManifest {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub version: String,
    pub tag: String,
    #[serde(default)]
    pub published_at: String,
    #[serde(default)]
    pub release_url: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub assets: BTreeMap<String, ManifestAsset>,
}

fn default_schema_version() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MirrorNode {
    pub id: String,
    pub name: String,
    pub region: String,
    pub prefix: String,
    pub is_direct: bool,
}

impl From<&MirrorPreset> for MirrorNode {
    fn from(p: &MirrorPreset) -> Self {
        Self {
            id: p.id.to_string(),
            name: p.name.to_string(),
            region: p.region.to_string(),
            prefix: p.prefix.to_string(),
            is_direct: p.is_direct,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct MirrorProbeResult {
    pub id: String,
    pub name: String,
    pub region: String,
    pub prefix: String,
    pub is_direct: bool,
    pub ok: bool,
    pub latency_ms: Option<u64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MirrorProbeReport {
    pub results: Vec<MirrorProbeResult>,
    pub recommended_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub tag: String,
    pub has_update: bool,
    pub published_at: String,
    pub release_url: String,
    pub notes: String,
    pub asset_key: String,
    pub asset_available: bool,
    pub asset_name: Option<String>,
    pub asset_size: u64,
    pub asset_url: Option<String>,
    pub asset_sha256: Option<String>,
    /// `"github_api"` | `"mirror_manifest"` | `"mirror_sidecar"` | `"none"`
    pub sha256_source: String,
    pub active_mirror_id: String,
    pub active_mirror_name: String,
    pub active_mirror_prefix: String,
    pub discovery_source: String,
}

#[derive(Debug, Clone)]
pub struct DownloadProgress {
    pub phase: String,
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
    pub speed_bps: u64,
    pub mirror_id: String,
    pub mirror_name: String,
}

#[derive(Debug, Clone)]
pub struct DownloadOutcome {
    pub path: PathBuf,
    pub bytes: u64,
    pub sha256: String,
    pub mirror_id: String,
    pub mirror_name: String,
}

#[derive(Debug, Clone)]
pub struct UpdateCheckOptions {
    pub current_version: String,
    pub target_asset: UpdateAssetKey,
    /// `"auto"`, `"direct"`, `"custom"`, or any built-in mirror preset ID.
    pub mirror_mode: String,
    pub custom_mirror: String,
}

fn is_disallowed_host(host: &str) -> bool {
    let lower = host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
    if lower.is_empty()
        || lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
    {
        return true;
    }
    if let Ok(ip) = lower.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => {
                v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_unspecified()
                    || v4.is_broadcast()
                    || v4.is_multicast()
                    || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64)
            }
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    || ((v6.segments()[0] & 0xfe00) == 0xfc00)
                    || ((v6.segments()[0] & 0xffc0) == 0xfe80)
                    || v6
                        .to_ipv4_mapped()
                        .map(|m| {
                            m.is_loopback()
                                || m.is_private()
                                || m.is_link_local()
                                || m.is_unspecified()
                        })
                        .unwrap_or(false)
            }
        };
    }
    false
}

/// Validates and normalizes a user-supplied custom mirror URL.
/// Enforces `https://`, forbids embedded credentials and local/private hosts.
pub fn validate_custom_mirror(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Custom acceleration mirror URL cannot be empty".to_string());
    }
    if trimmed.len() > 256 || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("Custom mirror URL contains invalid characters or is too long".to_string());
    }
    let test_str = trimmed.replace("{url}", "https://github.com/");
    let parsed = Url::parse(&test_str)
        .map_err(|e| format!("Invalid custom mirror URL: {e}"))?;
    if parsed.scheme() != "https" {
        return Err("Custom mirror URL must use https://".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("Custom mirror URL must not contain embedded credentials".to_string());
    }
    let Some(host) = parsed.host_str() else {
        return Err("Custom mirror URL is missing a valid host".to_string());
    };
    if is_disallowed_host(host) {
        return Err("Custom mirror URL cannot target local or private network addresses".to_string());
    }
    if trimmed.contains("{url}") {
        Ok(trimmed.to_string())
    } else if trimmed.ends_with('/') {
        Ok(trimmed.to_string())
    } else {
        Ok(format!("{trimmed}/"))
    }
}

/// Ensures an asset or manifest URL strictly belongs to official Mizar GitHub origins.
pub fn validate_official_github_url(raw: &str) -> Result<Url, String> {
    let parsed = Url::parse(raw.trim()).map_err(|e| format!("Invalid GitHub URL: {e}"))?;
    if parsed.scheme() != "https" {
        return Err("Official release URL must use https://".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("Official release URL must not carry credentials".to_string());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "Missing host in URL".to_string())?
        .to_ascii_lowercase();
    let path = parsed.path();
    let repo_prefix = format!("/{REPO_OWNER}/{REPO_NAME}/");
    let ok = match host.as_str() {
        "github.com" => {
            path.len() > repo_prefix.len()
                && path[..repo_prefix.len()].eq_ignore_ascii_case(&repo_prefix)
                && path[repo_prefix.len()..].starts_with("releases/")
        }
        "raw.githubusercontent.com" => {
            path.len() > repo_prefix.len()
                && path[..repo_prefix.len()].eq_ignore_ascii_case(&repo_prefix)
        }
        "release-assets.githubusercontent.com" | "objects.githubusercontent.com" => true,
        _ => false,
    };
    if !ok {
        return Err(format!("Refusing untrusted release origin: {host}"));
    }
    Ok(parsed)
}

/// Rewrites an official GitHub URL through the given mirror prefix (empty = direct).
pub fn apply_mirror_url(official_url: &str, mirror_prefix: &str) -> Result<String, String> {
    let valid_target = validate_official_github_url(official_url)?;
    let prefix = mirror_prefix.trim();
    if prefix.is_empty() {
        return Ok(valid_target.into());
    }
    let norm = validate_custom_mirror(prefix)?;
    if norm.contains("{url}") {
        Ok(norm.replace("{url}", valid_target.as_str()))
    } else {
        Ok(format!("{norm}{}", valid_target.as_str()))
    }
}

/// Validates that a release URL points strictly to Mizar's official GitHub Releases pages.
pub fn validate_release_page_url(raw: &str) -> Result<String, String> {
    let parsed = Url::parse(raw.trim()).map_err(|e| format!("Invalid release URL: {e}"))?;
    if parsed.scheme() != "https" {
        return Err("Release page URL must use https://".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("Release page URL must not contain credentials".to_string());
    }
    let host = parsed
        .host_str()
        .unwrap_or("")
        .to_ascii_lowercase();
    let path = parsed.path();
    let allowed_base = format!("/{REPO_OWNER}/{REPO_NAME}/releases");
    let valid_path = path.eq_ignore_ascii_case(&allowed_base)
        || (path.len() > allowed_base.len()
            && path[..allowed_base.len()].eq_ignore_ascii_case(&allowed_base)
            && path.as_bytes().get(allowed_base.len()) == Some(&b'/'));
    if host != "github.com" || !valid_path {
        return Err("Release URL must point to official Mizar GitHub Releases".to_string());
    }
    Ok(parsed.into())
}

fn build_http_agent(connect_timeout: Duration, read_timeout: Duration) -> Result<ureq::Agent, String> {
    let mut builder = ureq::AgentBuilder::new()
        .timeout_connect(connect_timeout)
        .timeout_read(read_timeout)
        .timeout_write(Duration::from_secs(15))
        .redirects(0)
        .user_agent(concat!("Mizar-Updater/", env!("CARGO_PKG_VERSION")));

    #[cfg(not(target_os = "linux"))]
    {
        let tls = native_tls::TlsConnector::new()
            .map_err(|e| format!("Failed to initialize TLS engine: {e}"))?;
        builder = builder.tls_connector(Arc::new(tls));
    }

    if let Some(proxy_str) = resolve_env_proxy() {
        if let Ok(proxy) = ureq::Proxy::new(&proxy_str) {
            builder = builder.proxy(proxy);
        }
    }

    Ok(builder.build())
}

fn resolve_env_proxy() -> Option<String> {
    for key in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy"] {
        if let Ok(val) = std::env::var(key) {
            let t = val.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    None
}

fn validate_redirect_url(next: &Url) -> Result<(), String> {
    if next.scheme() != "https" {
        return Err(format!("Refusing non-HTTPS redirect scheme '{}'", next.scheme()));
    }
    if !next.username().is_empty() || next.password().is_some() {
        return Err("Refusing redirect with embedded credentials".to_string());
    }
    let host = next.host_str().ok_or_else(|| "Redirect missing host".to_string())?;
    if is_disallowed_host(host) {
        return Err(format!("Refusing redirect to private/local host '{host}'"));
    }
    Ok(())
}

fn get_with_safe_redirects(
    agent: &ureq::Agent,
    initial_url: &str,
    accept: &str,
) -> Result<(ureq::Response, Url), String> {
    let mut current = Url::parse(initial_url).map_err(|e| format!("Invalid URL: {e}"))?;
    validate_redirect_url(&current)?;
    for _hop in 0..=MAX_REDIRECT_HOPS {
        let req = agent
            .get(current.as_str())
            .set("Accept", accept)
            .set("Cache-Control", "no-cache");
        let resp = match req.call() {
            Ok(r) => r,
            Err(ureq::Error::Status(code, _)) => {
                return Err(format!("HTTP {code}"));
            }
            Err(ureq::Error::Transport(t)) => {
                return Err(format!("Network error: {}", t.message().unwrap_or("connection failed")));
            }
        };
        let status = resp.status();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            let loc = resp
                .header("Location")
                .ok_or_else(|| format!("HTTP {status} redirect missing Location header"))?;
            let next = current
                .join(loc)
                .map_err(|e| format!("Invalid redirect URL: {e}"))?;
            validate_redirect_url(&next)?;
            current = next;
            continue;
        }
        if status == 200 {
            return Ok((resp, current));
        }
        return Err(format!("Unexpected HTTP status {status}"));
    }
    Err("Too many HTTP redirects".to_string())
}

fn fetch_text_limited(
    agent: &ureq::Agent,
    url: &str,
    accept: &str,
    max_bytes: usize,
) -> Result<String, String> {
    let (resp, _) = get_with_safe_redirects(agent, url, accept)?;
    let mut reader = resp.into_reader().take((max_bytes as u64) + 1);
    let mut buf = Vec::new();
    reader
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed reading HTTP response: {e}"))?;
    if buf.len() > max_bytes {
        return Err("HTTP response exceeded safety limit".to_string());
    }
    String::from_utf8(buf).map_err(|_| "Response is not valid UTF-8".to_string())
}

/// Parses a `.sha256` sidecar file (`<64-hex>  <filename>` or bare `<64-hex>`).
pub fn parse_sha256_text(text: &str) -> Option<String> {
    let token = text
        .trim()
        .trim_start_matches('\u{feff}')
        .split_whitespace()
        .next()?;
    normalize_sha256(token)
}

pub fn normalize_sha256(raw: &str) -> Option<String> {
    let s = raw
        .trim()
        .strip_prefix("sha256:")
        .or_else(|| raw.trim().strip_prefix("SHA256:"))
        .unwrap_or(raw.trim());
    if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(s.to_ascii_lowercase())
    } else {
        None
    }
}

/// Extracts the latest stable version header (`## [X.Y.Z] - YYYY-MM-DD`) and its section body
/// from `CHANGELOG.md` as an offline/GFW fallback when `api.github.com` and `latest.json`
/// are unavailable.
pub fn parse_latest_from_changelog(changelog: &str) -> Option<(SemVer, String, String)> {
    let mut lines = changelog.lines().peekable();
    let mut found_ver: Option<SemVer> = None;
    let mut found_date = String::new();
    let mut body_lines = Vec::new();

    while let Some(line) = lines.next() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("## [") {
            if found_ver.is_some() {
                break;
            }
            if let Some((ver_part, after)) = rest.split_once(']') {
                if let Some(ver) = SemVer::parse(ver_part) {
                    if !ver.is_prerelease {
                        found_ver = Some(ver);
                        if let Some(date_part) = after.trim().strip_prefix('-') {
                            found_date = date_part.trim().to_string();
                        }
                        continue;
                    }
                }
            }
        } else if found_ver.is_some() {
            body_lines.push(line);
        }
    }

    found_ver.map(|v| (v, found_date, body_lines.join("\n").trim().to_string()))
}

fn probe_single_mirror(node: &MirrorNode, timeout: Duration) -> MirrorProbeResult {
    let started = Instant::now();
    let target_url = match apply_mirror_url(GITHUB_PROBE_URL, &node.prefix) {
        Ok(u) => u,
        Err(e) => {
            return MirrorProbeResult {
                id: node.id.clone(),
                name: node.name.clone(),
                region: node.region.clone(),
                prefix: node.prefix.clone(),
                is_direct: node.is_direct,
                ok: false,
                latency_ms: None,
                error: Some(e),
            };
        }
    };
    let agent = match build_http_agent(timeout, timeout) {
        Ok(a) => a,
        Err(e) => {
            return MirrorProbeResult {
                id: node.id.clone(),
                name: node.name.clone(),
                region: node.region.clone(),
                prefix: node.prefix.clone(),
                is_direct: node.is_direct,
                ok: false,
                latency_ms: None,
                error: Some(e),
            };
        }
    };
    match fetch_text_limited(&agent, &target_url, "text/plain, */*", 64 * 1024) {
        Ok(body) if body.contains("[workspace]") && body.contains("mizar-core") => {
            let elapsed = started.elapsed().as_millis().max(1) as u64;
            MirrorProbeResult {
                id: node.id.clone(),
                name: node.name.clone(),
                region: node.region.clone(),
                prefix: node.prefix.clone(),
                is_direct: node.is_direct,
                ok: true,
                latency_ms: Some(elapsed),
                error: None,
            }
        }
        Ok(_) => MirrorProbeResult {
            id: node.id.clone(),
            name: node.name.clone(),
            region: node.region.clone(),
            prefix: node.prefix.clone(),
            is_direct: node.is_direct,
            ok: false,
            latency_ms: None,
            error: Some("Mirror returned unexpected probe payload".to_string()),
        },
        Err(e) => MirrorProbeResult {
            id: node.id.clone(),
            name: node.name.clone(),
            region: node.region.clone(),
            prefix: node.prefix.clone(),
            is_direct: node.is_direct,
            ok: false,
            latency_ms: None,
            error: Some(e),
        },
    }
}

/// Probes all built-in mirrors (and an optional custom mirror) concurrently and returns
/// results sorted by availability + lowest latency.
pub fn probe_mirrors(custom_mirror: Option<&str>, timeout_secs: u64) -> MirrorProbeReport {
    let mut nodes: Vec<MirrorNode> = BUILTIN_MIRRORS.iter().map(MirrorNode::from).collect();
    if let Some(raw) = custom_mirror.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(norm) = validate_custom_mirror(raw) {
            nodes.push(MirrorNode {
                id: "custom".to_string(),
                name: "Custom Mirror".to_string(),
                region: "custom".to_string(),
                prefix: norm,
                is_direct: false,
            });
        }
    }

    let timeout = Duration::from_secs(timeout_secs.clamp(2, 15));
    let mut handles = Vec::with_capacity(nodes.len());
    for node in nodes {
        handles.push(std::thread::spawn(move || probe_single_mirror(&node, timeout)));
    }
    let mut results: Vec<MirrorProbeResult> = handles
        .into_iter()
        .filter_map(|h| h.join().ok())
        .collect();

    results.sort_by(|a, b| {
        b.ok.cmp(&a.ok)
            .then_with(|| a.latency_ms.unwrap_or(u64::MAX).cmp(&b.latency_ms.unwrap_or(u64::MAX)))
    });

    let recommended_id = results.iter().find(|r| r.ok).map(|r| r.id.clone());
    MirrorProbeReport {
        results,
        recommended_id,
    }
}

#[derive(Debug, Deserialize)]
struct GithubApiRelease {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    assets: Vec<GithubApiAsset>,
}

#[derive(Debug, Deserialize)]
struct GithubApiAsset {
    name: String,
    #[serde(default)]
    size: u64,
    browser_download_url: String,
    #[serde(default)]
    digest: Option<String>,
}

fn fetch_manifest_from_github_api(timeout: Duration) -> Result<ReleaseManifest, String> {
    let agent = build_http_agent(timeout, timeout)?;
    let raw = fetch_text_limited(
        &agent,
        GITHUB_API_LATEST,
        "application/vnd.github+json",
        MAX_MANIFEST_BYTES,
    )?;
    let rel: GithubApiRelease =
        serde_json::from_str(&raw).map_err(|e| format!("Invalid GitHub Release JSON: {e}"))?;
    if rel.draft || rel.prerelease {
        return Err("Latest GitHub release is a draft or prerelease".to_string());
    }
    let ver = SemVer::parse(&rel.tag_name)
        .ok_or_else(|| format!("Invalid release tag '{}'", rel.tag_name))?;
    let mut assets = BTreeMap::new();
    for a in &rel.assets {
        let Some(key) = UpdateAssetKey::from_filename(&a.name) else {
            continue;
        };
        if validate_official_github_url(&a.browser_download_url).is_err() {
            continue;
        }
        let sha256 = a
            .digest
            .as_deref()
            .and_then(normalize_sha256)
            .unwrap_or_default();
        assets.insert(
            key.as_str().to_string(),
            ManifestAsset {
                name: a.name.clone(),
                size: a.size,
                sha256,
                url: a.browser_download_url.clone(),
            },
        );
    }
    let release_url = rel
        .html_url
        .as_deref()
        .and_then(|u| validate_release_page_url(u).ok())
        .unwrap_or_else(|| format!("{GITHUB_RELEASES_PAGE}/tag/{}", rel.tag_name));
    Ok(ReleaseManifest {
        schema_version: 1,
        version: ver.to_string(),
        tag: rel.tag_name,
        published_at: rel.published_at.unwrap_or_default(),
        release_url,
        notes: rel.body.unwrap_or_default().trim().to_string(),
        assets,
    })
}

fn fetch_manifest_via_mirror(node: &MirrorNode, timeout: Duration) -> Result<ReleaseManifest, String> {
    let url = apply_mirror_url(GITHUB_LATEST_MANIFEST_URL, &node.prefix)?;
    let agent = build_http_agent(timeout, timeout)?;
    let raw = fetch_text_limited(&agent, &url, "application/json, */*", MAX_MANIFEST_BYTES)?;
    let mut manifest: ReleaseManifest =
        serde_json::from_str(&raw).map_err(|e| format!("Invalid latest.json manifest: {e}"))?;
    // Sanitize all URLs & hashes from mirror-delivered manifest strictly
    let ver = SemVer::parse(&manifest.version)
        .or_else(|| SemVer::parse(&manifest.tag))
        .ok_or_else(|| "Manifest has invalid version".to_string())?;
    manifest.version = ver.to_string();
    if manifest.tag.trim().is_empty() {
        manifest.tag = format!("v{ver}");
    }
    manifest.release_url = validate_release_page_url(&manifest.release_url)
        .unwrap_or_else(|_| format!("{GITHUB_RELEASES_PAGE}/tag/{}", manifest.tag));
    manifest.assets.retain(|_, asset| {
        validate_official_github_url(&asset.url).is_ok()
    });
    for asset in manifest.assets.values_mut() {
        asset.sha256 = normalize_sha256(&asset.sha256).unwrap_or_default();
    }
    Ok(manifest)
}

fn fetch_sha256_sidecar(
    official_asset_url: &str,
    candidates: &[MirrorNode],
    timeout: Duration,
) -> Option<(String, String)> {
    let sidecar_url = format!("{official_asset_url}.sha256");
    let agent = build_http_agent(timeout, timeout).ok()?;
    for node in candidates {
        let Ok(url) = apply_mirror_url(&sidecar_url, &node.prefix) else {
            continue;
        };
        if let Ok(text) = fetch_text_limited(&agent, &url, "text/plain, */*", 4096) {
            if let Some(hash) = parse_sha256_text(&text) {
                let src = if node.is_direct {
                    "github_sidecar".to_string()
                } else {
                    "mirror_sidecar".to_string()
                };
                return Some((hash, src));
            }
        }
    }
    None
}

fn fetch_fallback_via_changelog(
    node: &MirrorNode,
    target_asset: UpdateAssetKey,
    timeout: Duration,
) -> Result<(ReleaseManifest, String), String> {
    let changelog_url = apply_mirror_url(GITHUB_RAW_CHANGELOG_URL, &node.prefix)?;
    let agent = build_http_agent(timeout, timeout)?;
    let raw = fetch_text_limited(&agent, &changelog_url, "text/plain, */*", MAX_MANIFEST_BYTES)?;
    let (ver, date, notes) = parse_latest_from_changelog(&raw)
        .ok_or_else(|| "Could not parse latest version from CHANGELOG.md".to_string())?;
    let tag = format!("v{ver}");
    let fname = target_asset.expected_filename(&tag);
    let asset_url = format!("https://github.com/{REPO_OWNER}/{REPO_NAME}/releases/download/{tag}/{fname}");
    let sidecar_url = format!("{asset_url}.sha256");
    let mirrored_sidecar = apply_mirror_url(&sidecar_url, &node.prefix)?;
    let sidecar_text = fetch_text_limited(&agent, &mirrored_sidecar, "text/plain, */*", 4096)
        .map_err(|e| format!("Release {tag} asset checksum not published yet: {e}"))?;
    let sha256 = parse_sha256_text(&sidecar_text)
        .ok_or_else(|| format!("Invalid SHA-256 sidecar for {fname}"))?;
    let mut assets = BTreeMap::new();
    assets.insert(
        target_asset.as_str().to_string(),
        ManifestAsset {
            name: fname,
            size: 0,
            sha256,
            url: asset_url,
        },
    );
    let manifest = ReleaseManifest {
        schema_version: 1,
        version: ver.to_string(),
        tag: tag.clone(),
        published_at: date,
        release_url: format!("{GITHUB_RELEASES_PAGE}/tag/{tag}"),
        notes,
        assets,
    };
    let src = if node.is_direct {
        "github_sidecar".to_string()
    } else {
        "mirror_sidecar".to_string()
    };
    Ok((manifest, src))
}

/// Builds an ordered failover chain of mirror nodes for the user's selected mode.
pub fn resolve_mirror_candidates(
    mirror_mode: &str,
    custom_mirror: &str,
    auto_probe: bool,
) -> Result<Vec<MirrorNode>, String> {
    let mode = mirror_mode.trim();
    if mode.eq_ignore_ascii_case("direct") {
        let direct = find_builtin_mirror("direct").unwrap();
        return Ok(vec![MirrorNode::from(direct)]);
    }
    if mode.eq_ignore_ascii_case("custom") {
        let norm = validate_custom_mirror(custom_mirror)?;
        let mut out = vec![MirrorNode {
            id: "custom".to_string(),
            name: "Custom Mirror".to_string(),
            region: "custom".to_string(),
            prefix: norm,
            is_direct: false,
        }];
        if let Some(direct) = find_builtin_mirror("direct") {
            out.push(MirrorNode::from(direct));
        }
        return Ok(out);
    }
    if let Some(preset) = find_builtin_mirror(mode) {
        let mut out = vec![MirrorNode::from(preset)];
        for other in BUILTIN_MIRRORS {
            if other.id != preset.id {
                out.push(MirrorNode::from(other));
            }
        }
        return Ok(out);
    }
    // Default / "auto": probe concurrently if requested, then fall back to curated order.
    if auto_probe {
        let report = probe_mirrors(None, 4);
        let mut out: Vec<MirrorNode> = report
            .results
            .iter()
            .filter(|r| r.ok)
            .map(|r| MirrorNode {
                id: r.id.clone(),
                name: r.name.clone(),
                region: r.region.clone(),
                prefix: r.prefix.clone(),
                is_direct: r.is_direct,
            })
            .collect();
        if !out.is_empty() {
            for p in BUILTIN_MIRRORS {
                if !out.iter().any(|x| x.id == p.id) {
                    out.push(MirrorNode::from(p));
                }
            }
            return Ok(out);
        }
    }
    Ok(BUILTIN_MIRRORS.iter().map(MirrorNode::from).collect())
}

/// Checks for the newest stable Mizar release using dual-channel discovery (GitHub Releases API
/// + mirrored `latest.json` manifest + mirrored `CHANGELOG.md` + `.sha256` fallback).
/// Always points directly to the latest stable version so upgrades jump in a single step.
pub fn check_for_update(opts: &UpdateCheckOptions) -> Result<UpdateCheckResult, String> {
    let current = SemVer::parse(&opts.current_version)
        .ok_or_else(|| format!("Invalid current version '{}'", opts.current_version))?;
    let candidates = resolve_mirror_candidates(&opts.mirror_mode, &opts.custom_mirror, true)?;
    let primary = candidates
        .first()
        .cloned()
        .ok_or_else(|| "No update mirror candidates available".to_string())?;

    // Run GitHub API (authoritative digest) & primary mirror latest.json concurrently!
    let api_handle = std::thread::spawn(|| fetch_manifest_from_github_api(Duration::from_secs(5)));
    let mirror_candidates_clone = candidates.clone();
    let manifest_handle = std::thread::spawn(move || {
        for node in mirror_candidates_clone.iter().take(3) {
            if let Ok(m) = fetch_manifest_via_mirror(node, Duration::from_secs(5)) {
                return Some((m, node.clone()));
            }
        }
        None
    });

    let api_res = api_handle.join().ok().and_then(|r| r.ok());
    let mirror_res = manifest_handle.join().ok().flatten();

    let mut active_mirror = primary.clone();
    let (mut manifest, discovery_source, mut sha256_source) = match (api_res, mirror_res) {
        (Some(api_m), Some((mir_m, mir_node))) => {
            active_mirror = mir_node;
            // Prefer authoritative GitHub API manifest; enrich missing SHA-256 from mirror manifest only if needed
            let mut merged = api_m;
            for (k, v) in merged.assets.iter_mut() {
                if v.sha256.is_empty() {
                    if let Some(ma) = mir_m.assets.get(k) {
                        if !ma.sha256.is_empty() && ma.name == v.name {
                            v.sha256 = ma.sha256.clone();
                        }
                    }
                }
            }
            if merged.notes.is_empty() && !mir_m.notes.is_empty() {
                merged.notes = mir_m.notes;
            }
            (merged, "github_api".to_string(), "github_api".to_string())
        }
        (Some(api_m), None) => (api_m, "github_api".to_string(), "github_api".to_string()),
        (None, Some((mir_m, mir_node))) => {
            active_mirror = mir_node;
            let src = if active_mirror.is_direct {
                "github_manifest".to_string()
            } else {
                "mirror_manifest".to_string()
            };
            (mir_m, src.clone(), src)
        }
        (None, None) => {
            // Fallback for older releases without latest.json when api.github.com is unreachable
            let mut last_err = "Unable to reach GitHub or any acceleration mirror".to_string();
            let mut fallback_hit = None;
            for node in candidates.iter().take(4) {
                match fetch_fallback_via_changelog(node, opts.target_asset, Duration::from_secs(6)) {
                    Ok((m, src)) => {
                        active_mirror = node.clone();
                        fallback_hit = Some((m, src));
                        break;
                    }
                    Err(e) => last_err = e,
                }
            }
            let (m, src) = fallback_hit.ok_or(last_err)?;
            (m, "changelog_mirror".to_string(), src)
        }
    };

    let latest = SemVer::parse(&manifest.version)
        .or_else(|| SemVer::parse(&manifest.tag))
        .ok_or_else(|| format!("Invalid latest version '{}'", manifest.version))?;
    let has_update = latest.is_newer_stable_than(&current);

    let key_str = opts.target_asset.as_str();
    let mut asset = manifest.assets.remove(key_str);

    // Ensure the target asset carries a verified SHA-256 digest (fetching .sha256 sidecar if absent)
    if let Some(ref mut a) = asset {
        if a.sha256.is_empty() {
            if let Some((hash, src)) =
                fetch_sha256_sidecar(&a.url, &candidates, Duration::from_secs(6))
            {
                a.sha256 = hash;
                sha256_source = src;
            } else {
                sha256_source = "none".to_string();
            }
        }
    }

    let (asset_available, asset_name, asset_size, asset_url, asset_sha256) = match asset {
        Some(a) => (
            true,
            Some(a.name),
            a.size,
            Some(a.url),
            if a.sha256.is_empty() {
                None
            } else {
                Some(a.sha256)
            },
        ),
        None => (false, None, 0, None, None),
    };

    Ok(UpdateCheckResult {
        current_version: current.to_string(),
        latest_version: latest.to_string(),
        tag: manifest.tag,
        has_update,
        published_at: manifest.published_at,
        release_url: manifest.release_url,
        notes: manifest.notes,
        asset_key: key_str.to_string(),
        asset_available,
        asset_name,
        asset_size,
        asset_url,
        asset_sha256,
        sha256_source,
        active_mirror_id: active_mirror.id,
        active_mirror_name: active_mirror.name,
        active_mirror_prefix: active_mirror.prefix,
        discovery_source,
    })
}

/// Downloads an official release asset through the ordered mirror chain (with automatic
/// failover), verifying its streaming SHA-256 digest against `expected_sha256` before
/// atomically committing `dest_path`.
pub fn download_update_asset<F>(
    official_asset_url: &str,
    expected_sha256: &str,
    expected_size: u64,
    dest_path: &Path,
    candidates: &[MirrorNode],
    cancel: &AtomicBool,
    mut on_progress: F,
) -> Result<DownloadOutcome, String>
where
    F: FnMut(DownloadProgress),
{
    validate_official_github_url(official_asset_url)?;
    let expected_hex = normalize_sha256(expected_sha256)
        .ok_or_else(|| "Missing or invalid expected SHA-256 checksum; refusing unverified update".to_string())?;

    if candidates.is_empty() {
        return Err("No download nodes configured".to_string());
    }
    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed creating update staging directory: {e}"))?;
    }

    let part_path = dest_path.with_extension("part");
    let mut errors = Vec::new();

    for node in candidates {
        if cancel.load(Ordering::Relaxed) {
            let _ = fs::remove_file(&part_path);
            return Err("CANCELLED".to_string());
        }
        let download_url = match apply_mirror_url(official_asset_url, &node.prefix) {
            Ok(u) => u,
            Err(e) => {
                errors.push(format!("{}: {e}", node.name));
                continue;
            }
        };

        on_progress(DownloadProgress {
            phase: "connecting".to_string(),
            downloaded_bytes: 0,
            total_bytes: expected_size,
            speed_bps: 0,
            mirror_id: node.id.clone(),
            mirror_name: node.name.clone(),
        });

        let agent = match build_http_agent(Duration::from_secs(12), Duration::from_secs(30)) {
            Ok(a) => a,
            Err(e) => {
                errors.push(format!("{}: {e}", node.name));
                continue;
            }
        };

        let (resp, _) = match get_with_safe_redirects(&agent, &download_url, "application/octet-stream, */*") {
            Ok(r) => r,
            Err(e) => {
                errors.push(format!("{}: {e}", node.name));
                continue;
            }
        };

        let content_len = resp
            .header("Content-Length")
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(expected_size);
        if content_len > MAX_DOWNLOAD_BYTES {
            errors.push(format!("{}: file exceeds 256 MiB safety limit", node.name));
            continue;
        }

        let _ = fs::remove_file(&part_path);
        let mut file = File::create(&part_path)
            .map_err(|e| format!("Failed creating staging file: {e}"))?;
        let mut reader = resp.into_reader();
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 32 * 1024];
        let mut downloaded: u64 = 0;
        let started = Instant::now();
        let mut last_emit = Instant::now() - Duration::from_millis(200);
        let mut failed_read: Option<String> = None;

        loop {
            if cancel.load(Ordering::Relaxed) {
                drop(file);
                let _ = fs::remove_file(&part_path);
                return Err("CANCELLED".to_string());
            }
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    downloaded = downloaded.saturating_add(n as u64);
                    if downloaded > MAX_DOWNLOAD_BYTES {
                        failed_read = Some("Download exceeded 256 MiB safety cap".to_string());
                        break;
                    }
                    if let Err(e) = file.write_all(&buf[..n]) {
                        failed_read = Some(format!("Disk write error: {e}"));
                        break;
                    }
                    hasher.update(&buf[..n]);
                    let now = Instant::now();
                    if now.duration_since(last_emit).as_millis() >= 80 {
                        last_emit = now;
                        let secs = started.elapsed().as_secs_f64().max(0.05);
                        let speed_bps = (downloaded as f64 / secs) as u64;
                        on_progress(DownloadProgress {
                            phase: "downloading".to_string(),
                            downloaded_bytes: downloaded,
                            total_bytes: content_len.max(downloaded),
                            speed_bps,
                            mirror_id: node.id.clone(),
                            mirror_name: node.name.clone(),
                        });
                    }
                }
                Err(e) => {
                    failed_read = Some(format!("Stream interrupted: {e}"));
                    break;
                }
            }
        }

        if let Some(err) = failed_read {
            drop(file);
            let _ = fs::remove_file(&part_path);
            errors.push(format!("{}: {err}", node.name));
            continue;
        }
        if let Err(e) = file.flush() {
            drop(file);
            let _ = fs::remove_file(&part_path);
            errors.push(format!("{}: flush error: {e}", node.name));
            continue;
        }
        drop(file);

        on_progress(DownloadProgress {
            phase: "verifying".to_string(),
            downloaded_bytes: downloaded,
            total_bytes: downloaded,
            speed_bps: 0,
            mirror_id: node.id.clone(),
            mirror_name: node.name.clone(),
        });

        let digest = hasher.finalize();
        let actual_hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        if actual_hex != expected_hex {
            let _ = fs::remove_file(&part_path);
            errors.push(format!(
                "{}: SHA-256 mismatch (expected {}, got {})",
                node.name,
                &expected_hex[..12],
                &actual_hex[..12]
            ));
            continue;
        }

        if dest_path.exists() {
            let _ = fs::remove_file(dest_path);
        }
        fs::rename(&part_path, dest_path)
            .map_err(|e| format!("Failed finalizing downloaded package: {e}"))?;

        return Ok(DownloadOutcome {
            path: dest_path.to_path_buf(),
            bytes: downloaded,
            sha256: actual_hex,
            mirror_id: node.id.clone(),
            mirror_name: node.name.clone(),
        });
    }

    let _ = fs::remove_file(&part_path);
    Err(format!("All download nodes failed: {}", errors.join(" | ")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_supports_direct_multi_version_jumps_and_ignores_prerelease() {
        let v024 = SemVer::parse("0.2.4").unwrap();
        let v025 = SemVer::parse("v0.2.5").unwrap();
        let v050 = SemVer::parse("v0.5.0").unwrap();
        let v100 = SemVer::parse("1.0.0").unwrap();
        let rc = SemVer::parse("v0.3.0-rc.1").unwrap();

        assert!(v025.is_newer_stable_than(&v024));
        assert!(v050.is_newer_stable_than(&v024));
        assert!(v100.is_newer_stable_than(&v024));
        assert!(!v024.is_newer_stable_than(&v024));
        assert!(!v024.is_newer_stable_than(&v025));
        assert!(!rc.is_newer_stable_than(&v024));
        // Upgrading from prerelease to matching stable is allowed
        assert!(SemVer::parse("0.3.0").unwrap().is_newer_stable_than(&rc));
    }

    #[test]
    fn custom_mirror_validation_enforces_https_and_blocks_ssrf() {
        assert_eq!(
            validate_custom_mirror("https://cdn.gh-proxy.org").unwrap(),
            "https://cdn.gh-proxy.org/"
        );
        assert_eq!(
            validate_custom_mirror("https://proxy.example.com/gh/{url}").unwrap(),
            "https://proxy.example.com/gh/{url}"
        );
        for bad in [
            "",
            "http://cdn.gh-proxy.org/",
            "https://user:pass@cdn.gh-proxy.org/",
            "https://127.0.0.1/",
            "https://localhost/",
            "https://192.168.1.10/",
            "https://10.0.0.1/",
            "https://169.254.169.254/",
            "https://[::1]/",
            "https://mirror.local/",
            "https://bad mirror.com/",
        ] {
            assert!(
                validate_custom_mirror(bad).is_err(),
                "expected rejection for custom mirror: {bad}"
            );
        }
    }

    #[test]
    fn official_github_url_and_mirror_rewrite() {
        let raw = "https://github.com/LukeNcCode/Mizar/releases/download/v0.2.4/Mizar-v0.2.4-windows-x86_64-setup.exe";
        assert_eq!(
            apply_mirror_url(raw, "").unwrap(),
            raw
        );
        assert_eq!(
            apply_mirror_url(raw, "https://cdn.gh-proxy.org/").unwrap(),
            format!("https://cdn.gh-proxy.org/{raw}")
        );
        assert!(validate_official_github_url("https://evil.example.com/Mizar.exe").is_err());
        assert!(validate_official_github_url("https://github.com/OtherUser/OtherRepo/releases/download/v1/x.exe").is_err());
        assert!(validate_release_page_url("https://github.com/LukeNcCode/Mizar/releases/tag/v0.2.4").is_ok());
        assert!(validate_release_page_url("https://github.com/LukeNcCode/Mizar/issues/1").is_err());
    }

    #[test]
    fn changelog_and_sha256_parsers_work() {
        let sample = "# Changelog\n\n## [0.2.5] - 2026-12-28\n\n### Added\n- Auto update\n\n## [0.2.4] - 2026-12-26\n- Old\n";
        let (ver, date, notes) = parse_latest_from_changelog(sample).unwrap();
        assert_eq!(ver.to_string(), "0.2.5");
        assert_eq!(date, "2026-12-28");
        assert!(notes.contains("Auto update"));
        assert!(!notes.contains("Old"));

        let hash = "fcc457d456a6bed212662955a10abbda875ebaee1ad6c17ea7474451ac10c68c";
        assert_eq!(
            parse_sha256_text(&format!("{hash}  Mizar-v0.2.4-windows-x86_64-setup.exe\r\n")).unwrap(),
            hash
        );
        assert_eq!(normalize_sha256(&format!("sha256:{hash}")).unwrap(), hash);
        assert!(normalize_sha256("not-a-hash").is_none());
    }

    #[test]
    fn asset_filename_classification_roundtrips() {
        for key in [
            UpdateAssetKey::WindowsX8664Setup,
            UpdateAssetKey::WindowsX8664Portable,
            UpdateAssetKey::MacosUniversalDmg,
            UpdateAssetKey::MacosAarch64Cli,
            UpdateAssetKey::LinuxX8664Appimage,
            UpdateAssetKey::LinuxX8664Deb,
            UpdateAssetKey::LinuxX8664Cli,
        ] {
            let name = key.expected_filename("v0.2.5");
            assert_eq!(UpdateAssetKey::from_filename(&name), Some(key));
            assert_eq!(UpdateAssetKey::from_filename(&format!("{name}.sha256")), None);
        }
    }
}
