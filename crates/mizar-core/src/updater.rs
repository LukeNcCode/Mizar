//! Cross-platform self-update discovery, China GitHub acceleration mirrors,
//! parallel node latency probing, offline Ed25519 manifest signature verification,
//! and SHA-256-verified streaming download.
//!
//! Designed so any older version (e.g. `0.2.4`) jumps directly in a single step
//! to the newest stable GitHub Release (`0.5.0`, etc.), using fast Mainland China
//! acceleration nodes when GitHub direct access is slow or blocked, while enforcing
//! offline Ed25519 release signing + strict HTTPS + SHA-256 verification so mirrors
//! remain untrusted transport relays.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

use crate::atomic_replace_file;

pub const REPO_OWNER: &str = "LukeNcCode";
pub const REPO_NAME: &str = "Mizar";
pub const GITHUB_API_LATEST: &str = "https://api.github.com/repos/LukeNcCode/Mizar/releases/latest";
pub const GITHUB_RELEASES_PAGE: &str = "https://github.com/LukeNcCode/Mizar/releases";
pub const GITHUB_LATEST_MANIFEST_URL: &str =
    "https://github.com/LukeNcCode/Mizar/releases/latest/download/latest.json";
pub const GITHUB_LATEST_MANIFEST_SIG_URL: &str =
    "https://github.com/LukeNcCode/Mizar/releases/latest/download/latest.json.sig";
pub const GITHUB_RAW_CHANGELOG_URL: &str =
    "https://raw.githubusercontent.com/LukeNcCode/Mizar/main/CHANGELOG.md";
pub const GITHUB_PROBE_URL: &str =
    "https://raw.githubusercontent.com/LukeNcCode/Mizar/main/Cargo.toml";

/// Embedded offline Ed25519 release-manifest verifying public key (32 bytes).
/// Mirrors can relay `latest.json` and `latest.json.sig`, but cannot forge a valid signature.
pub const RELEASE_MANIFEST_PUBLIC_KEY: [u8; 32] = [
    0x2e, 0x6c, 0xc1, 0x2c, 0x65, 0x94, 0xb2, 0x79, 0x3c, 0x4f, 0xb2, 0xc9, 0xdf, 0x09, 0x96,
    0x26, 0x94, 0x87, 0xc7, 0x7a, 0x5e, 0x58, 0xbb, 0x1b, 0xd9, 0x44, 0x4c, 0x67, 0x41, 0x19,
    0xf0, 0x34,
];

const MANIFEST_SIG_DOMAIN: &[u8] = b"Mizar-Release-Manifest-v1\n";
const MANIFEST_SIG_PREFIX: &str = "mizar-ed25519-v1:";

const MAX_MANIFEST_BYTES: usize = 2 * 1024 * 1024; // 2 MiB
const MAX_SIG_BYTES: usize = 512;
const MAX_DOWNLOAD_BYTES: u64 = 256 * 1024 * 1024; // 256 MiB
const MAX_REDIRECT_HOPS: usize = 5;
const MAX_MIRROR_DOWNLOAD_SECS: u64 = 20 * 60; // 20 min per mirror hard cap
const STALL_WINDOW_SECS: u64 = 20;
const MIN_STALL_BYTES_PER_WINDOW: u64 = 32 * 1024; // < ~1.6 KiB/s over 20s triggers failover

const GITHUB_DIRECT_REDIRECT_HOSTS: &[&str] = &[
    "github.com",
    "api.github.com",
    "raw.githubusercontent.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "codeload.github.com",
];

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
    pub prerelease: Option<String>,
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
        let (core, prerelease) = match no_build.split_once('-') {
            Some((c, pre)) => {
                let pre_clean = pre.trim();
                if pre_clean.is_empty()
                    || !pre_clean
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
                {
                    return None;
                }
                (c, Some(pre_clean.to_string()))
            }
            None => (no_build, None),
        };
        let mut parts = core.split('.');
        let major = parts.next()?.parse::<u64>().ok()?;
        let minor = parts.next()?.parse::<u64>().ok()?;
        let patch = parts.next()?.parse::<u64>().ok()?;
        if parts.next().is_some() {
            return None;
        }
        let is_prerelease = prerelease.is_some();
        Some(Self {
            major,
            minor,
            patch,
            is_prerelease,
            prerelease,
        })
    }

    pub fn stable_tuple(&self) -> (u64, u64, u64) {
        (self.major, self.minor, self.patch)
    }

    pub fn canonical_stable_tag(&self) -> Option<String> {
        if self.is_prerelease {
            None
        } else {
            Some(format!("v{}.{}.{}", self.major, self.minor, self.patch))
        }
    }

    /// Returns `true` when `self` is a stable release strictly newer than `current`.
    /// Allows jumping across any number of intermediate versions in a single step.
    pub fn is_newer_stable_than(&self, current: &SemVer) -> bool {
        if self.is_prerelease {
            return false;
        }
        let mine = self.stable_tuple();
        let cur = current.stable_tuple();
        if mine > cur {
            return true;
        }
        mine == cur && current.is_prerelease
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.prerelease {
            Some(pre) => write!(f, "{}.{}.{}-{pre}", self.major, self.minor, self.patch),
            None => write!(f, "{}.{}.{}", self.major, self.minor, self.patch),
        }
    }
}

/// Platform/package asset keys matching official release filenames & `latest.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UpdateAssetKey {
    #[serde(rename = "windows-x86_64-setup")]
    WindowsX8664Setup,
    #[serde(rename = "windows-x86_64-portable")]
    WindowsX8664Portable,
    #[serde(rename = "macos-universal-dmg")]
    MacosUniversalDmg,
    #[serde(rename = "macos-aarch64-cli")]
    MacosAarch64Cli,
    #[serde(rename = "linux-x86_64-appimage")]
    LinuxX8664Appimage,
    #[serde(rename = "linux-x86_64-deb")]
    LinuxX8664Deb,
    #[serde(rename = "linux-x86_64-cli")]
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

    pub fn from_key_str(s: &str) -> Option<Self> {
        match s {
            "windows-x86_64-setup" => Some(Self::WindowsX8664Setup),
            "windows-x86_64-portable" => Some(Self::WindowsX8664Portable),
            "macos-universal-dmg" => Some(Self::MacosUniversalDmg),
            "macos-aarch64-cli" => Some(Self::MacosAarch64Cli),
            "linux-x86_64-appimage" => Some(Self::LinuxX8664Appimage),
            "linux-x86_64-deb" => Some(Self::LinuxX8664Deb),
            "linux-x86_64-cli" => Some(Self::LinuxX8664Cli),
            _ => None,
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
        if lower.ends_with(".sha256") || lower.ends_with(".sig") {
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

/// Validates a stable release tag strictly (`vMAJOR.MINOR.PATCH`).
pub fn is_valid_stable_tag(tag: &str) -> bool {
    let Some(rest) = tag.strip_prefix('v') else {
        return false;
    };
    let mut parts = rest.split('.');
    let Some(a) = parts.next() else { return false };
    let Some(b) = parts.next() else { return false };
    let Some(c) = parts.next() else { return false };
    if parts.next().is_some() {
        return false;
    }
    [a, b, c]
        .iter()
        .all(|p| !p.is_empty() && p.len() <= 8 && p.bytes().all(|ch| ch.is_ascii_digit()))
}

/// Validates that a release asset filename is a single safe path segment without traversal.
pub fn sanitize_release_asset_name(raw: &str) -> Result<String, String> {
    let name = raw.trim();
    if name.is_empty() || name.len() > 160 {
        return Err("Invalid release asset filename length".to_string());
    }
    if name == "."
        || name == ".."
        || name.contains("..")
        || name.contains('/')
        || name.contains('\\')
        || name.contains(':')
        || name.contains('%')
        || name.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(format!("Unsafe release asset filename: {name}"));
    }
    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(name.to_string()),
        _ => Err(format!("Asset filename must be a single path segment: {name}")),
    }
}

/// Verifies a detached `latest.json.sig` against the embedded offline Ed25519 release public key.
pub fn verify_manifest_signature(raw_json: &[u8], sig_text: &str) -> Result<(), String> {
    verify_manifest_signature_with_key(raw_json, sig_text, &RELEASE_MANIFEST_PUBLIC_KEY)
}

/// Verifies a detached `latest.json.sig` with a caller-supplied 32-byte Ed25519 public key.
pub fn verify_manifest_signature_with_key(
    raw_json: &[u8],
    sig_text: &str,
    pubkey_bytes: &[u8; 32],
) -> Result<(), String> {
    let trimmed = sig_text.trim().trim_start_matches('\u{feff}');
    let b64 = trimmed.strip_prefix(MANIFEST_SIG_PREFIX).ok_or_else(|| {
        "Release signature missing expected mizar-ed25519-v1: prefix".to_string()
    })?;
    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .map_err(|_| "Release signature is not valid Base64".to_string())?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "Release signature must be exactly 64 bytes".to_string())?;
    let vk = VerifyingKey::from_bytes(pubkey_bytes)
        .map_err(|_| "Invalid embedded Ed25519 verifying key".to_string())?;
    let sig = Signature::from_bytes(&sig_arr);
    let mut payload = Vec::with_capacity(MANIFEST_SIG_DOMAIN.len() + raw_json.len());
    payload.extend_from_slice(MANIFEST_SIG_DOMAIN);
    payload.extend_from_slice(raw_json);
    vk.verify_strict(&payload, &sig)
        .map_err(|_| "Ed25519 release manifest signature verification failed".to_string())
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
    /// `"ed25519_verified"` | `"github_api"` | `"github_sidecar"` | `"unverified_mirror"` | `"none"`
    pub sha256_source: String,
    /// `true` strictly when the asset SHA-256 is backed by offline Ed25519 release signature
    /// or direct GitHub TLS (`github_api` / `github_sidecar`). Never `true` for unsigned mirrors.
    pub trust_verified: bool,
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

fn is_disallowed_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || o[0] == 0 // 0.0.0.0/8 ("this network")
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // 100.64.0.0/10 CGNAT
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 IETF protocol assignments
        || (o[0] == 192 && o[1] == 0 && o[2] == 2) // 192.0.2.0/24 TEST-NET-1
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18.0.0/15 benchmarking
        || (o[0] == 198 && o[1] == 51 && o[2] == 100) // 198.51.100.0/24 TEST-NET-2
        || (o[0] == 203 && o[1] == 0 && o[2] == 113) // 203.0.113.0/24 TEST-NET-3
        || o[0] >= 240 // 240.0.0.0/4 reserved
}

fn is_disallowed_ipv6(v6: Ipv6Addr) -> bool {
    let seg = v6.segments();
    if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
        return true;
    }
    // ULA fc00::/7, link-local fe80::/10, site-local fec0::/10
    if (seg[0] & 0xfe00) == 0xfc00
        || (seg[0] & 0xffc0) == 0xfe80
        || (seg[0] & 0xffc0) == 0xfec0
    {
        return true;
    }
    // Documentation 2001:db8::/32, Teredo 2001::/32, 6to4 2002::/16
    if (seg[0] == 0x2001 && (seg[1] == 0x0db8 || seg[1] == 0x0000)) || seg[0] == 0x2002 {
        return true;
    }
    // NAT64 well-known 64:ff9b::/96 and local-use 64:ff9b:1::/48
    if seg[0] == 0x0064 && seg[1] == 0xff9b {
        if seg[2] == 1 {
            return true;
        }
        if seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0 {
            let embedded = Ipv4Addr::new(
                (seg[6] >> 8) as u8,
                (seg[6] & 0xff) as u8,
                (seg[7] >> 8) as u8,
                (seg[7] & 0xff) as u8,
            );
            if is_disallowed_ipv4(embedded) {
                return true;
            }
        }
    }
    // IPv4-mapped ::ffff:0:0/96
    if let Some(m) = v6.to_ipv4_mapped() {
        return is_disallowed_ipv4(m);
    }
    // Deprecated IPv4-compatible ::/96 (excluding :: and ::1 already handled)
    if seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0 {
        let embedded = Ipv4Addr::new(
            (seg[6] >> 8) as u8,
            (seg[6] & 0xff) as u8,
            (seg[7] >> 8) as u8,
            (seg[7] & 0xff) as u8,
        );
        return is_disallowed_ipv4(embedded);
    }
    false
}

pub(crate) fn is_disallowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_disallowed_ipv4(v4),
        IpAddr::V6(v6) => is_disallowed_ipv6(v6),
    }
}

fn is_disallowed_host(host: &str) -> bool {
    let lower = host
        .trim()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if lower.is_empty()
        || lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".arpa")
    {
        return true;
    }
    if let Ok(ip) = lower.parse::<IpAddr>() {
        return is_disallowed_ip(ip);
    }
    false
}

fn has_encoded_traversal_or_sep(path: &str) -> bool {
    let low = path.to_ascii_lowercase();
    low.contains("..")
        || low.contains('\\')
        || low.contains("%2e")
        || low.contains("%2f")
        || low.contains("%5c")
        || low.contains("%00")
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
    let has_template = trimmed.contains("{url}");
    if has_template && trimmed.matches("{url}").count() > 1 {
        return Err("Custom mirror template may only contain a single {url} placeholder".to_string());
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
    if !has_template && (parsed.query().is_some() || parsed.fragment().is_some()) {
        return Err(
            "Prefix custom mirror URL cannot contain query parameters or fragments (use {url} template instead)"
                .to_string(),
        );
    }
    if has_template {
        Ok(trimmed.to_string())
    } else if trimmed.ends_with('/') {
        Ok(trimmed.to_string())
    } else {
        Ok(format!("{trimmed}/"))
    }
}

fn percent_encode_query_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 16);
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Ensures an asset or manifest URL strictly belongs to official Mizar GitHub origins.
/// Rejects arbitrary `objects.githubusercontent.com` / `release-assets.githubusercontent.com`
/// URLs in manifests (those are only permitted as runtime HTTP 302 redirect targets).
pub fn validate_official_github_url(raw: &str) -> Result<Url, String> {
    let parsed = Url::parse(raw.trim()).map_err(|e| format!("Invalid GitHub URL: {e}"))?;
    if parsed.scheme() != "https" {
        return Err("Official release URL must use https://".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("Official release URL must not carry credentials".to_string());
    }
    if parsed.port().is_some() || parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("Official release URL must not include custom port, query, or fragment".to_string());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "Missing host in URL".to_string())?
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let path = parsed.path();
    if has_encoded_traversal_or_sep(path) {
        return Err("Official release URL contains unsafe path sequence".to_string());
    }
    let repo_prefix = format!("/{REPO_OWNER}/{REPO_NAME}/");
    let ok = match host.as_str() {
        "github.com" => {
            if path.len() > repo_prefix.len()
                && path[..repo_prefix.len()].eq_ignore_ascii_case(&repo_prefix)
            {
                let tail = &path[repo_prefix.len()..];
                if let Some(after_dl) = tail.strip_prefix("releases/download/") {
                    match after_dl.split_once('/') {
                        Some((tag, fname)) => {
                            is_valid_stable_tag(tag)
                                && !fname.contains('/')
                                && sanitize_release_asset_name(fname).is_ok()
                        }
                        None => false,
                    }
                } else if let Some(fname) = tail.strip_prefix("releases/latest/download/") {
                    !fname.contains('/') && sanitize_release_asset_name(fname).is_ok()
                } else {
                    false
                }
            } else {
                false
            }
        }
        "raw.githubusercontent.com" => {
            // Pin strictly to the protected `main` branch so public fork commit SHAs cannot spoof origin
            let main_prefix = format!("/{REPO_OWNER}/{REPO_NAME}/main/");
            path.len() > main_prefix.len()
                && path[..main_prefix.len()].eq_ignore_ascii_case(&main_prefix)
                && !path[main_prefix.len()..].is_empty()
        }
        _ => false,
    };
    if !ok {
        return Err(format!("Refusing untrusted release origin: {host}{path}"));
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
    let rewritten = if let Some(idx) = norm.find("{url}") {
        let in_query = norm[..idx].contains('?');
        let replacement = if in_query {
            percent_encode_query_component(valid_target.as_str())
        } else {
            valid_target.as_str().to_string()
        };
        norm.replace("{url}", &replacement)
    } else {
        format!("{norm}{}", valid_target.as_str())
    };
    // Verify the rewritten URL stays on the validated mirror host (blocks authority injection)
    let mirror_parsed = Url::parse(&norm.replace("{url}", "https://github.com/"))
        .map_err(|e| format!("Invalid mirror URL: {e}"))?;
    let final_parsed =
        Url::parse(&rewritten).map_err(|e| format!("Invalid rewritten mirror URL: {e}"))?;
    if final_parsed.scheme() != "https"
        || !final_parsed.username().is_empty()
        || final_parsed.password().is_some()
        || final_parsed.host_str() != mirror_parsed.host_str()
    {
        return Err("Rewritten mirror URL altered destination host or scheme".to_string());
    }
    Ok(final_parsed.into())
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
    if parsed.port().is_some() || parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("Release page URL must not contain custom port, query, or fragment".to_string());
    }
    let host = parsed
        .host_str()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let path = parsed.path();
    if has_encoded_traversal_or_sep(path) {
        return Err("Release page URL contains unsafe path sequence".to_string());
    }
    let allowed_base = format!("/{REPO_OWNER}/{REPO_NAME}/releases");
    let valid_path = if path.eq_ignore_ascii_case(&allowed_base) {
        true
    } else if path.len() > allowed_base.len()
        && path[..allowed_base.len()].eq_ignore_ascii_case(&allowed_base)
    {
        let tail = &path[allowed_base.len()..];
        if tail == "/" || tail == "/latest" {
            true
        } else if let Some(tag) = tail.strip_prefix("/tag/") {
            !tag.is_empty()
                && !tag.contains('/')
                && tag
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
        } else {
            false
        }
    } else {
        false
    };
    if host != "github.com" || !valid_path {
        return Err("Release URL must point to official Mizar GitHub Releases".to_string());
    }
    Ok(parsed.into())
}

struct SafePublicResolver {
    /// Exact `host:port` of the user's explicit proxy (if any), allowed to resolve to loopback/LAN.
    allowed_proxy_netloc: Option<String>,
}

impl ureq::Resolver for SafePublicResolver {
    fn resolve(&self, netloc: &str) -> io::Result<Vec<SocketAddr>> {
        if let Some(ref proxy_nl) = self.allowed_proxy_netloc {
            if netloc.eq_ignore_ascii_case(proxy_nl) {
                return Ok(netloc.to_socket_addrs()?.collect());
            }
        }
        let host = if let Some(rest) = netloc.strip_prefix('[') {
            rest.split(']').next().unwrap_or("")
        } else {
            netloc.rsplit_once(':').map(|(h, _)| h).unwrap_or(netloc)
        };
        if is_disallowed_host(host) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("Refusing connection to disallowed host '{host}'"),
            ));
        }
        let addrs: Vec<SocketAddr> = netloc.to_socket_addrs()?.collect();
        if addrs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("DNS returned no addresses for '{host}'"),
            ));
        }
        for addr in &addrs {
            if is_disallowed_ip(addr.ip()) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("Refusing connection to private/reserved IP {}", addr.ip()),
                ));
            }
        }
        Ok(addrs)
    }
}

fn host_matches_no_proxy(host: &str) -> bool {
    let raw = std::env::var("NO_PROXY")
        .ok()
        .or_else(|| std::env::var("no_proxy").ok())
        .unwrap_or_default();
    if raw.trim().is_empty() {
        return false;
    }
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    for entry in raw.split(',') {
        let mut pat = entry.trim().to_ascii_lowercase();
        if pat.is_empty() {
            continue;
        }
        if pat == "*" {
            return true;
        }
        // Strip optional :port suffix from NO_PROXY entry (non-IPv6)
        if !pat.starts_with('[') {
            if let Some((before, _)) = pat.rsplit_once(':') {
                pat = before.to_string();
            }
        }
        let pat_clean = pat.trim_start_matches('.').trim_end_matches('.');
        if pat_clean.is_empty() {
            continue;
        }
        if h == pat_clean || h.ends_with(&format!(".{pat_clean}")) {
            return true;
        }
    }
    false
}

fn resolve_env_proxy_for_host(target_host: Option<&str>) -> Option<(String, Option<String>)> {
    if let Some(h) = target_host {
        if host_matches_no_proxy(h) {
            return None;
        }
    }
    // Strictly HTTPS/ALL proxy vars; never apply HTTP_PROXY to HTTPS update channels
    for key in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
        if let Ok(val) = std::env::var(key) {
            let t = val.trim();
            if !t.is_empty() {
                let netloc = Url::parse(t).ok().and_then(|u| {
                    let h = u.host_str()?;
                    let port = u.port_or_known_default().unwrap_or_else(|| {
                        if u.scheme().starts_with("socks") {
                            1080
                        } else {
                            8080
                        }
                    });
                    if h.contains(':') && !h.starts_with('[') {
                        Some(format!("[{h}]:{port}"))
                    } else {
                        Some(format!("{h}:{port}"))
                    }
                });
                return Some((t.to_string(), netloc));
            }
        }
    }
    None
}

fn build_http_agent(
    connect_timeout: Duration,
    read_timeout: Duration,
    overall_timeout: Option<Duration>,
    target_host: Option<&str>,
) -> Result<ureq::Agent, String> {
    let mut builder = ureq::AgentBuilder::new()
        .timeout_connect(connect_timeout)
        .timeout_read(read_timeout)
        .timeout_write(Duration::from_secs(15))
        .redirects(0)
        .user_agent(concat!("Mizar-Updater/", env!("CARGO_PKG_VERSION")));

    if let Some(total) = overall_timeout {
        builder = builder.timeout(total);
    }

    #[cfg(not(target_os = "linux"))]
    {
        let tls = native_tls::TlsConnector::new()
            .map_err(|e| format!("Failed to initialize TLS engine: {e}"))?;
        builder = builder.tls_connector(Arc::new(tls));
    }

    let mut allowed_proxy_netloc = None;
    if let Some((proxy_str, proxy_netloc)) = resolve_env_proxy_for_host(target_host) {
        if let Ok(proxy) = ureq::Proxy::new(&proxy_str) {
            builder = builder.proxy(proxy);
            allowed_proxy_netloc = proxy_netloc;
        }
    }

    builder = builder.resolver(SafePublicResolver {
        allowed_proxy_netloc,
    });

    Ok(builder.build())
}

fn validate_redirect_url(next: &Url, restrict_to_github: bool) -> Result<(), String> {
    if next.scheme() != "https" {
        return Err(format!("Refusing non-HTTPS redirect scheme '{}'", next.scheme()));
    }
    if !next.username().is_empty() || next.password().is_some() {
        return Err("Refusing redirect with embedded credentials".to_string());
    }
    let host = next
        .host_str()
        .ok_or_else(|| "Redirect missing host".to_string())?
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if is_disallowed_host(&host) {
        return Err(format!("Refusing redirect to private/local host '{host}'"));
    }
    if restrict_to_github && !GITHUB_DIRECT_REDIRECT_HOSTS.contains(&host.as_str()) {
        return Err(format!(
            "Refusing GitHub direct redirect to non-GitHub host '{host}'"
        ));
    }
    Ok(())
}

enum FetchErr {
    NotFound,
    Cancelled,
    Other(String),
}

impl FetchErr {
    fn into_string(self) -> String {
        match self {
            Self::NotFound => "HTTP 404".to_string(),
            Self::Cancelled => "CANCELLED".to_string(),
            Self::Other(s) => s,
        }
    }
}

fn get_with_safe_redirects(
    agent: &ureq::Agent,
    initial_url: &str,
    accept: &str,
    restrict_to_github: bool,
    overall_deadline: Option<Instant>,
    cancel: Option<&AtomicBool>,
) -> Result<(ureq::Response, Url), FetchErr> {
    let mut current =
        Url::parse(initial_url).map_err(|e| FetchErr::Other(format!("Invalid URL: {e}")))?;
    validate_redirect_url(&current, restrict_to_github).map_err(FetchErr::Other)?;
    for _hop in 0..=MAX_REDIRECT_HOPS {
        if cancel.map(|c| c.load(Ordering::Relaxed)).unwrap_or(false) {
            return Err(FetchErr::Cancelled);
        }
        if let Some(dl) = overall_deadline {
            if Instant::now() >= dl {
                return Err(FetchErr::Other("Request timed out".to_string()));
            }
        }
        let req = agent
            .get(current.as_str())
            .set("Accept", accept)
            .set("Cache-Control", "no-cache");
        let resp = match req.call() {
            Ok(r) => r,
            Err(ureq::Error::Status(404, _)) => return Err(FetchErr::NotFound),
            Err(ureq::Error::Status(code, _)) => {
                return Err(FetchErr::Other(format!("HTTP {code}")));
            }
            Err(ureq::Error::Transport(t)) => {
                return Err(FetchErr::Other(format!(
                    "Network error: {}",
                    t.message().unwrap_or("connection failed")
                )));
            }
        };
        let status = resp.status();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            let loc = resp
                .header("Location")
                .ok_or_else(|| FetchErr::Other(format!("HTTP {status} redirect missing Location header")))?;
            let next = current
                .join(loc)
                .map_err(|e| FetchErr::Other(format!("Invalid redirect URL: {e}")))?;
            validate_redirect_url(&next, restrict_to_github).map_err(FetchErr::Other)?;
            current = next;
            continue;
        }
        if status == 200 {
            return Ok((resp, current));
        }
        return Err(FetchErr::Other(format!("Unexpected HTTP status {status}")));
    }
    Err(FetchErr::Other("Too many HTTP redirects".to_string()))
}

fn fetch_bytes_limited(
    agent: &ureq::Agent,
    url: &str,
    accept: &str,
    max_bytes: usize,
    restrict_to_github: bool,
    overall_deadline: Option<Instant>,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<u8>, FetchErr> {
    let (resp, _) = get_with_safe_redirects(
        agent,
        url,
        accept,
        restrict_to_github,
        overall_deadline,
        cancel,
    )?;
    let mut reader = resp.into_reader().take((max_bytes as u64) + 1);
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        if cancel.map(|c| c.load(Ordering::Relaxed)).unwrap_or(false) {
            return Err(FetchErr::Cancelled);
        }
        if let Some(dl) = overall_deadline {
            if Instant::now() >= dl {
                return Err(FetchErr::Other("HTTP read timed out".to_string()));
            }
        }
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > max_bytes {
                    return Err(FetchErr::Other("HTTP response exceeded safety limit".to_string()));
                }
            }
            Err(e) => {
                return Err(FetchErr::Other(format!("Failed reading HTTP response: {e}")));
            }
        }
    }
    Ok(buf)
}

fn fetch_text_limited(
    agent: &ureq::Agent,
    url: &str,
    accept: &str,
    max_bytes: usize,
    restrict_to_github: bool,
    overall_deadline: Option<Instant>,
    cancel: Option<&AtomicBool>,
) -> Result<String, FetchErr> {
    let bytes = fetch_bytes_limited(
        agent,
        url,
        accept,
        max_bytes,
        restrict_to_github,
        overall_deadline,
        cancel,
    )?;
    String::from_utf8(bytes)
        .map_err(|_| FetchErr::Other("Response is not valid UTF-8".to_string()))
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
/// from `CHANGELOG.md` as a fallback when `api.github.com` and `latest.json` are unavailable.
/// Ignores headings inside fenced Markdown code blocks.
pub fn parse_latest_from_changelog(changelog: &str) -> Option<(SemVer, String, String)> {
    let mut found_ver: Option<SemVer> = None;
    let mut found_date = String::new();
    let mut body_lines = Vec::new();
    let mut in_fence = false;

    for line in changelog.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            if found_ver.is_some() {
                body_lines.push(line);
            }
            continue;
        }
        if !in_fence {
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
            }
        }
        if found_ver.is_some() {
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
    let host = Url::parse(&target_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string));
    let agent = match build_http_agent(timeout, timeout, Some(timeout), host.as_deref()) {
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
    let deadline = Instant::now() + timeout;
    match fetch_text_limited(
        &agent,
        &target_url,
        "text/plain, */*",
        64 * 1024,
        node.is_direct,
        Some(deadline),
        None,
    ) {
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
            error: Some(e.into_string()),
        },
    }
}

/// Probes all built-in mirrors (and an optional custom mirror) concurrently and returns
/// results sorted by availability + lowest latency. Invalid custom mirrors are reported
/// explicitly as failed probe entries instead of being silently ignored.
pub fn probe_mirrors(custom_mirror: Option<&str>, timeout_secs: u64) -> MirrorProbeReport {
    let mut nodes: Vec<MirrorNode> = BUILTIN_MIRRORS.iter().map(MirrorNode::from).collect();
    let mut immediate_results = Vec::new();
    if let Some(raw) = custom_mirror.map(str::trim).filter(|s| !s.is_empty()) {
        match validate_custom_mirror(raw) {
            Ok(norm) => {
                nodes.push(MirrorNode {
                    id: "custom".to_string(),
                    name: "Custom Mirror".to_string(),
                    region: "custom".to_string(),
                    prefix: norm,
                    is_direct: false,
                });
            }
            Err(err) => {
                immediate_results.push(MirrorProbeResult {
                    id: "custom".to_string(),
                    name: "Custom Mirror".to_string(),
                    region: "custom".to_string(),
                    prefix: raw.to_string(),
                    is_direct: false,
                    ok: false,
                    latency_ms: None,
                    error: Some(err),
                });
            }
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
    results.extend(immediate_results);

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

fn validate_manifest_asset(key: UpdateAssetKey, tag: &str, asset: &ManifestAsset) -> bool {
    let Ok(safe_name) = sanitize_release_asset_name(&asset.name) else {
        return false;
    };
    let expected = key.expected_filename(tag);
    if !safe_name.eq_ignore_ascii_case(&expected) {
        return false;
    }
    let Ok(parsed) = validate_official_github_url(&asset.url) else {
        return false;
    };
    let expected_path = format!("/{REPO_OWNER}/{REPO_NAME}/releases/download/{tag}/{safe_name}");
    parsed.host_str().map(|h| h.eq_ignore_ascii_case("github.com")).unwrap_or(false)
        && parsed.path().eq_ignore_ascii_case(&expected_path)
}

fn fetch_manifest_from_github_api(
    timeout: Duration,
    cancel: Option<&AtomicBool>,
) -> Result<ReleaseManifest, FetchErr> {
    let agent = build_http_agent(timeout, timeout, Some(timeout), Some("api.github.com"))
        .map_err(FetchErr::Other)?;
    let deadline = Instant::now() + timeout;
    let raw = fetch_text_limited(
        &agent,
        GITHUB_API_LATEST,
        "application/vnd.github+json",
        MAX_MANIFEST_BYTES,
        true,
        Some(deadline),
        cancel,
    )?;
    let rel: GithubApiRelease = serde_json::from_str(&raw)
        .map_err(|e| FetchErr::Other(format!("Invalid GitHub Release JSON: {e}")))?;
    if rel.draft || rel.prerelease {
        return Err(FetchErr::Other(
            "Latest GitHub release is a draft or prerelease".to_string(),
        ));
    }
    let ver = SemVer::parse(&rel.tag_name)
        .ok_or_else(|| FetchErr::Other(format!("Invalid release tag '{}'", rel.tag_name)))?;
    if ver.is_prerelease {
        return Err(FetchErr::Other(
            "Ignoring prerelease tag from GitHub API".to_string(),
        ));
    }
    let canonical_tag = ver
        .canonical_stable_tag()
        .ok_or_else(|| FetchErr::Other("Invalid stable tag".to_string()))?;
    if !is_valid_stable_tag(&rel.tag_name) || rel.tag_name != canonical_tag {
        return Err(FetchErr::Other(format!(
            "Non-canonical release tag '{}'",
            rel.tag_name
        )));
    }

    let mut assets = BTreeMap::new();
    for a in &rel.assets {
        let Some(key) = UpdateAssetKey::from_filename(&a.name) else {
            continue;
        };
        let sha256 = a
            .digest
            .as_deref()
            .and_then(normalize_sha256)
            .unwrap_or_default();
        let entry = ManifestAsset {
            name: a.name.clone(),
            size: a.size,
            sha256,
            url: a.browser_download_url.clone(),
        };
        if !validate_manifest_asset(key, &canonical_tag, &entry) {
            continue;
        }
        assets.insert(key.as_str().to_string(), entry);
    }
    let release_url = rel
        .html_url
        .as_deref()
        .and_then(|u| validate_release_page_url(u).ok())
        .unwrap_or_else(|| format!("{GITHUB_RELEASES_PAGE}/tag/{canonical_tag}"));
    Ok(ReleaseManifest {
        schema_version: 1,
        version: ver.to_string(),
        tag: canonical_tag,
        published_at: rel.published_at.unwrap_or_default(),
        release_url,
        notes: rel.body.unwrap_or_default().trim().to_string(),
        assets,
    })
}

struct MirrorManifestHit {
    manifest: ReleaseManifest,
    node: MirrorNode,
    signature_verified: bool,
}

enum MirrorManifestErr {
    Tampered(String),
    Cancelled,
    Unavailable,
}

fn fetch_manifest_via_mirror(
    node: &MirrorNode,
    timeout: Duration,
    cancel: Option<&AtomicBool>,
) -> Result<MirrorManifestHit, MirrorManifestErr> {
    let url = apply_mirror_url(GITHUB_LATEST_MANIFEST_URL, &node.prefix)
        .map_err(|_| MirrorManifestErr::Unavailable)?;
    let sig_url = apply_mirror_url(GITHUB_LATEST_MANIFEST_SIG_URL, &node.prefix)
        .map_err(|_| MirrorManifestErr::Unavailable)?;
    let host = Url::parse(&url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string));
    let agent = build_http_agent(timeout, timeout, Some(timeout), host.as_deref())
        .map_err(|_| MirrorManifestErr::Unavailable)?;
    let deadline = Instant::now() + timeout;

    let raw_bytes = fetch_bytes_limited(
        &agent,
        &url,
        "application/json, */*",
        MAX_MANIFEST_BYTES,
        node.is_direct,
        Some(deadline),
        cancel,
    )
    .map_err(|e| match e {
        FetchErr::Cancelled => MirrorManifestErr::Cancelled,
        _ => MirrorManifestErr::Unavailable,
    })?;

    // Fetch detached Ed25519 signature over the exact raw bytes of `latest.json`
    let sig_deadline = Instant::now() + timeout;
    let signature_verified = match fetch_text_limited(
        &agent,
        &sig_url,
        "text/plain, */*",
        MAX_SIG_BYTES,
        node.is_direct,
        Some(sig_deadline),
        cancel,
    ) {
        Ok(sig_text) => {
            verify_manifest_signature(&raw_bytes, &sig_text)
                .map_err(|e| MirrorManifestErr::Tampered(format!("{}: {e}", node.name)))?;
            true
        }
        Err(FetchErr::NotFound) => false,
        Err(FetchErr::Cancelled) => return Err(MirrorManifestErr::Cancelled),
        Err(FetchErr::Other(_)) => {
            return Err(MirrorManifestErr::Unavailable);
        }
    };

    let raw_text = String::from_utf8(raw_bytes).map_err(|_| MirrorManifestErr::Unavailable)?;
    let mut manifest: ReleaseManifest =
        serde_json::from_str(&raw_text).map_err(|_| MirrorManifestErr::Unavailable)?;

    // Strictly reject prereleases and non-canonical tags
    let ver = SemVer::parse(&manifest.version)
        .or_else(|| SemVer::parse(&manifest.tag))
        .ok_or(MirrorManifestErr::Unavailable)?;
    if ver.is_prerelease {
        return Err(MirrorManifestErr::Unavailable);
    }
    let canonical_tag = ver
        .canonical_stable_tag()
        .ok_or(MirrorManifestErr::Unavailable)?;
    if !manifest.tag.trim().is_empty() && manifest.tag.trim() != canonical_tag {
        return Err(MirrorManifestErr::Unavailable);
    }
    manifest.version = ver.to_string();
    manifest.tag = canonical_tag.clone();
    manifest.release_url = validate_release_page_url(&manifest.release_url)
        .unwrap_or_else(|_| format!("{GITHUB_RELEASES_PAGE}/tag/{canonical_tag}"));

    manifest.assets.retain(|k, asset| {
        let Some(key) = UpdateAssetKey::from_key_str(k) else {
            return false;
        };
        validate_manifest_asset(key, &canonical_tag, asset)
    });
    for asset in manifest.assets.values_mut() {
        asset.sha256 = normalize_sha256(&asset.sha256).unwrap_or_default();
    }

    Ok(MirrorManifestHit {
        manifest,
        node: node.clone(),
        signature_verified,
    })
}

/// Fetches a `.sha256` sidecar strictly from official direct GitHub (never an unsigned mirror).
fn fetch_sha256_sidecar_direct(
    official_asset_url: &str,
    timeout: Duration,
    cancel: Option<&AtomicBool>,
) -> Option<String> {
    if validate_official_github_url(official_asset_url).is_err() {
        return None;
    }
    let sidecar_url = format!("{official_asset_url}.sha256");
    if validate_official_github_url(&sidecar_url).is_err() {
        return None;
    }
    let agent = build_http_agent(timeout, timeout, Some(timeout), Some("github.com")).ok()?;
    let deadline = Instant::now() + timeout;
    let text = fetch_text_limited(
        &agent,
        &sidecar_url,
        "text/plain, */*",
        4096,
        true,
        Some(deadline),
        cancel,
    )
    .ok()?;
    parse_sha256_text(&text)
}

fn fetch_fallback_via_changelog(
    node: &MirrorNode,
    target_asset: UpdateAssetKey,
    timeout: Duration,
    cancel: Option<&AtomicBool>,
) -> Result<(ReleaseManifest, String, bool), FetchErr> {
    let changelog_url = apply_mirror_url(GITHUB_RAW_CHANGELOG_URL, &node.prefix)
        .map_err(FetchErr::Other)?;
    let host = Url::parse(&changelog_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string));
    let agent = build_http_agent(timeout, timeout, Some(timeout), host.as_deref())
        .map_err(FetchErr::Other)?;
    let deadline = Instant::now() + timeout;
    let raw = fetch_text_limited(
        &agent,
        &changelog_url,
        "text/plain, */*",
        MAX_MANIFEST_BYTES,
        node.is_direct,
        Some(deadline),
        cancel,
    )?;
    let (ver, date, notes) = parse_latest_from_changelog(&raw).ok_or_else(|| {
        FetchErr::Other("Could not parse latest version from CHANGELOG.md".to_string())
    })?;
    let tag = ver
        .canonical_stable_tag()
        .ok_or_else(|| FetchErr::Other("Invalid changelog version".to_string()))?;
    let fname = target_asset.expected_filename(&tag);
    let asset_url =
        format!("https://github.com/{REPO_OWNER}/{REPO_NAME}/releases/download/{tag}/{fname}");

    // Only treat direct GitHub `.sha256` sidecar as trusted; mirror-only sidecars are informational only
    let mut assets = BTreeMap::new();
    let (sha256_source, trust_verified) =
        if let Some(direct_hash) = fetch_sha256_sidecar_direct(&asset_url, Duration::from_secs(4), cancel)
        {
            assets.insert(
                target_asset.as_str().to_string(),
                ManifestAsset {
                    name: fname,
                    size: 0,
                    sha256: direct_hash,
                    url: asset_url,
                },
            );
            ("github_sidecar".to_string(), true)
        } else {
            // Still report the new release & notes even if direct sidecar is unreachable or asset not uploaded yet
            ("unverified_mirror".to_string(), false)
        };

    let manifest = ReleaseManifest {
        schema_version: 1,
        version: ver.to_string(),
        tag: tag.clone(),
        published_at: date,
        release_url: format!("{GITHUB_RELEASES_PAGE}/tag/{tag}"),
        notes,
        assets,
    };
    Ok((manifest, sha256_source, trust_verified))
}

/// Builds an ordered failover chain of mirror nodes for the user's selected mode.
/// Rejects unknown mirror IDs instead of silently falling back to third-party nodes.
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
    if !mode.is_empty() && !mode.eq_ignore_ascii_case("auto") {
        let valid: Vec<&str> = std::iter::once("auto")
            .chain(BUILTIN_MIRRORS.iter().map(|m| m.id))
            .collect();
        return Err(format!(
            "Unknown acceleration mirror '{mode}'. Valid presets: {}, or pass an https:// URL",
            valid.join(", ")
        ));
    }

    // "auto": probe concurrently if requested, then fall back to curated order.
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

/// Checks for the newest stable Mizar release using dual-channel discovery:
/// 1. Direct GitHub Releases API (`api.github.com`)
/// 2. Parallel mirrored `latest.json` + offline Ed25519 `latest.json.sig` verification
///    (anti-freeze: selects the highest valid signed version across mirrors)
/// 3. Fallback `CHANGELOG.md` + direct `.sha256` verification
pub fn check_for_update(opts: &UpdateCheckOptions) -> Result<UpdateCheckResult, String> {
    check_for_update_with_cancel(opts, None)
}

/// Cancellable variant of [`check_for_update`].
pub fn check_for_update_with_cancel(
    opts: &UpdateCheckOptions,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<UpdateCheckResult, String> {
    if cancel.as_deref().map(|c| c.load(Ordering::Relaxed)).unwrap_or(false) {
        return Err("CANCELLED".to_string());
    }
    let current = SemVer::parse(&opts.current_version)
        .ok_or_else(|| format!("Invalid current version '{}'", opts.current_version))?;
    let candidates = resolve_mirror_candidates(&opts.mirror_mode, &opts.custom_mirror, true)?;
    if cancel.as_deref().map(|c| c.load(Ordering::Relaxed)).unwrap_or(false) {
        return Err("CANCELLED".to_string());
    }
    let primary = candidates
        .first()
        .cloned()
        .ok_or_else(|| "No update mirror candidates available".to_string())?;

    let is_direct_only = opts.mirror_mode.trim().eq_ignore_ascii_case("direct");

    // 1. Direct GitHub Releases API check (authoritative TLS channel)
    let cancel_api = cancel.clone();
    let api_handle = std::thread::spawn(move || {
        fetch_manifest_from_github_api(Duration::from_secs(6), cancel_api.as_deref())
    });

    // 2. Parallel manifest + Ed25519 signature fetch across up to 3 candidate nodes
    //    (in `direct` mode, only touches GitHub direct; never contacts third-party mirrors)
    let probe_nodes: Vec<MirrorNode> = if is_direct_only {
        candidates.iter().take(1).cloned().collect()
    } else {
        candidates.iter().take(3).cloned().collect()
    };

    let mut mirror_handles = Vec::with_capacity(probe_nodes.len());
    for (idx, node) in probe_nodes.into_iter().enumerate() {
        let cancel_m = cancel.clone();
        mirror_handles.push((
            idx,
            std::thread::spawn(move || {
                fetch_manifest_via_mirror(&node, Duration::from_secs(6), cancel_m.as_deref())
            }),
        ));
    }

    let api_res = match api_handle.join() {
        Ok(Ok(m)) => Some(m),
        Ok(Err(FetchErr::Cancelled)) => return Err("CANCELLED".to_string()),
        _ => None,
    };

    let mut signed_hits: Vec<(usize, MirrorManifestHit)> = Vec::new();
    let mut unsigned_hits: Vec<(usize, MirrorManifestHit)> = Vec::new();
    let mut tamper_errors: Vec<String> = Vec::new();

    for (idx, handle) in mirror_handles {
        match handle.join() {
            Ok(Ok(hit)) => {
                if hit.signature_verified {
                    signed_hits.push((idx, hit));
                } else {
                    unsigned_hits.push((idx, hit));
                }
            }
            Ok(Err(MirrorManifestErr::Tampered(msg))) => tamper_errors.push(msg),
            Ok(Err(MirrorManifestErr::Cancelled)) => return Err("CANCELLED".to_string()),
            Ok(Err(MirrorManifestErr::Unavailable)) | Err(_) => {}
        }
    }

    if cancel.as_deref().map(|c| c.load(Ordering::Relaxed)).unwrap_or(false) {
        return Err("CANCELLED".to_string());
    }

    // Anti-freeze selection: among Ed25519-signed manifests pick highest SemVer (tie -> lowest idx)
    let pick_highest = |mut list: Vec<(usize, MirrorManifestHit)>| -> Option<MirrorManifestHit> {
        list.sort_by(|(idx_a, a), (idx_b, b)| {
            let va = SemVer::parse(&a.manifest.version)
                .map(|v| v.stable_tuple())
                .unwrap_or((0, 0, 0));
            let vb = SemVer::parse(&b.manifest.version)
                .map(|v| v.stable_tuple())
                .unwrap_or((0, 0, 0));
            vb.cmp(&va).then_with(|| idx_a.cmp(idx_b))
        });
        list.into_iter().next().map(|(_, h)| h)
    };

    let best_signed = pick_highest(signed_hits);
    let best_unsigned = pick_highest(unsigned_hits);

    // If every mirror returned a forged/corrupted signature and GitHub direct API failed, abort loudly
    if api_res.is_none() && best_signed.is_none() && best_unsigned.is_none() && !tamper_errors.is_empty() {
        return Err(format!(
            "Refusing tampered release manifest: {}",
            tamper_errors.join(" | ")
        ));
    }

    let key_str = opts.target_asset.as_str();
    let mut active_mirror = primary.clone();

    let (mut manifest, discovery_source, mut sha256_source, mut trust_verified) =
        match (api_res, best_signed, best_unsigned) {
            // Best case: both direct GitHub API and an offline Ed25519-signed manifest succeeded
            (Some(api_m), Some(signed_hit), _) => {
                active_mirror = signed_hit.node;
                let api_v = SemVer::parse(&api_m.version)
                    .map(|v| v.stable_tuple())
                    .unwrap_or((0, 0, 0));
                let sig_v = SemVer::parse(&signed_hit.manifest.version)
                    .map(|v| v.stable_tuple())
                    .unwrap_or((0, 0, 0));
                if sig_v > api_v {
                    (
                        signed_hit.manifest,
                        "ed25519_manifest".to_string(),
                        "ed25519_verified".to_string(),
                        true,
                    )
                } else {
                    let mut merged = api_m;
                    let mut src = "github_api".to_string();
                    if signed_hit.manifest.tag == merged.tag {
                        for (k, v) in merged.assets.iter_mut() {
                            if let Some(sa) = signed_hit.manifest.assets.get(k) {
                                if !sa.sha256.is_empty() && sa.name.eq_ignore_ascii_case(&v.name) {
                                    if v.sha256.is_empty() {
                                        v.sha256 = sa.sha256.clone();
                                        if k == key_str {
                                            src = "ed25519_verified".to_string();
                                        }
                                    } else if v.sha256 != sa.sha256 {
                                        return Err(format!(
                                            "Integrity conflict between GitHub API and Ed25519 manifest for {}",
                                            v.name
                                        ));
                                    } else if k == key_str {
                                        src = "ed25519_verified".to_string();
                                    }
                                }
                            }
                        }
                        if merged.notes.is_empty() && !signed_hit.manifest.notes.is_empty() {
                            merged.notes = signed_hit.manifest.notes;
                        }
                    }
                    (merged, "github_api".to_string(), src, true)
                }
            }
            // GitHub API succeeded directly; NEVER backfill hashes or notes from unsigned mirror
            (Some(api_m), None, maybe_unsigned) => {
                if let Some(hit) = maybe_unsigned {
                    active_mirror = hit.node;
                }
                (api_m, "github_api".to_string(), "github_api".to_string(), true)
            }
            // GitHub API blocked/failed, but an offline Ed25519-signed manifest succeeded via mirror!
            (None, Some(signed_hit), _) => {
                active_mirror = signed_hit.node;
                (
                    signed_hit.manifest,
                    "ed25519_manifest".to_string(),
                    "ed25519_verified".to_string(),
                    true,
                )
            }
            // GitHub API blocked AND mirror served an unsigned manifest (no .sig yet):
            // Never auto-trust mirror SHA-256 unless confirmed via direct GitHub `.sha256` sidecar.
            (None, None, Some(unsigned_hit)) => {
                active_mirror = unsigned_hit.node;
                if active_mirror.is_direct {
                    (
                        unsigned_hit.manifest,
                        "github_manifest".to_string(),
                        "github_sidecar".to_string(),
                        true,
                    )
                } else {
                    (
                        unsigned_hit.manifest,
                        "mirror_manifest".to_string(),
                        "unverified_mirror".to_string(),
                        false,
                    )
                }
            }
            // Neither GitHub API nor latest.json succeeded -> CHANGELOG.md fallback
            (None, None, None) => {
                let mut last_err = "Unable to reach GitHub or any acceleration mirror".to_string();
                let mut fallback_hit = None;
                for node in candidates.iter().take(4) {
                    if cancel.as_deref().map(|c| c.load(Ordering::Relaxed)).unwrap_or(false) {
                        return Err("CANCELLED".to_string());
                    }
                    match fetch_fallback_via_changelog(
                        node,
                        opts.target_asset,
                        Duration::from_secs(6),
                        cancel.as_deref(),
                    ) {
                        Ok((m, src, trusted)) => {
                            active_mirror = node.clone();
                            fallback_hit = Some((m, src, trusted));
                            break;
                        }
                        Err(FetchErr::Cancelled) => return Err("CANCELLED".to_string()),
                        Err(e) => last_err = e.into_string(),
                    }
                }
                let (m, src, trusted) = fallback_hit.ok_or(last_err)?;
                (m, "changelog_mirror".to_string(), src, trusted)
            }
        };

    let latest = SemVer::parse(&manifest.version)
        .or_else(|| SemVer::parse(&manifest.tag))
        .ok_or_else(|| format!("Invalid latest version '{}'", manifest.version))?;
    let has_update = latest.is_newer_stable_than(&current);

    let mut asset = manifest.assets.remove(key_str);

    // Verify or resolve target asset checksum without ever trusting an unsigned mirror
    if let Some(ref mut a) = asset {
        if !trust_verified {
            // Attempt direct GitHub `.sha256` confirmation for an unsigned mirror manifest
            if let Some(direct_hash) =
                fetch_sha256_sidecar_direct(&a.url, Duration::from_secs(4), cancel.as_deref())
            {
                if a.sha256.is_empty() || a.sha256 == direct_hash {
                    a.sha256 = direct_hash;
                    sha256_source = "github_sidecar".to_string();
                    trust_verified = true;
                } else {
                    return Err(format!(
                        "Mirror checksum disagreed with official GitHub sidecar for {}",
                        a.name
                    ));
                }
            } else {
                // Keep informational status only; never allow silent install of unsigned mirror hash
                a.sha256.clear();
                sha256_source = "unverified_mirror".to_string();
                trust_verified = false;
            }
        } else if a.sha256.is_empty() {
            if let Some(direct_hash) =
                fetch_sha256_sidecar_direct(&a.url, Duration::from_secs(5), cancel.as_deref())
            {
                a.sha256 = direct_hash;
                sha256_source = "github_sidecar".to_string();
                trust_verified = true;
            } else {
                sha256_source = "none".to_string();
                trust_verified = false;
            }
        }
    } else {
        sha256_source = "none".to_string();
        trust_verified = false;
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

    if asset_sha256.is_none() {
        trust_verified = false;
    }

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
        trust_verified,
        active_mirror_id: active_mirror.id,
        active_mirror_name: active_mirror.name,
        active_mirror_prefix: active_mirror.prefix,
        discovery_source,
    })
}

struct PartCleanupGuard(PathBuf);

impl Drop for PartCleanupGuard {
    fn drop(&mut self) {
        if !self.0.as_os_str().is_empty() {
            let _ = fs::remove_file(&self.0);
        }
    }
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
    let expected_hex = normalize_sha256(expected_sha256).ok_or_else(|| {
        "Missing or invalid expected SHA-256 checksum; refusing unverified update".to_string()
    })?;
    if expected_size > MAX_DOWNLOAD_BYTES {
        return Err("Expected package size exceeds 256 MiB safety cap".to_string());
    }

    let safe_dest_name = dest_path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| "Destination path is missing a filename".to_string())?;
    let safe_dest_name = sanitize_release_asset_name(safe_dest_name)?;

    if candidates.is_empty() {
        return Err("No download nodes configured".to_string());
    }
    let parent = dest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|e| format!("Failed creating update staging directory: {e}"))?;

    let mut errors = Vec::new();

    for node in candidates {
        if cancel.load(Ordering::Relaxed) {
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

        let host = Url::parse(&download_url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string));
        // Short 10s read timeout so cancel reacts quickly and dead TCP links fail over promptly
        let agent = match build_http_agent(
            Duration::from_secs(10),
            Duration::from_secs(10),
            None,
            host.as_deref(),
        ) {
            Ok(a) => a,
            Err(e) => {
                errors.push(format!("{}: {e}", node.name));
                continue;
            }
        };

        let connect_deadline = Instant::now() + Duration::from_secs(20);
        let (resp, _) = match get_with_safe_redirects(
            &agent,
            &download_url,
            "application/octet-stream, */*",
            node.is_direct,
            Some(connect_deadline),
            Some(cancel),
        ) {
            Ok(r) => r,
            Err(FetchErr::Cancelled) => return Err("CANCELLED".to_string()),
            Err(e) => {
                errors.push(format!("{}: {}", node.name, e.into_string()));
                continue;
            }
        };

        let content_len_hdr = resp
            .header("Content-Length")
            .and_then(|v| v.trim().parse::<u64>().ok());
        if let Some(cl) = content_len_hdr {
            if cl > MAX_DOWNLOAD_BYTES {
                errors.push(format!("{}: file exceeds 256 MiB safety limit", node.name));
                continue;
            }
            if expected_size > 0 && cl != expected_size {
                errors.push(format!(
                    "{}: Content-Length mismatch (expected {expected_size}, got {cl})",
                    node.name
                ));
                continue;
            }
        }
        let content_len = content_len_hdr.unwrap_or(expected_size);
        let max_allowed = if expected_size > 0 {
            expected_size
        } else {
            MAX_DOWNLOAD_BYTES
        };

        // Unique non-colliding temporary staging file created exclusively with O_CREAT|O_EXCL
        let salt = mizar_crypto::generate_salt();
        let nonce = u64::from_le_bytes(salt[..8].try_into().unwrap());
        let part_path = parent.join(format!(".{safe_dest_name}.{nonce:016x}.part"));
        let mut part_guard = PartCleanupGuard(part_path.clone());

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&part_path)
            .map_err(|e| format!("Failed creating staging file: {e}"))?;

        let mut reader = resp.into_reader();
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 32 * 1024];
        let mut downloaded: u64 = 0;
        let started = Instant::now();
        let hard_deadline = started + Duration::from_secs(MAX_MIRROR_DOWNLOAD_SECS);
        let mut stall_window_start = started;
        let mut stall_window_bytes: u64 = 0;
        let mut last_emit = Instant::now() - Duration::from_millis(200);
        let mut failed_read: Option<String> = None;

        loop {
            if cancel.load(Ordering::Relaxed) {
                drop(file);
                return Err("CANCELLED".to_string());
            }
            let now = Instant::now();
            if now >= hard_deadline {
                failed_read = Some("Mirror download exceeded overall time limit".to_string());
                break;
            }
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    downloaded = downloaded.saturating_add(n as u64);
                    if downloaded > max_allowed {
                        failed_read = Some(format!(
                            "Download exceeded expected size limit ({max_allowed} bytes)"
                        ));
                        break;
                    }
                    if let Err(e) = file.write_all(&buf[..n]) {
                        failed_read = Some(format!("Disk write error: {e}"));
                        break;
                    }
                    hasher.update(&buf[..n]);

                    let now = Instant::now();
                    if now.duration_since(stall_window_start)
                        >= Duration::from_secs(STALL_WINDOW_SECS)
                    {
                        let delta = downloaded.saturating_sub(stall_window_bytes);
                        if delta < MIN_STALL_BYTES_PER_WINDOW {
                            failed_read =
                                Some("Mirror stalled (slowloris protection triggered)".to_string());
                            break;
                        }
                        stall_window_start = now;
                        stall_window_bytes = downloaded;
                    }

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
            errors.push(format!("{}: {err}", node.name));
            continue;
        }
        if expected_size > 0 && downloaded != expected_size {
            drop(file);
            errors.push(format!(
                "{}: truncated download (expected {expected_size}, got {downloaded})",
                node.name
            ));
            continue;
        }
        if let Err(e) = file.flush().and_then(|_| file.sync_all()) {
            drop(file);
            errors.push(format!("{}: flush/sync error: {e}", node.name));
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
            errors.push(format!(
                "{}: SHA-256 mismatch (expected {}, got {})",
                node.name,
                &expected_hex[..12],
                &actual_hex[..12]
            ));
            continue;
        }

        atomic_replace_file(&part_path, dest_path)
            .map_err(|e| format!("Failed finalizing downloaded package: {e}"))?;
        // Disarm cleanup guard only after atomic commit succeeded
        part_guard.0 = PathBuf::new();

        return Ok(DownloadOutcome {
            path: dest_path.to_path_buf(),
            bytes: downloaded,
            sha256: actual_hex,
            mirror_id: node.id.clone(),
            mirror_name: node.name.clone(),
        });
    }

    Err(format!("All download nodes failed: {}", errors.join(" | ")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn semver_supports_direct_multi_version_jumps_and_preserves_prerelease() {
        let v024 = SemVer::parse("0.2.4").unwrap();
        let v025 = SemVer::parse("v0.2.5").unwrap();
        let v050 = SemVer::parse("v0.5.0").unwrap();
        let v100 = SemVer::parse("1.0.0").unwrap();
        let rc = SemVer::parse("v0.3.0-rc.1").unwrap();

        assert_eq!(rc.to_string(), "0.3.0-rc.1");
        assert!(rc.is_prerelease);
        assert!(rc.canonical_stable_tag().is_none());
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
    fn ed25519_manifest_signature_verification_accepts_valid_and_rejects_tampering() {
        let sk = SigningKey::from_bytes(&[0x5Au8; 32]);
        let pk_bytes = sk.verifying_key().to_bytes();
        let manifest_bytes = br#"{"schema_version":1,"version":"0.2.5","tag":"v0.2.5","assets":{}}"#;
        let mut msg = Vec::new();
        msg.extend_from_slice(MANIFEST_SIG_DOMAIN);
        msg.extend_from_slice(manifest_bytes);
        let sig = sk.sign(&msg);
        let sig_text = format!(
            "{MANIFEST_SIG_PREFIX}{}\n",
            base64::engine::general_purpose::STANDARD.encode(sig.to_bytes())
        );

        assert!(verify_manifest_signature_with_key(manifest_bytes, &sig_text, &pk_bytes).is_ok());

        // Single-byte tampering in manifest MUST fail
        let mut tampered = manifest_bytes.to_vec();
        tampered[28] = b'6';
        assert!(verify_manifest_signature_with_key(&tampered, &sig_text, &pk_bytes).is_err());

        // Wrong key MUST fail
        let wrong_pk = SigningKey::from_bytes(&[0xA5u8; 32]).verifying_key().to_bytes();
        assert!(verify_manifest_signature_with_key(manifest_bytes, &sig_text, &wrong_pk).is_err());

        // Missing prefix MUST fail
        let bare = base64::engine::general_purpose::STANDARD.encode(sig.to_bytes());
        assert!(verify_manifest_signature_with_key(manifest_bytes, &bare, &pk_bytes).is_err());

        // Embedded release public key must parse as a valid Ed25519 curve point
        assert!(VerifyingKey::from_bytes(&RELEASE_MANIFEST_PUBLIC_KEY).is_ok());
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
            "https://localhost./",
            "https://192.168.1.10/",
            "https://10.0.0.1/",
            "https://0.0.0.1/",
            "https://169.254.169.254/",
            "https://198.18.0.1/",
            "https://[::1]/",
            "https://[::127.0.0.1]/",
            "https://[::ffff:100.64.0.1]/",
            "https://[64:ff9b::127.0.0.1]/",
            "https://[fec0::1]/",
            "https://mirror.local/",
            "https://mirror.local./",
            "https://metadata.google.internal./",
            "https://bad mirror.com/",
            "https://mirror.example.com/path?foo=bar",
            "https://mirror.example.com/path#frag",
        ] {
            assert!(
                validate_custom_mirror(bad).is_err(),
                "expected rejection for custom mirror: {bad}"
            );
        }
    }

    #[test]
    fn official_github_url_and_release_page_hardening() {
        let raw = "https://github.com/LukeNcCode/Mizar/releases/download/v0.2.4/Mizar-v0.2.4-windows-x86_64-setup.exe";
        assert_eq!(apply_mirror_url(raw, "").unwrap(), raw);
        assert_eq!(
            apply_mirror_url(raw, "https://cdn.gh-proxy.org/").unwrap(),
            format!("https://cdn.gh-proxy.org/{raw}")
        );
        // Query template must percent-encode the target URL
        let templated =
            apply_mirror_url(raw, "https://proxy.example.com/dl?u={url}").unwrap();
        assert!(templated.starts_with("https://proxy.example.com/dl?u=https%3A%2F%2F"));

        // Must reject arbitrary githubusercontent hosts, fork commit SHAs, ports, queries, traversals
        for bad in [
            "https://evil.example.com/Mizar.exe",
            "https://github.com/OtherUser/OtherRepo/releases/download/v1.0.0/x.exe",
            "https://objects.githubusercontent.com/attacker-blob",
            "https://release-assets.githubusercontent.com/attacker-blob",
            "https://raw.githubusercontent.com/LukeNcCode/Mizar/deadbeef1234/CHANGELOG.md",
            "https://github.com:8443/LukeNcCode/Mizar/releases/download/v0.2.4/Mizar.exe",
            "https://github.com/LukeNcCode/Mizar/releases/download/v0.2.4/%2e%2e/evil.exe",
            "https://github.com/LukeNcCode/Mizar/releases/download/v0.2.4/Mizar.exe?foo=1",
        ] {
            assert!(
                validate_official_github_url(bad).is_err(),
                "expected rejection for official url: {bad}"
            );
        }

        assert!(validate_release_page_url("https://github.com/LukeNcCode/Mizar/releases/tag/v0.2.4").is_ok());
        for bad in [
            "https://github.com/LukeNcCode/Mizar/issues/1",
            "https://github.com/LukeNcCode/Mizar/releases/download/v0.2.4/x.exe",
            "https://github.com:8443/LukeNcCode/Mizar/releases/tag/v0.2.4",
            "https://github.com/LukeNcCode/Mizar/releases/tag/v0.2.4?x=1",
            "https://github.com/LukeNcCode/Mizar/releases/tag/../../../../Evil/Repo",
        ] {
            assert!(
                validate_release_page_url(bad).is_err(),
                "expected rejection for release page url: {bad}"
            );
        }
    }

    #[test]
    fn sanitize_asset_name_blocks_traversal_and_absolute_paths() {
        assert_eq!(
            sanitize_release_asset_name("Mizar-v0.2.5-windows-x86_64-setup.exe").unwrap(),
            "Mizar-v0.2.5-windows-x86_64-setup.exe"
        );
        for bad in [
            "",
            ".",
            "..",
            "../evil.exe",
            "sub/evil.exe",
            r"sub\evil.exe",
            r"C:\Windows\evil.exe",
            "/etc/cron.d/pwn",
            "Mizar%2fevil.exe",
        ] {
            assert!(
                sanitize_release_asset_name(bad).is_err(),
                "expected rejection for asset name: {bad}"
            );
        }
    }

    #[test]
    fn resolve_mirror_candidates_rejects_unknown_preset() {
        assert!(resolve_mirror_candidates("dirct", "", false).is_err());
        assert!(resolve_mirror_candidates("direct", "", false).is_ok());
        assert!(resolve_mirror_candidates("auto", "", false).is_ok());
    }

    #[test]
    fn changelog_skips_fenced_code_blocks_and_sha256_parsers_work() {
        let sample = "# Changelog\n\n```md\n## [9.9.9] - 2099-01-01\n- Fake example\n```\n\n## [0.2.5] - 2026-12-28\n\n### Added\n- Auto update\n\n## [0.2.4] - 2026-12-26\n- Old\n";
        let (ver, date, notes) = parse_latest_from_changelog(sample).unwrap();
        assert_eq!(ver.to_string(), "0.2.5");
        assert_eq!(date, "2026-12-28");
        assert!(notes.contains("Auto update"));
        assert!(!notes.contains("Old"));
        assert!(!notes.contains("Fake example"));

        let hash = "fcc457d456a6bed212662955a10abbda875ebaee1ad6c17ea7474451ac10c68c";
        assert_eq!(
            parse_sha256_text(&format!("{hash}  Mizar-v0.2.4-windows-x86_64-setup.exe\r\n")).unwrap(),
            hash
        );
        assert_eq!(normalize_sha256(&format!("sha256:{hash}")).unwrap(), hash);
        assert!(normalize_sha256("not-a-hash").is_none());
    }

    #[test]
    fn asset_key_serde_matches_as_str_and_filename_roundtrips() {
        for key in [
            UpdateAssetKey::WindowsX8664Setup,
            UpdateAssetKey::WindowsX8664Portable,
            UpdateAssetKey::MacosUniversalDmg,
            UpdateAssetKey::MacosAarch64Cli,
            UpdateAssetKey::LinuxX8664Appimage,
            UpdateAssetKey::LinuxX8664Deb,
            UpdateAssetKey::LinuxX8664Cli,
        ] {
            let ser = serde_json::to_string(&key).unwrap();
            assert_eq!(ser, format!("\"{}\"", key.as_str()));
            let de: UpdateAssetKey = serde_json::from_str(&ser).unwrap();
            assert_eq!(de, key);
            let name = key.expected_filename("v0.2.5");
            assert_eq!(UpdateAssetKey::from_filename(&name), Some(key));
            assert_eq!(UpdateAssetKey::from_filename(&format!("{name}.sha256")), None);
            assert_eq!(UpdateAssetKey::from_filename(&format!("{name}.sig")), None);
        }
    }
}
