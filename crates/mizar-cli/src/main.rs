mod agent_ops;
mod mcp;
mod serve;

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{bail, Result};
use clap::{Args, Parser, Subcommand};
use mizar_core::legacy::{
    detect_legacy_format, list_legacy, read_legacy_file, read_legacy_file_prefix, ZipEncryptionMode,
};
use mizar_core::{
    add_multi_scope_key, append_paths, change_archive_password_with_progress, compact_archive,
    is_http_url, list_multi_scope_keys, merge_archive_volumes_with_progress, mount_archive_drive,
    parse_volume_size, remove_paths, reset_multi_scope_key_password, revoke_multi_scope_key,
    split_archive_volumes_with_progress, ExtractOptions, MizarArchive, RemoteAuth, RemoteOptions,
    ScopeKeySpec,
};
use mizar_format::{EncryptionMode, Tier};
use zeroize::Zeroizing;

use agent_ops::{
    build_diff_report, build_history_report, build_legacy_info, build_legacy_list,
    build_mizar_info, build_mizar_list, build_multi_search, build_single_search,
    build_verify_report, convert_unified, extract_legacy_report, extract_mizar_report,
    pack_unified, parse_line_range, read_legacy_snippet, read_mizar_snippet, resolve_env_password,
    resolve_smart_extract_dir, sanitize_archive_display, TargetArchiveFormat,
    UnifiedConvertRequest, UnifiedPackRequest,
};
use mcp::{run_mcp_stdio, McpServerConfig};

#[derive(Args, Default, Clone)]
struct RemoteAuthArgs {
    /// HTTP Basic / WebDAV username when opening an http(s):// archive URL
    #[arg(long)]
    http_user: Option<String>,
    /// HTTP Basic / WebDAV password (can also be provided via MIZAR_HTTP_PASS env var)
    #[arg(long)]
    http_pass: Option<String>,
    /// HTTP Bearer Token for remote object storage / API (or MIZAR_HTTP_TOKEN env var)
    #[arg(long)]
    http_token: Option<String>,
    /// Optional HTTP/HTTPS proxy URL for remote direct-read (e.g. http://127.0.0.1:7897)
    #[arg(long)]
    proxy: Option<String>,
}

impl RemoteAuthArgs {
    fn into_options(mut self) -> RemoteOptions {
        let http_pass = self
            .http_pass
            .take()
            .or_else(|| std::env::var("MIZAR_HTTP_PASS").ok())
            .filter(|s| !s.is_empty());
        let http_token = self
            .http_token
            .take()
            .or_else(|| std::env::var("MIZAR_HTTP_TOKEN").ok())
            .filter(|s| !s.trim().is_empty());
        RemoteOptions {
            auth: RemoteAuth {
                username: self.http_user.take(),
                password: http_pass.map(Zeroizing::new),
                bearer_token: http_token.map(Zeroizing::new),
                extra_headers: Vec::new(),
            },
            proxy: self.proxy.take(),
            ..Default::default()
        }
    }
}

#[derive(Parser)]
#[command(
    name = "mizar",
    version,
    about = "Mizar — Archive engine with encryption and full-text search (.mzf / .mzb / .mzx)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Pack files or directories into Mizar (.mzf/.mzb/.mzx) or legacy (.zip/.7z/.tar/.tar.gz) archives
    Pack {
        /// One or more source files or directories to pack
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        /// Output archive path (auto-detects .zip/.7z/.tar/.tar.gz/.mzf/.mzb/.mzx, or appends extension for --format/--tier)
        #[arg(short, long)]
        output: PathBuf,
        /// Output format: fast/mzf, balanced/mzb, extreme/mzx, zip, 7z, tar, or tar.gz (overrides extension & --tier)
        #[arg(short = 'f', long)]
        format: Option<String>,
        /// Mizar compression tier when packing native archives: fast (.mzf), balanced (.mzb, default), extreme (.mzx)
        #[arg(short, long)]
        tier: Option<Tier>,
        /// Enable encryption (Mizar stealth/content/multi, .zip ZipCrypto/AES-256, or .7z AES-256-SHA256)
        #[arg(short, long)]
        encrypt: bool,
        /// Encryption mode for native Mizar archives when --encrypt is used: stealth (default), content, or multi
        #[arg(long, default_value = "stealth")]
        encrypt_mode: EncryptionMode,
        /// ZIP encryption mode when packing encrypted .zip: zipcrypto (Windows Explorer compatible, default) or aes256
        #[arg(long, default_value = "zipcrypto")]
        zip_encryption: String,
        /// Password (prefer omitting -p or using MIZAR_PASSWORD to avoid exposing secrets in process args)
        #[arg(short, long)]
        password: Option<String>,
        /// Add a scoped access key (repeatable, Mizar only): "Label:Password:dir1,dir2" (enables MultiScope; -p is Master key)
        #[arg(long = "scope-key", alias = "key")]
        scope_key: Vec<String>,
        /// Use high-security Argon2id KDF (256 MiB RAM, Mizar only)
        #[arg(long)]
        kdf_high: bool,
        /// Disable embedded full-text search index (Mizar only; enabled by default)
        #[arg(long)]
        no_index: bool,
        /// Optional split volume size (Mizar only, e.g. 50M, 190M, 1.9G)
        #[arg(long)]
        split: Option<String>,
        /// Output structured JSON (disables interactive password prompts; use MIZAR_PASSWORD)
        #[arg(long)]
        json: bool,
    },
    /// List files inside a local or remote http(s):// archive (zero full download)
    Ls {
        /// Local archive path or http(s):// URL
        archive: String,
        /// Filter entries by directory or path prefix (e.g. "src/" or "docs/api")
        #[arg(long)]
        prefix: Option<String>,
        /// Pagination offset (number of matching entries to skip)
        #[arg(long, default_value_t = 0)]
        offset: usize,
        /// Maximum number of entries to return
        #[arg(short = 'n', long)]
        limit: Option<usize>,
        /// Output structured JSON (implies non-interactive password handling; use MIZAR_PASSWORD)
        #[arg(long)]
        json: bool,
        /// Password (can also be supplied via MIZAR_PASSWORD env var)
        #[arg(short, long)]
        password: Option<String>,
        #[command(flatten)]
        remote: RemoteAuthArgs,
    },
    /// Show detailed metadata and security info of a local or remote archive
    Info {
        /// Local archive path or http(s):// URL
        archive: String,
        /// Output structured JSON (implies non-interactive password handling; use MIZAR_PASSWORD)
        #[arg(long)]
        json: bool,
        /// Password (can also be supplied via MIZAR_PASSWORD env var)
        #[arg(short, long)]
        password: Option<String>,
        #[command(flatten)]
        remote: RemoteAuthArgs,
    },
    /// Stream a single file (or bounded line/byte slice) directly to stdout without extracting
    Cat {
        /// Local archive path or http(s):// URL
        archive: String,
        file: String,
        /// Optional 1-indexed line slice (e.g. "1:80", "50:", ":40", or "42"). Also extracts readable text from .docx/.xlsx/.pptx/.pdf.
        #[arg(long)]
        lines: Option<String>,
        /// Optional maximum bytes to output (prevents dumping multi-MB files)
        #[arg(long)]
        max_bytes: Option<usize>,
        /// Output structured JSON metadata + text slice (implies non-interactive password handling)
        #[arg(long)]
        json: bool,
        /// Password (can also be supplied via MIZAR_PASSWORD env var)
        #[arg(short, long)]
        password: Option<String>,
        #[command(flatten)]
        remote: RemoteAuthArgs,
    },
    /// Extract all or selected files from a local or remote archive with Zip-Slip & Zip-Bomb guards
    Extract {
        /// Local archive path or http(s):// URL
        archive: String,
        /// Destination directory
        #[arg(short = 'd', long, default_value = ".")]
        dest: PathBuf,
        /// Optional archive-internal file or folder path(s) to extract selectively (repeatable; skips other remote chunks!)
        #[arg(short = 's', long = "select")]
        select: Vec<String>,
        /// Password (can also be supplied via MIZAR_PASSWORD env var)
        #[arg(short, long)]
        password: Option<String>,
        /// Overwrite existing files in destination directory
        #[arg(long)]
        overwrite: bool,
        /// Smart Extract: single top-level file/folder extracts directly; 2+ top-level items extract into an archive-named subfolder
        #[arg(long)]
        smart: bool,
        /// Maximum total extracted bytes safety cap (default 100 GiB)
        #[arg(long)]
        max_size: Option<u64>,
        /// Allow unusually high (>1000x) expansion ratio for legitimate sparse data
        #[arg(long)]
        allow_high_ratio: bool,
        /// Output structured JSON (implies non-interactive password handling)
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        remote: RemoteAuthArgs,
    },
    /// Zero-extract full-text & regex search inside a Mizar archive, URL, or folder of archives
    Search {
        /// Local archive path, split volume (.001), http(s):// URL, OR directory of archives for cross-archive search
        archive: String,
        query: String,
        /// Treat query as a regular expression
        #[arg(short, long)]
        regex: bool,
        /// Case-insensitive matching
        #[arg(short, long)]
        ignore_case: bool,
        /// Recursively scan subdirectories when searching a folder of archives
        #[arg(short = 'R', long, default_value_t = true)]
        recursive: bool,
        /// Maximum number of hits to display
        #[arg(short = 'n', long)]
        limit: Option<usize>,
        /// Output structured JSON (implies non-interactive password handling)
        #[arg(long)]
        json: bool,
        /// Password (can also be supplied via MIZAR_PASSWORD env var)
        #[arg(short, long)]
        password: Option<String>,
        #[command(flatten)]
        remote: RemoteAuthArgs,
    },
    /// Cryptographically verify every chunk and file integrity checksum
    Verify {
        /// Local archive path or http(s):// URL
        archive: String,
        /// Output structured JSON (implies non-interactive password handling)
        #[arg(long)]
        json: bool,
        /// Password (can also be supplied via MIZAR_PASSWORD env var)
        #[arg(short, long)]
        password: Option<String>,
        #[command(flatten)]
        remote: RemoteAuthArgs,
    },
    /// Convert between Mizar (.mzf/.mzb/.mzx) and legacy (.zip/.7z/.rar/.tar/.tar.gz/.tar.xz/.tar.zst) archives
    Convert {
        /// Source archive (.mzf/.mzb/.mzx/.zip/.7z/.rar/.tar/.tar.gz/.tar.xz/.tar.zst/etc.)
        input: PathBuf,
        /// Output archive path (auto-detects .zip/.7z/.tar/.tar.gz/.mzf/.mzb/.mzx or uses --format/--tier)
        #[arg(short, long)]
        output: PathBuf,
        /// Target format: fast/mzf, balanced/mzb, extreme/mzx, zip, 7z, tar, or tar.gz (overrides extension & --tier)
        #[arg(short = 'f', long)]
        format: Option<String>,
        /// Target Mizar compression tier when converting to Mizar: fast (.mzf), balanced (.mzb, default), extreme (.mzx)
        #[arg(short, long)]
        tier: Option<Tier>,
        /// Password for encrypted input archive (can also use MIZAR_INPUT_PASSWORD or MIZAR_PASSWORD)
        #[arg(long)]
        input_password: Option<String>,
        /// Preserve the source archive's password on the converted output (supported for Mizar, .zip, .7z)
        #[arg(long)]
        preserve_password: bool,
        /// Enable encryption on the resulting archive
        #[arg(short, long)]
        encrypt: bool,
        /// Encryption mode for Mizar output: stealth (default) or content
        #[arg(long, default_value = "stealth")]
        encrypt_mode: EncryptionMode,
        /// ZIP encryption mode when converting to encrypted .zip: aes256 (default) or zipcrypto
        #[arg(long, default_value = "aes256")]
        zip_encryption: String,
        /// Explicit output archive password
        #[arg(short, long)]
        password: Option<String>,
        /// Use high-security Argon2id KDF (256 MiB RAM, Mizar output only)
        #[arg(long)]
        kdf_high: bool,
        /// Disable embedded full-text search index (Mizar output only)
        #[arg(long)]
        no_index: bool,
        /// Optional split volume size (Mizar output only, e.g. 50M, 190M, 1.9G)
        #[arg(long)]
        split: Option<String>,
        /// Overwrite existing output archive if it already exists
        #[arg(long)]
        overwrite: bool,
        /// Output structured JSON (disables interactive password prompts)
        #[arg(long)]
        json: bool,
    },
    /// Append new or modified files/directories as a crash-safe incremental snapshot to an existing archive
    Append {
        /// Existing Mizar archive (.mzf / .mzb / .mzx)
        archive: PathBuf,
        /// One or more files/directories to add or update
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        #[arg(short, long)]
        password: Option<String>,
    },
    /// Remove files or folders from a Mizar archive as a reversible incremental snapshot
    Remove {
        /// Existing Mizar archive (.mzf / .mzb / .mzx)
        archive: PathBuf,
        /// Archive-internal file or folder paths to remove (e.g. "logs" or "docs/old.txt")
        #[arg(required = true)]
        paths: Vec<String>,
        /// Immediately compact the archive after removal to reclaim disk space (drops old snapshot history)
        #[arg(long)]
        compact: bool,
        #[arg(short, long)]
        password: Option<String>,
    },
    /// Reclaim disk space by dropping removed files, dead chunks, and obsolete snapshot history
    Compact {
        /// Existing Mizar archive (.mzf / .mzb / .mzx)
        archive: PathBuf,
        #[arg(short, long)]
        password: Option<String>,
    },
    /// List all historical snapshots stored inside a local or remote Mizar archive
    History {
        /// Local archive path or http(s):// URL
        archive: String,
        /// Output structured JSON (implies non-interactive password handling)
        #[arg(long)]
        json: bool,
        /// Password (can also be supplied via MIZAR_PASSWORD env var)
        #[arg(short, long)]
        password: Option<String>,
        #[command(flatten)]
        remote: RemoteAuthArgs,
    },
    /// Show file-level diff (Added / Modified / Removed) between two historical snapshots
    Diff {
        /// Local archive path or http(s):// URL
        archive: String,
        /// Starting snapshot version (defaults to latest - 1)
        #[arg(long)]
        from: Option<usize>,
        /// Target snapshot version (defaults to latest)
        #[arg(long)]
        to: Option<usize>,
        /// Output structured JSON (implies non-interactive password handling)
        #[arg(long)]
        json: bool,
        /// Password (can also be supplied via MIZAR_PASSWORD env var)
        #[arg(short, long)]
        password: Option<String>,
        #[command(flatten)]
        remote: RemoteAuthArgs,
    },
    /// Split an existing .mzf/.mzb/.mzx archive into numbered volumes (.part001.mzb, .part002.mzb, ...)
    Split {
        archive: PathBuf,
        /// Size per volume (e.g. 50M, 190M, 1.9G)
        #[arg(short, long)]
        size: String,
        /// Keep the original unsplit archive file after splitting
        #[arg(long)]
        keep_original: bool,
    },
    /// Merge numbered split volumes (.part001.mzb or .mzb.001, ...) back into a single archive
    Merge {
        /// Path to any part (e.g. backup.part001.mzb or backup.mzb.001)
        part: PathBuf,
        /// Optional output archive path (defaults to original unsplit archive name)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Rotate password without recompressing data (tail KeyRing update for MultiScope; AEAD stream rekey for single-key)
    Passwd {
        archive: PathBuf,
        /// Current password (omit to prompt securely)
        #[arg(short, long)]
        password: Option<String>,
        /// New password (omit to prompt securely)
        #[arg(long)]
        new_password: Option<String>,
    },
    /// KeyRing management for MultiScope archives (list, add, reset, revoke scoped keys)
    Keys {
        #[command(subcommand)]
        action: KeysAction,
    },
    /// Mount a local, encrypted, MultiScope, split-volume, or HTTP Range archive as a read-only Windows virtual drive (e.g. M:\)
    Mount {
        /// Local archive path, split volume (.001), or http(s):// URL
        archive: String,
        /// Preferred Windows drive letter (e.g. M or Z; defaults to first available preferring M)
        #[arg(long)]
        drive: Option<char>,
        #[arg(short, long)]
        password: Option<String>,
        #[command(flatten)]
        remote: RemoteAuthArgs,
    },
    /// Serve local .mzf/.mzb/.mzx archives over a built-in HTTP Range server (for LAN sharing or zero-NAS testing)
    Serve {
        /// Archive file or directory containing .mzf/.mzb/.mzx archives
        target: PathBuf,
        /// Bind IP address (defaults to loopback 127.0.0.1; use 0.0.0.0 for LAN sharing)
        #[arg(long, default_value = "127.0.0.1")]
        bind: String,
        /// Listening TCP port
        #[arg(short = 'P', long, default_value_t = 8765)]
        port: u16,
        /// Optional HTTP Basic Auth in 'username:password' format
        #[arg(long)]
        auth: Option<String>,
        /// Optional simulated bandwidth cap in KiB/s (e.g. 2048 for 2 MiB/s)
        #[arg(long, default_value_t = 0)]
        throttle_kbps: u64,
    },
    /// Manage Windows File Explorer integration (Preview Pane + Right-Click Context Menu, zero admin needed)
    Preview {
        #[command(subcommand)]
        action: PreviewAction,
    },
    /// Run a stateful, read-only-by-default Model Context Protocol (MCP) server over stdio for AI agents
    Mcp {
        /// Restrict local archive access to one or more allowed root directories (repeatable)
        #[arg(long = "root")]
        roots: Vec<PathBuf>,
        /// Pin a default archive (local path or http(s):// URL) so tool calls can omit `archive`
        #[arg(long)]
        archive: Option<String>,
        /// Allow opening arbitrary remote http(s):// archives via HTTP Range (disabled by default)
        #[arg(long)]
        allow_remote: bool,
        /// Opt in to exposing the `archive_extract` tool (requires --extract-root or --root)
        #[arg(long)]
        allow_extract: bool,
        /// Restrict `archive_extract` output strictly inside these directories (repeatable)
        #[arg(long = "extract-root")]
        extract_roots: Vec<PathBuf>,
        /// Opt in to exposing `archive_pack` and `archive_convert` tools (requires --write-root or --root)
        #[arg(long)]
        allow_write: bool,
        /// Restrict `archive_pack` and `archive_convert` outputs strictly inside these directories (repeatable)
        #[arg(long = "write-root")]
        write_roots: Vec<PathBuf>,
        /// Maximum open MizarArchive handles kept warm in RAM (default 8, max 32)
        #[arg(long, default_value_t = 8)]
        max_sessions: usize,
        /// Default archive password or MultiScope scoped key (prefer MIZAR_PASSWORD env var)
        #[arg(short, long)]
        password: Option<String>,
        #[command(flatten)]
        remote: RemoteAuthArgs,
    },
    /// Check for Mizar updates, benchmark China acceleration mirrors, or download the latest release
    Update {
        /// Probe all built-in acceleration mirrors (plus --mirror if a custom https:// URL is given)
        #[arg(long)]
        test_mirrors: bool,
        /// Acceleration mirror preset (auto, cdn_gh_proxy, edgeone_gh_proxy, hk_gh_proxy, gh_proxy_org, gh_proxy_com, ghproxy_net, direct) or custom https:// URL
        #[arg(long, default_value = "auto")]
        mirror: String,
        /// Download and SHA-256-verify the latest release package for this platform into the given directory
        #[arg(long)]
        download: Option<PathBuf>,
        /// Allow downloading even if the current version is already up to date
        #[arg(long)]
        force: bool,
        /// Output structured JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum KeysAction {
    /// List all key slots and isolated compartments (requires Master password)
    List {
        archive: PathBuf,
        #[arg(short, long)]
        password: Option<String>,
    },
    /// Add a new scoped key in place without recompressing data
    Add {
        archive: PathBuf,
        /// Role label (e.g. "审计组")
        #[arg(long)]
        label: String,
        /// Comma-separated authorized folder/file paths (e.g. "finance,public")
        #[arg(long)]
        scopes: String,
        /// Master admin password (omit to prompt)
        #[arg(short, long)]
        password: Option<String>,
        /// Password for the new scoped key (omit to prompt)
        #[arg(long)]
        key_password: Option<String>,
    },
    /// Revoke (delete) a scoped key slot and wipe its bytes from the archive
    Revoke {
        archive: PathBuf,
        /// Slot ID to revoke (see `mizar keys list`; cannot revoke Master slot #0)
        #[arg(long)]
        slot: u16,
        #[arg(short, long)]
        password: Option<String>,
    },
    /// Reset a scoped key's password as Master admin without recompressing data
    Reset {
        archive: PathBuf,
        /// Slot ID to reset
        #[arg(long)]
        slot: u16,
        /// Master admin password (omit to prompt)
        #[arg(short, long)]
        password: Option<String>,
        /// New password for that slot (omit to prompt)
        #[arg(long)]
        new_password: Option<String>,
    },
}

#[derive(Subcommand)]
enum PreviewAction {
    /// Register Mizar Preview Pane for .mzf / .mzb / .mzx in Windows File Explorer (HKCU)
    Register {
        /// Optional explicit path to mizar_preview.dll (defaults to sibling of mizar.exe)
        #[arg(long)]
        dll: Option<PathBuf>,
    },
    /// Unregister Mizar Preview Pane from Windows File Explorer (HKCU)
    Unregister,
    /// Show current Windows File Explorer Preview Pane registration status
    Status,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Pack {
            inputs,
            output,
            format,
            tier,
            encrypt,
            encrypt_mode,
            zip_encryption,
            password,
            scope_key,
            kdf_high,
            no_index,
            split,
            json,
        } => {
            let target_format = TargetArchiveFormat::infer(&output, format.as_deref(), tier)?;
            let zip_enc = ZipEncryptionMode::parse(&zip_encryption).ok_or_else(|| {
                anyhow::anyhow!(
                    "invalid --zip-encryption '{zip_encryption}' (expected 'zipcrypto' or 'aes256')"
                )
            })?;
            let split_bytes = match split {
                Some(ref spec) => Some(parse_volume_size(spec)?),
                None => None,
            };
            let parsed_scope_keys = parse_cli_scope_keys(&scope_key, !json)?;
            let explicit_pw = password.filter(|s| !s.is_empty());
            let want_encrypt = encrypt || explicit_pw.is_some() || !parsed_scope_keys.is_empty();
            let env_pw = if want_encrypt && explicit_pw.is_none() {
                resolve_env_password(None, "MIZAR_PASSWORD")
            } else {
                None
            };
            let enc_mode = if !parsed_scope_keys.is_empty() {
                EncryptionMode::MultiScope
            } else if want_encrypt {
                if encrypt_mode == EncryptionMode::None {
                    EncryptionMode::FullStealth
                } else {
                    encrypt_mode
                }
            } else {
                EncryptionMode::None
            };

            let pw = if want_encrypt {
                if let Some(p) = explicit_pw {
                    Some(Zeroizing::new(p))
                } else if let Some(ep) = env_pw {
                    Some(ep)
                } else if json {
                    bail!("--encrypt with --json requires password via MIZAR_PASSWORD or -p");
                } else {
                    let prompt1 = if enc_mode.is_multi_scope() {
                        "Enter Master (Admin) password: "
                    } else {
                        "Enter archive password: "
                    };
                    let prompt2 = if enc_mode.is_multi_scope() {
                        "Confirm Master (Admin) password: "
                    } else {
                        "Confirm archive password: "
                    };
                    let p1 = Zeroizing::new(rpassword::prompt_password(prompt1)?);
                    let p2 = Zeroizing::new(rpassword::prompt_password(prompt2)?);
                    if *p1 != *p2 {
                        bail!("passwords do not match");
                    }
                    Some(p1)
                }
            } else {
                None
            };

            let rep = pack_unified(UnifiedPackRequest {
                inputs,
                output,
                target_format,
                encryption: enc_mode,
                password: pw,
                scope_keys: parsed_scope_keys,
                kdf_high,
                build_index: !no_index,
                split_bytes,
                zip_encryption: zip_enc,
                overwrite: true,
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
                return Ok(());
            }
            println!("Packed -> {}", rep.output_path);
            println!(
                "  Format: {} | Encryption: {} | Search Index: {}",
                rep.format,
                rep.encryption,
                if rep.has_search_index { "ON" } else { "OFF" }
            );
            if rep.kind == "mizar" {
                println!(
                    "  Files: {} | Unique Chunks: {} (Dedup hits: {})",
                    rep.file_count, rep.unique_chunks, rep.deduplicated_refs
                );
            } else {
                println!("  Files: {}", rep.file_count);
            }
            println!(
                "  Size: {} -> {} ({:.1}%) in {} ms",
                format_bytes(rep.raw_bytes),
                format_bytes(rep.archive_bytes),
                rep.compression_ratio_pct,
                rep.elapsed_ms
            );
            if !rep.split_parts.is_empty() {
                println!(
                    "  Split into {} volume(s): {} .. {}",
                    rep.split_parts.len(),
                    rep.split_parts.first().map(String::as_str).unwrap_or(""),
                    rep.split_parts.last().map(String::as_str).unwrap_or(""),
                );
            }
        }
        Commands::Ls {
            archive,
            prefix,
            offset,
            limit,
            json,
            password,
            remote,
        } => {
            let pw = resolve_env_password(password, "MIZAR_PASSWORD");
            if !is_http_url(&archive) {
                let p = Path::new(&archive);
                if detect_legacy_format(p).is_some() {
                    let rep = build_legacy_list(
                        p,
                        pw.as_deref().map(|s| s.as_str()),
                        prefix.as_deref(),
                        offset,
                        limit,
                    )?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&rep)?);
                        return Ok(());
                    }
                    println!("{:>12}  {:>4}  PATH", "SIZE", "TYPE");
                    for f in &rep.entries {
                        println!(
                            "{:>12}  {:>4}  {}",
                            format_bytes(f.size),
                            if f.is_text { "TEXT" } else { "BIN" },
                            f.path
                        );
                    }
                    if rep.truncated {
                        println!(
                            "\nShowing {} of {} matching files (total {} in archive; use --offset / --limit)",
                            rep.returned_files, rep.matching_files, rep.total_files
                        );
                    } else {
                        println!("\nTotal: {} files", rep.returned_files);
                    }
                    return Ok(());
                }
            }
            let arc = open_with_optional_prompt(&archive, pw, false, !json, remote.into_options())?;
            let rep = build_mizar_list(&archive, &arc, prefix.as_deref(), offset, limit);
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
                return Ok(());
            }
            println!("{:>12}  {:>4}  PATH", "SIZE", "TYPE");
            for f in &rep.entries {
                println!(
                    "{:>12}  {:>4}  {}",
                    format_bytes(f.size),
                    if f.is_text { "TEXT" } else { "BIN" },
                    f.path
                );
            }
            if rep.truncated {
                println!(
                    "\nShowing {} of {} matching files (total {} in archive; use --offset / --limit)",
                    rep.returned_files, rep.matching_files, rep.total_files
                );
            } else {
                println!("\nTotal: {} files", rep.returned_files);
            }
            if let Some(scope) = arc.access_scope() {
                println!(
                    "Access Key: {} ({})",
                    scope.label,
                    if scope.is_master {
                        "Full Master Access".to_string()
                    } else {
                        format!("Scoped: {}", scope.scopes.join(", "))
                    }
                );
            }
            print_remote_summary(&arc);
        }
        Commands::Info {
            archive,
            json,
            password,
            remote,
        } => {
            let pw = resolve_env_password(password, "MIZAR_PASSWORD");
            if !is_http_url(&archive) && detect_legacy_format(Path::new(&archive)).is_some() {
                let rep = build_legacy_info(Path::new(&archive), pw.as_deref().map(|s| s.as_str()))?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                    return Ok(());
                }
                println!("Archive: {}", rep.archive);
                println!("  Format         : {}", rep.format);
                println!("  Encryption     : {}", rep.encryption);
                println!("  Files          : {}", rep.file_count);
                println!(
                    "  Raw -> Archive : {} -> {} ({:.1}%)",
                    format_bytes(rep.raw_bytes),
                    format_bytes(rep.archive_bytes),
                    rep.compression_ratio_pct
                );
                if let Some(ref c) = rep.comment {
                    println!("  Comment        : {c}");
                }
                return Ok(());
            }
            let arc = open_with_optional_prompt(&archive, pw, false, !json, remote.into_options())?;
            if json {
                let rep = build_mizar_info(&archive, &arc);
                println!("{}", serde_json::to_string_pretty(&rep)?);
                return Ok(());
            }
            let h = arc.header();
            let total_raw: u64 = arc.files().iter().map(|f| f.size).sum();
            let ratio = if total_raw > 0 {
                (arc.archive_size() as f64 / total_raw as f64) * 100.0
            } else {
                100.0
            };
            println!("Mizar Archive: {}", sanitize_archive_display(&archive));
            println!("  Format Version : {}.{}", h.version_major, h.version_minor);
            println!("  Tier           : {}", h.tier.display_name());
            println!("  Encryption     : {:?}", h.encryption_mode);
            if let Some(scope) = arc.access_scope() {
                println!(
                    "  Unlocked Key   : {} [{}]",
                    scope.label,
                    if scope.is_master {
                        "Master".to_string()
                    } else {
                        format!("Scopes: {}", scope.scopes.join(", "))
                    }
                );
            }
            if h.encryption_mode.is_encrypted() {
                println!(
                    "  Argon2id KDF   : {} MiB RAM / {} iters / {} lanes",
                    h.kdf_mem_kib / 1024,
                    h.kdf_iters,
                    h.kdf_parallel
                );
            }
            println!(
                "  Search Index   : {}",
                if h.has_search_index() { "Enabled" } else { "Disabled" }
            );
            println!("  Files / Chunks : {} files / {} unique chunks", arc.files().len(), arc.chunk_count());
            println!(
                "  Raw -> Archive : {} -> {} ({:.1}%)",
                format_bytes(total_raw),
                format_bytes(arc.archive_size()),
                ratio
            );
            print_remote_summary(&arc);
        }
        Commands::Cat {
            archive,
            file,
            lines,
            max_bytes,
            json,
            password,
            remote,
        } => {
            let pw = resolve_env_password(password, "MIZAR_PASSWORD");
            let is_legacy = !is_http_url(&archive) && detect_legacy_format(Path::new(&archive)).is_some();

            if json || lines.is_some() {
                let (start_line, end_line) = match lines.as_deref() {
                    Some(spec) => parse_line_range(spec)?,
                    None => (1, None),
                };
                let byte_budget = max_bytes.unwrap_or(if json { 256 * 1024 } else { 0 });
                let rep = if is_legacy {
                    read_legacy_snippet(
                        Path::new(&archive),
                        pw.as_deref().map(|s| s.as_str()),
                        &file,
                        start_line,
                        end_line,
                        byte_budget,
                    )?
                } else {
                    let arc = open_with_optional_prompt(&archive, pw, true, !json, remote.into_options())?;
                    let r = read_mizar_snippet(&archive, &arc, &file, start_line, end_line, byte_budget)?;
                    if !json {
                        print_remote_summary(&arc);
                    }
                    r
                };
                if json {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                } else {
                    if rep.is_binary {
                        if let Some(ref note) = rep.note {
                            bail!("{note}");
                        }
                        bail!("cannot slice binary file by lines");
                    }
                    let mut stdout = io::stdout().lock();
                    stdout.write_all(rep.content.as_bytes())?;
                    if !rep.content.is_empty() && !rep.content.ends_with('\n') {
                        stdout.write_all(b"\n")?;
                    }
                }
                return Ok(());
            }

            if is_legacy {
                let data = match max_bytes {
                    Some(cap) => {
                        read_legacy_file_prefix(
                            Path::new(&archive),
                            &file,
                            pw.as_deref().map(|s| s.as_str()),
                            cap,
                        )?
                        .0
                    }
                    None => read_legacy_file(
                        Path::new(&archive),
                        &file,
                        pw.as_deref().map(|s| s.as_str()),
                    )?,
                };
                let mut stdout = io::stdout().lock();
                stdout.write_all(&data)?;
                return Ok(());
            }

            let arc = open_with_optional_prompt(&archive, pw, true, true, remote.into_options())?;
            let data = match max_bytes {
                Some(cap) => arc.read_file_prefix(&file, cap)?.0,
                None => arc.read_file(&file)?,
            };
            let mut stdout = io::stdout().lock();
            stdout.write_all(&data)?;
            print_remote_summary(&arc);
        }
        Commands::Extract {
            archive,
            dest,
            select,
            password,
            overwrite,
            smart,
            max_size,
            allow_high_ratio,
            json,
            remote,
        } => {
            let pw = resolve_env_password(password, "MIZAR_PASSWORD");
            let mut opts = ExtractOptions {
                overwrite,
                allow_high_ratio,
                ..Default::default()
            };
            if let Some(m) = max_size {
                opts.max_total_bytes = m;
            }
            if !is_http_url(&archive) {
                let p = Path::new(&archive);
                if detect_legacy_format(p).is_some() {
                    let final_dest = if smart && select.is_empty() {
                        let entries = list_legacy(p, pw.as_deref().map(|s| s.as_str()))?;
                        let paths: Vec<&str> = entries.iter().map(|e| e.path.as_str()).collect();
                        resolve_smart_extract_dir(&archive, &dest, &paths, overwrite)?
                    } else {
                        dest.clone()
                    };
                    let rep = extract_legacy_report(
                        p,
                        &final_dest,
                        &select,
                        pw.as_deref().map(|s| s.as_str()),
                        &opts,
                    )?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&rep)?);
                    } else {
                        println!(
                            "Extracted {} files ({}) into '{}' in {} ms",
                            rep.files_extracted,
                            format_bytes(rep.bytes_extracted),
                            rep.dest_dir,
                            rep.elapsed_ms
                        );
                    }
                    return Ok(());
                }
            }
            let arc = open_with_optional_prompt(&archive, pw, true, !json, remote.into_options())?;
            let final_dest = if smart && select.is_empty() {
                let paths: Vec<&str> = arc.files().iter().map(|f| f.path.as_str()).collect();
                resolve_smart_extract_dir(&archive, &dest, &paths, overwrite)?
            } else {
                dest.clone()
            };
            let rep = extract_mizar_report(&archive, &arc, &final_dest, &select, &opts)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "Extracted {} files ({}) into '{}' in {} ms",
                    rep.files_extracted,
                    format_bytes(rep.bytes_extracted),
                    rep.dest_dir,
                    rep.elapsed_ms
                );
                print_remote_summary(&arc);
            }
        }
        Commands::Search {
            archive,
            query,
            regex,
            ignore_case,
            recursive,
            limit,
            json,
            password,
            remote,
        } => {
            let pw = resolve_env_password(password, "MIZAR_PASSWORD");
            if !is_http_url(&archive) && Path::new(&archive).is_dir() {
                let passwords = pw.into_iter().collect();
                let rep = build_multi_search(
                    Path::new(&archive),
                    &query,
                    regex,
                    ignore_case,
                    recursive,
                    limit,
                    passwords,
                )?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                    return Ok(());
                }
                for hit in &rep.hits {
                    println!(
                        "[{}] {}:{}: {}",
                        hit.archive_name.as_deref().unwrap_or(""),
                        hit.path,
                        hit.line_number,
                        hit.line_text
                    );
                }
                eprintln!(
                    "\n[mizar multi-search] {} hit(s) across {}/{} archives ({} skipped locked) | chunks {}/{} | {} ms",
                    rep.hit_count,
                    rep.archives_matched.unwrap_or(0),
                    rep.archives_searched.unwrap_or(0),
                    rep.archives_skipped_locked.unwrap_or(0),
                    rep.candidate_chunks,
                    rep.total_chunks,
                    rep.elapsed_ms as u64
                );
                return Ok(());
            }
            let arc = open_with_optional_prompt(&archive, pw, true, !json, remote.into_options())?;
            let rep = build_single_search(&archive, &arc, &query, regex, ignore_case, limit)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
                return Ok(());
            }
            for hit in &rep.hits {
                println!("{}:{}: {}", hit.path, hit.line_number, hit.line_text);
            }
            eprintln!(
                "\n[mizar search] {} hit(s) | scanned {}/{} chunks ({}) | {:.2} ms",
                rep.hit_count,
                rep.candidate_chunks,
                rep.total_chunks,
                if rep.used_index {
                    "indexed"
                } else {
                    "full-text-scan"
                },
                rep.elapsed_ms
            );
            print_remote_summary(&arc);
        }
        Commands::Verify {
            archive,
            json,
            password,
            remote,
        } => {
            let pw = resolve_env_password(password, "MIZAR_PASSWORD");
            let arc = open_with_optional_prompt(&archive, pw, true, !json, remote.into_options())?;
            let rep = build_verify_report(&archive, &arc)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
                return Ok(());
            }
            println!(
                "OK: verified {} files / {} chunks ({} raw -> {} archive) [{} | {}] in {} ms",
                rep.files_checked,
                rep.chunks_checked,
                format_bytes(rep.raw_bytes),
                format_bytes(rep.archive_bytes),
                rep.tier,
                rep.encryption,
                rep.elapsed_ms
            );
            print_remote_summary(&arc);
        }
        Commands::Convert {
            input,
            output,
            format,
            tier,
            input_password,
            preserve_password,
            encrypt,
            encrypt_mode,
            zip_encryption,
            password,
            kdf_high,
            no_index,
            split,
            overwrite,
            json,
        } => {
            if encrypt_mode.is_multi_scope() {
                bail!("--encrypt-mode multi is not supported in `mizar convert`; use `mizar pack --scope-key` or `mizar keys add`");
            }
            let target_format = TargetArchiveFormat::infer(&output, format.as_deref(), tier)?;
            let zip_enc = ZipEncryptionMode::parse(&zip_encryption).ok_or_else(|| {
                anyhow::anyhow!(
                    "invalid --zip-encryption '{zip_encryption}' (expected 'aes256' or 'zipcrypto')"
                )
            })?;
            let split_bytes = match split {
                Some(ref spec) => Some(parse_volume_size(spec)?),
                None => None,
            };
            let in_pw = resolve_env_password(input_password, "MIZAR_INPUT_PASSWORD")
                .or_else(|| resolve_env_password(None, "MIZAR_PASSWORD"));
            let explicit_out_pw = resolve_env_password(password, "MIZAR_OUTPUT_PASSWORD");
            let out_pw = if let Some(p) = explicit_out_pw {
                Some(p)
            } else if encrypt && !preserve_password {
                if json {
                    bail!(
                        "--encrypt with --json requires MIZAR_OUTPUT_PASSWORD, -p <password>, or --preserve-password"
                    );
                }
                let p1 = Zeroizing::new(rpassword::prompt_password("Enter output archive password: ")?);
                let p2 = Zeroizing::new(rpassword::prompt_password("Confirm password: ")?);
                if *p1 != *p2 {
                    bail!("passwords do not match");
                }
                Some(p1)
            } else {
                None
            };
            let enc_mode = if encrypt || out_pw.is_some() || preserve_password {
                if encrypt_mode == EncryptionMode::None {
                    EncryptionMode::FullStealth
                } else {
                    encrypt_mode
                }
            } else {
                EncryptionMode::None
            };

            let rep = convert_unified(UnifiedConvertRequest {
                input: input.clone(),
                output,
                target_format,
                input_password: in_pw,
                output_password: out_pw,
                preserve_password,
                require_encrypt: encrypt,
                encrypt_mode: enc_mode,
                kdf_high,
                build_index: !no_index,
                split_bytes,
                zip_encryption: zip_enc,
                overwrite,
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
                return Ok(());
            }
            println!("Converted {} -> {}", rep.input_path, rep.output_path);
            println!(
                "  Format: {} | Files: {} | Encrypted: {}",
                rep.target_format,
                rep.file_count,
                if rep.encrypted { "YES" } else { "NO" }
            );
            println!(
                "  Size: {} -> {} ({:.1}%) in {} ms",
                format_bytes(rep.raw_bytes),
                format_bytes(rep.archive_bytes),
                rep.compression_ratio_pct,
                rep.elapsed_ms
            );
            if !rep.split_parts.is_empty() {
                println!(
                    "  Split into {} volume(s): {} .. {}",
                    rep.split_parts.len(),
                    rep.split_parts.first().map(String::as_str).unwrap_or(""),
                    rep.split_parts.last().map(String::as_str).unwrap_or(""),
                );
            }
        }
        Commands::Append {
            archive,
            inputs,
            password,
        } => {
            let pw = resolve_modify_password(&archive, password)?;
            let stats = append_paths(&archive, &inputs, pw.as_deref().map(|s| s.as_str()))?;
            println!(
                "Appended snapshot v{} -> {}",
                stats.new_version,
                stats.archive_path.display()
            );
            println!(
                "  Added: {} | Modified: {} | Unchanged (0 recompress): {}",
                stats.files_added, stats.files_modified, stats.files_unchanged
            );
            println!(
                "  Delta: +{} ({} new chunks) -> total {} in {} ms",
                format_bytes(stats.bytes_appended),
                stats.new_chunks_written,
                format_bytes(stats.total_archive_bytes),
                stats.elapsed_ms
            );
        }
        Commands::Remove {
            archive,
            paths,
            compact,
            password,
        } => {
            let pw = resolve_modify_password(&archive, password)?;
            let stats = remove_paths(&archive, &paths, pw.as_deref().map(|s| s.as_str()))?;
            println!(
                "Removed snapshot v{} -> {}",
                stats.new_version,
                stats.archive_path.display()
            );
            println!(
                "  Removed: {} file(s) | Remaining: {} file(s)",
                stats.files_removed, stats.files_remaining
            );
            println!(
                "  Delta: +{} (0 recompress) -> total {} in {} ms",
                format_bytes(stats.bytes_appended),
                format_bytes(stats.total_archive_bytes),
                stats.elapsed_ms
            );
            if compact {
                let cstats = compact_archive(&archive, pw.as_deref().map(|s| s.as_str()))?;
                println!(
                    "Compacted -> {} ({} live files)",
                    cstats.archive_path.display(),
                    cstats.live_files
                );
                println!(
                    "  Chunks: {} kept raw | {} repacked | {} dropped",
                    cstats.chunks_kept_raw, cstats.chunks_repacked, cstats.chunks_dropped
                );
                println!(
                    "  Size: {} -> {} (reclaimed {}) in {} ms",
                    format_bytes(cstats.old_archive_bytes),
                    format_bytes(cstats.new_archive_bytes),
                    format_bytes(cstats.bytes_reclaimed),
                    cstats.elapsed_ms
                );
            } else {
                println!(
                    "  Tip: Old snapshot preserved for undo/diff. Run 'mizar compact {}' to reclaim disk space.",
                    archive.display()
                );
            }
        }
        Commands::Compact { archive, password } => {
            let pw = resolve_modify_password(&archive, password)?;
            let cstats = compact_archive(&archive, pw.as_deref().map(|s| s.as_str()))?;
            println!(
                "Compacted -> {} ({} live files)",
                cstats.archive_path.display(),
                cstats.live_files
            );
            println!(
                "  Chunks: {} kept raw | {} repacked | {} dropped",
                cstats.chunks_kept_raw, cstats.chunks_repacked, cstats.chunks_dropped
            );
            println!(
                "  Size: {} -> {} (reclaimed {}) in {} ms",
                format_bytes(cstats.old_archive_bytes),
                format_bytes(cstats.new_archive_bytes),
                format_bytes(cstats.bytes_reclaimed),
                cstats.elapsed_ms
            );
        }
        Commands::History {
            archive,
            json,
            password,
            remote,
        } => {
            let pw = resolve_env_password(password, "MIZAR_PASSWORD");
            let arc = open_with_optional_prompt(&archive, pw, false, !json, remote.into_options())?;
            let rep = build_history_report(&archive, &arc)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
                return Ok(());
            }
            println!("{:>6}  {:>8}  {:>12}  {:>8}  INDEX", "VER", "FILES", "RAW SIZE", "CHUNKS");
            for s in &rep.snapshots {
                let latest = if s.is_latest { " (latest)" } else { "" };
                println!(
                    "  v{:<3}  {:>8}  {:>12}  {:>8}  {}{}",
                    s.version,
                    s.file_count,
                    format_bytes(s.raw_bytes),
                    s.chunk_count,
                    if s.has_index { "ON" } else { "OFF" },
                    latest
                );
            }
            print_remote_summary(&arc);
        }
        Commands::Diff {
            archive,
            from,
            to,
            json,
            password,
            remote,
        } => {
            let pw = resolve_env_password(password, "MIZAR_PASSWORD");
            let arc = open_with_optional_prompt(&archive, pw, false, !json, remote.into_options())?;
            let rep = build_diff_report(&archive, &arc, from, to)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
                return Ok(());
            }
            if rep.from_version == rep.to_version && rep.change_count == 0 {
                println!("Only 1 snapshot (v1) exists in this archive; nothing to diff yet.");
                print_remote_summary(&arc);
                return Ok(());
            }
            println!(
                "Diff v{} -> v{} ({} change(s)):",
                rep.from_version, rep.to_version, rep.change_count
            );
            for d in rep.changes {
                match d.kind {
                    "added" => {
                        println!("  + [ADDED]    {} ({})", d.path, format_bytes(d.new_size.unwrap_or(0)));
                    }
                    "modified" => {
                        println!(
                            "  ~ [MODIFIED] {} ({} -> {})",
                            d.path,
                            format_bytes(d.old_size.unwrap_or(0)),
                            format_bytes(d.new_size.unwrap_or(0))
                        );
                    }
                    _ => {
                        println!("  - [REMOVED]  {} ({})", d.path, format_bytes(d.old_size.unwrap_or(0)));
                    }
                }
            }
            print_remote_summary(&arc);
        }
        Commands::Split {
            archive,
            size,
            keep_original,
        } => {
            let part_sz = parse_volume_size(&size)?;
            let st = split_archive_volumes_with_progress(&archive, part_sz, !keep_original, None)?;
            println!(
                "Split {} ({}) into {} volume(s) of {} in {} ms:",
                st.source_path.display(),
                format_bytes(st.total_bytes),
                st.part_paths.len(),
                format_bytes(st.part_size),
                st.elapsed_ms
            );
            for p in &st.part_paths {
                println!("  {}", p.display());
            }
        }
        Commands::Merge { part, output } => {
            let st = merge_archive_volumes_with_progress(&part, output.as_deref(), None)?;
            println!(
                "Merged {} volume(s) -> {} ({}) in {} ms",
                st.parts_merged,
                st.output_path.display(),
                format_bytes(st.total_bytes),
                st.elapsed_ms
            );
        }
        Commands::Passwd {
            archive,
            password,
            new_password,
        } => {
            let old_pw = match resolve_env_password(password, "MIZAR_PASSWORD") {
                Some(p) => p,
                None => Zeroizing::new(rpassword::prompt_password("Enter current password: ")?),
            };
            let new_pw = match resolve_env_password(new_password, "MIZAR_NEW_PASSWORD") {
                Some(p) => p,
                None => {
                    let p1 = Zeroizing::new(rpassword::prompt_password("Enter new password: ")?);
                    let p2 = Zeroizing::new(rpassword::prompt_password("Confirm new password: ")?);
                    if *p1 != *p2 {
                        bail!("new passwords do not match");
                    }
                    p1
                }
            };
            let st = change_archive_password_with_progress(&archive, &old_pw, &new_pw, None)?;
            println!(
                "Password updated for {} ({:?} | {}) in {} ms",
                archive.display(),
                st.encryption,
                if st.zero_data_rewrite {
                    "tail KeyRing updated without rewriting data chunks"
                } else {
                    "zero-recompression AEAD stream"
                },
                st.elapsed_ms
            );
        }
        Commands::Keys { action } => match action {
            KeysAction::List { archive, password } => {
                let mpw = match resolve_env_password(password, "MIZAR_PASSWORD") {
                    Some(p) => p,
                    None => Zeroizing::new(rpassword::prompt_password("Enter Master password: ")?),
                };
                let ov = list_multi_scope_keys(&archive, &mpw)?;
                println!("KeyRing slots ({} active):", ov.slots.len());
                for s in &ov.slots {
                    println!(
                        "  [slot #{:<2}] {}  ({})",
                        s.slot_id,
                        s.label,
                        if s.is_master {
                            "Master — Full Access".to_string()
                        } else if s.scopes.is_empty() {
                            "Scoped".to_string()
                        } else {
                            format!("Scopes: {}", s.scopes.join(", "))
                        }
                    );
                }
                println!("\nIsolated Compartments ({}):", ov.compartments.len());
                for c in &ov.compartments {
                    println!(
                        "  Compartment #{}: {} file(s) [{}]",
                        c.domain_id,
                        c.file_count,
                        c.top_prefixes.join(", ")
                    );
                }
            }
            KeysAction::Add {
                archive,
                label,
                scopes,
                password,
                key_password,
            } => {
                let mpw = match resolve_env_password(password, "MIZAR_PASSWORD") {
                    Some(p) => p,
                    None => Zeroizing::new(rpassword::prompt_password("Enter Master password: ")?),
                };
                let kpw = match key_password {
                    Some(p) => Zeroizing::new(p),
                    None => {
                        let p1 = Zeroizing::new(rpassword::prompt_password(format!(
                            "Enter password for new key '{label}': "
                        ))?);
                        let p2 = Zeroizing::new(rpassword::prompt_password(format!(
                            "Confirm password for '{label}': "
                        ))?);
                        if *p1 != *p2 {
                            bail!("passwords do not match");
                        }
                        p1
                    }
                };
                let scope_list: Vec<String> = scopes
                    .split([',', ';'])
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .collect();
                let st = add_multi_scope_key(
                    &archive,
                    &mpw,
                    ScopeKeySpec {
                        label: label.clone(),
                        password: kpw,
                        scopes: scope_list,
                    },
                )?;
                println!(
                    "Added key '{label}' (total {} slots, 0 data rewritten) in {} ms",
                    st.slot_count, st.elapsed_ms
                );
            }
            KeysAction::Revoke {
                archive,
                slot,
                password,
            } => {
                let mpw = match resolve_env_password(password, "MIZAR_PASSWORD") {
                    Some(p) => p,
                    None => Zeroizing::new(rpassword::prompt_password("Enter Master password: ")?),
                };
                let st = revoke_multi_scope_key(&archive, &mpw, slot)?;
                println!(
                    "Revoked slot #{slot} and wiped from KeyRing ({} active slots remaining) in {} ms",
                    st.slot_count, st.elapsed_ms
                );
            }
            KeysAction::Reset {
                archive,
                slot,
                password,
                new_password,
            } => {
                let mpw = match resolve_env_password(password, "MIZAR_PASSWORD") {
                    Some(p) => p,
                    None => Zeroizing::new(rpassword::prompt_password("Enter Master password: ")?),
                };
                let npw = match new_password {
                    Some(p) => Zeroizing::new(p),
                    None => {
                        let p1 = Zeroizing::new(rpassword::prompt_password(format!(
                            "Enter new password for slot #{slot}: "
                        ))?);
                        let p2 = Zeroizing::new(rpassword::prompt_password("Confirm new password: ")?);
                        if *p1 != *p2 {
                            bail!("passwords do not match");
                        }
                        p1
                    }
                };
                let st = reset_multi_scope_key_password(&archive, &mpw, slot, &npw)?;
                println!(
                    "Reset password for slot #{slot} (0 data rewritten) in {} ms",
                    st.elapsed_ms
                );
            }
        },
        Commands::Mount {
            archive,
            drive,
            password,
            remote,
        } => {
            let pw = resolve_env_password(password, "MIZAR_PASSWORD");
            let arc = Arc::new(open_with_optional_prompt(&archive, pw, true, true, remote.into_options())?);
            let mut mounted = mount_archive_drive(arc, &archive, drive)?;
            println!(
                "Mounted '{}' -> {} ({} files, read-only, zero full extraction)",
                sanitize_archive_display(&archive),
                mounted.info().drive_root,
                mounted.info().file_count
            );
            println!("Open {} in File Explorer or any app. Press Enter here to unmount cleanly...", mounted.info().drive_root);
            let mut line = String::new();
            let _ = io::stdin().read_line(&mut line);
            mounted.unmount()?;
            println!("Unmounted cleanly.");
        }
        Commands::Serve {
            target,
            bind,
            port,
            auth,
            throttle_kbps,
        } => {
            serve::run_serve(target, bind, port, auth, throttle_kbps)?;
        }
        Commands::Preview { action } => {
            #[cfg(windows)]
            {
                use mizar_preview::register::win::{
                    register_current_user_with_config, registered_dll_path,
                    unregister_current_user,
                };
                match action {
                    PreviewAction::Register { dll } => {
                        let exe = std::env::current_exe()?;
                        let exe_dir = exe.parent().unwrap_or_else(|| std::path::Path::new("."));
                        let dll_path = dll.unwrap_or_else(|| exe_dir.join("mizar_preview.dll"));
                        let gui_path = exe_dir.join("mizar-gui.exe");
                        let gui_opt = if gui_path.exists() {
                            Some(gui_path.as_path())
                        } else {
                            None
                        };
                        let cfg = load_saved_shell_menu_config();
                        register_current_user_with_config(&dll_path, gui_opt, &cfg)
                            .map_err(|e| anyhow::anyhow!(e))?;
                        println!("Registered Windows Explorer Preview Pane!");
                        println!("  DLL : {}", dll_path.display());
                        println!("  Exts: .mzf, .mzb, .mzx (HKCU, no admin required)");
                        println!("  Tip : Open File Explorer, press Alt+P to toggle Preview Pane, and click any Mizar archive.");
                    }
                    PreviewAction::Unregister => {
                        unregister_current_user().map_err(|e| anyhow::anyhow!(e))?;
                        println!("Unregistered Mizar Windows Explorer Preview Pane (HKCU).");
                    }
                    PreviewAction::Status => match registered_dll_path() {
                        Some(p) => {
                            let exists = p.exists();
                            println!(
                                "Preview Pane: REGISTERED ({}) [DLL {}]",
                                p.display(),
                                if exists { "OK" } else { "MISSING" }
                            );
                        }
                        None => println!("Preview Pane: NOT REGISTERED"),
                    },
                }
            }
            #[cfg(not(windows))]
            {
                let _ = action;
                bail!("Windows Explorer Preview Pane is only supported on Windows.");
            }
        }
        Commands::Mcp {
            roots,
            archive,
            allow_remote,
            allow_extract,
            extract_roots,
            allow_write,
            write_roots,
            max_sessions,
            password,
            remote,
        } => {
            let default_password = resolve_env_password(password, "MIZAR_PASSWORD");
            run_mcp_stdio(McpServerConfig {
                allowed_roots: roots,
                pinned_archive: archive,
                allow_remote,
                allow_extract,
                extract_roots,
                allow_write,
                write_roots,
                max_sessions,
                default_password,
                remote_options: remote.into_options(),
            })?;
        }
        Commands::Update {
            test_mirrors,
            mirror,
            download,
            force,
            json,
        } => {
            use mizar_core::updater::{
                check_for_update, download_update_asset, probe_mirrors, resolve_mirror_candidates,
                sanitize_release_asset_name, UpdateAssetKey, UpdateCheckOptions,
            };
            use std::sync::atomic::AtomicBool;

            let mirror_trimmed = mirror.trim();
            let mirror_lower = mirror_trimmed.to_ascii_lowercase();
            let (mirror_mode, custom_mirror) = if mirror_lower.starts_with("https://")
                || mirror_lower.starts_with("http://")
            {
                ("custom".to_string(), mirror_trimmed.to_string())
            } else {
                (mirror_trimmed.to_string(), String::new())
            };

            if test_mirrors {
                let custom_opt = (!custom_mirror.is_empty()).then_some(custom_mirror.as_str());
                let report = probe_mirrors(custom_opt, 5);
                if json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!("Mizar Acceleration Mirror Benchmark:");
                    for r in &report.results {
                        let status = match (r.ok, r.latency_ms) {
                            (true, Some(ms)) => format!("OK   {ms:>5} ms"),
                            _ => format!("FAIL ({})", r.error.as_deref().unwrap_or("unreachable")),
                        };
                        println!("  {:<18} {:<18} {}", r.id, r.name, status);
                    }
                    if let Some(rec) = &report.recommended_id {
                        println!("\nRecommended fastest node: {rec}");
                    }
                }
                return Ok(());
            }

            let target_asset = if cfg!(all(windows, target_arch = "x86_64")) {
                UpdateAssetKey::WindowsX8664Portable
            } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
                UpdateAssetKey::MacosAarch64Cli
            } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
                UpdateAssetKey::LinuxX8664Cli
            } else {
                bail!(
                    "no prebuilt CLI update package is published for {}/{} yet; please check https://github.com/LukeNcCode/Mizar/releases",
                    std::env::consts::OS,
                    std::env::consts::ARCH
                );
            };

            let check = check_for_update(&UpdateCheckOptions {
                current_version: env!("CARGO_PKG_VERSION").to_string(),
                target_asset,
                mirror_mode: mirror_mode.clone(),
                custom_mirror: custom_mirror.clone(),
            })
            .map_err(|e| anyhow::anyhow!(e))?;

            if let Some(dest_dir) = download {
                if !check.has_update && !force {
                    bail!(
                        "already up to date (current v{}, latest v{}); pass --force to download anyway",
                        check.current_version,
                        check.latest_version
                    );
                }
                if !check.trust_verified {
                    bail!(
                        "refusing to download unverified mirror package (sha256_source={}): neither offline Ed25519 signature nor direct GitHub verification succeeded",
                        check.sha256_source
                    );
                }
                let url = check.asset_url.as_deref().ok_or_else(|| {
                    anyhow::anyhow!("no release package available for {}", check.asset_key)
                })?;
                let sha = check.asset_sha256.as_deref().ok_or_else(|| {
                    anyhow::anyhow!("missing expected SHA-256 digest; refusing unverified download")
                })?;
                let raw_fname = check
                    .asset_name
                    .clone()
                    .unwrap_or_else(|| target_asset.expected_filename(&check.tag));
                let safe_fname = sanitize_release_asset_name(&raw_fname)
                    .map_err(|e| anyhow::anyhow!(e))?;
                let expected_fname = target_asset.expected_filename(&check.tag);
                if !safe_fname.eq_ignore_ascii_case(&expected_fname) {
                    bail!(
                        "unexpected release asset filename '{safe_fname}' (expected '{expected_fname}')"
                    );
                }
                let dest_path = dest_dir.join(&safe_fname);
                let mut candidates =
                    resolve_mirror_candidates(&mirror_mode, &custom_mirror, false)
                        .map_err(|e| anyhow::anyhow!(e))?;
                if mirror_mode.eq_ignore_ascii_case("auto") {
                    if let Some(pos) = candidates
                        .iter()
                        .position(|m| m.id == check.active_mirror_id)
                    {
                        if pos > 0 {
                            let winner = candidates.remove(pos);
                            candidates.insert(0, winner);
                        }
                    }
                }
                let cancel = AtomicBool::new(false);
                let outcome = download_update_asset(
                    url,
                    sha,
                    check.asset_size,
                    &dest_path,
                    &candidates,
                    &cancel,
                    |_| {},
                )
                .map_err(|e| anyhow::anyhow!(e))?;

                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "check": check,
                            "downloaded_path": outcome.path,
                            "bytes": outcome.bytes,
                            "sha256": outcome.sha256,
                            "mirror_id": outcome.mirror_id,
                            "mirror_name": outcome.mirror_name,
                        }))?
                    );
                } else {
                    println!(
                        "Downloaded & verified {} ({}) via {}",
                        outcome.path.display(),
                        format_bytes(outcome.bytes),
                        outcome.mirror_name
                    );
                    println!("  SHA-256: {} ({})", outcome.sha256, check.sha256_source);
                }
            } else if json {
                println!("{}", serde_json::to_string_pretty(&check)?);
            } else {
                println!("Current version : v{}", check.current_version);
                println!("Latest version  : v{}", check.latest_version);
                println!(
                    "Status          : {}",
                    if check.has_update {
                        "UPDATE AVAILABLE (direct single-step upgrade)"
                    } else {
                        "Up to date"
                    }
                );
                println!(
                    "Mirror node     : {} ({})",
                    check.active_mirror_name, check.active_mirror_id
                );
                println!(
                    "Discovery       : {} (SHA-256: {}, trusted: {})",
                    check.discovery_source, check.sha256_source, check.trust_verified
                );
                if let Some(name) = &check.asset_name {
                    println!("Package         : {name} ({})", format_bytes(check.asset_size));
                }
                println!("Release page    : {}", check.release_url);
            }
        }
    }
    Ok(())
}

fn resolve_modify_password(
    archive: &PathBuf,
    password: Option<String>,
) -> Result<Option<Zeroizing<String>>> {
    if let Some(p) = resolve_env_password(password, "MIZAR_PASSWORD") {
        return Ok(Some(p));
    }
    match MizarArchive::open(archive, None) {
        Ok(a) if a.header().encryption_mode.is_encrypted() => Ok(Some(Zeroizing::new(
            rpassword::prompt_password("Enter archive password: ")?,
        ))),
        Ok(_) => Ok(None),
        Err(mizar_core::MizarError::PasswordRequired) => Ok(Some(Zeroizing::new(
            rpassword::prompt_password("Enter archive password: ")?,
        ))),
        Err(e) => Err(e.into()),
    }
}

fn open_target(
    target: &str,
    password: Option<&str>,
    remote_opts: &RemoteOptions,
) -> std::result::Result<MizarArchive, mizar_core::MizarError> {
    if is_http_url(target) {
        MizarArchive::open_url(target, password, remote_opts)
    } else {
        MizarArchive::open(Path::new(target), password)
    }
}

fn open_with_optional_prompt(
    target: &str,
    password: Option<Zeroizing<String>>,
    needs_content_access: bool,
    allow_prompt: bool,
    remote_opts: RemoteOptions,
) -> Result<MizarArchive> {
    if let Some(pw) = password {
        return Ok(open_target(target, Some(pw.as_str()), &remote_opts)?);
    }
    match open_target(target, None, &remote_opts) {
        Ok(arc) => {
            if needs_content_access && arc.header().encryption_mode.is_encrypted() {
                if !allow_prompt {
                    bail!("archive is encrypted; supply password via MIZAR_PASSWORD or -p");
                }
                let pw = Zeroizing::new(rpassword::prompt_password("Enter archive password: ")?);
                Ok(open_target(target, Some(pw.as_str()), &remote_opts)?)
            } else {
                Ok(arc)
            }
        }
        Err(mizar_core::MizarError::PasswordRequired) => {
            if !allow_prompt {
                bail!("archive is encrypted; supply password via MIZAR_PASSWORD or -p");
            }
            let pw = Zeroizing::new(rpassword::prompt_password("Enter archive password: ")?);
            Ok(open_target(target, Some(pw.as_str()), &remote_opts)?)
        }
        Err(e) => Err(e.into()),
    }
}

fn print_remote_summary(arc: &MizarArchive) {
    if let Some(st) = arc.remote_stats() {
        let saved_pct = if st.total_size > 0 {
            (1.0 - (st.bytes_downloaded as f64 / st.total_size as f64)).clamp(0.0, 1.0) * 100.0
        } else {
            0.0
        };
        eprintln!(
            "[HTTP Range] downloaded {} / {} (saved {:.2}% | {} reqs | {} cache hits)",
            format_bytes(st.bytes_downloaded),
            format_bytes(st.total_size),
            saved_pct,
            st.requests,
            st.cache_hits
        );
    }
}

fn parse_cli_scope_keys(raw_specs: &[String], allow_prompt: bool) -> Result<Vec<ScopeKeySpec>> {
    let mut out = Vec::with_capacity(raw_specs.len());
    for (idx, raw) in raw_specs.iter().enumerate() {
        let pos = idx + 1;
        let mut parts = raw.splitn(3, ':');
        let label = parts
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "invalid --scope-key #{pos} (expected format: Label:Password:dir1,dir2)"
                )
            })?
            .to_string();
        let pw_part = parts.next().ok_or_else(|| {
            anyhow::anyhow!(
                "invalid --scope-key #{pos} ('{label}'): expected format Label:Password:dir1,dir2"
            )
        })?;
        let scopes_part = parts.next().ok_or_else(|| {
            anyhow::anyhow!(
                "invalid --scope-key #{pos} ('{label}'): expected format Label:Password:dir1,dir2"
            )
        })?;

        let password = if pw_part.is_empty() {
            if !allow_prompt {
                bail!(
                    "--scope-key '{label}' has an empty password, which cannot be prompted in --json mode"
                );
            }
            let p1 = Zeroizing::new(rpassword::prompt_password(format!(
                "Enter password for key '{label}': "
            ))?);
            let p2 = Zeroizing::new(rpassword::prompt_password(format!(
                "Confirm password for key '{label}': "
            ))?);
            if *p1 != *p2 {
                bail!("passwords do not match for key '{label}'");
            }
            p1
        } else {
            Zeroizing::new(pw_part.to_string())
        };

        let scopes: Vec<String> = scopes_part
            .split([',', ';'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();
        if scopes.is_empty() {
            bail!("--scope-key '{label}' must specify at least one directory/file scope");
        }
        out.push(ScopeKeySpec {
            label,
            password,
            scopes,
        });
    }
    Ok(out)
}

fn format_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut idx = 0;
    while v >= 1024.0 && idx < UNITS.len() - 1 {
        v /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{n} B")
    } else {
        format!("{v:.2} {}", UNITS[idx])
    }
}

#[cfg(windows)]
fn load_saved_shell_menu_config() -> mizar_preview::register::ContextMenuConfig {
    use mizar_preview::register::{ContextMenuConfig, ShellMenuLang};
    let mut cfg = ContextMenuConfig::default();
    let Some(appdata) = std::env::var_os("APPDATA").filter(|v| !v.is_empty()) else {
        return cfg;
    };
    let path = PathBuf::from(appdata).join("Mizar").join("window_state.json");
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return cfg;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return cfg;
    };
    if let Some(lang) = val.get("lang").and_then(|v| v.as_str()) {
        cfg.lang = match lang {
            "zh-TW" | "zh-HK" => ShellMenuLang::ZhTw,
            "en" | "en-US" | "en-GB" => ShellMenuLang::En,
            "ja" | "ja-JP" => ShellMenuLang::Ja,
            _ => ShellMenuLang::ZhCn,
        };
    }
    if let Some(sm) = val.get("shell_menu").and_then(|v| v.as_object()) {
        let b = |k: &str, d: bool| sm.get(k).and_then(|v| v.as_bool()).unwrap_or(d);
        cfg.enable_preview_pane = b("enable_preview_pane", cfg.enable_preview_pane);
        cfg.enable_pack_menu = b("enable_pack_menu", cfg.enable_pack_menu);
        cfg.hide_pack_on_archive = b("hide_pack_on_archive", cfg.hide_pack_on_archive);
        cfg.enable_extract_menu = b("enable_extract_menu", cfg.enable_extract_menu);
        cfg.pack_to = b("pack_to", cfg.pack_to);
        cfg.pack_fast = b("pack_fast", cfg.pack_fast);
        cfg.pack_balanced = b("pack_balanced", cfg.pack_balanced);
        cfg.pack_extreme = b("pack_extreme", cfg.pack_extreme);
        cfg.pack_zip = b("pack_zip", cfg.pack_zip);
        cfg.pack_7z = b("pack_7z", cfg.pack_7z);
        cfg.pack_targz = b("pack_targz", cfg.pack_targz);
        cfg.pack_dialog = b("pack_dialog", cfg.pack_dialog);
        cfg.extract_smart = b("extract_smart", cfg.extract_smart);
        cfg.extract_here = b("extract_here", cfg.extract_here);
        cfg.extract_folder = b("extract_folder", cfg.extract_folder);
        cfg.extract_to = b("extract_to", cfg.extract_to);
        cfg.convert_to = b("convert_to", cfg.convert_to);
        cfg.convert_mzb = b("convert_mzb", cfg.convert_mzb);
        cfg.convert_mzx = b("convert_mzx", cfg.convert_mzx);
        cfg.open_gui = b("open_gui", cfg.open_gui);
    }
    cfg
}
