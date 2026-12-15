mod serve;

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{bail, Result};
use clap::{Args, Parser, Subcommand};
use mizar_core::legacy::{
    convert_legacy_to_mizar_with_progress, detect_legacy_format,
    extract_legacy_selected_with_progress, extract_legacy_with_progress, list_legacy,
};
use mizar_core::{
    add_multi_scope_key, append_paths, change_archive_password_with_progress, compact_archive,
    is_http_url, list_multi_scope_keys, merge_archive_volumes_with_progress, mount_archive_drive,
    pack_paths, parse_volume_size, remove_paths, reset_multi_scope_key_password,
    revoke_multi_scope_key, search_multiple_archives, split_archive_volumes_with_progress,
    DiffKind, ExtractOptions, MizarArchive, MultiSearchOptions, PackOptions, RemoteAuth,
    RemoteOptions, ScopeKeySpec, SearchOptions,
};
use mizar_crypto::KdfPreset;
use mizar_format::{EncryptionMode, Tier};
use zeroize::Zeroizing;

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
    fn to_options(&self) -> RemoteOptions {
        let http_pass = self
            .http_pass
            .clone()
            .or_else(|| std::env::var("MIZAR_HTTP_PASS").ok())
            .filter(|s| !s.is_empty());
        let http_token = self
            .http_token
            .clone()
            .or_else(|| std::env::var("MIZAR_HTTP_TOKEN").ok())
            .filter(|s| !s.trim().is_empty());
        RemoteOptions {
            auth: RemoteAuth {
                username: self.http_user.clone(),
                password: http_pass.map(Zeroizing::new),
                bearer_token: http_token.map(Zeroizing::new),
                extra_headers: Vec::new(),
            },
            proxy: self.proxy.clone(),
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
    /// Pack one or more files or directories into a Mizar archive (.mzf / .mzb / .mzx)
    Pack {
        /// One or more source files or directories to pack
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        /// Output archive path (auto-appends .mzf / .mzb / .mzx based on tier)
        #[arg(short, long)]
        output: PathBuf,
        /// Compression tier: fast (.mzf), balanced (.mzb, default), extreme (.mzx)
        #[arg(short, long, default_value = "balanced")]
        tier: Tier,
        /// Enable encryption (defaults to full stealth encryption hiding filenames & index)
        #[arg(short, long)]
        encrypt: bool,
        /// Encryption mode when --encrypt is used: stealth (default), content, or multi
        #[arg(long, default_value = "stealth")]
        encrypt_mode: EncryptionMode,
        /// Password (prefer omitting -p to enter securely without echoing or exposing in process args)
        #[arg(short, long)]
        password: Option<String>,
        /// Add a scoped access key (repeatable): "Label:Password:dir1,dir2" (enables MultiScope mode; -p is Master key)
        #[arg(long = "scope-key", alias = "key")]
        scope_key: Vec<String>,
        /// Use high-security Argon2id KDF (256 MiB RAM, slower unlock, stronger against GPU cracking)
        #[arg(long)]
        kdf_high: bool,
        /// Disable embedded full-text search index (enabled by default)
        #[arg(long)]
        no_index: bool,
        /// Optional split volume size (e.g. 50M, 190M, 1.9G) producing .001, .002, ...
        #[arg(long)]
        split: Option<String>,
    },
    /// List files inside a local or remote http(s):// Mizar archive (zero full download)
    Ls {
        /// Local archive path or http(s):// URL
        archive: String,
        #[arg(short, long)]
        password: Option<String>,
        #[command(flatten)]
        remote: RemoteAuthArgs,
    },
    /// Show detailed metadata and security info of a local or remote Mizar archive
    Info {
        /// Local archive path or http(s):// URL
        archive: String,
        #[arg(short, long)]
        password: Option<String>,
        #[command(flatten)]
        remote: RemoteAuthArgs,
    },
    /// Stream a single file directly to stdout without extracting or downloading the full archive
    Cat {
        /// Local archive path or http(s):// URL
        archive: String,
        file: String,
        #[arg(short, long)]
        password: Option<String>,
        #[command(flatten)]
        remote: RemoteAuthArgs,
    },
    /// Extract all or selected files from a local or remote Mizar archive with Zip-Slip & Zip-Bomb guards
    Extract {
        /// Local archive path or http(s):// URL
        archive: String,
        /// Destination directory
        #[arg(short = 'd', long, default_value = ".")]
        dest: PathBuf,
        /// Optional archive-internal file or folder path(s) to extract selectively (repeatable; skips other remote chunks!)
        #[arg(short = 's', long = "select")]
        select: Vec<String>,
        #[arg(short, long)]
        password: Option<String>,
        /// Overwrite existing files in destination directory
        #[arg(long)]
        overwrite: bool,
        /// Maximum total extracted bytes safety cap (default 100 GiB)
        #[arg(long)]
        max_size: Option<u64>,
        /// Allow unusually high (>1000x) expansion ratio for legitimate sparse data
        #[arg(long)]
        allow_high_ratio: bool,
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
        #[arg(short, long)]
        password: Option<String>,
        #[command(flatten)]
        remote: RemoteAuthArgs,
    },
    /// Cryptographically verify every chunk and file integrity checksum
    Verify {
        /// Local archive path or http(s):// URL
        archive: String,
        #[arg(short, long)]
        password: Option<String>,
        #[command(flatten)]
        remote: RemoteAuthArgs,
    },
    /// Stream-convert a legacy .zip / .7z / .rar / .tar / .tar.gz archive into .mzf / .mzb / .mzx (zero temp files)
    Convert {
        /// Legacy input archive (.zip / .7z / .rar / .tar / .tar.gz / .tgz)
        input: PathBuf,
        /// Output Mizar archive path (auto-appends .mzf / .mzb / .mzx)
        #[arg(short, long)]
        output: PathBuf,
        /// Target compression tier: fast (.mzf), balanced (.mzb, default), extreme (.mzx)
        #[arg(short, long, default_value = "balanced")]
        tier: Tier,
        /// Password for encrypted legacy input archive (if any)
        #[arg(long)]
        input_password: Option<String>,
        /// Enable encryption on the resulting Mizar archive
        #[arg(short, long)]
        encrypt: bool,
        #[arg(long, default_value = "stealth")]
        encrypt_mode: EncryptionMode,
        #[arg(short, long)]
        password: Option<String>,
        #[arg(long)]
        kdf_high: bool,
        #[arg(long)]
        no_index: bool,
        /// Optional split volume size (e.g. 50M, 190M, 1.9G) producing .001, .002, ...
        #[arg(long)]
        split: Option<String>,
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
            tier,
            encrypt,
            encrypt_mode,
            password,
            scope_key,
            kdf_high,
            no_index,
            split,
        } => {
            let split_bytes = match split {
                Some(ref spec) => Some(parse_volume_size(spec)?),
                None => None,
            };
            let parsed_scope_keys = parse_cli_scope_keys(&scope_key)?;
            let enc_mode = if !parsed_scope_keys.is_empty() {
                EncryptionMode::MultiScope
            } else if encrypt || password.is_some() {
                if encrypt_mode == EncryptionMode::None {
                    EncryptionMode::FullStealth
                } else {
                    encrypt_mode
                }
            } else {
                EncryptionMode::None
            };

            let pw = if enc_mode.is_encrypted() {
                if let Some(p) = password {
                    Some(Zeroizing::new(p))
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

            let opts = PackOptions {
                tier,
                encryption: enc_mode,
                password: pw,
                scope_keys: parsed_scope_keys,
                kdf_preset: if kdf_high {
                    KdfPreset::High
                } else {
                    KdfPreset::Standard
                },
                build_index: !no_index,
                ..Default::default()
            };

            let stats = pack_paths(&inputs, &output, &opts)?;
            let ratio = if stats.raw_bytes > 0 {
                (stats.archive_bytes as f64 / stats.raw_bytes as f64) * 100.0
            } else {
                100.0
            };
            println!("Packed -> {}", stats.output_path.display());
            println!(
                "  Tier: {} | Encryption: {:?} | Search Index: {}",
                stats.tier.display_name(),
                stats.encryption,
                if stats.has_index { "ON" } else { "OFF" }
            );
            println!(
                "  Files: {} | Unique Chunks: {} (Dedup hits: {})",
                stats.file_count, stats.unique_chunks, stats.deduplicated_refs
            );
            println!(
                "  Size: {} -> {} ({:.1}%) in {} ms",
                format_bytes(stats.raw_bytes),
                format_bytes(stats.archive_bytes),
                ratio,
                stats.elapsed_ms
            );
            if let Some(part_sz) = split_bytes {
                let sp = split_archive_volumes_with_progress(&stats.output_path, part_sz, true, None)?;
                println!(
                    "  Split into {} volume(s) ({} each): {} .. {}",
                    sp.part_paths.len(),
                    format_bytes(sp.part_size),
                    sp.part_paths.first().map(|p| p.display().to_string()).unwrap_or_default(),
                    sp.part_paths.last().map(|p| p.display().to_string()).unwrap_or_default(),
                );
            }
        }
        Commands::Ls {
            archive,
            password,
            remote,
        } => {
            if !is_http_url(&archive) {
                let p = Path::new(&archive);
                if detect_legacy_format(p).is_some() {
                    let entries = list_legacy(p, password.as_deref())?;
                    println!("{:>12}  {:>4}  PATH", "SIZE", "TYPE");
                    for f in &entries {
                        println!(
                            "{:>12}  {:>4}  {}",
                            format_bytes(f.size),
                            if f.is_text { "TEXT" } else { "BIN" },
                            f.path
                        );
                    }
                    println!("\nTotal: {} files", entries.len());
                    return Ok(());
                }
            }
            let arc = open_with_optional_prompt(&archive, password, false, &remote)?;
            println!("{:>12}  {:>4}  PATH", "SIZE", "TYPE");
            for f in arc.files() {
                println!(
                    "{:>12}  {:>4}  {}",
                    format_bytes(f.size),
                    if f.is_text { "TEXT" } else { "BIN" },
                    f.path
                );
            }
            println!("\nTotal: {} files", arc.files().len());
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
            password,
            remote,
        } => {
            let arc = open_with_optional_prompt(&archive, password, false, &remote)?;
            let h = arc.header();
            let total_raw: u64 = arc.files().iter().map(|f| f.size).sum();
            let ratio = if total_raw > 0 {
                (arc.archive_size() as f64 / total_raw as f64) * 100.0
            } else {
                100.0
            };
            println!("Mizar Archive: {archive}");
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
            password,
            remote,
        } => {
            let arc = open_with_optional_prompt(&archive, password, true, &remote)?;
            let data = arc.read_file(&file)?;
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
            max_size,
            allow_high_ratio,
            remote,
        } => {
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
                    let stats = if select.is_empty() {
                        extract_legacy_with_progress(p, &dest, &opts, password.as_deref(), None)?
                    } else {
                        extract_legacy_selected_with_progress(
                            p,
                            &select,
                            &dest,
                            &opts,
                            password.as_deref(),
                            None,
                        )?
                    };
                    println!(
                        "Extracted {} files ({}) into '{}' in {} ms",
                        stats.files_extracted,
                        format_bytes(stats.bytes_extracted),
                        dest.display(),
                        stats.elapsed_ms
                    );
                    return Ok(());
                }
            }
            let arc = open_with_optional_prompt(&archive, password, true, &remote)?;
            let stats = if select.is_empty() {
                arc.extract_all(&dest, &opts)?
            } else {
                arc.extract_selected_with_progress(&select, &dest, &opts, None)?
            };
            println!(
                "Extracted {} files ({}) into '{}' in {} ms",
                stats.files_extracted,
                format_bytes(stats.bytes_extracted),
                dest.display(),
                stats.elapsed_ms
            );
            print_remote_summary(&arc);
        }
        Commands::Search {
            archive,
            query,
            regex,
            ignore_case,
            recursive,
            limit,
            password,
            remote,
        } => {
            if !is_http_url(&archive) && Path::new(&archive).is_dir() {
                let passwords = password
                    .filter(|s| !s.is_empty())
                    .map(|s| vec![Zeroizing::new(s)])
                    .unwrap_or_default();
                let opts = MultiSearchOptions {
                    regex,
                    case_insensitive: ignore_case,
                    recursive,
                    max_matches: limit,
                    passwords,
                };
                let report = search_multiple_archives(&[PathBuf::from(&archive)], &query, &opts)?;
                for hit in &report.hits {
                    println!(
                        "[{}] {}:{}: {}",
                        hit.archive_name, hit.path, hit.line_number, hit.line_text
                    );
                }
                eprintln!(
                    "\n[mizar multi-search] {} hit(s) across {}/{} archives ({} skipped locked) | chunks {}/{} | {} ms",
                    report.hits.len(),
                    report.archives_matched,
                    report.archives_searched,
                    report.archives_skipped_locked,
                    report.candidate_chunks,
                    report.total_chunks,
                    report.elapsed_ms
                );
                return Ok(());
            }
            let arc = open_with_optional_prompt(&archive, password, true, &remote)?;
            let opts = SearchOptions {
                regex,
                case_insensitive: ignore_case,
                max_matches: limit,
            };
            let report = arc.search(&query, &opts)?;
            for hit in &report.hits {
                println!("{}:{}: {}", hit.path, hit.line_number, hit.line_text);
            }
            eprintln!(
                "\n[mizar search] {} hit(s) | scanned {}/{} chunks ({}) | {:.2} ms",
                report.hits.len(),
                report.candidate_chunks,
                report.total_chunks,
                if report.used_index {
                    "indexed"
                } else {
                    "full-text-scan"
                },
                report.elapsed_us as f64 / 1000.0
            );
            print_remote_summary(&arc);
        }
        Commands::Verify {
            archive,
            password,
            remote,
        } => {
            let arc = open_with_optional_prompt(&archive, password, true, &remote)?;
            let report = arc.verify()?;
            println!(
                "OK: verified {} files / {} chunks ({} raw -> {} archive) [{} | {:?}] in {} ms",
                report.files_checked,
                report.chunks_checked,
                format_bytes(report.raw_bytes),
                format_bytes(report.archive_bytes),
                report.tier.display_name(),
                report.encryption,
                report.elapsed_ms
            );
            print_remote_summary(&arc);
        }
        Commands::Convert {
            input,
            output,
            tier,
            input_password,
            encrypt,
            encrypt_mode,
            password,
            kdf_high,
            no_index,
            split,
        } => {
            let split_bytes = match split {
                Some(ref spec) => Some(parse_volume_size(spec)?),
                None => None,
            };
            let enc_mode = if encrypt || password.is_some() {
                if encrypt_mode == EncryptionMode::None {
                    EncryptionMode::FullStealth
                } else {
                    encrypt_mode
                }
            } else {
                EncryptionMode::None
            };
            let input_pw = input_password.map(Zeroizing::new);
            let pw = if enc_mode.is_encrypted() {
                if let Some(p) = password {
                    Some(Zeroizing::new(p))
                } else {
                    let p1 = Zeroizing::new(rpassword::prompt_password("Enter output archive password: ")?);
                    let p2 = Zeroizing::new(rpassword::prompt_password("Confirm password: ")?);
                    if *p1 != *p2 {
                        bail!("passwords do not match");
                    }
                    Some(p1)
                }
            } else {
                None
            };
            let opts = PackOptions {
                tier,
                encryption: enc_mode,
                password: pw,
                kdf_preset: if kdf_high {
                    KdfPreset::High
                } else {
                    KdfPreset::Standard
                },
                build_index: !no_index,
                ..Default::default()
            };
            let stats = convert_legacy_to_mizar_with_progress(
                &input,
                &output,
                input_pw.as_deref().map(|s| s.as_str()),
                &opts,
                None,
            )?;
            let ratio = if stats.raw_bytes > 0 {
                (stats.archive_bytes as f64 / stats.raw_bytes as f64) * 100.0
            } else {
                100.0
            };
            println!("Converted {} -> {}", input.display(), stats.output_path.display());
            println!(
                "  Tier: {} | Files: {} | Unique Chunks: {} (Dedup: {}) | Index: {}",
                stats.tier.display_name(),
                stats.file_count,
                stats.unique_chunks,
                stats.deduplicated_refs,
                if stats.has_index { "ON" } else { "OFF" }
            );
            println!(
                "  Size: {} -> {} ({:.1}%) in {} ms",
                format_bytes(stats.raw_bytes),
                format_bytes(stats.archive_bytes),
                ratio,
                stats.elapsed_ms
            );
            if let Some(part_sz) = split_bytes {
                let sp = split_archive_volumes_with_progress(&stats.output_path, part_sz, true, None)?;
                println!(
                    "  Split into {} volume(s) ({} each): {} .. {}",
                    sp.part_paths.len(),
                    format_bytes(sp.part_size),
                    sp.part_paths.first().map(|p| p.display().to_string()).unwrap_or_default(),
                    sp.part_paths.last().map(|p| p.display().to_string()).unwrap_or_default(),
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
            password,
            remote,
        } => {
            let arc = open_with_optional_prompt(&archive, password, false, &remote)?;
            let snaps = arc.list_snapshots()?;
            println!("{:>6}  {:>8}  {:>12}  {:>8}  INDEX", "VER", "FILES", "RAW SIZE", "CHUNKS");
            for s in &snaps {
                let latest = if s.version == snaps.len() { " (latest)" } else { "" };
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
            password,
            remote,
        } => {
            let arc = open_with_optional_prompt(&archive, password, false, &remote)?;
            let snaps = arc.list_snapshots()?;
            if snaps.len() < 2 {
                println!("Only 1 snapshot (v1) exists in this archive; nothing to diff yet.");
                print_remote_summary(&arc);
                return Ok(());
            }
            let to_v = to.unwrap_or(snaps.len());
            let from_v = from.unwrap_or_else(|| to_v.saturating_sub(1).max(1));
            let diffs = arc.diff_snapshots(from_v, to_v)?;
            println!("Diff v{from_v} -> v{to_v} ({} change(s)):", diffs.len());
            for d in diffs {
                match d.kind {
                    DiffKind::Added => {
                        println!("  + [ADDED]    {} ({})", d.path, format_bytes(d.new_size.unwrap_or(0)));
                    }
                    DiffKind::Modified => {
                        println!(
                            "  ~ [MODIFIED] {} ({} -> {})",
                            d.path,
                            format_bytes(d.old_size.unwrap_or(0)),
                            format_bytes(d.new_size.unwrap_or(0))
                        );
                    }
                    DiffKind::Removed => {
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
            let old_pw = match password {
                Some(p) => Zeroizing::new(p),
                None => Zeroizing::new(rpassword::prompt_password("Enter current password: ")?),
            };
            let new_pw = match new_password {
                Some(p) => Zeroizing::new(p),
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
                let mpw = match password {
                    Some(p) => Zeroizing::new(p),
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
                let mpw = match password {
                    Some(p) => Zeroizing::new(p),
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
                let mpw = match password {
                    Some(p) => Zeroizing::new(p),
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
                let mpw = match password {
                    Some(p) => Zeroizing::new(p),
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
            let arc = Arc::new(open_with_optional_prompt(&archive, password, true, &remote)?);
            let mut mounted = mount_archive_drive(arc, &archive, drive)?;
            println!(
                "Mounted '{}' -> {} ({} files, read-only, zero full extraction)",
                archive,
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
                    register_current_user, registered_dll_path, unregister_current_user,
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
                        register_current_user(&dll_path, gui_opt)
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
    }
    Ok(())
}

fn resolve_modify_password(
    archive: &PathBuf,
    password: Option<String>,
) -> Result<Option<Zeroizing<String>>> {
    match password {
        Some(p) => Ok(Some(Zeroizing::new(p))),
        None => match MizarArchive::open(archive, None) {
            Ok(a) if a.header().encryption_mode.is_encrypted() => Ok(Some(Zeroizing::new(
                rpassword::prompt_password("Enter archive password: ")?,
            ))),
            Ok(_) => Ok(None),
            Err(mizar_core::MizarError::PasswordRequired) => Ok(Some(Zeroizing::new(
                rpassword::prompt_password("Enter archive password: ")?,
            ))),
            Err(e) => Err(e.into()),
        },
    }
}

fn open_target(
    target: &str,
    password: Option<&str>,
    remote: &RemoteAuthArgs,
) -> std::result::Result<MizarArchive, mizar_core::MizarError> {
    if is_http_url(target) {
        let opts = remote.to_options();
        MizarArchive::open_url(target, password, &opts)
    } else {
        MizarArchive::open(Path::new(target), password)
    }
}

fn open_with_optional_prompt(
    target: &str,
    password: Option<String>,
    needs_content_access: bool,
    remote: &RemoteAuthArgs,
) -> Result<MizarArchive> {
    if let Some(pw) = password {
        let z = Zeroizing::new(pw);
        return Ok(open_target(target, Some(z.as_str()), remote)?);
    }
    match open_target(target, None, remote) {
        Ok(arc) => {
            if needs_content_access && arc.header().encryption_mode.is_encrypted() {
                let pw = Zeroizing::new(rpassword::prompt_password("Enter archive password: ")?);
                Ok(open_target(target, Some(pw.as_str()), remote)?)
            } else {
                Ok(arc)
            }
        }
        Err(mizar_core::MizarError::PasswordRequired) => {
            let pw = Zeroizing::new(rpassword::prompt_password("Enter archive password: ")?);
            Ok(open_target(target, Some(pw.as_str()), remote)?)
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

fn parse_cli_scope_keys(raw_specs: &[String]) -> Result<Vec<ScopeKeySpec>> {
    let mut out = Vec::with_capacity(raw_specs.len());
    for raw in raw_specs {
        let mut parts = raw.splitn(3, ':');
        let label = parts
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "invalid --scope-key '{raw}' (expected format: Label:Password:dir1,dir2)"
                )
            })?
            .to_string();
        let pw_part = parts.next().ok_or_else(|| {
            anyhow::anyhow!(
                "invalid --scope-key '{raw}' (expected format: Label:Password:dir1,dir2)"
            )
        })?;
        let scopes_part = parts.next().ok_or_else(|| {
            anyhow::anyhow!(
                "invalid --scope-key '{raw}' (expected format: Label:Password:dir1,dir2)"
            )
        })?;

        let password = if pw_part.is_empty() {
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
