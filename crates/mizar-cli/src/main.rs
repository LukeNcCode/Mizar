use std::io::{self, Write};
use std::path::PathBuf;

use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use mizar_core::legacy::convert_legacy_to_mizar_with_progress;
use mizar_core::{
    append_paths, compact_archive, pack_paths, remove_paths, DiffKind, ExtractOptions,
    MizarArchive, PackOptions, SearchOptions,
};
use mizar_crypto::KdfPreset;
use mizar_format::{EncryptionMode, Tier};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "mizar",
    version,
    about = "Mizar (开阳星) — Fast, encrypted, instant-searchable archive engine (.mzf / .mzb / .mzx)"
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
        /// Encryption mode when --encrypt is used: stealth (default) or content
        #[arg(long, default_value = "stealth")]
        encrypt_mode: EncryptionMode,
        /// Password (prefer omitting -p to enter securely without echoing or exposing in process args)
        #[arg(short, long)]
        password: Option<String>,
        /// Use high-security Argon2id KDF (256 MiB RAM, slower unlock, stronger against GPU cracking)
        #[arg(long)]
        kdf_high: bool,
        /// Disable embedded full-text search index (enabled by default)
        #[arg(long)]
        no_index: bool,
    },
    /// List files inside a Mizar archive
    Ls {
        archive: PathBuf,
        #[arg(short, long)]
        password: Option<String>,
    },
    /// Show detailed metadata and security info of a Mizar archive
    Info {
        archive: PathBuf,
        #[arg(short, long)]
        password: Option<String>,
    },
    /// Stream a single file directly to stdout without extracting the archive
    Cat {
        archive: PathBuf,
        file: String,
        #[arg(short, long)]
        password: Option<String>,
    },
    /// Extract all files from a Mizar archive with Zip-Slip & Zip-Bomb security guards
    Extract {
        archive: PathBuf,
        /// Destination directory
        #[arg(short = 'd', long, default_value = ".")]
        dest: PathBuf,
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
    },
    /// Zero-extract millisecond full-text & regex search inside a Mizar archive
    Search {
        archive: PathBuf,
        query: String,
        /// Treat query as a regular expression
        #[arg(short, long)]
        regex: bool,
        /// Case-insensitive matching
        #[arg(short, long)]
        ignore_case: bool,
        /// Maximum number of hits to display
        #[arg(short = 'n', long)]
        limit: Option<usize>,
        #[arg(short, long)]
        password: Option<String>,
    },
    /// Cryptographically verify every chunk and file integrity checksum
    Verify {
        archive: PathBuf,
        #[arg(short, long)]
        password: Option<String>,
    },
    /// Stream-convert a legacy .zip / .7z / .tar / .tar.gz archive into .mzf / .mzb / .mzx (zero temp files!)
    Convert {
        /// Legacy input archive (.zip / .7z / .tar / .tar.gz / .tgz)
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
    /// List all historical snapshots stored inside a Mizar archive
    History {
        archive: PathBuf,
        #[arg(short, long)]
        password: Option<String>,
    },
    /// Show file-level diff (Added / Modified / Removed) between two historical snapshots
    Diff {
        archive: PathBuf,
        /// Starting snapshot version (defaults to latest - 1)
        #[arg(long)]
        from: Option<usize>,
        /// Target snapshot version (defaults to latest)
        #[arg(long)]
        to: Option<usize>,
        #[arg(short, long)]
        password: Option<String>,
    },
    /// Manage Windows File Explorer integration (Preview Pane + Right-Click Context Menu, zero admin needed)
    Preview {
        #[command(subcommand)]
        action: PreviewAction,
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
            kdf_high,
            no_index,
        } => {
            let enc_mode = if encrypt || password.is_some() {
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
                    let p1 = Zeroizing::new(rpassword::prompt_password("Enter archive password: ")?);
                    let p2 = Zeroizing::new(rpassword::prompt_password("Confirm archive password: ")?);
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
        }
        Commands::Ls { archive, password } => {
            let arc = open_with_optional_prompt(&archive, password, false)?;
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
        }
        Commands::Info { archive, password } => {
            let arc = open_with_optional_prompt(&archive, password, false)?;
            let h = arc.header();
            let total_raw: u64 = arc.files().iter().map(|f| f.size).sum();
            let ratio = if total_raw > 0 {
                (arc.archive_size() as f64 / total_raw as f64) * 100.0
            } else {
                100.0
            };
            println!("Mizar Archive: {}", archive.display());
            println!("  Format Version : {}.{}", h.version_major, h.version_minor);
            println!("  Tier           : {}", h.tier.display_name());
            println!("  Encryption     : {:?}", h.encryption_mode);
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
        }
        Commands::Cat {
            archive,
            file,
            password,
        } => {
            let arc = open_with_optional_prompt(&archive, password, true)?;
            let data = arc.read_file(&file)?;
            let mut stdout = io::stdout().lock();
            stdout.write_all(&data)?;
        }
        Commands::Extract {
            archive,
            dest,
            password,
            overwrite,
            max_size,
            allow_high_ratio,
        } => {
            let arc = open_with_optional_prompt(&archive, password, true)?;
            let mut opts = ExtractOptions {
                overwrite,
                allow_high_ratio,
                ..Default::default()
            };
            if let Some(m) = max_size {
                opts.max_total_bytes = m;
            }
            let stats = arc.extract_all(&dest, &opts)?;
            println!(
                "Extracted {} files ({}) into '{}' in {} ms",
                stats.files_extracted,
                format_bytes(stats.bytes_extracted),
                dest.display(),
                stats.elapsed_ms
            );
        }
        Commands::Search {
            archive,
            query,
            regex,
            ignore_case,
            limit,
            password,
        } => {
            let arc = open_with_optional_prompt(&archive, password, true)?;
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
        }
        Commands::Verify { archive, password } => {
            let arc = open_with_optional_prompt(&archive, password, true)?;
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
        } => {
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
        Commands::History { archive, password } => {
            let arc = open_with_optional_prompt(&archive, password, false)?;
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
        }
        Commands::Diff {
            archive,
            from,
            to,
            password,
        } => {
            let arc = open_with_optional_prompt(&archive, password, false)?;
            let snaps = arc.list_snapshots()?;
            if snaps.len() < 2 {
                println!("Only 1 snapshot (v1) exists in this archive; nothing to diff yet.");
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

fn open_with_optional_prompt(
    path: &PathBuf,
    password: Option<String>,
    needs_content_access: bool,
) -> Result<MizarArchive> {
    if let Some(pw) = password {
        let z = Zeroizing::new(pw);
        return Ok(MizarArchive::open(path, Some(z.as_str()))?);
    }
    match MizarArchive::open(path, None) {
        Ok(arc) => {
            if needs_content_access && arc.header().encryption_mode.is_encrypted() {
                let pw = Zeroizing::new(rpassword::prompt_password("Enter archive password: ")?);
                Ok(MizarArchive::open(path, Some(pw.as_str()))?)
            } else {
                Ok(arc)
            }
        }
        Err(mizar_core::MizarError::PasswordRequired) => {
            let pw = Zeroizing::new(rpassword::prompt_password("Enter archive password: ")?);
            Ok(MizarArchive::open(path, Some(pw.as_str()))?)
        }
        Err(e) => Err(e.into()),
    }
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
