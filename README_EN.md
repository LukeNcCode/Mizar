<div align="center">

<img src="assets/mizar-icon.png" alt="Mizar Logo" width="128" height="128" />

# Mizar

**Ultra-fast, authenticated-encrypted, zero-extract full-text searchable archive engine in pure Rust.**

[![License: LGPL-3.0](https://img.shields.io/badge/License-LGPL--3.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-Pure%20Rust-orange.svg)](https://www.rust-lang.org/)
[![Format](https://img.shields.io/badge/Format-MZAR%20v1.1-38BDF8.svg)](docs/SPEC.md)
[![Windows](https://img.shields.io/badge/Windows-Win11%20GUI%20%2B%20Explorer%20Preview-6366F1.svg)](#windows-explorer-integration)

[简体中文](README.md) | English

</div>

---

Named after **Mizar** (ζ Ursae Majoris), the iconic double star in the Big Dipper traditionally used as a test of keen vision — Mizar lets you **search, inspect, and diff inside densely compressed and strongly encrypted archives in milliseconds without extracting a single byte to disk**.

---

## Highlights

### 1. Three Dedicated Extensions over One Open Format (`MZAR v1.1`)
| Extension | Tier | Engine | Best For |
| :---: | :--- | :--- | :--- |
| **`.mzf`** | **Fast** | Multi-core LZ4 + automatic incompressible-media bypass | Rapid backups, large media & scratch bundles |
| **`.mzb`** | **Balanced (Default)** | Zstd + file-type clustering + FastCDC cross-file deduplication | Everyday archives, source repos, logs |
| **`.mzx`** | **Extreme** | 16 MiB solid LZMA2 + auto PE/x86 BCJ pre-filter + deduplication | Maximum compression ratio (matching/beating 7z) with direct file access |

### 2. Default-On Zero-Extract Full-Text Search (Single & Cross-Archive Parallel Search, Including Word / Excel / PPT / PDF)
- Builds a compact hash-partitioned inverted index (ASCII/UTF-8 trigrams + CJK unigrams/bigrams + regex query pruning) across plain text, source code, and **`.docx` / `.xlsx` / `.pptx` / `.pdf`** documents so queries execute in milliseconds without extracting the archive.
- **Cross-Archive Parallel Global Search**: point `mizar search <dir> <query>` or the GUI **Cross-Archive Search** modal at entire folders of `.mzf / .mzb / .mzx` (including `.001` split volumes) to search every archive in parallel across all CPU cores.
- Encrypted archives decrypt only candidate chunks **strictly in RAM** for search, text preview, and zero-disk image viewing — or launch native Office/PDF/image apps from Mizar GUI via an auto-cleaned ephemeral sandbox.
- Opt out anytime with `--no-index` for maximum compression density.

### 3. Tri-Mode Authenticated Encryption, Multi-Key Per-Scope Isolation & 0.1s KeyRing Management
- **`FullStealth` (default when encrypted)**: encrypts file payloads, filenames, sizes, chunk table, and search index (ciphertext Shannon entropy `7.999999 / 8.0 bits/byte`, zero signature leakage).
- **`ContentOnly`**: browsable filenames with AEAD-encrypted payloads **and** AEAD-encrypted search index.
- **`MultiScope` (One Archive, Multiple Keys)**: configure 1 Master Admin password plus up to 63 scoped keys. Each password decrypts only its authorized directories using **Compartment-Based Key Wrapping** — shared folders are stored once with zero bloat, distinct permission domains never share solid blocks, dedup tables, or search indexes, and unauthorized directories/roles are cryptographically invisible.
- **0.1s Instant Rekey & KeyRing Hot-Management**: rotate Master or scoped passwords, grant new compartment-aligned keys, revoke keys (with physical tail zero-wipe), or admin-reset forgotten passwords in **~0.1s with zero data chunk rewrites**; single-key vaults support zero-recompression AEAD stream rekeying.
- **Cryptography**: **Argon2id** (`Standard` 64 MiB / `High` 256 MiB) + **XChaCha20-Poly1305** (fresh 192-bit nonces + header/chunk-bound AAD) + **keyed BLAKE3 MAC** authenticating headers, compartments, and snapshot chains against downgrade or bit-flip tampering.
- **Runtime Guards**: Zip-Slip / NTFS symlink & junction escape blocking, streaming Zip-Bomb ratio/size breakers, 128 MiB LZMA2 decoder cap, 256 MiB windowed parallel extraction, and `Zeroize` key scrubbing. See [SECURITY.md](SECURITY.md).

### 4. Append-Only Incremental Snapshots, Removal & Atomic Compaction
- **`append`**: crash-safe EOF delta commits — unchanged files incur **zero re-compression**.
- **`remove`**: instant zero-recompression snapshot removal (`v(N+1)`); deleted files disappear from active views and search while older snapshots remain intact for time-travel recovery and cross-version `diff`.
- **`compact`**: atomic `MoveFileExW` rewrite that raw-copies 100%-live chunks, tightly repacks partially-dead solid blocks, drops dead space/obsolete history, and rebuilds a clean index.

### 5. Cloud / NAS / HTTP Range Zero-Full-Download Direct Read
- Open remote `.mzf / .mzb / .mzx` archives directly over HTTP/HTTPS/WebDAV (Synology/QNAP NAS, Alist, OSS/COS/R2/S3 presigned URLs, GitHub Releases) with automatic Windows System Proxy detection (bypassing localhost/LAN) in 2 tiny Range requests without downloading the whole archive.
- Features a 32 MiB bounded LRU range cache, ETag consistency checks, strict cross-origin redirect credential stripping, and full composition with **Office/PDF indexed search**, **selective extraction (`--select`)**, and **Multi-Key Per-Scope encryption**.
- Includes a built-in local Range server (`mizar serve <dir>`) for instant zero-NAS testing and lightweight LAN archive sharing.

### 6. Smart Split Volumes & Zero-Merge Direct Read (`.part001.mzb`, backward-compatible with `.001`)
- Split archives into `.part001.mzb .. .part00N.mzb` volumes (`50M`, `190M`, `1.9G`, `3.9G`, or custom) during pack or afterward — keeping `.mzf / .mzb / .mzx` at the end so every single volume displays Mizar's tier icon and opens directly in Mizar.
- **Zero-Merge Direct Read**: double-click or open any part directly to browse, full-text search, extract, verify, or mount as a virtual drive without merging first (also supports legacy `.001` volumes).

### 7. Windows Native Zero-Driver Read-Only Virtual Drive Mount (`M:\`)
- Mount any local, split-volume, encrypted, MultiScope, or HTTP Range archive as a native read-only Windows drive (`M:\`) using Windows 10/11 built-in Cloud Files Filter (`cldapi.dll` / `cldflt.sys`) — **no admin rights and no third-party drivers (Dokany/WinFsp) required**.
- Decrypts chunks on demand strictly when apps read files, consuming zero extra extraction space on disk, and unmounts cleanly on exit.

### 8. Zero-Temp Legacy Archive Interop & Context-Menu Pack/Extract
- Browse, preview, safely extract, pack, and **stream-convert** `.zip`, `.7z`, `.tar`, `.tar.gz`, and `.tgz` directly without temporary directories.

### 9. Win11 Fluent Desktop GUI & Windows Explorer Integration
- **`mizar-gui.exe`**: Native Windows 11 File Explorer-inspired **Tauri 2** app with drag-and-drop (including drag-folder-onto-icon auto-pack), **Open Network Archive (HTTP / WebDAV)**, **Cross-Archive Parallel Search**, **Zero-Driver Virtual Drive Mount**, **0.1s KeyRing Management**, Smart Split/Merge, collapsible multi-level directory tree, inline Office/PDF/text search, zero-disk in-RAM image viewer, native double-click app launch, snapshot history/diff viewer, and Light/Dark DWM theme sync.
- **Windows Explorer Preview Pane (`mizar_preview.dll`)**: press `Alt+P` in File Explorer and click any `.mzf / .mzb / .mzx` to browse files zero-disk read-only, unlock Master or scoped keys, run full-text/regex/Office search, and preview text directly inside Explorer!
- **Zero-Admin HKCU Registration**: per-tier color-coded file icons (`.mzf` / `.mzb` / `.mzx`), cascading right-click menus for both Mizar and legacy `.zip/.7z/.tar.gz` pack/extract/convert, and content-hashed shadow-copy DLL hot-swapping.

---

## Quick Start

### Windows Installer & Portable
Download **`Mizar-v*-windows-x86_64-setup.exe`** (recommended — zero-admin installer with automatic Explorer Preview Pane, right-click menu, `.mzf/.mzb/.mzx` icons, and CLI `PATH`) or the portable `.zip` from [Releases](https://github.com/LukeNcCode/Mizar/releases).

### CLI

```bash
# Pack with Fast (.mzf), Balanced (.mzb, default), or Extreme (.mzx)
mizar pack ./docs ./src -o backup
mizar pack ./game -t extreme -o game_pack

# Full-stealth encrypted pack with high-security 256 MiB Argon2id KDF
mizar pack ./secrets -o vault --encrypt --kdf-high

# Multi-key per-scope encrypted pack (1 Master key + scoped department keys)
mizar pack ./company_project -o delivery --encrypt \
  --scope-key "Finance::finance,public" \
  --scope-key "Engineering::src,public"

# Zero-extract full-text & regex search (in-RAM for encrypted archives)
mizar search backup.mzb "needle"
mizar search backup.mzb --regex -i "ERR_[0-9]{4}"

# List, stream single file, safely extract, cryptographically verify
mizar ls backup.mzb
mizar cat backup.mzb docs/readme.txt
mizar extract backup.mzb -d ./out
mizar verify backup.mzb

# Incremental snapshots: append, remove, history/diff, and space-reclaiming compact
mizar append backup.mzb ./new_file.md
mizar remove backup.mzb old_logs/
mizar history backup.mzb
mizar diff backup.mzb --from 1 --to 3
mizar compact backup.mzb

# Zero-temp stream convert legacy archives
mizar convert legacy.zip -o upgraded -t balanced

# Cloud / NAS / HTTP Range direct-read & search without downloading the full archive
mizar ls https://nas.example.com/archive/2026_docs.mzb --http-user admin
mizar search https://nas.example.com/archive/2026_docs.mzb "needle"
mizar extract https://nas.example.com/archive/2026_docs.mzb --select docs/report.docx -d ./out

# Built-in local Range server for zero-NAS testing or LAN sharing
mizar serve ./my_archives --port 8765

# Cross-archive parallel full-text search across a folder of archives
mizar search ./all_backups "invoice"

# Smart split volumes (.part001.mzb..N) with zero-merge direct read & merge
mizar pack ./big_data -o release --split 190M
mizar ls release.part001.mzb
mizar merge release.part001.mzb

# 0.1s password rotation & MultiScope KeyRing hot-management
mizar passwd vault.mzb
mizar keys list delivery.mzb
mizar keys add delivery.mzb --label "Audit" --scopes "finance,public"
mizar keys revoke delivery.mzb --slot 2

# Windows zero-driver read-only virtual drive mount (no admin rights required)
mizar mount backup.mzb --drive M

# Windows Explorer Preview Pane & context menu integration (no admin required)
mizar preview register
```

---

## Building from Source

Requires Rust `1.80+`:

```bash
# Build workspace release binaries (mizar, mizar-gui, mizar_preview.dll on Windows)
cargo build --release

# Run full test suite (unit, E2E security, and defensive cryptanalysis regression tests)
cargo test --workspace
```

---

## License

Licensed under the [GNU Lesser General Public License v3.0 or later (LGPL-3.0-or-later)](LICENSE) (accompanied by [GPL-3.0](COPYING)). Modifications to Mizar's source code must remain open-source under LGPL-3.0, while third-party software may dynamically integrate Mizar to grow the `.mzf / .mzb / .mzx` ecosystem.
