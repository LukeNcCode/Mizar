<div align="center">

<img src="assets/mizar-icon.png" alt="Mizar Logo" width="128" height="128" />

# Mizar

**Ultra-fast, authenticated-encrypted, zero-extract full-text searchable archive engine in pure Rust.**

[![License: LGPL-3.0](https://img.shields.io/badge/License-LGPL--3.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-Pure%20Rust-orange.svg)](https://www.rust-lang.org/)
[![Format](https://img.shields.io/badge/Format-MZAR%20v1.0-38BDF8.svg)](docs/SPEC.md)
[![Windows](https://img.shields.io/badge/Windows-Explorer%20Preview%20%2B%20GUI-6366F1.svg)](#windows-explorer-integration)

[简体中文](README.md) | English

</div>

---

Named after **Mizar** (ζ Ursae Majoris), the iconic double star in the Big Dipper traditionally used as a test of keen vision — Mizar lets you **search, inspect, and diff inside densely compressed and strongly encrypted archives in milliseconds without extracting a single byte to disk**.

---

## Highlights

### 1. Three Dedicated Extensions over One Open Format (`MZAR v1.0`)
| Extension | Tier | Engine | Best For |
| :---: | :--- | :--- | :--- |
| **`.mzf`** | **Fast** | Multi-core LZ4 + automatic incompressible-media bypass | Rapid backups, large media & scratch bundles |
| **`.mzb`** | **Balanced (Default)** | Zstd + file-type clustering + FastCDC cross-file deduplication | Everyday archives, source repos, logs |
| **`.mzx`** | **Extreme** | 16 MiB solid LZMA2 + auto PE/x86 BCJ pre-filter + deduplication | Maximum compression ratio (matching/beating 7z) with direct file access |

### 2. Default-On Zero-Extract Full-Text & Regex Search
- Builds a compact hash-partitioned inverted index (ASCII/UTF-8 trigrams + CJK unigrams/bigrams + regex query pruning) so substring and regex queries execute in milliseconds without extracting the archive.
- Encrypted archives decrypt only candidate chunks **strictly in RAM** — zero plaintext temp files ever touch disk.
- Opt out anytime with `--no-index` for maximum compression density.

### 3. Dual-Mode Encryption & Five Core Security Defenses
- **`FullStealth` (default when encrypted)**: encrypts file payloads, filenames, sizes, chunk table, and search index (ciphertext Shannon entropy `7.999999 / 8.0 bits/byte`, zero signature leakage).
- **`ContentOnly`**: browsable filenames with AEAD-encrypted payloads **and** AEAD-encrypted search index.
- **Cryptography**: **Argon2id** (`Standard` 64 MiB / `High` 256 MiB) + **XChaCha20-Poly1305** (fresh 192-bit nonces + chunk-bound AAD) + **keyed BLAKE3 MAC** authenticating header parameters (`0..48`) and snapshot chains against downgrade or bit-flip tampering.
- **Runtime Guards**: Zip-Slip / NTFS symlink & junction escape blocking, streaming Zip-Bomb ratio/size breakers, 128 MiB LZMA2 decoder cap, 256 MiB windowed parallel extraction, and `Zeroize` key scrubbing. See [SECURITY.md](SECURITY.md).

### 4. Append-Only Incremental Snapshots, Removal & Atomic Compaction
- **`append`**: crash-safe EOF delta commits — unchanged files incur **zero re-compression**.
- **`remove`**: instant zero-recompression snapshot removal (`v(N+1)`); deleted files disappear from active views and search while older snapshots remain intact for time-travel recovery and cross-version `diff`.
- **`compact`**: atomic `MoveFileExW` rewrite that raw-copies 100%-live chunks, tightly repacks partially-dead solid blocks, drops dead space/obsolete history, and rebuilds a clean index.

### 5. Zero-Temp Legacy Archive Interop
- Browse, preview, safely extract, and **stream-convert** `.zip`, `.7z`, `.tar`, `.tar.gz`, and `.tgz` directly into `.mzf / .mzb / .mzx` without temporary directories.

### 6. Minimalist Desktop GUI & Windows Explorer Integration
- **`mizar-gui.exe`**: Bandizip-inspired GPU-accelerated desktop app with drag-and-drop, inline content/regex search, real-time progress cards, snapshot history/diff viewer, and Dark/Light themes.
- **Windows Explorer Preview Pane (`mizar_preview.dll`)**: press `Alt+P` in File Explorer and click any `.mzf / .mzb / .mzx` to browse files, unlock encrypted vaults, run full-text/regex search, and preview text directly inside Explorer!
- **Zero-Admin HKCU Registration**: per-tier color-coded file icons (`.mzf` / `.mzb` / `.mzx`), cascading right-click context menus, and content-hashed shadow-copy DLL hot-swapping.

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
