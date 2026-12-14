<div align="center">

<img src="assets/mizar-icon.png" alt="Mizar Logo" width="112" height="112" />

# Mizar

**Open-source, ad-free archive manager and encrypted, searchable archive format (`.mzf` / `.mzb` / `.mzx`), with built-in `.zip`, `.7z`, and `.tar.gz` support.**

[![Release](https://img.shields.io/github/v/release/LukeNcCode/Mizar?color=0067C0&label=Release)](https://github.com/LukeNcCode/Mizar/releases/latest)
[![License: LGPL-3.0](https://img.shields.io/badge/License-LGPL--3.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Built%20with-Rust-orange.svg)](https://www.rust-lang.org/)
[![Format](https://img.shields.io/badge/Format-MZAR%20v1.1-38BDF8.svg)](docs/SPEC.md)
[![Windows](https://img.shields.io/badge/Windows-Desktop%20GUI%20%2B%20Explorer%20Preview-0F7B0F.svg)](#windows-explorer-integration)

[简体中文](README.md) | English

**[Download Windows Installer (Setup.exe)](https://github.com/LukeNcCode/Mizar/releases/latest)** · **[Portable ZIP](https://github.com/LukeNcCode/Mizar/releases/latest)** · **[Changelog](CHANGELOG.md)** · **[Format Spec](docs/SPEC.md)** · **[Security](SECURITY.md)** · **[Localization](docs/LOCALIZATION.md)**

<br/>

<img src="assets/demo/home-dark.png" alt="Mizar 3-Column Inspector Desktop UI" width="880" />

</div>

---

For everyday sharing, Mizar handles `.zip`, `.7z`, and `.tar.gz` from the right-click menu with no ads or nags. When archiving your own files, uploading to a NAS/cloud drive, or sharing encrypted bundles across teams, Mizar's open format (`.mzf` / `.mzb` / `.mzx`) adds four capabilities that standard formats lack:

- Full-text and regex search across plain text, code, Word, Excel, PowerPoint, and PDF files without extracting to disk.
- HTTP `Range` direct browsing, search, and single-file extraction for remote archives without downloading the full file.
- Multiple passwords per archive with per-directory access control, plus ~0.1s password rotation and key revocation without recompressing data.
- Driver-free read-only Windows virtual drive mounting (`M:\`) without administrator privileges.

---

## Demos

### 1. Cloud / NAS / HTTP Range Direct Read & Search
> Tested on a `74.91 MiB` encrypted `.mzx` archive hosted on Quark Cloud Drive via **OpenList**: Mizar loaded the directory tree in **2 HTTP `Range` requests using `256 KiB` (99.67% bandwidth saved)**, supporting full-text Office/PDF search, in-memory image preview, and single-file extraction without downloading the archive.
>
> Works with Synology/QNAP/fnOS NAS, WebDAV, OpenList/AList, S3/OSS/R2 presigned URLs, and GitHub Releases. Reads Windows system proxy settings automatically and bypasses proxy for LAN and `localhost`.

<div align="center">
  <img src="assets/demo/demo-http.gif" alt="HTTP Range direct read over OpenList" width="880" />
</div>

### 2. Multi-Key Per-Scope Encryption & 0.1s Key Management
> Set **1 Master password + up to 63 scoped keys** inside one archive. Each password decrypts only its authorized directories via compartment key wrapping; unauthorized folders and filenames remain ciphertext, while shared folders are stored once.
>
> Changing passwords, adding keys, resetting forgotten scoped passwords, or revoking keys (with physical tail zero-wipe) rewrites only the ~4 KiB tail `KeyRing` in **~0.1s with no data recompression**. Useful for updating access on a shared NAS archive or adjusting permissions before re-sharing multi-gigabyte bundles.

<div align="center">
  <img src="assets/demo/demo-multikey.gif" alt="Multi-key per-scope encryption and key switching" width="880" />
</div>

### 3. Windows Driver-Free Read-Only Virtual Drive Mount (`M:\`)
> Built on Windows 10/11's native Cloud Files Filter (`cldapi.dll` / `cldflt.sys`), requiring **no administrator rights and no third-party drivers (no Dokany or WinFsp)**. Mount local, split-volume, encrypted, or remote HTTP archives as a read-only drive (`M:\`).
>
> External apps read files on demand with chunks decrypted in RAM and nothing extracted to disk. Switching archives or exiting unmounts the drive automatically.

<div align="center">
  <img src="assets/demo/demo-mount.gif" alt="Windows driver-free read-only virtual drive mount" width="880" />
</div>

---

## Comparison

| Feature | **Mizar** | 7-Zip | Bandizip |
| :--- | :---: | :---: | :---: |
| Open-source, ad-free | **LGPL-3.0** | Open-source | Ads in free edition |
| Context-menu pack & extract for `.zip / .7z / .tar.gz` | **Yes** | Yes | Yes |
| Zero-extract full-text & regex search (Text + Office + PDF) | **Indexed** | No | No |
| Parallel search across folders of archives | **Yes** | No | No |
| HTTP Range direct read for cloud / NAS archives | **Yes (99%+ less traffic)** | No | No |
| Per-directory multi-key encryption + 0.1s key changes | **Yes** | No | No |
| Driver-free read-only virtual drive mount (`M:\`) | **Built-in (`cldapi`)** | No | No |
| Direct read / search / mount on split volumes without merging | **`.part001.mzx` direct** | Sequential read | Sequential read |
| Append-only snapshots, reversible remove, diff & compact | **Multi-version snapshots** | Full repack | Full repack |
| Windows Explorer `Alt+P` Preview Pane with search & unlock | **Per-user COM DLL** | No | No |
| Desktop UI & Languages | **3-Column Inspector (Tauri 2 · 4 locales)** | Win32 | Win32 |

---

## Key Features

### Three Extensions, One Open Format (`MZAR v1.1`)
Archives are identified by header magic bytes; extensions only indicate the compression tier and icon:

| Extension | Tier | Engine | Best For |
| :---: | :--- | :--- | :--- |
| **`.mzf`** | **Fast** | Multi-core LZ4 + automatic skip for incompressible media | Quick backups, large media, frequent writes |
| **`.mzb`** | **Balanced (Default)** | Zstd + file-type clustering + FastCDC cross-file deduplication | General archives, source code, documents, logs |
| **`.mzx`** | **Extreme** | 16 MiB solid LZMA2 (7-Zip ASM/C microkernel) + PE/x86 BCJ + dedup | High compression ratio matching 7z with random file access |

### Search, Streaming Low-Memory Engine & Split Volumes
- **Single & Multi-Archive Search**: Partitioned UTF-8 trigram + CJK bigram inverted index covering plain text, source code, `.docx`, `.xlsx`, `.pptx`, and `.pdf`; searches whole directories of archives in parallel.
- **In-Memory Preview & Safe Native Open**: Text and images decrypt strictly in RAM. Double-clicking Office or PDF documents opens them with installed desktop apps inside a temporary sandbox cleaned on exit.
- **Bounded-Memory Streaming Pipeline**: Large files pack disk-to-disk without full-file RAM buffering and extract in 256 MiB parallel windows; `.7z` writing also streams directly to disk.
- **Smart Split Volumes**: Presets for `50M` (email), `190M` (chat), `1.9G` (GitHub Release), `3.9G` (FAT32), or custom sizes named `*.part001.mzx` .. `*.part00N.mzx`. Every part keeps its tier icon and opens directly without merging (`.001` naming is also supported).
- **Append-Only Snapshots & Compaction**: Append new files at EOF without recompressing existing chunks, remove files reversibly, diff any two snapshots, and reclaim dead space with `compact`.
- **Legacy Archive Interop**: Browse, extract, pack, and stream-convert `.zip`, `.7z`, `.tar`, `.tar.gz`, and `.tgz` without temporary directories.
- **Desktop GUI & Localization**: 3-column inspector layout with Light and Dark themes, built-in English, Simplified Chinese, Traditional Chinese, and Japanese, plus external JSON locale loading ([docs/LOCALIZATION.md](docs/LOCALIZATION.md)).

### Encryption & Security
- **Three Modes**: `FullStealth` (encrypts payloads, filenames, sizes, chunk table, and search index), `ContentOnly` (browsable filenames with encrypted payloads and index), and `MultiScope` (compartment-isolated per-directory keys).
- **Primitives**: Argon2id (64 MiB standard / 256 MiB high) + XChaCha20-Poly1305 AEAD (per-chunk 192-bit random nonces bound to header/slot AAD) + keyed BLAKE3 MAC + `Zeroize` key wiping.
- **Runtime Defenses**: Zip-Slip and NTFS symlink/junction escape checks, streaming Zip-Bomb limits, 128 MiB LZMA2 decoder cap, bounded Roaring bitmap deserialization, and a native-open allowlist blocking executables, scripts, and macro documents. See [SECURITY.md](SECURITY.md).

### Windows Explorer Integration
- **Per-User Registration (No Admin)**: Writes only to `HKCU` for tier icons (`.mzf` / `.mzb` / `.mzx`), cascading right-click menus for Mizar and `.zip / .7z / .tar.gz`, and drag-onto-icon packing.
- **Explorer Preview Pane (`Alt+P`)**: Offline `mizar_preview.dll` running read-only inside `prevhost.exe`, supporting file browsing, password/scoped-key unlock, and text search inside File Explorer, with content-hashed shadow-copy updates.

---

## Download & Install

Get the latest build from **[GitHub Releases](https://github.com/LukeNcCode/Mizar/releases/latest)**:
- **`Mizar-v*-windows-x86_64-setup.exe`** (Recommended): Per-user installer with optional Explorer Preview Pane, context menus, file icons, and CLI `PATH`.
- **`Mizar-v*-windows-x86_64.zip`**: Portable zip. Extract and run `mizar-gui.exe`; toggle Explorer integration anytime from the UI.
- **Linux / macOS**: Single-binary `mizar` CLI tarballs.

> **Windows SmartScreen**: Mizar does not currently have a commercial EV code-signing certificate, so Windows SmartScreen may show an "Unknown publisher" prompt on first run. Click **More info → Run anyway**. Release binaries are built automatically from this repository via [GitHub Actions](https://github.com/LukeNcCode/Mizar/actions) with `.sha256` checksums.

---

## CLI Examples

<details>
<summary>Expand CLI examples (pack / MultiScope / KeyRing / cross-archive search / HTTP Range / mount / split)</summary>

```bash
# Pack with Fast (.mzf), Balanced (.mzb, default), or Extreme (.mzx)
mizar pack ./docs ./src -o backup
mizar pack ./game -t extreme -o game_pack

# Full-stealth encrypted pack with 256 MiB Argon2id KDF
mizar pack ./secrets -o vault --encrypt --kdf-high

# Multi-key per-scope encrypted pack (1 Master key + scoped keys)
mizar pack ./company_project -o delivery --encrypt \
  --scope-key "Finance::finance,public" \
  --scope-key "Engineering::src,public"

# 0.1s password rotation & MultiScope KeyRing management
mizar passwd vault.mzb
mizar keys list delivery.mzb
mizar keys add delivery.mzb --label "Audit" --scopes "finance,public"
mizar keys reset delivery.mzb --slot 1
mizar keys revoke delivery.mzb --slot 2

# Zero-extract single-archive or cross-archive parallel folder search
mizar search backup.mzb "needle"
mizar search ./all_backups --regex -i "ERR_[0-9]{4}"

# Cloud / NAS / HTTP Range direct read, search & selective extract
mizar ls https://nas.example.com/archive/2026_docs.mzb --http-user admin
mizar search https://nas.example.com/archive/2026_docs.mzb "needle"
mizar extract https://nas.example.com/archive/2026_docs.mzb --select docs/report.docx -d ./out
mizar serve ./my_archives --port 8765

# Windows driver-free read-only virtual drive mount (no admin required)
mizar mount backup.mzb --drive M

# Smart split volumes (.part001.mzb..N) with direct read & merge
mizar pack ./big_data -o release --split 190M
mizar split backup.mzb --size 50M
mizar ls backup.part001.mzb
mizar merge backup.part001.mzb

# Append-only snapshots, diff, compaction & streaming legacy conversion
mizar append backup.mzb ./new_file.md
mizar remove backup.mzb old_logs/
mizar history backup.mzb
mizar diff backup.mzb --from 1 --to 3
mizar compact backup.mzb
mizar convert legacy.zip -o upgraded -t balanced

# Windows Explorer Preview Pane & context menu registration (no admin required)
mizar preview register
```

</details>

---

## Building from Source

Requires Rust `1.80+`:

```bash
# Build workspace release binaries + mizar_preview.dll on Windows
cargo build --release --workspace
cargo build --release -p mizar-preview

# Run all 50 unit and integration tests
cargo test --workspace
```

---

## License

Licensed under [GNU Lesser General Public License v3.0 or later (LGPL-3.0-or-later)](LICENSE) (with [GPL-3.0](COPYING) included). Modifications to Mizar's source remain open-source under LGPL-3.0; third-party software may link or integrate Mizar under LGPL terms.
