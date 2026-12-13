<div align="center">

<img src="assets/mizar-icon.png" alt="Mizar Logo" width="112" height="112" />

# Mizar

**Open-source, ad-free Windows 11 Fluent archive manager & next-generation encrypted, zero-extract searchable archive engine in pure Rust.**

[![Release](https://img.shields.io/github/v/release/LukeNcCode/Mizar?color=0067C0&label=Release)](https://github.com/LukeNcCode/Mizar/releases/latest)
[![License: LGPL-3.0](https://img.shields.io/badge/License-LGPL--3.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-Pure%20Rust-orange.svg)](https://www.rust-lang.org/)
[![Format](https://img.shields.io/badge/Format-MZAR%20v1.1-38BDF8.svg)](docs/SPEC.md)
[![Windows](https://img.shields.io/badge/Windows-Win11%20Fluent%202%20%2B%20Explorer%20Preview-0F7B0F.svg)](#windows-explorer-integration)

[简体中文](README.md) | English

**[Download Windows Installer (Setup.exe)](https://github.com/LukeNcCode/Mizar/releases/latest)** · **[Portable ZIP](https://github.com/LukeNcCode/Mizar/releases/latest)** · **[Changelog](CHANGELOG.md)** · **[Format Spec](docs/SPEC.md)** · **[Security](SECURITY.md)**

<br/>

<img src="assets/demo/home-dark.png" alt="Mizar Windows 11 Fluent 2 Desktop UI" width="880" />

</div>

---

Named after **Mizar** (ζ Ursae Majoris), the iconic double star in the Big Dipper traditionally used as a test of keen vision — Mizar lets you **search, browse, mount, and extract inside densely compressed and strongly encrypted archives without unpacking a single byte to disk**.

For everyday compatibility, Mizar acts as a fast, ad-free replacement for Bandizip/7-Zip with native right-click pack & extract for **`.zip` / `.7z` / `.tar.gz`**. When you pack into Mizar's open format (**`.mzf` / `.mzb` / `.mzx`**), you unlock capabilities traditional archive formats structurally cannot offer:

---

## Live Demos

### 1. Cloud / NAS / HTTP Range Zero-Full-Download Direct Read & Instant Search
> Real-world test against a **`74.91 MiB`** encrypted `.mzx` archive hosted on Quark Cloud Drive via **OpenList**: Mizar opens the full directory tree in **2 HTTP `Range` requests using only `256 KiB` (saving 99.67% bandwidth)** — supporting instant Office/PDF full-text search, in-RAM image preview, and single-file extraction without downloading the full archive.
>
> Works with Synology/QNAP/fnOS NAS, WebDAV, OpenList/AList, S3/OSS/R2 presigned URLs, and GitHub Releases, with automatic Windows System Proxy detection (auto-bypassing LAN/`localhost`).

<div align="center">
  <img src="assets/demo/demo-http.gif" alt="HTTP Range zero-full-download direct read over OpenList" width="880" />
</div>

### 2. Multi-Key Per-Scope Encryption ("One Archive, Multiple Keys") + 0.1s KeyRing Management
> Configure **1 Master Admin password + up to 63 role/department keys** in a single archive. Each password decrypts only its authorized directories using **Compartment-Based Key Wrapping** — unauthorized folders and even their filenames are **cryptographically invisible**, while shared folders are stored once with zero duplication.
>
> Rotating passwords, issuing new keys, resetting forgotten passwords, or revoking temporary collaborator keys (with physical tail zero-wipe) rewrites only the ~4 KiB tail `KeyRing` in **~0.1 seconds with zero data recompression** — ideal for updating access on a **single-source NAS / shared archive** or stripping/adding keys before re-sharing multi-gigabyte archives without re-packing.

<div align="center">
  <img src="assets/demo/demo-multikey.gif" alt="Multi-key per-scope encryption and instant key switching" width="880" />
</div>

### 3. Windows Native Zero-Driver Read-Only Virtual Drive Mount (`M:\`)
> Mount any local, split-volume, encrypted, MultiScope, or HTTP Range remote archive as a native read-only Windows drive (`M:\`) with **zero administrator rights and zero third-party drivers (no Dokany / WinFsp needed)** — powered directly by Windows 10/11's built-in Cloud Files Filter (`cldapi.dll` / `cldflt.sys`).
>
> Files are decrypted on demand strictly in RAM as external apps read them, using **zero extraction disk space**, and unmounted cleanly on exit.

<div align="center">
  <img src="assets/demo/demo-mount.gif" alt="Windows native zero-driver virtual drive mount M:\" width="880" />
</div>

---

## Comparison

| Feature | **Mizar** | 7-Zip | Bandizip |
| :--- | :---: | :---: | :---: |
| Open-source & 100% ad-free | **LGPL-3.0** | Open-source | Free edition has ads |
| Legacy `.zip / .7z / .tar.gz` context-menu pack & extract | **Built-in** | Yes | Yes |
| Zero-extract full-text & regex search (**Text + Word/Excel/PPT/PDF**) | **Millisecond index** | No | No |
| Cross-archive parallel global search across folders | **Built-in** | No | No |
| **Cloud / NAS / HTTP Range** direct read without full download | **Saves 99%+ traffic** | No | No |
| **Multi-Key Per-Scope encryption** + 0.1s key add/revoke/rotate | **Built-in** | No | No |
| **Zero-driver read-only virtual drive mount (`M:\`)** | **Zero-admin `cldapi`** | No | No |
| Smart split volumes with zero-merge direct read & per-part icons | **`.part001.mzx` direct** | Sequential read | Sequential read |
| Append-only snapshots, reversible remove, cross-version diff & compact | **Immutable snapshots** | Full repack | Full repack |
| Windows Explorer `Alt+P` Preview Pane with search & unlock | **Zero-admin COM DLL** | No | No |
| Desktop UI | **Win11 Fluent 2 (Tauri 2)** | Classic Win32 | Win32 |

---

## Highlights

### Three Dedicated Extensions over One Open Format (`MZAR v1.1`)
| Extension | Tier | Engine | Best For |
| :---: | :--- | :--- | :--- |
| **`.mzf`** | **Fast** | Multi-core LZ4 + automatic incompressible-media bypass | Rapid backups, large media & scratch bundles |
| **`.mzb`** | **Balanced (Default)** | Zstd + file-type clustering + FastCDC cross-file deduplication | Everyday archives, source repos, documents & logs |
| **`.mzx`** | **Extreme** | 16 MiB solid LZMA2 + auto PE/x86 BCJ pre-filter + deduplication | Maximum compression ratio (matching/beating 7z) with direct file access |

### Zero-Extract Search, Viewing & Smart Split Volumes
- **Single & Cross-Archive Parallel Search**: partitioned UTF-8 trigram + CJK bigram inverted index spanning plain text, source code, and **`.docx` / `.xlsx` / `.pptx` / `.pdf`** documents; scan entire folders of archives in parallel across all CPU cores.
- **Zero-Disk In-RAM Preview**: inspect encrypted text and images strictly in memory, or double-click Office/PDF files to open with native desktop apps via an auto-cleaned ephemeral sandbox.
- **Smart Split Volumes & Zero-Merge Direct Read**: preset volume sizes (`50M` email, `190M` chat, `1.9G` GitHub Release, `3.9G` FAT32, or custom) named **`*.part001.mzx` .. `*.part00N.mzx`** so every part displays Mizar's tier icon and double-clicking any part opens the full archive directly without merging (also backward-compatible with `.001` naming).
- **Append-Only Snapshots & Atomic Compaction**: crash-safe EOF `append`, instant reversible `remove`, cross-version `diff` / time-travel, and space-reclaiming `compact`.
- **Zero-Temp Legacy Archive Interop**: browse, extract, pack, and stream-convert `.zip`, `.7z`, `.tar`, `.tar.gz`, and `.tgz` without temporary directories.

### Five Security Defenses & Modern Cryptography
- **Tri-Mode Authenticated Encryption**: `FullStealth` (encrypts payloads, filenames, sizes, chunk table & search index; Shannon entropy `7.999999 / 8.0`), `ContentOnly` (browsable list with AEAD-encrypted payloads & index), and `MultiScope` (cryptographically isolated compartments per key).
- **Primitives**: **Argon2id** (`Standard` 64 MiB / `High` 256 MiB) + **XChaCha20-Poly1305 AEAD** (fresh 192-bit nonces + header/slot-bound AAD) + **keyed BLAKE3 MAC** + automatic `Zeroize` key scrubbing.
- **Runtime Guards**: Zip-Slip / NTFS symlink & junction escape blocking, streaming Zip-Bomb breakers, 128 MiB LZMA2 decoder cap, and 256 MiB windowed parallel extraction. See [SECURITY.md](SECURITY.md).

### Windows Explorer Integration
- **Zero-Admin HKCU Registration**: per-tier colored file icons (`.mzf` / `.mzb` / `.mzx`), cascading right-click menus for both Mizar and legacy `.zip / .7z / .tar.gz` pack/extract/convert, and drag-folder-onto-desktop-icon auto-pack.
- **Explorer Preview Pane (`Alt+P`)**: offline minimal `mizar_preview.dll` running strictly read-only inside `prevhost.exe`, supporting file browsing, Master/scoped key unlock, and full-text/regex search directly inside File Explorer with zero-downtime shadow-copy hot-swapping.

---

## Download & Install

Grab the latest release from **[GitHub Releases](https://github.com/LukeNcCode/Mizar/releases/latest)**:
- **`Mizar-v*-windows-x86_64-setup.exe`** (Recommended): zero-admin installer with automatic Explorer Preview Pane, context menus, tier icons, and CLI `PATH`.
- **`Mizar-v*-windows-x86_64.zip`**: portable bundle (unzip and run `mizar-gui.exe`).
- **Linux / macOS**: standalone single-binary `mizar` CLI tarballs.

> **Windows SmartScreen Note**: As an independent open-source project without a commercial EV code-signing certificate yet, Windows SmartScreen may show an "Unknown publisher" notice on first launch — click **More info → Run anyway**. Every release asset is reproducibly built from this public repository via [GitHub Actions](https://github.com/LukeNcCode/Mizar/actions) with `.sha256` checksums attached.

---

## CLI Quick Start

<details>
<summary>Expand CLI examples (pack / MultiScope / 0.1s KeyRing / cross-archive search / HTTP Range / mount / split)</summary>

```bash
# Pack with Fast (.mzf), Balanced (.mzb, default), or Extreme (.mzx)
mizar pack ./docs ./src -o backup
mizar pack ./game -t extreme -o game_pack

# Full-stealth encrypted pack with 256 MiB Argon2id KDF
mizar pack ./secrets -o vault --encrypt --kdf-high

# Multi-key per-scope encrypted pack (1 Master key + scoped department keys)
mizar pack ./company_project -o delivery --encrypt \
  --scope-key "Finance::finance,public" \
  --scope-key "Engineering::src,public"

# 0.1s password rotation & MultiScope KeyRing hot-management
mizar passwd vault.mzb
mizar keys list delivery.mzb
mizar keys add delivery.mzb --label "Audit" --scopes "finance,public"
mizar keys reset delivery.mzb --slot 1
mizar keys revoke delivery.mzb --slot 2

# Zero-extract single-archive or cross-archive parallel folder search
mizar search backup.mzb "needle"
mizar search ./all_backups --regex -i "ERR_[0-9]{4}"

# Cloud / NAS / HTTP Range direct-read, search & selective extract
mizar ls https://nas.example.com/archive/2026_docs.mzb --http-user admin
mizar search https://nas.example.com/archive/2026_docs.mzb "needle"
mizar extract https://nas.example.com/archive/2026_docs.mzb --select docs/report.docx -d ./out
mizar serve ./my_archives --port 8765

# Windows zero-driver read-only virtual drive mount (no admin required)
mizar mount backup.mzb --drive M

# Smart split volumes (.part001.mzb..N) with zero-merge direct read & merge
mizar pack ./big_data -o release --split 190M
mizar split backup.mzb --size 50M
mizar ls backup.part001.mzb
mizar merge backup.part001.mzb

# Append-only snapshots, diff, compaction & zero-temp legacy conversion
mizar append backup.mzb ./new_file.md
mizar remove backup.mzb old_logs/
mizar history backup.mzb
mizar diff backup.mzb --from 1 --to 3
mizar compact backup.mzb
mizar convert legacy.zip -o upgraded -t balanced

# Windows Explorer Preview Pane & context menu integration (no admin required)
mizar preview register
```

</details>

---

## Building from Source

Requires Rust `1.80+`:

```bash
# Build workspace release binaries + isolated offline mizar_preview.dll on Windows
cargo build --release --workspace
cargo build --release -p mizar-preview

# Run full test suite (unit, E2E security, HTTP Range, virtual mount & defensive cryptanalysis)
cargo test --workspace
```

---

## License

Licensed under the [GNU Lesser General Public License v3.0 or later (LGPL-3.0-or-later)](LICENSE) (accompanied by [GPL-3.0](COPYING)). Modifications to Mizar's source code must remain open-source under LGPL-3.0, while third-party software may dynamically integrate Mizar to grow the `.mzf / .mzb / .mzx` ecosystem.
