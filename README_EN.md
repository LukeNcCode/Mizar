# Mizar

[![Release](https://img.shields.io/github/v/release/LukeNcCode/Mizar)](https://github.com/LukeNcCode/Mizar/releases/latest)
[![Docs](https://img.shields.io/badge/Docs-GitHub%20Pages-0f4c81.svg)](https://lukenccode.github.io/Mizar/en/)
[![License: LGPL-3.0](https://img.shields.io/badge/License-LGPL--3.0-blue.svg)](LICENSE)
[![Format](https://img.shields.io/badge/Format-MZAR%20v1.1-lightgrey.svg)](docs/SPEC.md)

[简体中文](README.md) | English | [Documentation](https://lukenccode.github.io/Mizar/en/)

Mizar is an archive and compression tool written in Rust, providing a cross-platform desktop UI and CLI for Windows, macOS, and Linux, plus native Explorer Preview Pane, customizable context menus, and read-only virtual drive mounting on Windows. Alongside standard `.zip`, `.7z`, `.rar` (read/extract), `.tar`, `.tar.gz`, `.tar.xz`, `.tar.zst`, and common container formats (`.apk` / `.jar` / `.epub`, etc.), it implements an open archive format (`MZAR v1.1`, extensions `.mzf` / `.mzb` / `.mzx`) supporting zero-extract full-text search, HTTP `Range` remote access, per-directory multi-key encryption, and append-only snapshots.

![Mizar desktop interface](assets/demo/home-light.png)

## Archive Format (MZAR v1.1)

Archives are identified by header magic bytes; extensions select the compression profile (details in [docs/SPEC.md](docs/SPEC.md)):

| Extension | Tier | Compression | Notes |
| :--- | :--- | :--- | :--- |
| `.mzf` | Fast | Multi-core LZ4, skips incompressible media | Favors write throughput and media-heavy folders |
| `.mzb` | Balanced (default) | Zstd + file-type clustering + FastCDC deduplication | General documents, source trees, routine backups |
| `.mzx` | Extreme | 16 MiB solid LZMA2 (vendored 7-Zip ASM/C kernel) + PE/x86 BCJ + dedup | Favors size while keeping random per-file reads |

## Overview

- **Zero-extract search**: Built-in partitioned UTF-8 trigram and CJK bigram inverted index covering plain text, source code, and `.docx` / `.xlsx` / `.pptx` / `.pdf`, with regex filtering and parallel search across directories of archives.
- **HTTP Range remote access**: Open remote archives over WebDAV, OpenList/AList, S3/OSS/R2 presigned URLs, or GitHub Releases without downloading the full file. Reads Windows system proxy settings automatically and bypasses the proxy for LAN and `localhost`.
- **Encryption & multi-key access**: Supports `FullStealth` (encrypted payloads, filenames, and index), `ContentOnly` (browsable filenames with encrypted payloads and index), and `MultiScope` (1 master key + up to 63 scoped keys isolating directories while storing shared folders once). Uses Argon2id, XChaCha20-Poly1305, keyed BLAKE3 MAC, and `Zeroize`. Password rotation and key add/reset/revoke rewrite only the ~4 KiB tail `KeyRing` without recompressing data chunks. See [SECURITY.md](SECURITY.md).
- **Windows read-only virtual drive**: Uses Windows 10/11's native Cloud Files API (`cldapi.dll`) with no administrator rights or third-party kernel drivers (no Dokany/WinFsp). Mounts local, split, encrypted, or remote archives as a read-only drive letter, decrypting requested chunks in RAM and unmounting automatically on close.
- **Streaming I/O & split volumes**: Disk-to-disk bounded-memory streaming for packing, `.7z` writing, and 256 MiB windowed extraction. Split volumes default to `*.part001.<ext>` (with `.001` compatibility) and can be browsed, searched, extracted, or mounted directly without merging.
- **Append-only snapshots**: Append new files at EOF (`append`), remove entries reversibly (`remove`), inspect revisions (`history` / `diff`), and reclaim deleted space (`compact`).
- **Encrypted legacy formats, Smart Extract & Explorer integration**: Browse, extract, and stream-convert `.zip`, `.7z`, `.rar`, `.tar`, `.tar.gz`, `.tar.xz`, `.tar.zst`, and `.apk` / `.jar` / `.epub` containers; pack encrypted `.zip` (Windows-Explorer-compatible ZipCrypto or WinZip AES-256) and encrypted `.7z` (streaming AES-256-SHA256 with mandatory encrypted headers); includes **Smart Extract**, direct drag-out extraction, and a Windows DPAPI local password vault. On Windows, per-user (`HKCU`) registration adds **customizable context menus** with a compact progress window, file icons, and a 6-column metadata Explorer Preview Pane (`Alt+P`, `mizar_preview.dll`) without admin privileges.
- **AI & Agent integration (CLI & built-in MCP)**: `ls`, `info`, `cat`, `search`, `history`, `diff`, `verify`, and `extract` support `--json`, pagination, bounded `--lines`/`--max-bytes` slicing (including in-RAM `.docx / .xlsx / .pptx / .pdf` text extraction), and `MIZAR_PASSWORD`; includes a built-in stateful stdio MCP server (**`mizar mcp`**) with warm Argon2id & HTTP Range caching, read-only default sandboxing, MultiScope least-privilege keys, and a ready-to-use [`skills/mizar-archive/SKILL.md`](skills/mizar-archive/SKILL.md).
- **Rich metadata, Settings & localization**: Customizable sortable file-table columns (Original Size, Packed Size, Modified Date, CRC / BLAKE3, Comment, Extra Info); unified **Settings** (`Ctrl+,`) for System / Light / Dark theme, built-in English / Simplified Chinese / Traditional Chinese / Japanese plus external JSON locales ([docs/LOCALIZATION.md](docs/LOCALIZATION.md)), password vault, and right-click menu customization.

## Demos

### HTTP Range remote read

Opening a remote `74.91 MiB` encrypted `.mzx` over OpenList uses `256 KiB` across 2 Range requests to load the file tree, followed by in-archive text search and single-file extraction:

![HTTP Range remote read](assets/demo/demo-http.gif)

### Per-directory multi-key encryption (`MultiScope`)

Each scoped password decrypts only its authorized folders while unauthorized entries remain ciphertext; adding, resetting, or revoking keys updates only the tail `KeyRing`:

![Per-directory multi-key encryption](assets/demo/demo-multikey.gif)

### Windows read-only virtual drive mount

Mounting an archive as a read-only drive (`M:\`) decrypts accessed blocks in RAM on demand without extracting the archive to disk:

![Windows read-only virtual drive mount](assets/demo/demo-mount.gif)

## Installation

Download release builds from [GitHub Releases](https://github.com/LukeNcCode/Mizar/releases/latest):

- `Mizar-v*-windows-x86_64-setup.exe`: Per-user Windows installer with optional Explorer context menu, Preview Pane, file icons, and CLI `PATH`.
- `Mizar-v*-windows-x86_64.zip`: Portable Windows archive. Run `mizar-gui.exe` and enable or customize Explorer integration anytime under **Settings → Shell & Menu**.
- `Mizar-v*-macos-universal.dmg`: macOS desktop app (Universal binary for Apple Silicon & Intel).
- `Mizar-v*-linux-x86_64.deb` / `Mizar-v*-linux-x86_64.AppImage`: Linux x86_64 desktop app (Debian/Ubuntu package and portable AppImage).
- `mizar-v*-linux-x86_64.tar.gz`: Statically linked Linux x86_64 CLI binary (`musl` + `rustls`, no system glibc or OpenSSL dependency).
- `mizar-v*-macos-aarch64.tar.gz`: Standalone macOS Apple Silicon CLI binary.

Release binaries are currently unsigned, so Windows SmartScreen or macOS Gatekeeper may warn on first launch. Verify downloads against the published `.sha256` files or build from source.

**macOS first launch ("Apple could not verify Mizar...")**: after dragging `Mizar.app` into **Applications**, allow it once via either method:
1. Click **Done** on the alert, then open **System Settings → Privacy & Security**, scroll down, and click **Open Anyway**;
2. Or run `xattr -dr com.apple.quarantine /Applications/Mizar.app` in Terminal.

## CLI Usage

<details>
<summary>Common commands</summary>

```bash
# Pack (defaults to Balanced .mzb with full-text index)
mizar pack ./docs ./src -o backup
mizar pack ./media -t fast -o media_fast
mizar pack ./archive -t extreme -o archive_ext

# Encrypt (--kdf-high uses 256 MiB Argon2id)
mizar pack ./secrets -o vault --encrypt --kdf-high

# Per-directory multi-key encryption
mizar pack ./project -o delivery --encrypt \
  --scope-key "Finance::finance,public" \
  --scope-key "Engineering::src,public"

# Password rotation and KeyRing management
mizar passwd vault.mzb
mizar keys list delivery.mzb
mizar keys add delivery.mzb --label "Audit" --scopes "finance,public"
mizar keys reset delivery.mzb --slot 1
mizar keys revoke delivery.mzb --slot 2

# Single-archive and cross-archive search
mizar search backup.mzb "needle"
mizar search ./all_backups --regex -i "ERR_[0-9]{4}"

# HTTP Range remote access and local Range server
mizar ls https://nas.example.com/archive/docs.mzb --http-user admin
mizar search https://nas.example.com/archive/docs.mzb "needle"
mizar extract https://nas.example.com/archive/docs.mzb --select docs/report.docx -d ./out
mizar serve ./my_archives --port 8765

# Windows read-only virtual drive mount
mizar mount backup.mzb --drive M

# Split volumes (direct read without merging)
mizar pack ./big_data -o release --split 190M
mizar split backup.mzb --size 50M
mizar ls backup.part001.mzb
mizar merge backup.part001.mzb

# Snapshots, diff, compaction, and legacy format conversion
mizar append backup.mzb ./new_file.md
mizar remove backup.mzb old_logs/
mizar history backup.mzb
mizar diff backup.mzb --from 1 --to 3
mizar compact backup.mzb
mizar convert legacy.zip -o upgraded -t balanced

# Agent-friendly JSON output, bounded line reading, and built-in stdio MCP server
mizar ls backup.mzb --prefix docs/ --limit 50 --json
mizar cat backup.mzb docs/contract.pdf --lines 1:60 --json
mizar mcp --root ./archives

# Windows Preview Pane and context menu registration
mizar preview register
mizar preview status
mizar preview unregister
```

</details>

## Building from Source

Requires Rust `1.80+` (Windows supports MSVC and MinGW-w64):

```bash
cargo build --release --workspace
cargo build --release -p mizar-preview   # Windows only
cargo test --workspace
```

Workspace layout:

```text
crates/
├── mizar-format/   # MZAR v1.1 binary format, KeyRing, path validation
├── mizar-crypto/   # Argon2id, XChaCha20-Poly1305, compartment wrapping, BLAKE3, Zeroize
├── mizar-chunk/    # LZ4 / Zstd / LZMA2 (7-Zip ASM/C) + BCJ, media skip, FastCDC
├── mizar-index/    # UTF-8 trigram + CJK bigram inverted index and regex pruning
├── mizar-core/     # Streaming pack/extract, doc indexing, HTTP Range, rekey, split, virtual mount
├── mizar-cli/      # CLI binary (mizar) and local Range server (mizar serve)
├── mizar-gui/      # Tauri 2 desktop UI and locale assets
└── mizar-preview/  # Windows Explorer IPreviewHandler DLL
```

## Documentation & License

- Online documentation (English / 中文): [lukenccode.github.io/Mizar/en/](https://lukenccode.github.io/Mizar/en/)
- Contributing & platform maintainers (macOS / Linux): [CONTRIBUTING_EN.md](CONTRIBUTING_EN.md) ([中文](CONTRIBUTING.md))
- Format specification: [docs/SPEC.md](docs/SPEC.md)
- Security: [SECURITY.md](SECURITY.md)
- Localization: [docs/LOCALIZATION.md](docs/LOCALIZATION.md)
- Changelog: [CHANGELOG.md](CHANGELOG.md)

Licensed under [LGPL-3.0-or-later](LICENSE) (see also [COPYING](COPYING)).
