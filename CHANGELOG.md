# Changelog

All notable changes to **Mizar (开阳星)** will be documented in this file.

## [0.1.0] - 2026-12-13

### Added
- **Unified Open Archive Format (`MZAR v1.0`)** with three distinct extensions and compression profiles:
  - `.mzf` (Fast): multi-core LZ4 + smart incompressible-media skip.
  - `.mzb` (Balanced): Zstd + file-type clustering + FastCDC cross-file deduplication.
  - `.mzx` (Extreme): solid LZMA2 (16 MiB blocks) + automatic PE/x86 BCJ pre-filtering + deduplication.
- **Default-On Zero-Extract Full-Text & Regex Search**: partitioned UTF-8 trigram & CJK bigram/unigram inverted index (`mizar-index`) for millisecond in-RAM search without extracting files to disk.
- **Dual-Mode Authenticated Encryption & Five Security Defenses**:
  - `FullStealth` (encrypts contents, filenames, chunk table, and search index) and `ContentOnly` (browsable filenames with encrypted contents & encrypted search index).
  - Argon2id (`Standard` 64 MiB / `High` 256 MiB) + XChaCha20-Poly1305 AEAD + keyed BLAKE3 header & snapshot root MACs + automatic `Zeroize` key wiping.
  - Zip-Slip / NTFS junction protection, streaming Zip-Bomb guards, 128 MiB LZMA2 decoder cap, 256 MiB windowed parallel extraction, and atomic `MoveFileExW` file replacement.
- **Append-Only Incremental Snapshots, Removal & Space Reclamation**:
  - `append` new/modified files at EOF with zero re-compression of unchanged files.
  - `remove` files/folders as reversible instant snapshots (`v(N+1)`).
  - `history` & `diff` across any two historical snapshots, plus time-travel read/extract.
  - `compact` to atomically reclaim disk space (raw-copying 100%-live chunks and repacking partially-dead solid blocks).
- **Zero-Temp Legacy Archive Interop**: browse, preview, extract, and stream-convert `.zip`, `.7z`, `.tar`, `.tar.gz` / `.tgz` directly into `.mzf / .mzb / .mzx` without temporary files.
- **Minimalist Bandizip-Style Desktop GUI (`mizar-gui`)**: GPU-accelerated egui interface with drag-and-drop, inline content/regex search, real-time progress cards, password unlock, snapshot history & diff viewer, and Dark/Light themes.
- **Windows Explorer Integration (`mizar_preview.dll`)**: native right-hand Preview Pane (`Alt+P`) with zero-extract full-text search, password unlock, Dark Mode support, content-hashed shadow-copy hot-swap registration (zero admin rights), cascading right-click context menus, and embedded per-tier file icons (`.mzf` / `.mzb` / `.mzx`).
