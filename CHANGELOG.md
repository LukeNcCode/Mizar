# Changelog

All notable changes to **Mizar** will be documented in this file.

## [0.2.2] - 2026-12-14

### Added
- **Security & Invalid-Archive Alert Modal (`mizar-gui`)**:
  - Added a dedicated high-visibility alert dialog for zip bombs (`ZIP_BOMB`), malformed or mislabeled archives (`INVALID_ARCHIVE`), path/executable blocks (`SECURITY_BLOCK`), and integrity verification failures (`INTEGRITY_FAILED`) across all 4 built-in locales in both Light and Dark themes.
- **Bilingual Documentation Site & In-App Docs Links (`docs/`, `.github/workflows/docs.yml`, `mizar-gui`)**:
  - Built a bilingual (Simplified Chinese & English) VitePress wiki deployed via GitHub Pages covering Getting Started, Remote Archives & Auth (`Basic / WebDAV` and `Bearer Token`), Search/Mount/Volumes, Encryption/Security, and CLI Reference.
  - Added a toolbar documentation icon button (auto-selecting Chinese or English docs based on active UI language) and a direct help icon in the Open Remote Archive modal opening the authentication section in the default browser via `open_docs_url`.

### Changed
- **Refreshed App & File Association Icons (`assets/`)**:
  - Replaced the application icon (`mizar.ico`, `mizar-icon.png`, `mizar-icon-128.png`) and `.mzf / .mzb / .mzx` file-type icons (`mizar-mzf.ico`, `mizar-mzb.ico`, `mizar-mzx.ico`) with the light flat geometric Mizar mark, optically tuned across `16`–`256` px frames.
- **Context-Menu Auto-Close**:
  - Explorer right-click quick actions (extract, pack, convert, and context-menu pack dialog) now close the window automatically upon completion; tasks started from inside the main window remain open. Security alerts keep the window open with **Close Window** and **Enter App** actions.
- **Clearer Chinese Terminology**:
  - Updated Chinese UI, dialog, error, and Explorer integration labels from 「归档 / 封存」 to 「压缩包 / 壓縮包」.

### Fixed & Hardened
- **Zip-Bomb & Format Diagnostics (`mizar-core::legacy`)**:
  - Added `MizarError::InvalidArchive` and file header magic-byte sniffing (empty, ZIP, GZIP, 7z, RAR, BZip2, XZ, Zstd, MZAR, HTML/XML) so truncated or mislabeled files (such as missing ZIP EOCD) report the actual format mismatch instead of a misleading `invalid input path` error.
  - Tightened per-stream extraction ceilings (`effective_legacy_max_bytes`) across ZIP, 7z, TAR, and TAR.GZ with automatic partial-file cleanup on abort, and added detection for non-recursive overlapping-entry ZIP bombs.

## [0.2.1] - 2026-12-14

### Added
- **3-Column Inspector Desktop UI (`mizar-gui`)**:
  - Rebuilt the Tauri 2 desktop interface around a single-row 48px toolbar (no wrapping down to `820×520` and no duplicate icon/title below the native title bar), an inline search bar with nested `Content / .* / Aa` toggles, a 4-column file list, and a right-hand Inspector showing selected-item actions, compression ratio overview, and a 2×2 tool grid.
  - Updated Light and Dark color palettes, replaced raw emojis in scope chips with vector SVG icons, and cleaned up the Welcome screen and Recent Archives list.
- **4-Language Localization & External Locale Files (`i18n.js`, `docs/LOCALIZATION.md`)**:
  - Added built-in translations for English (`en`), Simplified Chinese (`zh-CN`), Traditional Chinese (`zh-TW`), and Japanese (`ja`), external JSON locale loading, and Rust unit tests enforcing exact key and `{placeholder}` parity across all built-in locales.
- **7-Zip Native ASM/C Microkernel & Fast `.7z` Writer (`mizar-chunk::sevenz_kernel`, `mizar-core::sevenz_writer`)**:
  - Vendored the public-domain 7-Zip LZMA/LZMA2 C microkernel with x86-64 MASM assembly (`LzFindOpt.asm` / `LzmaDecOpt.asm`) on Windows and C fallback on Linux/macOS, speeding up `.mzx` compression and `.7z` writing while staying 100% compatible with `liblzma`.
- **Streaming Low-Memory Compression & Windowed Extraction (`mizar-core`, `mizar-index`)**:
  - Replaced full-file RAM buffering with bounded-memory disk-to-disk streaming for `.mzf / .mzb / .mzx` packing, incremental append, `.7z` writing, and 256 MiB+ windowed extraction, covered by the new `size_and_conversion_matrix` integration tests.

### Fixed & Hardened
- Added strict upper bounds to `mizar-index` Roaring bitmap deserialization and `mizar-chunk` Zstd decompression to block crafted OOM and zip-bomb inputs.
- Removed caller-supplied path arguments from `open_drive_in_explorer` IPC and added a native-open allowlist blocking executables, scripts, and macro-enabled Office documents.
- Hardened Windows virtual drive mount/unmount lifecycle, KeyRing rekey error handling, and Explorer Preview Pane stream-reader bounds.
- Fixed the Inspector shell-integration toggle button (`#insp-shell`) not refreshing its displayed status immediately after toggling.
- Unified branding across UI, installer, and documentation as **Mizar**.

## [0.2.0] - 2026-12-13

### Added
- **Windows Native Zero-Driver Read-Only Virtual Drive Mount (`mizar-core::mount`, `mizar mount`, GUI 「挂载盘」)**:
  - Mount any local, split-volume, encrypted, MultiScope, or HTTP Range remote Mizar archive as a native Windows read-only drive letter (e.g. `M:\`) with **zero administrator privileges and zero third-party kernel drivers** (powered by Windows 10/11 built-in Cloud Files Filter `cldapi.dll` / `cldflt.sys` + `DefineDosDeviceW`).
  - On-demand chunk decryption directly from RAM when apps open/read files (zero full-archive extraction to disk), strict read-only enforcement, automatic unmount on archive switch or exit, and stale mount cleanup on startup.
- **0.1s Instant Password Rotation & MultiScope KeyRing Hot-Management (`mizar-core::rekey`, `mizar passwd`, `mizar keys`)**:
  - Change passwords, add compartment-aligned scoped keys, revoke keys (with physical tail zero-wipe before truncation), or admin-reset forgotten scoped key passwords in **~0.1s with zero data chunk rewrites** (rewriting only the ~4 KiB tail `KeyRing` + `SnapshotFooter`).
  - Backward-compatible `KeyGrant.slot_directory` stored strictly inside the Master slot's AEAD ciphertext (zero metadata exposure to scoped keys or outsiders).
  - Zero-recompression AEAD stream rekeying for single-key encrypted archives (`FullStealth` / `ContentOnly`) with fresh random salt & keys.
- **Cross-Archive Parallel Global Search (`mizar-core::multi_search`, `mizar search <DIR> <QUERY>`, GUI 「跨包秒搜」)**:
  - Search plain text, source code, and Office/PDF documents across entire folders of `.mzf / .mzb / .mzx` (and `.001` split volumes) in parallel via Rayon, gracefully skipping locked encrypted archives when passwords are not supplied.
- **Smart Split Volumes & Zero-Merge Direct Read (`mizar-core::volumes`, `mizar pack --split`, `mizar split`, `mizar merge`)**:
  - Split any Mizar archive into `.part001.<ext>..N` volumes (`50M` email, `190M` chat, `1.9G` GitHub Release, `3.9G` FAT32, or custom) keeping `.mzf / .mzb / .mzx` at the end so every single volume displays Mizar's native tier icon and opens directly in Mizar without colliding with `.001` associations (also backward-compatible with legacy `.001` naming).
  - **Zero-Merge Direct Read**: double-click or open any part directly in CLI or GUI to browse, full-text search, extract, verify, or mount as a virtual drive without merging parts first.
- **Cloud / NAS / HTTP Range Zero-Full-Download Direct Read & Auto System Proxy (`mizar-core::remote`)**:
  - Open remote `.mzf / .mzb / .mzx` archives directly via `http://` / `https://` URLs (NAS, WebDAV, Alist, OSS/COS/R2/S3 presigned links, GitHub Releases) using HTTP `Range` requests without downloading the full archive.
  - Automatic Windows System Proxy detection (`HKCU\...\Internet Settings` `ProxyEnable` / `ProxyServer` / `ProxyOverride`) with automatic bypass for `localhost` / LAN addresses.
  - 2-round-trip open (96-byte header probe + tail metadata prefetch), bounded 32 MiB in-RAM LRU range cache, ETag consistency verification, automatic cross-origin credential stripping on redirects, and native OS TLS (Windows SChannel / macOS Security / OpenSSL).
  - Seamlessly composes with **Multi-Key Per-Scope Encryption**, **Office/PDF indexed search**, **in-RAM image preview**, and **selective single-file extraction** (`--select`) while displaying live bandwidth-saved statistics.
  - Built-in local Range sharing & zero-NAS test server: `mizar serve <path> [--port 8765] [--auth user:pass] [--throttle-kbps N]` (loopback-only by default, `.mzf/.mzb/.mzx` allowlist, real-time byte-range traffic log).
  - Desktop GUI **「打开网络归档」** modal (Basic Auth / WebDAV / Bearer Token / Proxy) with live top savings banner and remote Multi-Key switching.
- **Multi-Key Per-Scope Encryption (`MZAR v1.1`, `EncryptionMode::MultiScope`)**:
  - One archive, multiple independent passwords (1 Master Admin key + up to 63 scoped keys): different passwords decrypt different directories with **true cryptographic isolation**.
  - Compartment-Based Key Wrapping: files are partitioned by authorized key bitmask so shared folders are stored once (zero bloat) while distinct permission domains never share solid blocks, dedup tables, or search indexes.
  - Zero metadata leakage: role labels, scope lists, and compartment keys are AEAD-sealed inside `KeyRing` slots (`SlotWrapKey` via single Argon2id derivation + XChaCha20-Poly1305 with header-bound AAD). Unauthorized files, filenames, and other roles are cryptographically invisible.
  - Full support across Core, CLI (`mizar pack --scope-key "Label:Pass:dir1,dir2"`), Windows Explorer Preview Pane, and Desktop GUI (interactive scope-chip picker + one-click **切换钥匙**).
- **Zero-Extract Rich Document Search (Word / Excel / PowerPoint / PDF)**:
  - Automatically indexes and searches `.docx`, `.xlsx`, `.pptx`, and `.pdf` contents alongside plain text & source code in milliseconds without extracting to disk.
  - Memory-safe pure-Rust parsers (`doc_extract`) with strict decompression and text-size ceilings against XML/PDF bombs.
- **Zero-Disk In-RAM Image Viewer & Native App Double-Click Preview**:
  - Instant zero-disk in-memory image preview inside Mizar GUI (PNG/JPEG/WebP/GIF/BMP/ICO, zoom & arrow-key navigation).
  - Double-click Word, Excel, PowerPoint, PDF, or images inside Mizar GUI to open them with your native desktop apps via an auto-cleaned ephemeral sandbox (zero leftover files on exit or next launch).
- **Windows 11 Fluent 2 Desktop GUI (Tauri 2) & Enhanced Explorer Context Menu**:
  - Upgraded `mizar-gui` to **Tauri 2** with a zero-Node static frontend matching native Windows 11 File Explorer aesthetics (borderless command bar, collapsible multi-level directory tree with Expand/Collapse All, breadcrumb + CJK-IME-safe search bar, multi-tone document/folder icons, Light/Dark DWM titlebar sync, drag-folder-onto-icon auto-pack, and right-click context menu).
  - Extended Windows Explorer cascading context menus to support **one-click extract for legacy `.zip / .7z / .tar / .gz / .tgz`** and **right-click compress any file/folder into `.zip / .7z / .tar.gz`** alongside `.mzf / .mzb / .mzx`.

### Fixed & Hardened
- Windows Explorer Preview Pane (`mizar_preview.dll`) runs strictly zero-disk read-only inside `prevhost.exe` (Low Integrity Level), eliminating Windows Low-IL Word permission popups while keeping instant browsing, password unlock, multi-key status display, and Office/PDF/text search intact.
- Fixed COM STA initialization (`CoInitializeEx`) for worker-thread `ShellExecuteW` activation of native Windows apps.
- Fixed dead-PID ephemeral sandbox cleanup on startup for non-admin Windows users.
- Preserved all 4 embedded PE icons (`mizar-gui.exe` + `.mzf/.mzb/.mzx`) through `tauri-build` custom resource scripts.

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
