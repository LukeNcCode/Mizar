# Changelog

All notable changes to **Mizar** will be documented in this file.

## [0.2.4] - 2026-12-26

### Added
- **Unified Settings Center & Customizable Windows Context Menu (`mizar-gui`, `mizar-preview`)**:
  - Replaced the standalone toolbar language toggle with a unified **Settings** panel (`Ctrl+,` / `Cmd+,`) organizing **General** (Light / Dark / Follow System theme with live OS tracking, built-in 4 languages + external JSON locales, Smart Extract toggle), **System Integration** (per-item Windows Explorer context menu checkboxes, hide-compress-on-archive toggle, Preview Pane toggle), and **Saved Passwords**.
- **Smart Extract Across GUI, Context Menu, CLI & MCP (`mizar-core`, `mizar-gui`, `mizar-cli`, `mizar-preview`)**:
  - Archives with 1 top-level file or folder extract directly into the target directory; archives with 2+ top-level items automatically extract into an archive-named subfolder (`Extract Smart`, CLI `mizar extract --smart`, MCP `archive_extract { smart: true }`).
- **Password-Protected `.zip` & `.7z` Packing + Local Encrypted Password Memory (`mizar-core`, `mizar-gui`)**:
  - Enabled password-protected `.zip` (streaming PKWARE ZipCrypto with CSPRNG 11-byte headers for Windows Explorer compatibility + WinZip AES-256) and `.7z` (streaming AES-256-SHA256 with mandatory header/filename encryption) creation in both **New Archive** and **Compress to...** modals.
  - Added Windows DPAPI-protected local password vault (`passwords.dat`) with exact-path-first auto-unlock probing and full management (add, reveal, delete, clear) inside Settings.
- **Extended Container Format Support & Rich 6-Column Metadata (`mizar-core`, `mizar-gui`, `mizar-preview`)**:
  - Added preview, extraction, and conversion support for `.tar.xz`, `.tar.zst`, `.apk`, `.apks`, `.aab`, `.jar`, `.war`, `.ear`, `.ipa`, `.epub`, `.cbz`, `.cbr`, `.xpi`, `.crx`, `.whl`, `.nupkg`, and `.vsix` (plus file-signature magic sniffing).
  - Added customizable/sortable file-list columns and right-hand Inspector rows for **Raw Size**, **Packed Size**, **Modified Date**, **CRC-32 / BLAKE3 Checksum** (with one-click copy), **Comment**, and **Extra Info**, along with 6-column metadata inside the Windows Explorer Preview Pane (`Alt+P`).
- **AI / Agent-Native CLI & Built-in MCP Server (`mizar-cli`, `skills/mizar-archive/SKILL.md`)**:
  - Added `--json`, `--prefix` / `--offset` / `--limit`, `--lines` / `--max-bytes`, in-RAM `.docx/.xlsx/.pptx/.pdf` text slicing, `MIZAR_PASSWORD` / `MIZAR_INPUT_PASSWORD` / `MIZAR_OUTPUT_PASSWORD` env support, legacy `.zip/.7z/.tar/.tar.gz` packing in `mizar pack`, and bidirectional `mizar convert --preserve-password`.
  - Added built-in stdio MCP server (`mizar mcp`) with bounded LRU session caching (single Argon2id derivation + HTTP Range block cache reuse), default read-only sandboxing (`--root` / `--archive`), native MultiScope cryptographic least-privilege isolation, and opt-in jailed `--allow-extract` (`archive_extract`) and `--allow-write` (`archive_pack`, `archive_convert`).
- **Built-in One-Click Auto-Update & Mainland China Acceleration Mirrors (`mizar-core`, `mizar-gui`, `mizar-cli`, `installer/mizar.iss`)**:
  - Added direct single-step auto-update across any older version to the latest stable release, with dual-channel discovery (GitHub Releases API + mirrored `latest.json` manifest + `CHANGELOG.md`/`.sha256` fallback) and mandatory streaming SHA-256 verification before install.
  - Added **Updates & Mirrors** tab in Settings with 6 curated Mainland China / Hong Kong acceleration nodes (`GH-Proxy CDN`, `EdgeOne`, `Hong Kong`, `Main`, `Backup`, `GHProxy.net`), **Auto Fastest Node** with parallel latency benchmarking & automatic failover, **GitHub Direct**, and **Custom HTTPS Mirror** support (plus `mizar update --test-mirrors / --download` in CLI).
  - Enabled silent one-click upgrade + automatic relaunch on Windows Installer (`/AUTORELAUNCH=1`), Windows Portable ZIP, and Linux AppImage, plus verified `.dmg` auto-open on macOS.
- **Cross-Platform Desktop Parity for macOS & Linux (`mizar-gui`)**:
  - Implemented native drag-out extraction on **macOS** (AppKit `NSDraggingSession`) and **Linux** (GTK3 `text/uri-list`) alongside Windows OLE drag-out.
  - Implemented OS-encrypted local password vault on **macOS** (Login Keychain + ChaCha20-Poly1305) and **Linux** (Secret Service / `0o600` key + ChaCha20-Poly1305), plus native OS Dark Mode startup detection across all three platforms.
- **Seamless Unlock-and-Continue GUI Interaction (`mizar-gui`)**:
  - Triggering extract, single-file extract, double-click open, text/image preview, full-text search, verify, append, remove, compact, or virtual mount on a locked archive now prompts for the password **before** opening OS file/folder pickers, preserves navigation/selection state, and automatically resumes the original action once unlocked.
  - Added a top **Locked Archive** banner with one-click **Unlock Now** when browsing locked `.zip` / `.7z` / `.rar` or `ContentOnly` `.mzb` archives.

### Fixed & Hardened
- **Security & Protocol Hardening (`mizar-cli`, `mizar-core`, `mizar-gui`, `mizar-preview`)**:
  - Fixed MCP pinned-remote isolation (`--archive https://...` no longer enables arbitrary remote SSRF or unconstrained local paths, and scopes HTTP auth strictly to the pinned origin), enforced `--root` requirement for `archive_pack`, re-verified smart-extract paths against `--extract-root`, hardened path jails against dangling symlinks / Windows reparse points / ADS / reserved device names, and enforced strict JSON-RPC 2.0 & parameter type validation (`-32600` / `-32602`).
  - Hardened `mizar serve` against connection floods, unbounded headers, timing-leaky Basic Auth, HTTP pipelining corruption, and IPv6 bind failures.
  - Replaced `Box<PreviewHostData>` in `mizar-preview` with reference-counted `Rc<PreviewHostData>` + destroyed guards to eliminate COM STA re-entrancy UAF on `WM_NCDESTROY`, and released `Mutex` locks before out-of-process COM `query` / `AddRef` / `Release` calls.
  - Hardened streaming ZipCrypto writer with single-handle rewind + Pass-2 CRC/length verification against concurrent source modification, enabled `zeroize` on `aes` & `cbc` crates, added `Drop` zeroization to `Aes256CbcStreamWriter` and `ZipCryptoState`, and sanitized URL credentials/fragments/cloud tokens across CLI, MCP, remote transport errors, and GUI recent history.
  - Fixed GUI `mizar-os-theme-changed` live OS theme tracking, non-Windows `set_window_theme("system")` unpinning order, `PasswordVault` error propagation on write failure or corrupt lock, and UTF-16 surrogate-pair snippet highlighting.

## [0.2.3] - 2026-12-15

### Added
- **Pure-Rust RAR4 / RAR5 Read, Extract & Convert (`mizar-core::legacy`, `mizar-cli`, `mizar-gui`, `mizar-preview`)**:
  - Added read, in-RAM preview, selective/full extraction, and format conversion support for `.rar` archives (RAR4/RAR5, including encrypted archives) via `unrar-rs` with Zip-Slip, symlink/hardlink, and Zip-Bomb guards.
- **Universal Format Conversion with Password Preservation (`mizar-core`, `mizar-gui`, `mizar-preview`)**:
  - Added AES-256 encrypted `.zip` and `.7z` writing alongside WinZip AES / ZipCrypto decryption.
  - Added **Convert Format...** (`转换格式...`) to both the Explorer context menu and the main window (toolbar, tools menu, and legacy inspector), supporting all-to-all conversion across `.mzf / .mzb / .mzx / .zip / .7z / .tar.gz` (and reading from `.rar`).
  - Encrypted archives preserve their original password automatically across password-capable formats (`.mzf / .mzb / .mzx / .zip / .7z`) and warn before converting to plaintext `.tar.gz`.
- **Compact Context-Menu Mini-UI & Custom Target Dialogs (`mizar-gui`, `mizar-preview`)**:
  - Right-click quick actions now open in a compact progress dialog instead of launching the full main window.
  - Added **Extract to...** (`解压到...`, with subfolder toggle and overwrite option) and **Compress to...** (`压缩到...`, with custom filename and format selector) to the Windows Explorer context menu.
  - Added Windows Shell `AppliesTo` filtering so **Compress with Mizar** is hidden on existing archive files (`.mzf / .mzb / .mzx / .zip / .7z / .rar / .tar / .gz / .tgz`) while remaining available on normal files and folders.
- **Desktop GUI Usability (`mizar-gui`)**:
  - Added Windows OLE drag-out quick extraction from the file list directly onto Desktop or File Explorer.
  - Added sortable file-table columns (Name / Size / Type) and full keyboard navigation (`Shift` range select, `Ctrl`/`Cmd+A` select all, `Space`, `Up`/`Down`, `Enter`).
  - Added persistent window size, position, and maximized state across restarts (`window_state.json`).
- **macOS & Linux Desktop GUI + Static Linux CLI (`mizar-gui`, `mizar-core`, CI/Release)**:
  - Enabled Tauri 2 desktop bundles for macOS Universal (`.dmg`, arm64 + x86_64) and Linux x86_64 (`.deb` / `.AppImage`) with platform-adaptive UI, macOS `RunEvent::Opened` file-association handling, and native `Cmd` shortcuts.
  - Switched Linux CLI release builds to fully static `x86_64-unknown-linux-musl` using `rustls` (zero OpenSSL/glibc runtime dependencies), verified automatically in CI.
- **Bilingual Windows Installer & Unified File Icon (`installer/mizar.iss`, `mizar-preview`, `mizar-gui`)**:
  - Added Simplified Chinese (`ChineseSimplified.isl`) + English Inno Setup 6 installer support, localized task descriptions, and updated `ArchitecturesAllowed=x64compatible`.
  - Unified `.mzf / .mzb / .mzx` Explorer file association icons to reuse the main Mizar application icon directly (without text suffix badges).

### Fixed & Hardened
- **Atomic Extraction Rollback (`mizar-core`)**:
  - Added `ExtractRollbackGuard` across Mizar and legacy (ZIP / 7z / RAR / TAR / TAR.GZ) extractors so failed, wrong-password, or security-blocked extractions remove all newly created files and empty folders without touching pre-existing files.
- **Windows DWM Titlebar Sync & Linker Cleanup (`mizar-gui`)**:
  - Applied explicit Windows 11 DWM caption/text colors before and after window reveal so the titlebar never mismatches the app's Light/Dark theme on startup.
  - Eliminated the MinGW `.rsrc merge failure: multiple non-default manifests` linker warning in `crates/mizar-gui/build.rs`.
- **Full Backend & Preview Pane Localization (`mizar-gui`, `mizar-preview`)**:
  - Localized backend errors, dialogs, progress titles, and the Windows Explorer Preview Pane across all 4 built-in languages (`zh-CN`, `zh-TW`, `en`, `ja`), including POSIX locale detection on macOS/Linux.
- **Code Audit Fixes**:
  - Fixed wrong-password retry handling during format conversion (`WRONG_PASSWORD` error code alignment and distinct `.7z` missing-vs-wrong password classification).
  - Fixed >512 MiB disk-staged legacy conversion preserving single top-level directory names.
  - Restricted Unix temporary conversion/preview staging directories to mode `0o700` with random nonces, added path-safety validation to drag-out IPC paths, guarded empty encrypted `ContentOnly` conversions from losing encryption, and stored logical window dimensions for Retina/HiDPI displays.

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
- **In-Place Password Rotation & MultiScope KeyRing Management (`mizar-core::rekey`, `mizar passwd`, `mizar keys`)**:
  - Change passwords, add compartment-aligned scoped keys, revoke keys (with physical tail zero-wipe before truncation), or admin-reset forgotten scoped key passwords without rewriting data chunks (updating only the ~4 KiB tail `KeyRing` + `SnapshotFooter`).
  - Backward-compatible `KeyGrant.slot_directory` stored strictly inside the Master slot's AEAD ciphertext (zero metadata exposure to scoped keys or outsiders).
  - Zero-recompression AEAD stream rekeying for single-key encrypted archives (`FullStealth` / `ContentOnly`) with fresh random salt & keys.
- **Cross-Archive Parallel Search (`mizar-core::multi_search`, `mizar search <DIR> <QUERY>`, GUI 「多包搜索」)**:
  - Search plain text, source code, and Office/PDF documents across entire folders of `.mzf / .mzb / .mzx` (and `.001` split volumes) in parallel via Rayon, gracefully skipping locked encrypted archives when passwords are not supplied.
- **Smart Split Volumes & Zero-Merge Direct Read (`mizar-core::volumes`, `mizar pack --split`, `mizar split`, `mizar merge`)**:
  - Split any Mizar archive into `.part001.<ext>..N` volumes (`50M` email, `190M` chat, `1.9G` GitHub Release, `3.9G` FAT32, or custom) keeping `.mzf / .mzb / .mzx` at the end so every single volume displays Mizar's native tier icon and opens directly in Mizar without colliding with `.001` associations (also backward-compatible with legacy `.001` naming).
  - **Zero-Merge Direct Read**: double-click or open any part directly in CLI or GUI to browse, full-text search, extract, verify, or mount as a virtual drive without merging parts first.
- **Cloud / NAS / HTTP Range Zero-Full-Download Direct Read & Auto System Proxy (`mizar-core::remote`)**:
  - Open remote `.mzf / .mzb / .mzx` archives directly via `http://` / `https://` URLs (NAS, WebDAV, Alist, OSS/COS/R2/S3 presigned links, GitHub Releases) using HTTP `Range` requests without downloading the full archive.
  - Automatic Windows System Proxy detection (`HKCU\...\Internet Settings` `ProxyEnable` / `ProxyServer` / `ProxyOverride`) with automatic bypass for `localhost` / LAN addresses.
  - 2-round-trip open (96-byte header probe + tail metadata prefetch), bounded 32 MiB in-RAM LRU range cache, ETag consistency verification, automatic cross-origin credential stripping on redirects, and native OS TLS (Windows SChannel / macOS Security / OpenSSL).
  - Composes with **Multi-Key Per-Scope Encryption**, **Office/PDF indexed search**, **in-RAM image preview**, and **selective single-file extraction** (`--select`) while displaying live bandwidth-saved statistics.
  - Built-in local Range sharing & zero-NAS test server: `mizar serve <path> [--port 8765] [--auth user:pass] [--throttle-kbps N]` (loopback-only by default, `.mzf/.mzb/.mzx` allowlist, real-time byte-range traffic log).
  - Desktop GUI **「打开网络归档」** modal (Basic Auth / WebDAV / Bearer Token / Proxy) with live top savings banner and remote Multi-Key switching.
- **Multi-Key Per-Scope Encryption (`MZAR v1.1`, `EncryptionMode::MultiScope`)**:
  - One archive, multiple independent passwords (1 Master Admin key + up to 63 scoped keys): different passwords decrypt different directories with **true cryptographic isolation**.
  - Compartment-Based Key Wrapping: files are partitioned by authorized key bitmask so shared folders are stored once (zero bloat) while distinct permission domains never share solid blocks, dedup tables, or search indexes.
  - Zero metadata leakage: role labels, scope lists, and compartment keys are AEAD-sealed inside `KeyRing` slots (`SlotWrapKey` via single Argon2id derivation + XChaCha20-Poly1305 with header-bound AAD). Unauthorized files, filenames, and other roles are cryptographically invisible.
  - Full support across Core, CLI (`mizar pack --scope-key "Label:Pass:dir1,dir2"`), Windows Explorer Preview Pane, and Desktop GUI (interactive scope-chip picker + **切换钥匙**).
- **Zero-Extract Rich Document Search (Word / Excel / PowerPoint / PDF)**:
  - Automatically indexes and searches `.docx`, `.xlsx`, `.pptx`, and `.pdf` contents alongside plain text & source code in memory without extracting to disk.
  - Memory-safe pure-Rust parsers (`doc_extract`) with strict decompression and text-size ceilings against XML/PDF bombs.
- **Zero-Disk In-RAM Image Viewer & Native App Double-Click Preview**:
  - In-memory image preview inside Mizar GUI without writing temp files to disk (PNG/JPEG/WebP/GIF/BMP/ICO, zoom & arrow-key navigation).
  - Double-click Word, Excel, PowerPoint, PDF, or images inside Mizar GUI to open them with your native desktop apps via an auto-cleaned ephemeral sandbox (zero leftover files on exit or next launch).
- **Windows 11 Fluent 2 Desktop GUI (Tauri 2) & Enhanced Explorer Context Menu**:
  - Upgraded `mizar-gui` to **Tauri 2** with a zero-Node static frontend matching native Windows 11 File Explorer aesthetics (borderless command bar, collapsible multi-level directory tree with Expand/Collapse All, breadcrumb + CJK-IME-safe search bar, multi-tone document/folder icons, Light/Dark DWM titlebar sync, drag-folder-onto-icon auto-pack, and right-click context menu).
  - Extended Windows Explorer cascading context menus to support **direct extract for legacy `.zip / .7z / .tar / .gz / .tgz`** and **right-click compress any file/folder into `.zip / .7z / .tar.gz`** alongside `.mzf / .mzb / .mzx`.

### Fixed & Hardened
- Windows Explorer Preview Pane (`mizar_preview.dll`) runs strictly zero-disk read-only inside `prevhost.exe` (Low Integrity Level), eliminating Windows Low-IL Word permission popups while keeping browsing, password unlock, multi-key status display, and Office/PDF/text search intact.
- Fixed COM STA initialization (`CoInitializeEx`) for worker-thread `ShellExecuteW` activation of native Windows apps.
- Fixed dead-PID ephemeral sandbox cleanup on startup for non-admin Windows users.
- Preserved all 4 embedded PE icons (`mizar-gui.exe` + `.mzf/.mzb/.mzx`) through `tauri-build` custom resource scripts.

## [0.1.0] - 2026-12-13

### Added
- **Unified Open Archive Format (`MZAR v1.0`)** with three distinct extensions and compression profiles:
  - `.mzf` (Fast): multi-core LZ4 + smart incompressible-media skip.
  - `.mzb` (Balanced): Zstd + file-type clustering + FastCDC cross-file deduplication.
  - `.mzx` (Extreme): solid LZMA2 (16 MiB blocks) + automatic PE/x86 BCJ pre-filtering + deduplication.
- **Default-On Zero-Extract Full-Text & Regex Search**: partitioned UTF-8 trigram & CJK bigram/unigram inverted index (`mizar-index`) for in-RAM search without extracting files to disk.
- **Dual-Mode Authenticated Encryption & Five Security Defenses**:
  - `FullStealth` (encrypts contents, filenames, chunk table, and search index) and `ContentOnly` (browsable filenames with encrypted contents & encrypted search index).
  - Argon2id (`Standard` 64 MiB / `High` 256 MiB) + XChaCha20-Poly1305 AEAD + keyed BLAKE3 header & snapshot root MACs + automatic `Zeroize` key wiping.
  - Zip-Slip / NTFS junction protection, streaming Zip-Bomb guards, 128 MiB LZMA2 decoder cap, 256 MiB windowed parallel extraction, and atomic `MoveFileExW` file replacement.
- **Append-Only Incremental Snapshots, Removal & Space Reclamation**:
  - `append` new/modified files at EOF with zero re-compression of unchanged files.
  - `remove` files/folders as reversible append-only snapshots (`v(N+1)`).
  - `history` & `diff` across any two historical snapshots, plus time-travel read/extract.
  - `compact` to atomically reclaim disk space (raw-copying 100%-live chunks and repacking partially-dead solid blocks).
- **Zero-Temp Legacy Archive Interop**: browse, preview, extract, and stream-convert `.zip`, `.7z`, `.tar`, `.tar.gz` / `.tgz` directly into `.mzf / .mzb / .mzx` without temporary files.
- **Minimalist Bandizip-Style Desktop GUI (`mizar-gui`)**: GPU-accelerated egui interface with drag-and-drop, inline content/regex search, real-time progress cards, password unlock, snapshot history & diff viewer, and Dark/Light themes.
- **Windows Explorer Integration (`mizar_preview.dll`)**: native right-hand Preview Pane (`Alt+P`) with zero-extract full-text search, password unlock, Dark Mode support, content-hashed shadow-copy hot-swap registration (zero admin rights), cascading right-click context menus, and embedded per-tier file icons (`.mzf` / `.mzb` / `.mzx`).
