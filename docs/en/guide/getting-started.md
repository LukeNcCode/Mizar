# Getting Started

## Installation

Download release builds from [GitHub Releases](https://github.com/LukeNcCode/Mizar/releases):

- **`Mizar-v*-windows-x86_64-setup.exe`** (recommended): Per-user Windows installer requiring no administrator rights, keeping Explorer context menus, Preview Pane, and user `PATH` consistent with the logged-in account. Optionally creates shortcuts, registers shell integration, and adds `mizar` CLI to `PATH`.
- **`Mizar-v*-windows-x86_64.zip`**: Portable Windows bundle—extract and launch `mizar-gui.exe` directly without registry changes; enable or customize Explorer integration anytime under **Settings → Shell & Menu**.
- **`Mizar-v*-macos-universal.dmg`**: macOS desktop app (Universal Apple Silicon & Intel, supports Finder double-click and Dock drag-and-drop).
- **`Mizar-v*-linux-x86_64.deb` / `Mizar-v*-linux-x86_64.AppImage`**: Linux x86_64 desktop app (Debian/Ubuntu package and portable AppImage).
- **`mizar-v*-linux-x86_64.tar.gz`**: Statically linked Linux x86_64 CLI binary (`musl` + `rustls`, zero glibc / OpenSSL dependency across distributions).
- **`mizar-v*-macos-aarch64.tar.gz`**: Standalone macOS Apple Silicon CLI binary.

::: tip Let an AI Agent Install & Configure Mizar for You
Using Claude Code, Cursor, Antigravity, or Codex? Copy the [One-Click AI Setup Prompt](/en/guide/ai-and-mcp#ai-auto-setup) so your agent automatically downloads the right build, verifies SHA-256, updates `PATH`, and configures MCP / Skill access.
:::

::: info macOS First Launch (Gatekeeper)
Because release builds are not notarized with a paid Apple Developer certificate, macOS 15+ shows "Apple could not verify Mizar" on first open. After dragging `Mizar.app` into **Applications**, approve it once with either option:
1. Click **Done** on the dialog, open **System Settings → Privacy & Security**, scroll to the bottom, and click **Open Anyway**;
2. Or run `xattr -dr com.apple.quarantine /Applications/Mizar.app` in Terminal.
:::

## Choosing a Compression Tier

Native Mizar archives come in three presets, all supporting content-defined chunk deduplication, embedded search indexing, and incremental snapshots:

| Extension | Tier | Typical Use | Characteristics |
| :--- | :--- | :--- | :--- |
| `.mzf` | Fast | Scratch archives, large logs, frequent backups | Highest compression and extraction throughput |
| `.mzb` | Balanced | Everyday use (default) | Good balance of ratio and speed with fast random file reads |
| `.mzx` | Extreme | Distribution and long-term storage | Solid-block extreme compression for minimum size |

Beyond native tiers, Mizar supports:
- **Browse, extract & stream-convert**: `.zip`, `.7z`, `.rar` (read/extract), `.tar`, `.tar.gz` (`.tgz`), `.tar.xz` (`.txz`), `.tar.zst` (`.tzst`), plus common ZIP/RAR-based package containers (`.apk`, `.apks`, `.aab`, `.jar`, `.war`, `.ear`, `.ipa`, `.epub`, `.cbz`, `.cbr`, `.xpi`, `.crx`, `.whl`, `.nupkg`, `.vsix`).
- **Pack & encrypted pack**: In addition to `.mzf / .mzb / .mzx`, pack `.zip` (with ZipCrypto compatible encryption or WinZip AES-256), `.7z` (with AES-256-SHA256 encryption and encrypted headers), and `.tar.gz`.

## Smart Extract

To avoid both loose scattered files and redundant nested folders, Mizar includes **Smart Extract**:

- **1 top-level file or 1 top-level folder**: extracts directly into the target directory;
- **2 or more top-level items**: automatically creates a subfolder named after the archive (appending a unique suffix if a folder of that name already exists and overwrite is unchecked).

Smart Extract is available in three places:
1. Windows right-click menu: **Mizar Extract / Convert → Smart Extract**;
2. Right-click **Extract To...** dialog (switch freely between **Smart Extract**, **Extract to Subfolder**, and **Extract Directly**);
3. Full-archive extraction inside the main window (enabled by default; toggleable under **Settings → General**).

## Windows Shell Integration

Open **Settings** from the top-right toolbar (`Ctrl + ,`) and switch to the **Shell & Menu** tab to enable and customize per-user (`HKCU`, no admin required) Explorer features:

1. **Customizable Context Menus**: Toggle **Compress with Mizar** and **Mizar Extract / Convert** independently, hide the Compress menu when selecting archive files, and check or uncheck individual submenu items (**Compress To...**, format quick-pack entries, **Smart Extract**, **Extract Here / Subfolder / To...**, **Convert Format...**, quick `.mzb/.mzx` conversion, **Open with Mizar**). Click **Apply Changes** to update Explorer immediately.
2. **File Associations & Icons**: Double-click `.mzf / .mzb / .mzx` to open in Mizar, using the main Mizar application icon in File Explorer.
3. **Explorer Preview Pane**: Press `Alt + P` in File Explorer to inspect a 6-column file list (Path, Size, Packed, Modified, BLAKE3, Extra), preview text or images in RAM, and search archive contents—strictly read-only with zero disk writes.

::: tip Context Menu Compact Window
Quick extract, quick pack, and convert tasks triggered from the Explorer right-click menu run in a **compact mini progress window** and close automatically once completed. If a security guard blocks the file (such as a zip bomb or corrupted archive), all partial files and newly created folders are cleaned up automatically and the dialog offers **Close Window** or **Open Mizar**.

Operations started from inside the main Mizar window never auto-close.
:::

## Settings & Basics

Click **Settings** in the top-right toolbar (`Ctrl + ,`, or `⌘ + ,` on macOS) to configure:
- **General**: Appearance (**System** / **Light** / **Dark**, following live OS light/dark switches in System mode), UI language (`English`, `简体中文`, `繁體中文`, `日本語`, plus opening and hot-reloading custom JSON locale files), and default Smart Extract in the main window.
- **Passwords**: Manage the local encrypted password vault for automatic unlock, adding common passwords, or revealing individual secrets on demand. See [Local Password Vault](/en/guide/security#local-password-vault).
- **Shell & Menu** (Windows): Toggle Preview Pane, file icons, and per-item Explorer context menus.

Everyday file-table tips:
- **Detailed Metadata Columns & Column Picker**: Display and sort by **Name, Original Size, Packed Size** (solid estimates marked with `~` and ratio tooltips), **Modified Date, Type, CRC / BLAKE3 Checksum, Comment, and Extra Info**. Click the column-picker icon on the far right of the table header (or right-click the header) to toggle columns, show all, or reset defaults.
- **Right Inspector & One-Click Checksum Copy**: Select any file or folder to inspect full metadata, compression ratio, archive comments, and copy full CRC-32 or BLAKE3 checksums with one click.
- **Drag In & Drag Out**: Drop an archive onto the window to open it, or drop files/folders to pack; drag one or more selected files/folders straight out of the file table onto Desktop or Explorer for quick extraction.
- **Keyboard Navigation**: Use `Shift`-click for range selection, `Ctrl`-click to toggle, `Ctrl+A` to select all, `Backspace` to go up a folder, and arrow keys + `Space` / `Enter` to navigate and open items.
- **In-Memory Preview**: Double-click text, source code, or image files to preview directly in RAM without writing temp files to disk.
