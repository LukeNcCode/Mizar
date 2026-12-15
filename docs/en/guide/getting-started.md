# Getting Started

## Installation

Download release builds from [GitHub Releases](https://github.com/LukeNcCode/Mizar/releases):

- **`Mizar-v*-windows-x86_64-setup.exe`** (recommended): Per-user Windows installer requiring no administrator rights. Optionally creates shortcuts, registers Explorer context menus & Preview Pane, and adds `mizar` CLI to `PATH`.
- **`Mizar-v*-windows-x86_64.zip`**: Portable Windows bundle—extract and launch `mizar-gui.exe` directly without registry changes.
- **`Mizar-v*-macos-universal.dmg`**: macOS desktop app (Universal Apple Silicon & Intel, supports Finder double-click and Dock drag-and-drop).
- **`Mizar-v*-linux-x86_64.deb` / `Mizar-v*-linux-x86_64.AppImage`**: Linux x86_64 desktop app (Debian/Ubuntu package and portable AppImage).
- **`mizar-v*-linux-x86_64.tar.gz`**: Statically linked Linux x86_64 CLI binary (`musl` + `rustls`, zero glibc / OpenSSL dependency across distributions).
- **`mizar-v*-macos-aarch64.tar.gz`**: Standalone macOS Apple Silicon CLI binary.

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

Mizar also browses, extracts, and stream-converts `.zip`, `.7z`, `.rar` (read/extract), `.tar`, and `.tar.gz`, and packs `.zip`, `.7z`, `.tar`, and `.tar.gz`.

## Windows Shell Integration

Toggle **System Integration** in the top-right of the welcome screen (or bottom-right of the main window) to register per-user (`HKCU`, no admin required) Explorer features:

1. **Context Menus**: Right-click files or folders to choose **Compress To...** (pick destination folder, custom filename, and format) or pack directly into `.mzf / .mzb / .mzx / .zip / .7z / .tar.gz`; right-click archives to extract here, extract to folder, choose **Extract To...**, or **Convert Format...** (convert between `.mzf / .mzb / .mzx / .zip / .7z / .rar / .tar / .tar.gz` and output `.mzf / .mzb / .mzx / .zip / .7z / .tar.gz`).
2. **File Associations & Icons**: Double-click `.mzf / .mzb / .mzx` to open in Mizar, using the main Mizar application icon in File Explorer.
3. **Explorer Preview Pane**: Press `Alt + P` in File Explorer to inspect file lists inside Mizar archives without launching the main window.

::: tip Context Menu Compact Window
Quick extract, quick pack, and convert tasks triggered from the Explorer right-click menu run in a **compact mini progress window** and close automatically once completed. If a security guard blocks the file (such as a zip bomb or corrupted archive), all partial files and newly created folders are cleaned up automatically and the dialog offers **Close Window** or **Open Mizar**.

Operations started from inside the main Mizar window never auto-close.
:::

## Basics

- **Drag In & Drag Out**: Drop an archive onto the window to open it, or drop files/folders to pack; drag one or more selected files/folders straight out of the file table onto Desktop or Explorer for quick extraction.
- **Sorting & Keyboard Navigation**: Click **Name / Size / Type** column headers to sort ascending or descending; use `Shift`-click for range selection, `Ctrl`-click to toggle, `Ctrl+A` to select all, and arrow keys + `Space` / `Enter` to navigate and open items.
- **In-Memory Preview**: Double-click text or image files to preview directly in RAM without writing temp files to disk.
- **Languages & Theme**: Switch UI language (`简体中文`, `繁體中文`, `English`, `日本語`) and Light/Dark theme from the top-right toolbar.
