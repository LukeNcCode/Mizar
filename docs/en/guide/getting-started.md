# Getting Started

## Installation

Download release builds from [GitHub Releases](https://github.com/LukeNcCode/Mizar/releases):

- **`Mizar-v*-windows-x86_64-setup.exe`** (recommended): Per-user Windows installer requiring no administrator rights. Optionally creates shortcuts, registers Explorer context menus & Preview Pane, and adds `mizar` CLI to `PATH`.
- **`Mizar-v*-windows-x86_64.zip`**: Portable Windows bundle—extract and launch `mizar-gui.exe` directly without registry changes.
- **`mizar-v*-linux-x86_64.tar.gz` / `mizar-v*-macos-aarch64.tar.gz`**: Standalone CLI binaries for Linux and macOS.

## Choosing a Compression Tier

Native Mizar archives come in three presets, all supporting content-defined chunk deduplication, embedded search indexing, and incremental snapshots:

| Extension | Tier | Typical Use | Characteristics |
| :--- | :--- | :--- | :--- |
| `.mzf` | Fast | Scratch archives, large logs, frequent backups | Highest compression and extraction throughput |
| `.mzb` | Balanced | Everyday use (default) | Good balance of ratio and speed with fast random file reads |
| `.mzx` | Extreme | Distribution and long-term storage | Solid-block extreme compression for minimum size |

Mizar also browses, extracts, packs, and stream-converts `.zip`, `.7z`, `.tar`, and `.tar.gz`.

## Windows Shell Integration

Toggle **System Integration** in the top-right of the welcome screen (or bottom-right of the main window) to register per-user (`HKCU`, no admin required) Explorer features:

1. **Context Menus**: Right-click files or folders to pack into `.mzf / .mzb / .mzx` or `.zip / .7z / .tar.gz`; right-click archives to extract here, extract to folder, or convert to Mizar format.
2. **File Associations & Tier Icons**: Double-click `.mzf / .mzb / .mzx` to open in Mizar, with distinct color-coded Explorer icons for each tier.
3. **Explorer Preview Pane**: Press `Alt + P` in File Explorer to inspect file lists inside Mizar archives without launching the main window.

::: tip Context Menu Auto-Close
Quick extract, quick pack, and convert tasks triggered from the Explorer right-click menu **automatically close the window** once completed. If a security guard blocks the file (such as a zip bomb or corrupted archive), the window stays open with an alert dialog offering **Close Window** or **Enter App**.

Operations started from inside the main Mizar window never auto-close.
:::

## Basics

- **Drag & Drop**: Drop an archive onto the window to open it; drop regular files or folders on the welcome screen to start packing.
- **In-Memory Preview**: Double-click text or image files to preview directly in RAM without writing temp files to disk.
- **Languages & Theme**: Switch UI language (`简体中文`, `繁體中文`, `English`, `日本語`) and Light/Dark theme from the top-right toolbar.
