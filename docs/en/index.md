# Mizar Documentation

Mizar is a desktop and CLI archive manager supporting native `.mzf / .mzb / .mzx` formats as well as `.zip / .7z / .rar / .tar / .tar.gz / .tar.xz / .tar.zst` and common container formats (`.apk / .jar / .epub`, etc.).

## Contents

| Section | Topics |
| :--- | :--- |
| [Getting Started](/en/guide/getting-started) | Installer vs portable builds, tiers, Smart Extract, metadata columns, Settings & custom context menus |
| [Remote Archives & Auth](/en/guide/remote) | HTTP Range direct read, [Basic / WebDAV & Bearer Token](/en/guide/remote#auth), proxy, `mizar serve` |
| [Search, Mount & Volumes](/en/guide/search-and-mount) | Zero-extract text/regex & PDF/Office search, read-only drive mount, split volumes, snapshots |
| [Encryption & Security](/en/guide/security) | Mizar encryption & MultiScope keys, encrypted `.zip / .7z`, local password vault & zip-bomb guards |
| [AI & Agent Integration (MCP)](/en/guide/ai-and-mcp) | Agent-friendly CLI (`--json` / `--lines`), built-in `SKILL.md`, and stateful `mizar mcp` server |
| [CLI Reference](/en/reference/cli) | Complete `mizar` subcommands, JSON output, MCP server, remote auth flags, and environment variables |

## Quick Answers

- **What goes in `Bearer Token`?** → See [Authentication](/en/guide/remote#auth). Only needed for token-authenticated APIs or proxies; use **None** for public URLs and **Basic / WebDAV** for username/password shares.
- **Which tier should I pick (`.mzf` / `.mzb` / `.mzx`)?** → Use `.mzb` by default, `.mzf` for maximum speed, `.mzx` for minimum size. See [Tier comparison](/en/guide/getting-started#choosing-a-compression-tier).
- **Encrypted `.zip`: ZipCrypto (Compatible) vs AES-256?** → Pick the default **Compatible (ZipCrypto)** if recipients extract directly with Windows 11/10 File Explorer; pick **Strong (AES-256)** when recipients use Mizar, 7-Zip, WinRAR, or Bandizip. See [Encrypted Legacy Archives & Conversion](/en/guide/security#encrypted-legacy-archives-conversion).
- **How does Smart Extract decide whether to create a folder?** → Single top-level file or folder extracts directly; 2 or more top-level items extract into a subfolder named after the archive. See [Smart Extract](/en/guide/getting-started#smart-extract).
- **Why does the window close after right-click extraction?** → Context-menu quick actions auto-close upon success; operations started inside the main app stay open. See [Shell Integration](/en/guide/getting-started#windows-shell-integration).
- **How do I connect Mizar to AI assistants or coding agents?** → Shell-capable agents can use `--json` / `--lines` with the built-in `SKILL.md`, while desktop AI clients and repeated encrypted/remote queries benefit from `mizar mcp` (with MultiScope least-privilege keys). See [AI & Agent Integration](/en/guide/ai-and-mcp).
- **How do I extract a legitimate high-ratio archive?** → Run `mizar extract <file> -d <dir> --allow-high-ratio`. See [Allowing Legitimate High-Ratio Data](/en/guide/security#allowing-legitimate-high-ratio-data).
