# Mizar Documentation

Mizar is a desktop and CLI archive manager supporting native `.mzf / .mzb / .mzx` formats as well as `.zip / .7z / .rar / .tar / .tar.gz`.

## Contents

| Section | Topics |
| :--- | :--- |
| [Getting Started](/en/guide/getting-started) | Installer vs portable builds, `.mzf / .mzb / .mzx` tiers, Windows context menus & Preview Pane |
| [Remote Archives & Auth](/en/guide/remote) | HTTP Range direct read, [Basic / WebDAV & Bearer Token](/en/guide/remote#auth), proxy, `mizar serve` |
| [Search, Mount & Volumes](/en/guide/search-and-mount) | Zero-extract text/regex & PDF/Office search, read-only drive mount, split volumes, snapshots |
| [Encryption & Security](/en/guide/security) | Stealth encryption, MultiScope keys & KeyRing management, zip-bomb / malformed archive guards |
| [CLI Reference](/en/reference/cli) | Complete `mizar` subcommands, remote auth flags, and environment variables |

## Quick Answers

- **What goes in `Bearer Token`?** → See [Authentication](/en/guide/remote#auth). Only needed for token-authenticated APIs or proxies; use **None** for public URLs and **Basic / WebDAV** for username/password shares.
- **Which tier should I pick (`.mzf` / `.mzb` / `.mzx`)?** → Use `.mzb` by default, `.mzf` for maximum speed, `.mzx` for minimum size. See [Tier comparison](/en/guide/getting-started#choosing-a-compression-tier).
- **Why does the window close after right-click extraction?** → Context-menu quick actions auto-close upon success; operations started inside the main app stay open. See [Shell Integration](/en/guide/getting-started#windows-shell-integration).
- **How do I extract a legitimate high-ratio archive?** → Run `mizar extract <file> -d <dir> --allow-high-ratio`. See [Allowing Legitimate High-Ratio Data](/en/guide/security#allowing-legitimate-high-ratio-data).
