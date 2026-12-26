---
name: mizar-archive
description: Zero-extract inspection, full-text/regex search (including .docx/.xlsx/.pptx/.pdf), bounded line reading, snapshot diffing, and selective extraction of local, split-volume, encrypted (including MultiScope), and remote HTTP Range archives using the Mizar CLI (`mizar`) or MCP server (`mizar mcp`). Use whenever you need to inspect or search inside `.mzf`, `.mzb`, `.mzx`, `.zip`, `.7z`, `.rar`, `.tar`, `.tar.gz`, `.tar.xz`, `.tar.zst`, `.apk`, `.jar`, or `.epub` files without unpacking gigabytes to disk.
---

# Mizar Archive Skill

Use Mizar to inspect, search, and read inside archives **without extracting the whole archive to disk**.

## Core Rules

1. **Always prefer structured JSON and bounded reads** so large archives never flood your context window:
   - Use `--json` on `ls`, `info`, `search`, `cat`, `history`, `diff`, `verify`, and `extract`.
   - Use `--prefix` + `--limit` / `--offset` on `mizar ls` for large archives.
   - Use `--lines START:END` and `--max-bytes` on `mizar cat` instead of dumping entire files.
2. **Never pass secrets in plaintext command arguments when avoidable**:
   - Export `MIZAR_PASSWORD` for archive passwords / MultiScope scoped keys.
   - Export `MIZAR_HTTP_PASS` or `MIZAR_HTTP_TOKEN` for remote WebDAV / API authentication.
   - Passing `--json` automatically disables interactive TTY password prompts (fails cleanly instead of hanging).
3. **Prefer `mizar mcp` for multi-step queries on encrypted or remote archives**:
   - `mizar mcp` keeps unlocked `MizarArchive` handles and HTTP Range block caches warm in RAM, avoiding repeated Argon2id key derivations or repeated remote metadata fetches.
4. **Rich documents work out of the box**:
   - `mizar search` searches inside `.docx`, `.xlsx`, `.pptx`, and `.pdf` in RAM.
   - `mizar cat <archive> <doc.pdf> --lines 1:80 --json` extracts the document's readable text in RAM with line numbers matching `mizar search`.

## CLI Cheat Sheet

```bash
# 1. Inspect archive metadata (Mizar or legacy .zip/.7z/.rar/.tar.*)
mizar info backup.mzb --json

# 2. List files with prefix filtering and pagination
mizar ls backup.mzb --prefix docs/ --limit 100 --offset 0 --json

# 3. Zero-extract full-text / regex search (single archive, URL, or whole folder)
mizar search backup.mzb "ERR_TIMEOUT" -i -n 50 --json
mizar search ./all_backups "invoice_[0-9]+" --regex -n 50 --json

# 4. Read a bounded line slice (text, code, or .docx/.xlsx/.pptx/.pdf)
mizar cat backup.mzb logs/app.log --lines 120:200 --max-bytes 32768 --json
mizar cat backup.mzb docs/contract.pdf --lines 1:60 --json

# 5. Inspect append-only snapshot history and file diffs
mizar history backup.mzb --json
mizar diff backup.mzb --from 1 --to 2 --json

# 6. Verify cryptographic integrity
mizar verify backup.mzb --json

# 7. Extract ONLY specific files (or --smart for Smart Extract)
mizar extract https://nas.example.com/archive.mzb -s docs/spec.pdf -d ./out --json
mizar extract archive.zip -d ./out --smart --json

# 8. Pack or convert between Mizar and .zip/.7z/.tar/.tar.gz (supports encryption)
mizar pack ./docs -o share.zip --encrypt --zip-encryption zipcrypto --json
mizar convert vault.mzb -o archive.7z --preserve-password --json
```

## MultiScope Least-Privilege Pattern

When working with sensitive archives, ask the user for a **scoped MultiScope key** (e.g. authorized only for `docs/` and `src/`) rather than the Master password, and pass it via `MIZAR_PASSWORD`:

```bash
MIZAR_PASSWORD="<scoped-key>" mizar search project.mzb "architecture" --json
```

Unauthorized folders remain cryptographically unreadable and invisible in listings and search results.
