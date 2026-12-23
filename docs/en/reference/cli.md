# CLI Reference

Enable **Add `mizar` CLI to PATH** in the Windows installer, or run `mizar.exe` / `mizar` directly from the release folder. Run `mizar <subcommand> --help` for full option details.

## Pack & Convert

### `mizar pack` — Create a Mizar Archive

```bash
# Default Balanced tier (.mzb)
mizar pack ./src ./docs -o backup

# Select tier: fast (.mzf) | balanced (.mzb) | extreme (.mzx)
mizar pack ./data -o archive --tier extreme

# Stealth encryption (omit -p to prompt securely without echo)
mizar pack ./secret -o vault --encrypt --kdf-high

# MultiScope per-directory keys (-p is the Master password)
mizar pack ./project -o shared --encrypt --encrypt-mode multi \
  --scope-key "Finance:fin_pass:finance,public" \
  --scope-key "Eng:dev_pass:src,public"

# Pack with 100 MiB split volumes
mizar pack ./videos -o media --split 100M
```

Key flags: `--tier <fast|balanced|extreme>`, `--encrypt`, `--encrypt-mode <stealth|content|multi>`, `--kdf-high`, `--no-index`, `--split <SIZE>`.

### `mizar convert` — Stream-Convert Legacy Archives

Convert `.zip`, `.7z`, `.rar`, `.tar`, `.tar.gz`, `.tar.xz`, `.tar.zst`, or common ZIP containers (`.apk`, `.jar`, `.epub`, etc.) into Mizar format with zero temporary files:

```bash
mizar convert legacy.zip -o converted --tier balanced
mizar convert encrypted.7z -o vault --tier extreme --input-password oldpass --encrypt
```

## Inspect, Search & Extract

`<ARCHIVE>` accepts **local files**, **split volumes**, or **`http(s)://` URLs**:

```bash
# List entries and display archive metadata (supports legacy formats, prefix/pagination, and --json)
mizar ls archive.mzb
mizar ls archive.mzb --prefix docs/ --limit 100 --offset 0 --json
mizar info archive.mzb --json

# Stream a single file to stdout, or read a bounded line/byte slice (auto-extracts .docx/.xlsx/.pptx/.pdf text)
mizar cat archive.mzb docs/readme.md
mizar cat archive.mzb logs/app.log --lines 100:200 --max-bytes 32768 --json
mizar cat archive.mzb docs/contract.pdf --lines 1:60 --json

# Extract all or selectively (remote URLs skip unselected chunks; supports --json)
mizar extract archive.mzb -d ./out
mizar extract https://nas.example.com/data.mzb -d ./out -s docs/spec.pdf --json

# Override expansion-ratio guard for legitimate sparse data
mizar extract sparse.zip -d ./out --allow-high-ratio --overwrite

# Full-text / regex search (single archive, URL, or whole directory of archives; supports --json)
mizar search archive.mzb "timeout error" -i --json
mizar search ./all_archives "ERR_[0-9]+" --regex -n 50 --json

# Cryptographic integrity verification
mizar verify archive.mzb --json
```

## Snapshots & Compaction

```bash
# Append new or updated paths as a snapshot
mizar append archive.mzb ./new_notes.md ./extra_dir

# Remove paths (reversible snapshot; add --compact to reclaim space immediately)
mizar remove archive.mzb logs/old.log
mizar remove archive.mzb temp_dir --compact

# Reclaim space from removed files and old snapshots
mizar compact archive.mzb

# Inspect snapshot history and file diffs
mizar history archive.mzb
mizar diff archive.mzb --from 1 --to 2
```

## Volumes, Passwords & KeyRing

```bash
# Split an existing archive / merge volumes back
mizar split archive.mzb --size 200M --keep-original
mizar merge archive.part001.mzb -o merged.mzb

# Rotate password without recompressing data
mizar passwd vault.mzb

# Manage MultiScope KeyRing (requires Master password)
mizar keys list shared.mzb
mizar keys add shared.mzb --label "Audit" --scopes "finance,public"
mizar keys reset shared.mzb --slot 1
mizar keys revoke shared.mzb --slot 1
```

## Mount, Serve, MCP & Shell Integration

```bash
# Mount as a read-only Windows virtual drive (local, split, or remote URL)
mizar mount archive.mzb --drive M

# Start built-in HTTP Range server (default 127.0.0.1:8765)
mizar serve ./archive.mzb
mizar serve ./archives_dir --bind 0.0.0.0 --port 8765 --auth user:pass --throttle-kbps 4096

# Start built-in stdio MCP server for AI clients (read-only by default; see AI & Agent Integration)
mizar mcp --root D:\Archives
MIZAR_PASSWORD="scoped_key" mizar mcp --archive D:\Archives\vault.mzb

# Windows Explorer Preview Pane & context menu registration (HKCU)
mizar preview register
mizar preview status
mizar preview unregister
```

## Password & Remote Authentication Flags

Supported by read and URL-capable subcommands (`ls`, `info`, `cat`, `extract`, `search`, `verify`, `history`, `diff`, `mount`, `mcp`):

| Flag | Environment Variable | Purpose |
| :--- | :--- | :--- |
| `-p, --password <PW>` | `MIZAR_PASSWORD` | Archive password or MultiScope key (prefer env var in scripts/agents; `--json` disables interactive prompts) |
| `--http-user <USER>` | — | HTTP Basic / WebDAV username |
| `--http-pass <PASS>` | `MIZAR_HTTP_PASS` | HTTP Basic / WebDAV password (prefer env var) |
| `--http-token <TOKEN>` | `MIZAR_HTTP_TOKEN` | HTTP Bearer Token (prefer env var) |
| `--proxy <URL>` | — | Explicit HTTP / SOCKS5 proxy URL (defaults to system proxy) |
