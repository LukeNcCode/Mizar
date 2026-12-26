# AI & Agent Integration (CLI & MCP)

Mizar exposes its zero-extract archive engine to AI assistants and coding agents through **two parallel modes** built into the exact same `mizar` binary (zero extra executables or model weights):

| Mode | Best For | Key Advantages |
| :--- | :--- | :--- |
| **Agent-Friendly CLI + `SKILL.md`** | Shell-capable coding agents (Claude Code, Cursor, Codex, Antigravity, Gemini CLI) & scripts | Minimal context overhead, zero setup, directly useful for humans and automation |
| **Built-in MCP Server (`mizar mcp`)** | Desktop AI clients without shell access (Claude Desktop, Cherry Studio, LobeChat) or **repeated queries on encrypted / remote archives** | **Stateful session cache** (single Argon2id unlock + persistent HTTP Range block cache), strictly read-only by default, ideal for MultiScope least-privilege sandboxing |

---

## One-Click AI Setup Prompt {#ai-auto-setup}

Want your AI agent to handle downloading, checksum verification, PATH setup, and MCP/Skill configuration automatically? Copy the prompt below and send it directly to Claude Code, Cursor, Antigravity, Codex, OpenClaw, or any shell-capable AI assistant:

```text
Please download, verify, and set up the open-source archive tool Mizar (https://github.com/LukeNcCode/Mizar) on this machine by following these steps:

1. Detect environment: Identify my OS (Windows / macOS / Linux), CPU architecture, and whether `mizar` is already installed.
2. Download & verify checksum: Fetch the latest release from https://github.com/LukeNcCode/Mizar/releases/latest along with its matching `.sha256` file, and verify the SHA-256 hash before extracting/installing:
   - Windows x86_64: Prefer the portable bundle `Mizar-v*-windows-x86_64.zip`, extract it to a user folder (e.g. `%LOCALAPPDATA%\Mizar`), and add it to the user `PATH` (ask me first if I want the GUI `setup.exe` installer for Explorer menus instead).
   - macOS: Download `mizar-v*-macos-aarch64.tar.gz` (CLI) and install `mizar` into `/usr/local/bin` or `~/.local/bin` (and optionally `Mizar-v*-macos-universal.dmg` if I also want the desktop app).
   - Linux x86_64: Download the statically linked `mizar-v*-linux-x86_64.tar.gz`, place `mizar` in `~/.local/bin`, make it executable, and ensure `~/.local/bin` is on `PATH`.
3. Verify installation: Run `mizar --version` and `mizar mcp --help` to confirm both the CLI and built-in MCP server work.
4. Configure AI integration (first ask me which archive folder or pinned archive file I want to grant access to):
   - If this client supports Agent Skills, also install the official skill from https://raw.githubusercontent.com/LukeNcCode/Mizar/main/skills/mizar-archive/SKILL.md.
   - If this client supports MCP, add a stdio MCP server named `mizar` with command `mizar` (or its full path) and args `["mcp", "--root", "<approved-folder>"]`. Keep it strictly read-only by default (do NOT enable `--allow-extract` or `--allow-remote` unless I explicitly ask). If I provide an archive password or MultiScope scoped key, place it in `env.MIZAR_PASSWORD` rather than command args.
5. Smoke test: Run a quick read-only check (`mizar ls --json` or `archive_list`) and summarize the installed binary path, config file updated, and example commands.
```

---

## Option 1: Agent-Friendly CLI & Skill

Core inspection and extraction subcommands support structured, non-interactive flags designed for agents and scripts:

- **`--json`**: Supported on `ls`, `info`, `cat`, `search`, `history`, `diff`, `verify`, and `extract`. Automatically disables interactive TTY password prompts so agents receive clean errors instead of hanging.
- **Prefix filtering & pagination**: `mizar ls` supports `--prefix`, `--offset`, and `--limit` to navigate huge archives without blowing up context limits.
- **Bounded line slicing & rich document text**: `mizar cat` supports `--lines START:END` and `--max-bytes` across both Mizar and legacy formats (`.zip/.7z/.rar/.tar.*`). When `--lines` or `--json` is used on `.docx`, `.xlsx`, `.pptx`, or `.pdf`, Mizar extracts readable document text in RAM with line numbers matching `mizar search`.
- **Environment-variable credentials**: Supply archive or MultiScope passwords via `MIZAR_PASSWORD` (and remote credentials via `MIZAR_HTTP_PASS` / `MIZAR_HTTP_TOKEN`) so secrets stay out of command lines. Remote URLs returned in JSON automatically strip embedded credentials and sensitive query tokens.

### Agent CLI Examples

```bash
# Inspect metadata (Mizar or legacy .zip / .7z / .rar / .tar.*)
mizar info backup.mzb --json

# List entries with prefix filter and pagination
mizar ls backup.mzb --prefix docs/ --limit 100 --offset 0 --json

# Zero-extract full-text / regex search (single archive, URL, or whole directory)
mizar search backup.mzb "ERR_[0-9]{4}" --regex -i -n 50 --json
mizar search ./all_archives "acceptance criteria" -n 50 --json

# Read a bounded line slice (source/logs or extracted .docx/.xlsx/.pptx/.pdf text)
mizar cat backup.mzb src/main.rs --lines 1:80 --max-bytes 32768 --json
mizar cat backup.mzb docs/contract.pdf --lines 1:60 --json

# Diff snapshots or selectively extract one file (zero full download over HTTP Range)
mizar diff backup.mzb --from 1 --to 2 --json
mizar extract https://nas.example.com/data.mzb -s docs/contract.pdf -d ./out --json
```

### Built-in Agent Skill

The repository ships a ready-to-use skill at [`skills/mizar-archive/SKILL.md`](https://github.com/LukeNcCode/Mizar/blob/main/skills/mizar-archive/SKILL.md) that you can drop into Claude Code, Cursor, or Antigravity skills directories.

---

## Option 2: Built-in MCP Server (`mizar mcp`)

Run `mizar mcp` to start a standard stdio JSON-RPC 2.0 MCP server (compatible with protocol versions `2024-11-05`, `2025-03-26`, and `2025-06-18`, auto-supporting both newline-delimited JSON and `Content-Length` framing).

### Why Use `mizar mcp` for Encrypted or Remote Archives?

1. **Warm in-RAM session cache**: Keeps up to `--max-sessions` (default 8) unlocked `MizarArchive` handles warm in memory (auto-invalidating if a local file changes on disk). Encrypted archives run Argon2id **once** instead of on every query, and remote HTTP Range archives reuse cached directory and chunk data.
2. **Strictly read-only by default**: `archive_extract` is not even registered in `tools/list` unless `--allow-extract` is explicitly enabled with a sandbox directory.
3. **Cryptographic least-privilege with MultiScope**: Issue a dedicated MultiScope key authorized only for `docs/` and `src/`, and pass it via `MIZAR_PASSWORD`. Even under prompt injection, the agent **cryptographically cannot decrypt or see filenames** in unauthorized compartments like `finance/` or `secrets/`, and you can revoke the key in milliseconds with `mizar keys revoke`.

### Exposed MCP Tools

| Tool | Access | Description |
| :--- | :--- | :--- |
| `archive_list` | Read-only | List entries & metadata (`prefix`, `offset`, `limit`; works on Mizar & legacy formats) |
| `archive_info` | Read-only | Inspect format, encryption, active MultiScope scope, snapshot count, and HTTP Range stats |
| `archive_search` | Read-only | Zero-extract full-text/regex search (single archive, URL, or folder; covers `.docx/.xlsx/.pptx/.pdf`) |
| `archive_read_file` | Read-only | Read a bounded line/byte slice in RAM (auto-extracts `.docx/.xlsx/.pptx/.pdf` text) |
| `archive_history` | Read-only | List append-only snapshots inside a Mizar archive |
| `archive_diff` | Read-only | Diff added, modified, and removed files between two snapshots |
| `archive_verify` | Read-only | Verify AEAD chunk authentication tags and file integrity hashes |
| `archive_extract` | Opt-in | Only exposed with `--allow-extract` and jailed inside `--extract-root` (or `--root`); supports `smart` mode |
| `archive_pack` | Opt-in | Only exposed with `--allow-write`, `--root` (input sandbox), and `--write-root` (or `--root`); packs `.mzf/.mzb/.mzx/.zip/.7z/.tar/.tar.gz` |
| `archive_convert` | Opt-in | Only exposed with `--allow-write` and jailed inside `--write-root` (or `--root`); bidirectional conversion with `preserve_password` |

### Client Configuration Examples

Add to Claude Desktop (`claude_desktop_config.json`), Cursor, Cherry Studio, or Antigravity MCP settings:

#### Example 1: Read-only directory sandbox (recommended default)

```json
{
  "mcpServers": {
    "mizar": {
      "command": "mizar",
      "args": ["mcp", "--root", "D:\\Archives"]
    }
  }
}
```

#### Example 2: MultiScope least-privilege AI sandbox (pinned archive + scoped key)

```json
{
  "mcpServers": {
    "mizar-docs": {
      "command": "mizar",
      "args": ["mcp", "--archive", "D:\\Archives\\company_project.mzb"],
      "env": {
        "MIZAR_PASSWORD": "scoped-key-for-docs-only"
      }
    }
  }
}
```

> With `--archive` pinned (and no `--root`), tool calls can omit `archive` and `password`, and access is strictly restricted to that archive.

#### Example 3: Remote HTTP Range / OpenList / WebDAV archive

```json
{
  "mcpServers": {
    "mizar-remote": {
      "command": "mizar",
      "args": [
        "mcp",
        "--archive", "https://nas.example.com/dav/knowledge.mzx",
        "--http-user", "alice"
      ],
      "env": {
        "MIZAR_HTTP_PASS": "your-webdav-password",
        "MIZAR_PASSWORD": "optional-archive-password"
      }
    }
  }
}
```

#### Example 4: Opt-in sandboxed extraction

```json
{
  "mcpServers": {
    "mizar-extract": {
      "command": "mizar",
      "args": [
        "mcp",
        "--root", "D:\\Archives",
        "--allow-extract",
        "--extract-root", "D:\\AI_Workspace\\extracted"
      ]
    }
  }
}
```

### `mizar mcp` Flags

| Flag | Purpose |
| :--- | :--- |
| `--root <DIR>` | Restrict local archive access to allowed root directories (repeatable) |
| `--archive <PATH_OR_URL>` | Pin a default archive; without `--root`, restricts access exclusively to this target |
| `--allow-remote` | Allow opening arbitrary `http(s)://` URLs (disabled by default to prevent SSRF) |
| `--allow-extract` | Opt in to exposing `archive_extract` (requires `--extract-root` or `--root`) |
| `--extract-root <DIR>` | Sandbox directory jail for `archive_extract` outputs (repeatable) |
| `--allow-write` | Opt in to exposing `archive_pack` and `archive_convert` (requires `--write-root` or `--root`) |
| `--write-root <DIR>` | Sandbox directory jail for `archive_pack` and `archive_convert` outputs (repeatable) |
| `--max-sessions <N>` | Maximum cached `MizarArchive` sessions in RAM (default `8`, range `1..=32`) |
| `-p, --password <PW>` | Default archive or MultiScope key (prefer `MIZAR_PASSWORD` env var) |
| `--http-user / --http-pass / --http-token / --proxy` | Remote authentication and proxy flags (`MIZAR_HTTP_PASS` / `MIZAR_HTTP_TOKEN` supported) |
