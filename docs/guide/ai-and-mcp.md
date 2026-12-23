# AI 与 Agent 集成（CLI & MCP）

Mizar 原生支持将压缩包能力无缝接入各类 AI 助手与 Agent，并提供**两种并行方式**（均集成在同一个 `mizar` 可执行文件中，无需额外安装组件）：

| 方式 | 推荐场景 | 核心优势 |
| :--- | :--- | :--- |
| **Agent 友好型 CLI + `SKILL.md`** | 带终端的 Coding Agent（Claude Code、Cursor、Codex、Antigravity、Gemini CLI 等）及自动化脚本 | 零常驻上下文开销、零额外配置、人类与脚本同样直接受益 |
| **内置 MCP Server（`mizar mcp`）** | 无终端桌面 AI 客户端（Claude Desktop、Cherry Studio、LobeChat 等）或**高频查询加密包 / 远程网盘包** | **常驻会话缓存**（一次 Argon2id 解锁 + 复用远程 HTTP Range 块缓存）、默认严格只读、天然适配 MultiScope 最小权限沙箱 |

---

## 方式一：Agent 友好型 CLI 与 Skill

`mizar` CLI 的核心查询与提取命令均提供面向 Agent 优化的结构化参数：

- **`--json`**：`ls`、`info`、`cat`、`search`、`history`、`diff`、`verify`、`extract` 全部支持结构化 JSON 输出，并自动关闭交互式密码提示（缺密码立即报错，绝不挂起等待输入）。
- **分页与前缀过滤**：`mizar ls` 支持 `--prefix`、`--offset`、`--limit`，避免超大压缩包瞬间塞满上下文。
- **按行/字节截断与富文档直读**：`mizar cat` 支持 `--lines START:END` 与 `--max-bytes`，不仅适用于代码、日志和传统格式（`.zip/.7z/.rar/.tar.*`），在传入 `--lines` 或 `--json` 时还会自动在内存中提取 `.docx / .xlsx / .pptx / .pdf` 正文文本，且行号与 `mizar search` 命中行严格一致。
- **环境变量传密**：通过 `MIZAR_PASSWORD`（以及远程鉴权 `MIZAR_HTTP_PASS` / `MIZAR_HTTP_TOKEN`）注入凭据，避免密码暴露在命令历史或进程参数中；输出 JSON 中的远程 URL 也会自动脱敏敏感查询参数。

### 常用 Agent 命令示例

```bash
# 查看压缩包元数据（原生 Mizar 或 .zip / .7z / .rar / .tar.* 均支持）
mizar info backup.mzb --json

# 按目录前缀分页列出文件
mizar ls backup.mzb --prefix docs/ --limit 100 --offset 0 --json

# 免解压全文 / 正则检索（支持单包、远程 URL 或整目录多包并发）
mizar search backup.mzb "ERR_[0-9]{4}" --regex -i -n 50 --json
mizar search ./all_archives "验收标准" -n 50 --json

# 按行读取文本或 PDF/Office 抽取文本（限制最大字节数防止爆上下文）
mizar cat backup.mzb src/main.rs --lines 1:80 --max-bytes 32768 --json
mizar cat backup.mzb docs/contract.pdf --lines 1:60 --json

# 对比历史快照差异 / 仅提取命中的单个文件
mizar diff backup.mzb --from 1 --to 2 --json
mizar extract https://nas.example.com/data.mzb -s docs/contract.pdf -d ./out --json
```

### 使用内置 Agent Skill

仓库已内置面向 Coding Agent 的标准技能文件 [`skills/mizar-archive/SKILL.md`](https://github.com/LukeNcCode/Mizar/blob/main/skills/mizar-archive/SKILL.md)，可复制到 Claude Code、Cursor、Antigravity 等工具的 Skills 目录，让 Agent 自动学会用 Mizar 免解压查归档。

---

## 方式二：内置 MCP Server（`mizar mcp`）

执行 `mizar mcp` 即可启动标准 stdio JSON-RPC 2.0 MCP 服务（兼容 MCP `2024-11-05` / `2025-03-26` / `2025-06-18` 协议，同时兼容换行分隔 JSON 与 `Content-Length` 帧格式）。

### 为什么加密包和远程包推荐用 `mizar mcp`？

1. **一次解锁、反复毫秒级查询**：内部维护有界 LRU `MizarArchive` 会话缓存（默认 8 个，支持磁盘变更自动失效），加密包只需跑一次 Argon2id 即可持续复用，远程 HTTP Range 链接也会复用已拉取的目录与分块缓存。
2. **默认严格只读**：未显式传入 `--allow-extract` 时，服务连 `archive_extract` 工具都不会暴露，AI 无法向硬盘写入任何文件。
3. **配合 MultiScope 实现密码学级 AI 权限隔离**：你可以为 AI 单独签发一把只授权 `docs/` 与 `src/` 的子钥匙，通过 `MIZAR_PASSWORD` 注入 `mizar mcp`；即使发生提示词注入，AI 在密码学层面也无法解密甚至看不到 `finance/`、`secrets/` 等未授权目录的文件名，事后执行 `mizar keys revoke` 一毫秒吊销。

### 暴露的 MCP 工具

| 工具名 | 权限 | 说明 |
| :--- | :--- | :--- |
| `archive_list` | 只读 | 列出压缩包内文件与元数据（支持 `prefix`、`offset`、`limit` 及传统格式） |
| `archive_info` | 只读 | 查看格式、加密模式、当前 MultiScope 授权范围、快照数与 HTTP Range 流量统计 |
| `archive_search` | 只读 | 免解压全文/正则检索（支持单包、远程 URL、目录多包并发，覆盖文本与 `.docx/.xlsx/.pptx/.pdf`） |
| `archive_read_file` | 只读 | 按行区间与字节上限直接从内存读取文件内容（自动抽取 `.docx/.xlsx/.pptx/.pdf` 文本） |
| `archive_history` | 只读 | 列出 Mizar 压缩包全部历史快照版本 |
| `archive_diff` | 只读 | 对比两个历史快照的新增 / 修改 / 删除文件清单 |
| `archive_verify` | 只读 | 逐块校验 AEAD 认证标签与文件完整性哈希 |
| `archive_extract` | 按需开启 | 仅在启动时指定 `--allow-extract` 及 `--extract-root`（或 `--root`）沙箱目录时才启用 |

### 客户端配置示例

以下 JSON 可直接添加到 Claude Desktop（`claude_desktop_config.json`）、Cursor、Cherry Studio 或 Antigravity 的 MCP 配置中：

#### 示例 1：只读沙箱浏览指定归档目录（推荐日常使用）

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

#### 示例 2：MultiScope 最小权限 AI 沙箱（锁定单包 + 子钥匙）

```json
{
  "mcpServers": {
    "mizar-docs": {
      "command": "mizar",
      "args": ["mcp", "--archive", "D:\\Archives\\company_project.mzb"],
      "env": {
        "MIZAR_PASSWORD": "这里填只授权_docs_目录的子钥匙密码"
      }
    }
  }
}
```

> 传入 `--archive` 后，AI 调用任何工具时都不必提供文件路径或密码，也无法访问服务器之外的其他本地文件。

#### 示例 3：远程 HTTP Range 网盘/OpenList 归档直读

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
        "MIZAR_HTTP_PASS": "你的WebDAV密码",
        "MIZAR_PASSWORD": "压缩包密码（若加密）"
      }
    }
  }
}
```

#### 示例 4：允许提取到指定沙箱目录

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

### `mizar mcp` 参数参考

| 参数 | 说明 |
| :--- | :--- |
| `--root <DIR>` | 限制可访问的本地归档目录（可重复传入多个目录） |
| `--archive <PATH_OR_URL>` | 锁定默认归档路径或远程 URL，未同时配 `--root` 时仅允许访问此归档 |
| `--allow-remote` | 允许访问任意远程 `http(s)://` 归档（默认关闭防 SSRF；若 `--archive` 为 URL 则仅放行该 URL） |
| `--allow-extract` | 显式启用 `archive_extract` 工具（必须配合 `--extract-root` 或 `--root`） |
| `--extract-root <DIR>` | 限制 `archive_extract` 的目标输出目录沙箱（可重复） |
| `--max-sessions <N>` | 内存 LRU 会话缓存上限（默认 `8`，范围 `1..=32`） |
| `-p, --password <PW>` | 默认归档密码或 MultiScope 子钥匙（强烈推荐改用 `MIZAR_PASSWORD` 环境变量） |
| `--http-user / --http-pass / --http-token / --proxy` | 远程归档鉴权与代理参数（支持 `MIZAR_HTTP_PASS` / `MIZAR_HTTP_TOKEN`） |
