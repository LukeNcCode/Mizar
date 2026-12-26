# 命令行工具 (CLI)

安装时勾选「将 `mizar` 加入 PATH」，或在便携版目录中直接调用 `mizar.exe`（Linux / macOS 为 `mizar`）。查看任意子命令的完整参数可执行 `mizar <子命令> --help`。

## 打包与转换

### `mizar pack` — 创建压缩包（Mizar 与传统格式全支持）

```bash
# 默认均衡档 (.mzb)
mizar pack ./src ./docs -o backup

# 指定档位：fast (.mzf) | balanced (.mzb) | extreme (.mzx)
mizar pack ./data -o archive --tier extreme

# 开启隐身加密（省略 -p 将以安全无回显方式提示输入密码，或通过 MIZAR_PASSWORD 传入）
mizar pack ./secret -o vault --encrypt --kdf-high

# 打包传统格式（按输出后缀自动识别，也可用 -f/--format 显式指定）
mizar pack ./docs -o share.zip --encrypt --zip-encryption zipcrypto   # Windows 资源管理器兼容
mizar pack ./docs -o secure.zip --encrypt --zip-encryption aes256     # WinZip AES-256
mizar pack ./docs -o archive.7z --encrypt                             # AES-256-SHA256 强制加密文件名
mizar pack ./docs -o bundle.tar.gz

# 多钥匙分权限打包（-p 为管理员主密码）
mizar pack ./project -o shared --encrypt --encrypt-mode multi \
  --scope-key "财务:fin_pass:finance,public" \
  --scope-key "研发:dev_pass:src,public"

# 打包并按 100 MiB 自动分卷（支持 --json 输出）
mizar pack ./videos -o media --split 100M --json
```

常用参数：`--format <fast|balanced|extreme|zip|7z|tar|tar.gz>`、`--tier <fast|balanced|extreme>`、`--encrypt`、`--encrypt-mode <stealth|content|multi>`、`--zip-encryption <zipcrypto|aes256>`、`--kdf-high`、`--no-index`、`--split <SIZE>`、`--json`。

### `mizar convert` — 双向格式转换

支持在 Mizar（`.mzf / .mzb / .mzx`）与传统格式（`.zip / .7z / .rar / .tar / .tar.gz / .tar.xz / .tar.zst` 及 `.apk / .jar / .epub` 等容器）之间互转，**传统 → Mizar 走零临时文件流式管线**：

```bash
# 传统 -> Mizar（零临时文件流式转换）
mizar convert legacy.zip -o converted --tier balanced
mizar convert encrypted.7z -o vault --tier extreme --input-password oldpass --preserve-password

# Mizar -> 传统格式（支持保留原密码，加密 .zip 默认 AES-256，可选 --zip-encryption zipcrypto）
mizar convert vault.mzb -o share.zip --preserve-password --zip-encryption zipcrypto
mizar convert vault.mzb -o archive.7z --preserve-password --overwrite --json
```

## 浏览、搜索与解压

以下命令的 `<ARCHIVE>` 参数均同时支持**本地路径**、**分卷文件**与 **`http(s)://` 远程 URL**：

```bash
# 查看文件列表与压缩包详情（支持传统格式、前缀过滤、分页与 --json）
mizar ls archive.mzb
mizar ls archive.mzb --prefix docs/ --limit 100 --offset 0 --json
mizar info archive.mzb --json

# 直接把单个文件流式输出到标准输出，或按行/字节截断（支持 .docx/.xlsx/.pptx/.pdf 文本抽取）
mizar cat archive.mzb docs/readme.md
mizar cat archive.mzb logs/app.log --lines 100:200 --max-bytes 32768 --json
mizar cat archive.mzb docs/contract.pdf --lines 1:60 --json

# 解压全部、智能解压（--smart）或按路径精准提取（远程 URL 下只下载所选文件分块，支持 --json）
mizar extract archive.mzb -d ./out
mizar extract archive.zip -d ./out --smart
mizar extract https://nas.example.com/data.mzb -d ./out -s docs/spec.pdf --json

# 放行合法高压缩率归档
mizar extract sparse.zip -d ./out --allow-high-ratio --overwrite

# 全文 / 正则检索（支持单包、远程 URL 或跨整个目录多包并发搜，支持 --json）
mizar search archive.mzb "关键报错" -i --json
mizar search ./all_archives "ERR_[0-9]+" --regex -n 50 --json

# 逐块完整性校验
mizar verify archive.mzb --json
```

## 增量修改与历史快照

```bash
# 追加文件或文件夹为新快照
mizar append archive.mzb ./new_notes.md ./extra_dir

# 移除压缩包内路径（默认可恢复；加 --compact 立刻回收空间）
mizar remove archive.mzb logs/old.log
mizar remove archive.mzb temp_dir --compact

# 整理压缩包，清理已删文件与旧快照
mizar compact archive.mzb

# 查看历史版本与版本差异
mizar history archive.mzb
mizar diff archive.mzb --from 1 --to 2
```

## 分卷、密码与钥匙环

```bash
# 切分已有压缩包为分卷 / 合并分卷
mizar split archive.mzb --size 200M --keep-original
mizar merge archive.part001.mzb -o merged.mzb

# 修改单密码压缩包密码（无需重新压缩）
mizar passwd vault.mzb

# 管理多钥匙压缩包钥匙环（需管理员主密码）
mizar keys list shared.mzb
mizar keys add shared.mzb --label "审计组" --scopes "finance,public"
mizar keys reset shared.mzb --slot 1
mizar keys revoke shared.mzb --slot 1
```

## 挂载、局域网服务、MCP 与系统集成

```bash
# Windows 挂载为只读虚拟盘（支持本地、分卷与远程 URL）
mizar mount archive.mzb --drive M

# 启动内置 HTTP Range 服务（默认 127.0.0.1:8765）
mizar serve ./archive.mzb
mizar serve ./archives_dir --bind 0.0.0.0 --port 8765 --auth user:pass --throttle-kbps 4096

# 启动内置 stdio MCP Server（供 AI 客户端免解压只读查包，详见「AI 与 Agent 集成」）
mizar mcp --root D:\Archives
MIZAR_PASSWORD="scoped_key" mizar mcp --archive D:\Archives\vault.mzb

# Windows 资源管理器集成（HKCU，无需管理员）
mizar preview register
mizar preview status
mizar preview unregister
```

## 通用密码与远程鉴权参数

所有支持读取或 `http(s)://` URL 的子命令（`ls`、`info`、`cat`、`extract`、`search`、`verify`、`history`、`diff`、`mount`、`mcp`）均支持以下参数与环境变量：

| 参数 | 环境变量 | 说明 |
| :--- | :--- | :--- |
| `-p, --password <PW>` | `MIZAR_PASSWORD` | 压缩包密码或 MultiScope 子钥匙（脚本/Agent 推荐用环境变量传入；加 `--json` 自动禁用交互提示） |
| `--http-user <USER>` | — | HTTP Basic / WebDAV 用户名 |
| `--http-pass <PASS>` | `MIZAR_HTTP_PASS` | HTTP Basic / WebDAV 密码（推荐用环境变量传入） |
| `--http-token <TOKEN>` | `MIZAR_HTTP_TOKEN` | HTTP Bearer Token 访问令牌（推荐用环境变量传入） |
| `--proxy <URL>` | — | 指定 HTTP / SOCKS5 代理地址，留空则跟随系统代理 |
