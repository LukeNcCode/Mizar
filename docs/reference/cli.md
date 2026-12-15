# 命令行工具 (CLI)

安装时勾选「将 `mizar` 加入 PATH」，或在便携版目录中直接调用 `mizar.exe`（Linux / macOS 为 `mizar`）。查看任意子命令的完整参数可执行 `mizar <子命令> --help`。

## 打包与转换

### `mizar pack` — 创建压缩包

```bash
# 默认均衡档 (.mzb)
mizar pack ./src ./docs -o backup

# 指定档位：fast (.mzf) | balanced (.mzb) | extreme (.mzx)
mizar pack ./data -o archive --tier extreme

# 开启隐身加密（省略 -p 将以安全无回显方式提示输入密码）
mizar pack ./secret -o vault --encrypt --kdf-high

# 多钥匙分权限打包（-p 为管理员主密码）
mizar pack ./project -o shared --encrypt --encrypt-mode multi \
  --scope-key "财务:fin_pass:finance,public" \
  --scope-key "研发:dev_pass:src,public"

# 打包并按 100 MiB 自动分卷
mizar pack ./videos -o media --split 100M
```

常用参数：`--tier <fast|balanced|extreme>`、`--encrypt`、`--encrypt-mode <stealth|content|multi>`、`--kdf-high`、`--no-index`、`--split <SIZE>`。

### `mizar convert` — 流式转换传统压缩包

零临时文件将 `.zip` / `.7z` / `.rar` / `.tar` / `.tar.gz` 转为 Mizar 格式：

```bash
mizar convert legacy.zip -o converted --tier balanced
mizar convert encrypted.7z -o vault --tier extreme --input-password oldpass --encrypt
```

## 浏览、搜索与解压

以下命令的 `<ARCHIVE>` 参数均同时支持**本地路径**、**分卷文件**与 **`http(s)://` 远程 URL**：

```bash
# 查看文件列表与压缩包详情
mizar ls archive.mzb
mizar info archive.mzb

# 直接把单个文件流式输出到标准输出
mizar cat archive.mzb docs/readme.md

# 解压全部或按路径精准提取（远程 URL 下只下载所选文件分块）
mizar extract archive.mzb -d ./out
mizar extract https://nas.example.com/data.mzb -d ./out -s docs/spec.pdf

# 放行合法高压缩率归档
mizar extract sparse.zip -d ./out --allow-high-ratio --overwrite

# 全文 / 正则检索（支持单包、远程 URL 或跨整个目录多包并发搜）
mizar search archive.mzb "关键报错" -i
mizar search ./all_archives "ERR_[0-9]+" --regex -n 50

# 逐块完整性校验
mizar verify archive.mzb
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

## 挂载、局域网服务与系统集成

```bash
# Windows 挂载为只读虚拟盘（支持本地、分卷与远程 URL）
mizar mount archive.mzb --drive M

# 启动内置 HTTP Range 服务（默认 127.0.0.1:8765）
mizar serve ./archive.mzb
mizar serve ./archives_dir --bind 0.0.0.0 --port 8765 --auth user:pass --throttle-kbps 4096

# Windows 资源管理器集成（HKCU，无需管理员）
mizar preview register
mizar preview status
mizar preview unregister
```

## 远程鉴权通用参数

所有支持 `http(s)://` URL 的子命令（`ls`、`info`、`cat`、`extract`、`search`、`verify`、`history`、`diff`、`mount`）均支持以下参数：

| 参数 | 环境变量 | 说明 |
| :--- | :--- | :--- |
| `--http-user <USER>` | — | HTTP Basic / WebDAV 用户名 |
| `--http-pass <PASS>` | `MIZAR_HTTP_PASS` | HTTP Basic / WebDAV 密码（推荐用环境变量传入） |
| `--http-token <TOKEN>` | `MIZAR_HTTP_TOKEN` | HTTP Bearer Token 访问令牌（推荐用环境变量传入） |
| `--proxy <URL>` | — | 指定 HTTP / SOCKS5 代理地址，留空则跟随系统代理 |
