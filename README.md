# Mizar

[![Release](https://img.shields.io/github/v/release/LukeNcCode/Mizar)](https://github.com/LukeNcCode/Mizar/releases/latest)
[![Docs](https://img.shields.io/badge/Docs-GitHub%20Pages-0f4c81.svg)](https://lukenccode.github.io/Mizar/)
[![License: LGPL-3.0](https://img.shields.io/badge/License-LGPL--3.0-blue.svg)](LICENSE)
[![Format](https://img.shields.io/badge/Format-MZAR%20v1.1-lightgrey.svg)](docs/SPEC.md)

简体中文 | [English](README_EN.md) | [在线文档](https://lukenccode.github.io/Mizar/)

Mizar 是一个用 Rust 编写的压缩包工具，提供跨平台桌面界面与命令行程序（Windows / macOS / Linux），并在 Windows 上提供资源管理器预览窗格、自定义右键菜单与只读虚拟盘集成。除处理常见的 `.zip`、`.7z`、`.rar`（只读解压）、`.tar`、`.tar.gz`、`.tar.xz`、`.tar.zst` 及常见容器格式（`.apk` / `.jar` / `.epub` 等）外，还实现了开放压缩包格式 `MZAR v1.1`（后缀 `.mzf` / `.mzb` / `.mzx`），支持免解压全文检索、HTTP Range 远程按需读取、分目录多密钥加密与追加式快照。

![Mizar 桌面界面](assets/demo/home-light.png)

## 压缩包格式（MZAR v1.1）

压缩包通过文件头魔数识别，三种后缀对应不同的压缩参数配置，细节见 [docs/SPEC.md](docs/SPEC.md)：

| 后缀 | 档位 | 压缩方式 | 说明 |
| :--- | :--- | :--- | :--- |
| `.mzf` | Fast | 多核 LZ4，自动跳过不可压缩媒体 | 偏重写入速度与大体积素材打包 |
| `.mzb` | Balanced（默认） | Zstd + 文件类型聚类 + FastCDC 去重 | 常规文档、代码仓库与日常压缩 |
| `.mzx` | Extreme | 16 MiB 固实 LZMA2（内置 7-Zip ASM/C 实现）+ PE/x86 BCJ + 去重 | 偏重体积，同时保留按文件随机读取 |

## 功能说明

- **免解压检索**：内置 UTF-8 Trigram 与 CJK Bigram 分桶倒排索引，覆盖纯文本、源码以及 `.docx` / `.xlsx` / `.pptx` / `.pdf` 正文，支持正则匹配及目录内跨压缩包并行搜索。
- **HTTP Range 远程直读**：可直接打开支持 Range 请求的远端压缩包（WebDAV、OpenList / AList、对象存储预签名链接、GitHub Releases 等），按需读取目录、搜索或提取单文件，无需先下载整包；自动读取 Windows 系统代理，局域网与 `localhost` 直连。
- **加密与分目录多密钥**：提供 `FullStealth`（内容、文件名与索引全加密）、`ContentOnly`（目录列表可见，内容与索引加密）和 `MultiScope`（1 把主密钥 + 最多 63 把子密钥，按目录隔离，共享目录仅存一份）。使用 Argon2id、XChaCha20-Poly1305、BLAKE3 MAC 与 `Zeroize`。修改密码或增删、撤销子密钥仅重写尾部约 4 KiB 的 `KeyRing`，不重压数据块。安全模型见 [SECURITY.md](SECURITY.md)。
- **Windows 只读虚拟盘挂载**：基于 Windows 10/11 内置 Cloud Files API（`cldapi.dll`），无需管理员权限或第三方驱动（Dokany / WinFsp），可将本地、分卷、加密或远程压缩包挂为只读盘符；外部程序访问时在内存中按块解密，切换压缩包或退出后自动卸载。
- **流式处理与分卷**：大文件打包、`.7z` 写入与 256 MiB 窗口化解压均采用有界内存流式管线；分卷默认命名为 `*.part001.<ext>`（兼容 `.001`），无需合并即可直接浏览、搜索、提取或挂载。
- **增量快照与空间回收**：支持尾部追加（`append`）、可回溯移除（`remove`）、查看历史与差异（`history` / `diff`）以及空间整理（`compact`）。
- **传统格式加密压缩、智能解压与系统集成**：支持浏览、解压、流式转换 `.zip` / `.7z` / `.rar` / `.tar` / `.tar.gz` / `.tar.xz` / `.tar.zst` 及 `.apk` / `.jar` / `.epub` 等容器；打包 `.zip` 支持 ZipCrypto（Windows 资源管理器兼容）与 WinZip AES-256 双加密模式，打包 `.7z` 支持流式 AES-256-SHA256 与强制文件名隐藏；支持**智能解压**、桌面列表直接拖出提取以及 Windows DPAPI 本地密码记忆；Windows 端通过 HKCU 注册**可自定义项的右键菜单**、紧凑进度窗、文件图标与 6 列元数据预览窗格（`Alt+P`，`mizar_preview.dll`），无需管理员权限。
- **AI 与 Agent 集成（CLI & 内置 MCP）**：`ls` / `info` / `cat` / `search` / `history` / `diff` / `verify` / `extract` 均支持 `--json`、分页与按行/字节截断（支持 `.docx / .xlsx / .pptx / .pdf` 内存文本提取）及 `MIZAR_PASSWORD` 环境变量；内置常驻 stdio MCP 服务 **`mizar mcp`**（单次 Argon2id 解锁缓存 + HTTP Range 块缓存复用 + 默认只读沙箱 + MultiScope 子钥匙密码学隔离）与 [`skills/mizar-archive/SKILL.md`](skills/mizar-archive/SKILL.md)。
- **预览元数据、设置中心与多语言**：文件列表支持自定义显示并排序原始大小、压缩后大小、修改日期、CRC / BLAKE3 校验值、文件备注与附加信息；统一设置面板（`Ctrl+,`）集成跟随系统 / 浅色 / 深色主题、内置四语（简中 / 繁中 / 英文 / 日文）与外置 JSON 语言包（见 [docs/LOCALIZATION.md](docs/LOCALIZATION.md)）、密码库管理与右键菜单定制。

## 演示

### HTTP Range 远程读取

通过 OpenList 读取远端 `74.91 MiB` 加密 `.mzx`，打开目录消耗 `256 KiB`（2 次 Range 请求），随后直接检索正文并按需提取单文件：

![HTTP Range 远程读取](assets/demo/demo-http.gif)

### 分目录多密钥加密（MultiScope）

不同密码仅解密各自授权的目录，未授权目录及文件名保持密文状态；增删或撤销子密钥只更新尾部钥匙环：

![分目录多密钥加密](assets/demo/demo-multikey.gif)

### Windows 只读虚拟盘挂载

将压缩包直接挂载为只读盘符（如 `M:\`），外部程序读取时按块在内存中解密，不向硬盘释放整包：

![Windows 只读虚拟盘挂载](assets/demo/demo-mount.gif)

## 安装

从 [GitHub Releases](https://github.com/LukeNcCode/Mizar/releases/latest) 下载对应版本：

- `Mizar-v*-windows-x86_64-setup.exe`：Windows 用户级安装程序，可选注册右键菜单、预览窗格、文件图标与 `mizar` 命令行路径。
- `Mizar-v*-windows-x86_64.zip`：Windows 便携压缩包，解压后运行 `mizar-gui.exe`，可在右上角 **设置 → 系统集成** 中手动开关并自定义右键菜单与预览窗格。
- `Mizar-v*-macos-universal.dmg`：macOS 桌面端（Apple Silicon 与 Intel 通用安装包）。
- `Mizar-v*-linux-x86_64.deb` / `Mizar-v*-linux-x86_64.AppImage`：Linux x86_64 桌面端（Debian/Ubuntu 安装包与通用便携 AppImage）。
- `mizar-v*-linux-x86_64.tar.gz`：Linux x86_64 静态编译命令行单文件（`musl` + `rustls`，不依赖系统 glibc 与 OpenSSL）。
- `mizar-v*-macos-aarch64.tar.gz`：macOS Apple Silicon 命令行单文件。

由于未购买商业代码签名证书，Windows 首次运行时可能出现 SmartScreen 提示，可核对 Release 附带的 `.sha256` 文件或从源码自行构建。

**macOS 首次打开提示（「未打开 Mizar / Apple 无法验证…」）**：将 `Mizar.app` 拖入「应用程序」后，任选一种方式放行一次即可：
1. 尝试双击打开并点「完成」→ 打开 **系统设置 → 隐私与安全性** → 滑到底部点击 **仍要打开**；
2. 或在终端执行 `xattr -dr com.apple.quarantine /Applications/Mizar.app`。

## 命令行用法

<details>
<summary>常用命令示例</summary>

```bash
# 打包（默认 .mzb 均衡档并建立全文索引）
mizar pack ./docs ./src -o backup
mizar pack ./media -t fast -o media_fast
mizar pack ./archive -t extreme -o archive_ext

# 加密打包（--kdf-high 启用 256 MiB Argon2id）
mizar pack ./secrets -o vault --encrypt --kdf-high

# 分目录多密钥加密
mizar pack ./project -o delivery --encrypt \
  --scope-key "Finance::finance,public" \
  --scope-key "Engineering::src,public"

# 修改密码与管理子密钥
mizar passwd vault.mzb
mizar keys list delivery.mzb
mizar keys add delivery.mzb --label "Audit" --scopes "finance,public"
mizar keys reset delivery.mzb --slot 1
mizar keys revoke delivery.mzb --slot 2

# 单包与目录跨包搜索
mizar search backup.mzb "验收标准"
mizar search ./all_backups --regex -i "ERR_[0-9]{4}"

# HTTP Range 远程读取与本地 Range 测试服务
mizar ls https://nas.example.com/archive/docs.mzb --http-user admin
mizar search https://nas.example.com/archive/docs.mzb "合同编号"
mizar extract https://nas.example.com/archive/docs.mzb --select docs/contract.docx -d ./out
mizar serve ./my_archives --port 8765

# Windows 只读虚拟盘挂载
mizar mount backup.mzb --drive M

# 分卷打包、拆分、直接读取与合并
mizar pack ./big_data -o release --split 190M
mizar split backup.mzb --size 50M
mizar ls backup.part001.mzb
mizar merge backup.part001.mzb

# 增量快照、历史对比、空间回收与格式转换
mizar append backup.mzb ./new_notes.md
mizar remove backup.mzb logs/old.log
mizar history backup.mzb
mizar diff backup.mzb --from 1 --to 3
mizar compact backup.mzb
mizar convert legacy.zip -o upgraded -t balanced

# Agent 友好 JSON 输出、按行读取与内置 stdio MCP Server
mizar ls backup.mzb --prefix docs/ --limit 50 --json
mizar cat backup.mzb docs/contract.pdf --lines 1:60 --json
mizar mcp --root ./archives

# Windows 预览窗格与右键菜单注册
mizar preview register
mizar preview status
mizar preview unregister
```

</details>

## 从源码构建

需要 Rust `1.80+`（Windows 支持 MSVC 与 MinGW-w64）：

```bash
cargo build --release --workspace
cargo build --release -p mizar-preview   # 仅 Windows
cargo test --workspace
```

仓库目录：

```text
crates/
├── mizar-format/   # MZAR v1.1 二进制格式、KeyRing 与路径校验
├── mizar-crypto/   # Argon2id、XChaCha20-Poly1305、分舱封装、BLAKE3 与 Zeroize
├── mizar-chunk/    # LZ4 / Zstd / LZMA2 (7-Zip ASM/C) + BCJ、媒体跳过与 FastCDC
├── mizar-index/    # UTF-8 Trigram + CJK Bigram 倒排索引与正则过滤
├── mizar-core/     # 流式打包解压、文档索引、HTTP Range、密钥管理、分卷与虚拟盘挂载
├── mizar-cli/      # 命令行入口 (mizar) 与本地 Range 服务 (mizar serve)
├── mizar-gui/      # Tauri 2 桌面界面与多语言资源
└── mizar-preview/  # Windows 资源管理器 IPreviewHandler 预览窗格
```

## 文档与协议

- 在线使用文档（中/英双语）：[lukenccode.github.io/Mizar](https://lukenccode.github.io/Mizar/)
- 参与贡献（含 macOS / Linux 平台维护说明）：[CONTRIBUTING.md](CONTRIBUTING.md)
- 格式规范：[docs/SPEC.md](docs/SPEC.md)
- 安全说明：[SECURITY.md](SECURITY.md)
- 多语言翻译：[docs/LOCALIZATION.md](docs/LOCALIZATION.md)
- 更新日志：[CHANGELOG.md](CHANGELOG.md)

本项目采用 [LGPL-3.0-or-later](LICENSE) 协议发布（附 [COPYING](COPYING)）。
